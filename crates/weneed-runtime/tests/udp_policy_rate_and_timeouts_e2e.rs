#![forbid(unsafe_code)]
// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

#![cfg(all(
    feature = "tun-tcp",
    feature = "experimental-vless-raw-async",
    feature = "transport-hysteria2",
    feature = "transport-tuic"
))]

//! UDP policy rate-limit and timeout regression tests:
//! Verifies `general.connectionPolicy` full UDP `rateLimit` (drop without refreshing NAT
//! idle), `udpIdleTimeoutSecs` (including 5-level precedence, outbound `minNonZero` tightening,
//! outbound `0` never relaxing non-zero inbound, TUN default `300s` & explicit `0` unlimited),
//! Hy2/TUIC inherited vs explicit `udpIdleTimeoutSecs`, and TUN TCP inbound `policy`.

use std::io::{self, Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4, TcpListener, TcpStream, UdpSocket};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use base64ct::{Base64, Encoding};
use serde_json::json;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use weneed_config_adapter::parse_native_config_json;
use weneed_routing_core::{DomainName, FirstAddress, ResolveError, ResolveQuery, Resolver};
use weneed_tun_platform::tun_udp::TunUdpConfig;
use weneed_tun_tcp::test_support::{decode_udp_packet, encode_udp_packet, spawn_client};
use weneed_tun_tcp::{MemoryPacketIo, PacketIo, TunTcpConfig, UdpDatagram};
use weneed_runtime::tun_core::PreparedTunCore;
use weneed_runtime::{
    AllowAllSocketPolicy, ConfiguredCoreInstanceBuilder, CoreHostPolicy, CoreInstance,
    PlatformNetwork, PlatformNetworkCoverage, SocksHandshakePolicy, SocksListenerPolicy,
    SocksSessionPolicy,
};

const TEST_UUID_STR: &str = "b831381d-6324-4d53-ad4f-8cda48b30811";
const TEST_UUID_BYTES: [u8; 16] = [
    0xb8, 0x31, 0x38, 0x1d, 0x63, 0x24, 0x4d, 0x53, 0xad, 0x4f, 0x8c, 0xda, 0x48, 0xb3, 0x08,
    0x11,
];

fn test_policy() -> CoreHostPolicy {
    let poll = Duration::from_millis(15);
    let session = SocksSessionPolicy::new(
        SocksHandshakePolicy::new(Duration::from_secs(4), poll).unwrap(),
        Duration::from_secs(8),
        poll,
    )
    .unwrap();
    let listener = SocksListenerPolicy::new(64, 64, poll, Duration::from_secs(4), session).unwrap();
    CoreHostPolicy::new(32, listener, poll, poll, Duration::from_secs(8)).unwrap()
}

fn test_platform() -> PlatformNetwork {
    PlatformNetwork::new(
        Arc::new(AllowAllSocketPolicy),
        PlatformNetworkCoverage::all(),
    )
}

fn start_native_core(cfg: &serde_json::Value) -> CoreInstance {
    let plan = parse_native_config_json(&cfg.to_string()).unwrap();
    ConfiguredCoreInstanceBuilder::new(plan, FirstAddress, test_platform(), test_policy())
        .prepare()
        .unwrap()
        .start()
        .unwrap()
}

fn free_tcp_port() -> u16 {
    static USED: std::sync::Mutex<Vec<u16>> = std::sync::Mutex::new(Vec::new());
    let mut held = Vec::new();
    for _ in 0..1024 {
        let tcp = weneed_protocols::test_ports::reserve_v4_tcp().unwrap();
        let port = tcp.local_addr().unwrap().port();
        if let Ok(udp) = UdpSocket::bind((Ipv4Addr::LOCALHOST, port)) {
            let mut used = USED
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if !used.contains(&port) {
                used.push(port);
                drop(used);
                drop(udp);
                drop(tcp);
                return port;
            }
        }
        held.push(tcp);
    }
    panic!("failed to reserve unique shared TCP/UDP loopback port");
}

struct UdpEchoServer {
    addr: SocketAddr,
    stop: Arc<AtomicBool>,
    join: Option<thread::JoinHandle<()>>,
}

impl UdpEchoServer {
    fn start() -> Self {
        let sock = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        sock.set_read_timeout(Some(Duration::from_millis(50)))
            .unwrap();
        let addr = sock.local_addr().unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let stop_bg = Arc::clone(&stop);
        let join = thread::spawn(move || {
            let mut buf = [0u8; 4096];
            while !stop_bg.load(Ordering::Acquire) {
                match sock.recv_from(&mut buf) {
                    Ok((n, peer)) => {
                        let _ = sock.send_to(&buf[..n], peer);
                    }
                    Err(err)
                        if matches!(
                            err.kind(),
                            io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                        ) => {}
                    Err(_) => break,
                }
            }
        });
        Self {
            addr,
            stop,
            join: Some(join),
        }
    }
}

impl Drop for UdpEchoServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(j) = self.join.take() {
            let _ = j.join();
        }
    }
}

fn socks5_udp_associate(socks_addr: SocketAddr) -> (TcpStream, SocketAddr) {
    let mut ctrl = TcpStream::connect(socks_addr).unwrap();
    ctrl.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
    ctrl.set_write_timeout(Some(Duration::from_secs(3))).unwrap();
    ctrl.write_all(&[0x05, 0x01, 0x00]).unwrap();
    let mut m = [0u8; 2];
    ctrl.read_exact(&mut m).unwrap();
    assert_eq!(m, [0x05, 0x00]);
    // CMD = 0x03 UDP ASSOCIATE, ATYP=1, 0.0.0.0:0
    ctrl.write_all(&[0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
        .unwrap();
    let mut rep = [0u8; 10];
    ctrl.read_exact(&mut rep).unwrap();
    assert_eq!(rep[0], 0x05);
    assert_eq!(rep[1], 0x00);
    assert_eq!(rep[3], 0x01);
    let ip = Ipv4Addr::new(rep[4], rep[5], rep[6], rep[7]);
    let port = u16::from_be_bytes([rep[8], rep[9]]);
    (ctrl, SocketAddr::new(IpAddr::V4(ip), port))
}

fn encode_socks5_udp_v4(dst: SocketAddrV4, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(10 + payload.len());
    out.extend_from_slice(&[0, 0, 0, 1]);
    out.extend_from_slice(&dst.ip().octets());
    out.extend_from_slice(&dst.port().to_be_bytes());
    out.extend_from_slice(payload);
    out
}

fn socks5_connect_domain(socks_addr: SocketAddr, domain: &str, port: u16) -> TcpStream {
    let mut s = TcpStream::connect(socks_addr).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(4))).unwrap();
    s.set_write_timeout(Some(Duration::from_secs(4))).unwrap();
    s.write_all(&[0x05, 0x01, 0x00]).unwrap();
    let mut m = [0u8; 2];
    s.read_exact(&mut m).unwrap();
    assert_eq!(m, [0x05, 0x00]);
    let mut req = Vec::with_capacity(7 + domain.len());
    req.extend_from_slice(&[0x05, 0x01, 0x00, 0x03, u8::try_from(domain.len()).unwrap()]);
    req.extend_from_slice(domain.as_bytes());
    req.extend_from_slice(&port.to_be_bytes());
    s.write_all(&req).unwrap();
    let mut hdr = [0u8; 4];
    s.read_exact(&mut hdr).unwrap();
    assert_eq!(hdr[1], 0x00, "SOCKS5 CONNECT failed: {hdr:?}");
    match hdr[3] {
        1 => {
            let mut rest = [0u8; 6];
            s.read_exact(&mut rest).unwrap();
        }
        4 => {
            let mut rest = [0u8; 18];
            s.read_exact(&mut rest).unwrap();
        }
        3 => {
            let mut l = [0u8; 1];
            s.read_exact(&mut l).unwrap();
            let mut rest = vec![0u8; usize::from(l[0]) + 2];
            s.read_exact(&mut rest).unwrap();
        }
        other => panic!("unexpected SOCKS5 ATYP {other}"),
    }
    s
}

fn encode_vless_header(cmd: u8, dest_v4: Option<SocketAddrV4>, domain: Option<(&str, u16)>) -> Vec<u8> {
    let mut buf = Vec::with_capacity(64);
    buf.push(0x00);
    buf.extend_from_slice(&TEST_UUID_BYTES);
    buf.push(0x00);
    buf.push(cmd);
    if let Some(v4) = dest_v4 {
        buf.extend_from_slice(&v4.port().to_be_bytes());
        buf.push(0x01);
        buf.extend_from_slice(&v4.ip().octets());
    } else if let Some((dom, port)) = domain {
        buf.extend_from_slice(&port.to_be_bytes());
        buf.push(0x02);
        buf.push(u8::try_from(dom.len()).unwrap());
        buf.extend_from_slice(dom.as_bytes());
    }
    buf
}

fn read_vless_resp(s: &mut TcpStream) {
    let mut resp = [0u8; 2];
    s.read_exact(&mut resp).unwrap();
    assert_eq!(resp[0], 0x00);
    if resp[1] > 0 {
        let mut skip = vec![0u8; usize::from(resp[1])];
        s.read_exact(&mut skip).unwrap();
    }
}

fn send_length_prefixed_datagram(s: &mut TcpStream, data: &[u8]) -> io::Result<()> {
    let len = u16::try_from(data.len()).unwrap();
    let mut f = Vec::with_capacity(2 + data.len());
    f.extend_from_slice(&len.to_be_bytes());
    f.extend_from_slice(data);
    s.write_all(&f)
}

fn recv_vless_udp_frame(s: &mut TcpStream) -> io::Result<Option<Vec<u8>>> {
    let mut len_buf = [0u8; 2];
    match s.read(&mut len_buf[..1])? {
        0 => return Ok(None),
        1 => {}
        _ => unreachable!(),
    }
    s.read_exact(&mut len_buf[1..])?;
    let len = usize::from(u16::from_be_bytes(len_buf));
    let mut body = vec![0u8; len];
    s.read_exact(&mut body)?;
    Ok(Some(body))
}

const FLOOD_IDLE_BOUND: Duration = Duration::from_millis(2100);

// Skip missed ticks and leave at least half a period between actual writes.
// The caller never moves the schedule in response to a late wakeup.
fn flood_tick_due(
    elapsed: Duration,
    due: Duration,
    period: Duration,
    previous: Option<Duration>,
) -> bool {
    elapsed >= due
        && elapsed < due + period
        && previous.is_none_or(|last| elapsed >= last + period / 2)
}

fn assert_idle_under_flood(
    stream: &mut TcpStream,
    payload: &[u8],
    period: Duration,
    rounds: u32,
    context: &str,
) {
    let last_valid_at = Instant::now();
    // Set this while the connection is live: macOS can reject setsockopt after a reset.
    stream
        .set_read_timeout(Some(Duration::from_millis(700)))
        .unwrap();
    let mut sent_at = Vec::new();
    let mut first_write_error = None;
    for tick in 1..=rounds {
        let due = period * tick;
        if let Some(wait) = due.checked_sub(last_valid_at.elapsed()) {
            thread::sleep(wait);
        }
        if !flood_tick_due(last_valid_at.elapsed(), due, period, sent_at.last().copied()) {
            continue;
        }
        // Connected UoT and both VLESS paths use a big-endian length prefix.
        // Stop on the first failed frame, even if only the prefix was written.
        if let Err(error) = send_length_prefixed_datagram(stream, payload) {
            first_write_error = Some((tick, last_valid_at.elapsed(), error));
            break;
        }
        sent_at.push(last_valid_at.elapsed());
    }
    let evidence = format!(
        "sent={}/{rounds}, sent_at={sent_at:?}, first_write_error={first_write_error:?}",
        sent_at.len()
    );
    // A failed write (including BrokenPipe) cannot prove peer closure.
    assert_tcp_peer_closed(stream, last_valid_at, FLOOD_IDLE_BOUND, &evidence, context);
    assert!(
        sent_at
            .iter()
            .filter(|&&at| at < Duration::from_secs(1))
            .count()
            >= 2,
        "{context}: insufficient complete frames before the idle deadline, {evidence}"
    );
}

#[test]
fn idle_flood_skips_stale_ticks_without_catching_up_in_a_burst() {
    let tick = Duration::from_millis(250);
    let late = Duration::from_millis(740);
    assert!(!flood_tick_due(Duration::ZERO, tick, tick, None));
    assert!(!flood_tick_due(late, tick, tick, None));
    assert!(flood_tick_due(late, tick * 2, tick, None));
    assert!(!flood_tick_due(tick * 3, tick * 3, tick, Some(late)));
    assert!(flood_tick_due(tick * 4, tick * 4, tick, Some(late)));
}

fn assert_tcp_peer_closed(
    stream: &mut TcpStream,
    last_valid_at: Instant,
    max_total_elapsed: Duration,
    evidence: &str,
    context: &str,
) {
    let read_started = Instant::now();
    let read_result = loop {
        match stream.read(&mut [0u8; 1]) {
            Err(err)
                if err.kind() == io::ErrorKind::Interrupted
                    && last_valid_at.elapsed() < max_total_elapsed => {}
            other => break other,
        }
    };
    let total_elapsed = last_valid_at.elapsed();
    let read_elapsed = read_started.elapsed();
    let closed = match &read_result {
        Ok(0) => true,
        Err(err) => {
            // Winsock can report an already-aborted TCP stream as WSAECONNABORTED.
            err.kind() == io::ErrorKind::ConnectionReset
                || (cfg!(windows)
                    && err.kind() == io::ErrorKind::ConnectionAborted
                    && err.raw_os_error() == Some(10053))
        }
        Ok(_) => false,
    };
    let read_detail = match &read_result {
        Ok(n) => format!("Ok({n})"),
        Err(err) => format!(
            "Err(kind={:?}, raw_os_error={:?}, msg={err})",
            err.kind(),
            err.raw_os_error(),
        ),
    };
    assert!(
        closed,
        "{context}: read={read_detail}, {evidence}, read_elapsed={read_elapsed:?}, total_elapsed={total_elapsed:?}",
    );
    assert!(
        total_elapsed <= max_total_elapsed,
        "{context}: closed too late ({total_elapsed:?} > {max_total_elapsed:?}; read={read_detail}, {evidence}, read_elapsed={read_elapsed:?})",
    );
    eprintln!("{context}: {evidence}, read={read_detail}, total_elapsed={total_elapsed:?}");
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "end-to-end fixture validates SOCKS5 UDP ASSOCIATE and sing-UoT rateLimit and udpIdleTimeoutSecs together"
)]
fn socks5_udp_associate_and_sing_uot_enforce_rate_limit_and_udp_idle() {
    let echo = UdpEchoServer::start();
    let echo_v4 = match echo.addr {
        SocketAddr::V4(v4) => v4,
        SocketAddr::V6(_) => panic!("expected v4"),
    };
    let port_assoc = free_tcp_port();
    let port_uot = free_tcp_port();

    let cfg = json!({
        "general": {
            "schema": {"major": 1, "minor": 0},
            "connectionPolicy": {
                "connIdleTimeoutSecs": 1,
                "udpIdleTimeoutSecs": 10,
                "profiles": {
                    "socks_assoc_rl": {
                        "connIdleTimeoutSecs": 1,
                        "udpIdleTimeoutSecs": 10,
                        "rateLimit": {
                            "uploadBytesPerSec": 64,
                            "uploadBurstBytes": 64,
                            "downloadBytesPerSec": 64,
                            "downloadBurstBytes": 64
                        }
                    },
                    "uot_unlimited_rl": {
                        "udpIdleTimeoutSecs": 0,
                        "rateLimit": {
                            "uploadBytesPerSec": 64,
                            "uploadBurstBytes": 64
                        }
                    },
                    "out_tight_1s": {
                        "udpIdleTimeoutSecs": 1
                    }
                }
            }
        },
        "inbound": [
            {
                "tag": "socks-assoc",
                "protocol": "socks",
                "policy": "socks_assoc_rl",
                "listen": {"address": "127.0.0.1", "port": port_assoc},
                "settings": {"versions": ["5"], "udpRelay": true}
            },
            {
                "tag": "socks-uot",
                "protocol": "socks",
                "policy": "uot_unlimited_rl",
                "listen": {"address": "127.0.0.1", "port": port_uot},
                "settings": {"versions": ["5"], "udpRelay": true}
            }
        ],
        "outbound": [
            {"tag": "direct", "protocol": "direct"},
            {"tag": "direct-tight", "protocol": "direct", "policy": "out_tight_1s"}
        ],
        "route": {
            "rules": [
                {
                    "when": {"all": [{"inbound": ["socks-uot"]}]},
                    "action": {"type": "route", "outbound": "direct-tight"}
                }
            ],
            "final": "direct"
        }
    });

    let core = start_native_core(&cfg);

    // 1. SOCKS5 UDP ASSOCIATE: connIdleTimeoutSecs=1s must NOT evict mapping (udpIdleTimeoutSecs=10s);
    //    ExceedsBurst (> 64 bytes) must drop immediately without deadlocking.
    {
        let (_ctrl, relay_addr) = socks5_udp_associate(SocketAddr::from((Ipv4Addr::LOCALHOST, port_assoc)));
        let client_udp = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        client_udp
            .set_read_timeout(Some(Duration::from_millis(400)))
            .unwrap();

        let small = encode_socks5_udp_v4(echo_v4, b"ping-small");
        client_udp.send_to(&small, relay_addr).unwrap();
        let mut rbuf = [0u8; 512];
        let (n, _) = client_udp.recv_from(&mut rbuf).unwrap();
        assert_eq!(&rbuf[10..n], b"ping-small");

        // ExceedsBurst: immediately drop a 200-byte payload that exceeds the 64B burst.
        let oversized = encode_socks5_udp_v4(echo_v4, &[0xAB; 200]);
        client_udp.send_to(&oversized, relay_addr).unwrap();
        assert!(
            client_udp.recv_from(&mut rbuf).is_err(),
            "UDP datagram strictly exceeding uploadBurstBytes must be dropped"
        );

        // Wait > connIdleTimeoutSecs (1s) and < udpIdleTimeoutSecs (10s): mapping stays alive!
        thread::sleep(Duration::from_millis(1400));
        let after = encode_socks5_udp_v4(echo_v4, b"still-ok");
        client_udp.send_to(&after, relay_addr).unwrap();
        let (n2, _) = client_udp.recv_from(&mut rbuf).unwrap();
        assert_eq!(&rbuf[10..n2], b"still-ok");
    }

    // 2. SOCKS5 sing-UoT v2 connected: inbound policy udpIdleTimeoutSecs=0 (unlimited), outbound
    //    policy udpIdleTimeoutSecs=1s -> minNonZero tightens to 1s. Sending rate-dropped >burst
    // packets MUST NOT refresh the 1s idle timeout!
    {
        let mut uot = socks5_connect_domain(
            SocketAddr::from((Ipv4Addr::LOCALHOST, port_uot)),
            "sp.v2.udp-over-tcp.arpa",
            0,
        );
        // UoT v2 header: isConnect=1, ATYP=1 (IPv4), echo_v4 IP + port
        let mut hdr = vec![0x01, 0x01];
        hdr.extend_from_slice(&echo_v4.ip().octets());
        hdr.extend_from_slice(&echo_v4.port().to_be_bytes());
        uot.write_all(&hdr).unwrap();

        // Small packet succeeds
        let msg = b"uot-hello";
        send_length_prefixed_datagram(&mut uot, msg).unwrap();
        let mut lbuf = [0u8; 2];
        uot.read_exact(&mut lbuf).unwrap();
        let rlen = usize::from(u16::from_be_bytes(lbuf));
        let mut body = vec![0u8; rlen];
        uot.read_exact(&mut body).unwrap();
        assert_eq!(body, msg);

        assert_idle_under_flood(
            &mut uot,
            &[0xCD; 200],
            Duration::from_millis(250),
            6,
            "sing-UoT idle expiry",
        );
    }

    core.control().shutdown_and_wait().unwrap();
}

#[test]
#[allow(
    clippy::too_many_lines,
    clippy::similar_names,
    reason = "end-to-end fixture exercises VLESS native UDP, packetAddr, outbound minNonZero tightening, and 0 non-relax"
)]
fn vless_udp_packet_addr_and_outbound_min_non_zero_and_zero_non_relax() {
    let echo = UdpEchoServer::start();
    let echo_v4 = match echo.addr {
        SocketAddr::V4(v4) => v4,
        SocketAddr::V6(_) => panic!("expected v4"),
    };
    let echo2 = UdpEchoServer::start();
    let echo2_v4 = match echo2.addr {
        SocketAddr::V4(v4) => v4,
        SocketAddr::V6(_) => panic!("expected v4"),
    };
    let port_vless = free_tcp_port();
    let port_non_relax = free_tcp_port();

    let cfg = json!({
        "general": {
            "schema": {"major": 1, "minor": 0},
            "connectionPolicy": {
                "udpIdleTimeoutSecs": 300,
                "profiles": {
                    "user_rl": {
                        "udpIdleTimeoutSecs": 300,
                        "rateLimit": {
                            "uploadBytesPerSec": 64,
                            "uploadBurstBytes": 64
                        }
                    },
                    "in_tight_1s": {
                        "udpIdleTimeoutSecs": 1
                    },
                    "out_tight_1s": {
                        "udpIdleTimeoutSecs": 1
                    },
                    "out_zero": {
                        "udpIdleTimeoutSecs": 0
                    }
                }
            }
        },
        "inbound": [
            {
                "tag": "vless-in",
                "protocol": "vless",
                "listen": {"address": "127.0.0.1", "port": port_vless},
                "settings": {
                    "udpRelay": true,
                    "users": [{"uuid": TEST_UUID_STR, "name": "u1", "policy": "user_rl"}]
                }
            },
            {
                "tag": "vless-non-relax",
                "protocol": "vless",
                "policy": "in_tight_1s",
                "listen": {"address": "127.0.0.1", "port": port_non_relax},
                "settings": {
                    "udpRelay": true,
                    "users": [{"uuid": TEST_UUID_STR, "name": "u2"}]
                }
            }
        ],
        "outbound": [
            {"tag": "direct-tight", "protocol": "direct", "policy": "out_tight_1s"},
            {"tag": "direct-zero", "protocol": "direct", "policy": "out_zero"}
        ],
        "route": {
            "rules": [
                {
                    "when": {"all": [{"inbound": ["vless-non-relax"]}]},
                    "action": {"type": "route", "outbound": "direct-zero"}
                }
            ],
            "final": "direct-tight"
        }
    });

    let core = start_native_core(&cfg);

    // A. VLESS native UDP: rateLimit ExceedsBurst drop + outbound minNonZero 1s idle eviction.
    {
        let mut s = TcpStream::connect((Ipv4Addr::LOCALHOST, port_vless)).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        s.set_write_timeout(Some(Duration::from_secs(2))).unwrap();
        s.write_all(&encode_vless_header(0x02, Some(echo_v4), None))
            .unwrap();
        send_length_prefixed_datagram(&mut s, b"vless-ok").unwrap();
        read_vless_resp(&mut s);
        assert_eq!(recv_vless_udp_frame(&mut s).unwrap().unwrap(), b"vless-ok");

        assert_idle_under_flood(
            &mut s,
            &[0x55; 200],
            Duration::from_millis(280),
            5,
            "VLESS native UDP idle expiry",
        );
    }

    // B. VLESS packetAddr UDP: rateLimit drop + outbound minNonZero 1s idle eviction.
    {
        let mut s = TcpStream::connect((Ipv4Addr::LOCALHOST, port_vless)).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        s.set_write_timeout(Some(Duration::from_secs(2))).unwrap();
        s.write_all(&encode_vless_header(
            0x02,
            None,
            Some((weneed_vmess_wire::PACKET_ADDR_MAGIC_DOMAIN, 0)),
        ))
        .unwrap();
        let p = weneed_vmess_wire::encode_packet_addr(echo.addr, b"pa-ok");
        send_length_prefixed_datagram(&mut s, &p).unwrap();
        read_vless_resp(&mut s);
        let reply = recv_vless_udp_frame(&mut s).unwrap().unwrap();
        let (src, body) = weneed_vmess_wire::decode_packet_addr(&reply).unwrap();
        assert_eq!(src, echo.addr);
        assert_eq!(body, b"pa-ok");

        assert_idle_under_flood(
            &mut s,
            &weneed_vmess_wire::encode_packet_addr(echo.addr, &[0x77; 200]),
            Duration::from_millis(280),
            5,
            "VLESS packetAddr UDP idle expiry",
        );
    }

    // C. Outbound explicit `udpIdleTimeoutSecs: 0` MUST NOT relax non-zero inbound `1s`!
    {
        let mut s = TcpStream::connect((Ipv4Addr::LOCALHOST, port_non_relax)).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        s.set_write_timeout(Some(Duration::from_secs(2))).unwrap();
        s.write_all(&encode_vless_header(0x02, Some(echo2_v4), None))
            .unwrap();
        send_length_prefixed_datagram(&mut s, b"no-relax").unwrap();
        read_vless_resp(&mut s);
        assert_eq!(recv_vless_udp_frame(&mut s).unwrap().unwrap(), b"no-relax");

        let last_valid_at = Instant::now();
        thread::sleep(Duration::from_millis(1400));
        assert_tcp_peer_closed(
            &mut s,
            last_valid_at,
            Duration::from_secs(3),
            "no flood",
            "VLESS zero must not relax inbound idle",
        );
    }

    core.control().shutdown_and_wait().unwrap();
}

fn encode_pem(label: &str, der: &[u8]) -> String {
    let b64 = Base64::encode_string(der);
    let mut out = format!("-----BEGIN {label}-----\n");
    for chunk in b64.as_bytes().chunks(64) {
        out.push_str(std::str::from_utf8(chunk).unwrap());
        out.push('\n');
    }
    out.push_str("-----END ");
    out.push_str(label);
    out.push_str("-----\n");
    out
}

#[test]
fn hysteria2_and_tuic_explicit_vs_inherited_udp_idle_config_plan() {
    let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let cert_params = rcgen::CertificateParams::new(vec!["test.local".to_owned()]).unwrap();
    let cert = cert_params.self_signed(&key).unwrap();
    let tls_sec = json!({
        "type": "tls",
        "settings": {
            "certificates": [{
                "cert": encode_pem("CERTIFICATE", cert.der().as_ref()),
                "key": encode_pem("PRIVATE KEY", &key.serialize_der())
            }]
        }
    });

    // Omitted settings.udpIdleTimeoutSecs -> explicit_udp_idle_timeout_secs() == None
    // (inherits general.connectionPolicy.udpIdleTimeoutSecs, default 300s / 0 unlimited).
    let cfg_inherited = json!({
        "general": {
            "schema": {"major": 1, "minor": 0},
            "connectionPolicy": {"udpIdleTimeoutSecs": 0}
        },
        "inbound": [
            {
                "tag": "hy2-in",
                "protocol": "hysteria2",
                "listen": {"address": "127.0.0.1", "port": 24443},
                "security": tls_sec,
                "settings": {"users": [{"name": "u1", "password": "pw1"}]}
            },
            {
                "tag": "tuic-in",
                "protocol": "tuic",
                "listen": {"address": "127.0.0.1", "port": 24444},
                "security": tls_sec,
                "settings": {"users": [{"name": "u1", "uuid": TEST_UUID_STR, "password": "pw1"}]}
            }
        ],
        "outbound": [{"tag": "direct", "protocol": "direct"}],
        "route": {"final": "direct"}
    });
    let plan = parse_native_config_json(&cfg_inherited.to_string()).unwrap();
    let hy2 = plan.inbounds()[0].hysteria2().unwrap();
    let tuic = plan.inbounds()[1].tuic().unwrap();
    assert_eq!(hy2.explicit_udp_idle_timeout_secs(), None);
    assert_eq!(tuic.explicit_udp_idle_timeout_secs(), None);

    // Explicit settings.udpIdleTimeoutSecs -> Level 3 preserved.
    let cfg_explicit = json!({
        "general": {
            "schema": {"major": 1, "minor": 0},
            "connectionPolicy": {"udpIdleTimeoutSecs": 300}
        },
        "inbound": [
            {
                "tag": "hy2-exp",
                "protocol": "hysteria2",
                "listen": {"address": "127.0.0.1", "port": 24445},
                "security": tls_sec,
                "settings": {
                    "udpIdleTimeoutSecs": 12,
                    "users": [{"name": "u1", "password": "pw1"}]
                }
            },
            {
                "tag": "tuic-exp",
                "protocol": "tuic",
                "listen": {"address": "127.0.0.1", "port": 24446},
                "security": tls_sec,
                "settings": {
                    "udpIdleTimeoutSecs": 15,
                    "users": [{"name": "u1", "uuid": TEST_UUID_STR, "password": "pw1"}]
                }
            }
        ],
        "outbound": [{"tag": "direct", "protocol": "direct"}],
        "route": {"final": "direct"}
    });
    let plan2 = parse_native_config_json(&cfg_explicit.to_string()).unwrap();
    assert_eq!(
        plan2.inbounds()[0].hysteria2().unwrap().explicit_udp_idle_timeout_secs(),
        Some(12)
    );
    assert_eq!(
        plan2.inbounds()[1].tuic().unwrap().explicit_udp_idle_timeout_secs(),
        Some(15)
    );
}

struct NoDns;
impl Resolver for NoDns {
    fn lookup(&self, _: &DomainName, _: ResolveQuery) -> Result<Vec<IpAddr>, ResolveError> {
        Err(ResolveError::failed("literal only"))
    }
}

async fn inject_udp(link: &mut MemoryPacketIo, dgram: &UdpDatagram) {
    let packet = encode_udp_packet(dgram, 1500).unwrap();
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            match link.try_send(&packet) {
                Ok(()) => break,
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    tokio::time::sleep(Duration::from_millis(1)).await;
                }
                Err(e) => panic!("inject_udp failed: {e}"),
            }
        }
    })
    .await
    .unwrap();
}

async fn try_recv_udp(link: &mut MemoryPacketIo, wait: Duration) -> Option<UdpDatagram> {
    tokio::time::timeout(wait, async {
        loop {
            if let Some(pkt) = link.try_recv().unwrap()
                && let Ok(d) = decode_udp_packet(&pkt, 1500)
            {
                return d;
            }
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
    })
    .await
    .ok()
}

#[tokio::test]
#[allow(
    clippy::too_many_lines,
    reason = "end-to-end TUN fixture verifies UDP default 300s, 0 unlimited, rateLimit, outbound minNonZero, and TUN TCP policy"
)]
async fn tun_udp_default_300s_zero_unlimited_rate_limit_outbound_min_non_zero_and_tun_tcp_policy() {
    // 1. TunUdpConfig default MUST be 300s (spec default), and 0 (unlimited) MUST pass validate().
    assert_eq!(TunUdpConfig::default().idle_timeout, Duration::from_secs(300));
    let zero_cfg = TunUdpConfig {
        idle_timeout: Duration::ZERO,
        ..TunUdpConfig::default()
    };
    zero_cfg.validate().unwrap();

    // 2. Native TUN with explicit udpTimeoutSecs=0 AND policy udpIdleTimeoutSecs=0 starts cleanly,
    // enforces TUN UDP rateLimit, tightens UDP idle via outbound minNonZero (1s),
    //    and enforces TUN TCP inbound policy connIdleTimeoutSecs=1s!
    let echo = UdpEchoServer::start();
    let tcp_listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let tcp_echo_addr = tcp_listener.local_addr().unwrap();
    tcp_listener.set_nonblocking(true).unwrap();
    let tcp_thread = weneed_platform_net::test_support::SocketWorker::spawn("tun-idle", move |stop| {
        let mut connections = Vec::new();
        while !stop.load(Ordering::Acquire) {
            match tcp_listener.accept() {
                Ok((mut stream, _)) => {
                    stream.set_nonblocking(false).unwrap();
                    stream.set_write_timeout(Some(Duration::from_secs(2))).unwrap();
                    stream.write_all(b"hi").unwrap();
                    connections.push(stream);
                }
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                    thread::park_timeout(Duration::from_millis(10));
                }
                Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
                Err(error) => panic!("TUN idle TCP accept: {error:?}"),
            }
        }
    });

    let cfg = json!({
        "general": {
            "schema": {"major": 1, "minor": 0},
            "connectionPolicy": {
                "connIdleTimeoutSecs": 300,
                "udpIdleTimeoutSecs": 0,
                "profiles": {
                    "tun_prof": {
                        "connIdleTimeoutSecs": 1,
                        "udpIdleTimeoutSecs": 0,
                        "rateLimit": {
                            "uploadBytesPerSec": 64,
                            "uploadBurstBytes": 64
                        }
                    },
                    "out_tight_1s": {
                        "udpIdleTimeoutSecs": 1
                    }
                }
            }
        },
        "inbound": [{
            "tag": "tun-in",
            "protocol": "tun",
            "policy": "tun_prof",
            "settings": {
                "address": ["172.19.0.1/30"],
                "mtu": 1500,
                "dns": {"mode": "disabled"}
            }
        }],
        "outbound": [{
            "tag": "direct-tight",
            "protocol": "direct",
            "policy": "out_tight_1s"
        }],
        "route": {"final": "direct-tight"}
    });

    let plan = parse_native_config_json(&cfg.to_string()).unwrap();
    let (dev, mut app) = MemoryPacketIo::pair(1500, 64).unwrap();
    let core = PreparedTunCore::prepare(
        &plan,
        NoDns,
        FirstAddress,
        test_platform(),
        test_policy(),
        None,
    )
    .unwrap()
    .start_with_udp(dev, TunTcpConfig::default(), TunUdpConfig::default())
    .await
    .unwrap();

    // 2a. TUN UDP: small packet echoes; >64B burst packet is dropped immediately;
    //     outbound minNonZero (1s) evicts idle TUN UDP session even though inbound udpIdleTimeoutSecs=0!
    let client_src = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(172, 19, 0, 1), 41001));
    inject_udp(
        &mut app,
        &UdpDatagram {
            source: client_src,
            destination: echo.addr,
            payload: b"tun-udp-ok".to_vec(),
        },
    )
    .await;
    let reply = try_recv_udp(&mut app, Duration::from_secs(3))
        .await
        .expect("small TUN UDP datagram must echo back");
    assert_eq!(reply.payload, b"tun-udp-ok");

    // Send oversized >64B packets every 250ms; MUST be dropped and MUST NOT refresh 1s idle!
    for _ in 0..6 {
        inject_udp(
            &mut app,
            &UdpDatagram {
                source: client_src,
                destination: echo.addr,
                payload: vec![0xEF; 200],
            },
        )
        .await;
        let dropped = try_recv_udp(&mut app, Duration::from_millis(250)).await;
        assert!(
            dropped.is_none(),
            "TUN UDP datagram exceeding uploadBurstBytes must be dropped"
        );
    }

    // Verify the NAT session expired with TunUdpEnd::Idle (active_sessions == 0)
    let mut expired = false;
    for _ in 0..20 {
        let snap = core.udp_snapshot();
        if snap.active_sessions == 0 && snap.idle_expirations >= 1 {
            expired = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(
        expired,
        "TUN UDP session must expire via outbound minNonZero 1s without rate-dropped refresh: {:?}",
        core.udp_snapshot()
    );

    // 2b. TUN TCP: inbound policy sets connIdleTimeoutSecs=1 (while global=300s).
    //     Spawn a TUN TCP client flow to tcp_echo_addr, read initial "hi", stay idle 1.6s,
    //     and confirm the flow closes (EOF/reset) via inbound TUN policy!
    let (dev_tcp, app_tcp) = MemoryPacketIo::pair(1500, 64).unwrap();
    let core_tcp = PreparedTunCore::prepare(
        &plan,
        NoDns,
        FirstAddress,
        test_platform(),
        test_policy(),
        None,
    )
    .unwrap()
    .start_with_udp(dev_tcp, TunTcpConfig::default(), TunUdpConfig::default())
    .await
    .unwrap();

    let (client_handle, mut client_stream, _abort) = spawn_client(
        app_tcp,
        TunTcpConfig::default(),
        SocketAddrV4::new(Ipv4Addr::new(172, 19, 0, 1), 42001),
        match tcp_echo_addr {
            SocketAddr::V4(v4) => v4,
            SocketAddr::V6(_) => panic!("expected v4"),
        },
    )
    .unwrap();
    let mut hi = [0u8; 2];
    tokio::time::timeout(Duration::from_secs(3), client_stream.read_exact(&mut hi))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&hi, b"hi");

    // Remain idle: TUN inbound policy connIdleTimeoutSecs=1s must close the flow well before global 300s!
    let mut eof_buf = [0u8; 8];
    let closed_res =
        tokio::time::timeout(Duration::from_secs(4), client_stream.read(&mut eof_buf)).await;
    let is_closed = matches!(closed_res, Ok(Ok(0) | Err(_)));
    assert!(
        is_closed,
        "TUN TCP flow must inherit tun.policy connIdleTimeoutSecs=1s (got {closed_res:?})"
    );
    let _ = client_stream.shutdown().await;
    let _ = client_handle.stop().await;

    let _ = core_tcp.stop().await;
    let _ = core.stop().await;
    tcp_thread.finish().unwrap();
}

fn encode_mux_cool_udp_new(
    sid: u16,
    ip: Ipv4Addr,
    port: u16,
    global_id: Option<[u8; 8]>,
    payload: &[u8],
) -> Vec<u8> {
    let mut meta = Vec::new();
    meta.extend_from_slice(&sid.to_be_bytes());
    meta.push(0x01); // New
    meta.push(0x01); // OPT_DATA
    meta.push(0x02); // Net UDP
    meta.extend_from_slice(&port.to_be_bytes());
    meta.push(0x01); // IPv4
    meta.extend_from_slice(&ip.octets());
    if let Some(gid) = global_id {
        meta.extend_from_slice(&gid);
    }
    let mut out = Vec::new();
    out.extend_from_slice(&u16::try_from(meta.len()).unwrap().to_be_bytes());
    out.extend_from_slice(&meta);
    out.extend_from_slice(&u16::try_from(payload.len()).unwrap().to_be_bytes());
    out.extend_from_slice(payload);
    out
}

fn encode_mux_cool_udp_keep(sid: u16, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&4u16.to_be_bytes());
    out.extend_from_slice(&sid.to_be_bytes());
    out.push(0x02); // Keep
    out.push(0x01); // OPT_DATA
    out.extend_from_slice(&u16::try_from(payload.len()).unwrap().to_be_bytes());
    out.extend_from_slice(payload);
    out
}

fn read_mux_cool_frame(stream: &mut TcpStream) -> io::Result<(u16, u8, Option<Vec<u8>>)> {
    let mut ml_buf = [0u8; 2];
    stream.read_exact(&mut ml_buf)?;
    let meta_len = usize::from(u16::from_be_bytes(ml_buf));
    let mut meta = vec![0u8; meta_len];
    stream.read_exact(&mut meta)?;
    let sid = u16::from_be_bytes([meta[0], meta[1]]);
    let status = meta[2];
    let opt = meta[3];
    let payload = if (opt & 0x01) != 0 {
        let mut pl_buf = [0u8; 2];
        stream.read_exact(&mut pl_buf)?;
        let plen = usize::from(u16::from_be_bytes(pl_buf));
        let mut p = vec![0u8; plen];
        stream.read_exact(&mut p)?;
        Some(p)
    } else {
        None
    };
    Ok((sid, status, payload))
}

#[test]
#[allow(
    clippy::too_many_lines,
    clippy::similar_names,
    reason = "end-to-end fixture exercises Mux.Cool, sing-mux, VMess, and Shadowsocks UDP policy enforcement"
)]
fn mux_cool_sing_mux_vmess_and_shadowsocks_udp_enforce_rate_limit_and_outbound_idle() {
    let echo = UdpEchoServer::start();
    let echo_v4 = match echo.addr {
        SocketAddr::V4(v4) => v4,
        SocketAddr::V6(_) => panic!("expected v4"),
    };
    let vless_port = free_tcp_port();
    let vmess_port = free_tcp_port();
    let ss_port = free_tcp_port();
    let socks_smux_port = free_tcp_port();
    let socks_vmess_port = free_tcp_port();
    let socks_ss_port = free_tcp_port();

    let server_cfg = json!({
        "general": {
            "schema": {"major": 1, "minor": 0},
            "connectionPolicy": {
                "udpIdleTimeoutSecs": 300,
                "profiles": {
                    "rl_64": {
                        "udpIdleTimeoutSecs": 300,
                        "rateLimit": {
                            "uploadBytesPerSec": 64,
                            "uploadBurstBytes": 64
                        }
                    },
                    "out_tight_1s": {
                        "udpIdleTimeoutSecs": 1
                    }
                }
            }
        },
        "inbound": [
            {
                "tag": "vless-mux-srv",
                "protocol": "vless",
                "listen": {"address": "127.0.0.1", "port": vless_port},
                "settings": {
                    "udpRelay": true,
                    "users": [{"uuid": TEST_UUID_STR, "name": "mux-u", "policy": "rl_64"}]
                },
                "multiplex": {"enabled": true}
            },
            {
                "tag": "vmess-srv",
                "protocol": "vmess",
                "listen": {"address": "127.0.0.1", "port": vmess_port},
                "settings": {
                    "udpRelay": true,
                    "users": [{"uuid": TEST_UUID_STR, "name": "vm-u", "policy": "rl_64"}]
                }
            },
            {
                "tag": "ss-srv",
                "protocol": "shadowsocks",
                "listen": {"address": "127.0.0.1", "port": ss_port},
                "settings": {
                    "method": "aes-128-gcm",
                    "password": "g07-ss-password-secret",
                    "udpRelay": true
                },
                "policy": "rl_64"
            }
        ],
        "outbound": [
            {"tag": "direct-tight", "protocol": "direct", "policy": "out_tight_1s"}
        ],
        "route": {"final": "direct-tight"}
    });

    let client_cfg = json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "inbound": [
            {
                "tag": "socks-smux",
                "protocol": "socks",
                "listen": {"address": "127.0.0.1", "port": socks_smux_port},
                "settings": {"versions": ["5"], "udpRelay": true}
            },
            {
                "tag": "socks-vmess",
                "protocol": "socks",
                "listen": {"address": "127.0.0.1", "port": socks_vmess_port},
                "settings": {"versions": ["5"], "udpRelay": true}
            },
            {
                "tag": "socks-ss",
                "protocol": "socks",
                "listen": {"address": "127.0.0.1", "port": socks_ss_port},
                "settings": {"versions": ["5"], "udpRelay": true}
            }
        ],
        "outbound": [
            {
                "tag": "out-smux",
                "protocol": "vless",
                "server": {"address": "127.0.0.1", "port": vless_port},
                "settings": {"uuid": TEST_UUID_STR, "udpRelay": true},
                "multiplex": {"enabled": true, "protocol": "h2mux", "maxConnections": 1}
            },
            {
                "tag": "out-vmess",
                "protocol": "vmess",
                "server": {"address": "127.0.0.1", "port": vmess_port},
                "settings": {"uuid": TEST_UUID_STR, "udpRelay": true}
            },
            {
                "tag": "out-ss",
                "protocol": "shadowsocks",
                "server": {"address": "127.0.0.1", "port": ss_port},
                "settings": {
                    "method": "aes-128-gcm",
                    "password": "g07-ss-password-secret",
                    "udpRelay": true
                }
            }
        ],
        "route": {
            "rules": [
                {
                    "when": {"all": [{"inbound": ["socks-smux"]}]},
                    "action": {"type": "route", "outbound": "out-smux"}
                },
                {
                    "when": {"all": [{"inbound": ["socks-vmess"]}]},
                    "action": {"type": "route", "outbound": "out-vmess"}
                },
                {
                    "when": {"all": [{"inbound": ["socks-ss"]}]},
                    "action": {"type": "route", "outbound": "out-ss"}
                }
            ],
            "final": "out-smux"
        }
    });

    let server = start_native_core(&server_cfg);
    let client_core = start_native_core(&client_cfg);

    // 1. Mux.Cool XUDP (replaces hardcoded 120s) + local UDP: rateLimit ExceedsBurst drop
    //    without refreshing idle -> server emits MuxStatus::End (0x03) after 1s outbound minNonZero!
    {
        let mut s = TcpStream::connect((Ipv4Addr::LOCALHOST, vless_port)).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        s.set_write_timeout(Some(Duration::from_secs(2))).unwrap();
        s.write_all(&encode_vless_header(0x03, None, None)).unwrap();
        // Open XUDP substream sid=1 with global_id
        s.write_all(&encode_mux_cool_udp_new(
            1,
            *echo_v4.ip(),
            echo_v4.port(),
            Some([7u8; 8]),
            b"xudp-ok",
        ))
        .unwrap();
        read_vless_resp(&mut s);
        let (sid, status, payload) = read_mux_cool_frame(&mut s).unwrap();
        assert_eq!(sid, 1);
        assert_eq!(status, 0x02);
        assert_eq!(payload.as_deref(), Some(b"xudp-ok".as_slice()));

        // Flood >64B Keep frames every 250ms; MUST be dropped and MUST NOT refresh 1s idle!
        for _ in 0..5 {
            thread::sleep(Duration::from_millis(250));
            let _ = s.write_all(&encode_mux_cool_udp_keep(1, &[0x99; 200]));
        }
        let (end_sid, end_status, _) = read_mux_cool_frame(&mut s).unwrap();
        assert_eq!(end_sid, 1);
        assert_eq!(
            end_status, 0x03,
            "Mux.Cool XUDP must emit End at outbound minNonZero 1s (not hardcoded 120s)"
        );
    }

    // 2. sing-mux UDP + VMess UDP + Shadowsocks bare UDP: small packet echoes, >64B burst drops!
    for (label, socks_port) in [
        ("sing-mux", socks_smux_port),
        ("vmess", socks_vmess_port),
        ("shadowsocks", socks_ss_port),
    ] {
        let (_ctrl, relay_addr) =
            socks5_udp_associate(SocketAddr::from((Ipv4Addr::LOCALHOST, socks_port)));
        let udp = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        udp.set_read_timeout(Some(Duration::from_millis(450))).unwrap();
        let mut buf = [0u8; 512];

        let msg = format!("{label}-ok");
        udp.send_to(&encode_socks5_udp_v4(echo_v4, msg.as_bytes()), relay_addr)
            .unwrap();
        let (n, _) = udp
            .recv_from(&mut buf)
            .unwrap_or_else(|e| panic!("{label} small UDP echo failed: {e}"));
        assert_eq!(&buf[10..n], msg.as_bytes(), "{label} echo payload mismatch");

        // Oversized >64B burst MUST be dropped immediately on server inbound rateLimit!
        udp.send_to(&encode_socks5_udp_v4(echo_v4, &[0xBC; 200]), relay_addr)
            .unwrap();
        assert!(
            udp.recv_from(&mut buf).is_err(),
            "{label} UDP payload strictly exceeding uploadBurstBytes must be dropped"
        );
    }

    client_core.control().shutdown_and_wait().unwrap();
    server.control().shutdown_and_wait().unwrap();
}
