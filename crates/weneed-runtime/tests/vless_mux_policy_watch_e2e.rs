#![forbid(unsafe_code)]
// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

#![cfg(feature = "udp-relay")]

//! VLESS mux policy hot-watch regression tests:
//! Verifies that `AdmittedPolicyWatch` (`expiresAt`, `ipLimit.evictOldest`, and
//! `maxUserConnections`) is strictly held and enforced across:
//! 1. VLESS `Command::Udp` (native UDP & `packetAddr`)
//! 2. VLESS `Command::Mux` (Mux.Cool) + local UDP & XUDP global-ID substreams
//! 3. VLESS `sing-mux` carrier + UDP substreams
//! 4. VLESS `Command::Reverse` (`vlessReverse` portal workers)

use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use serde_json::json;
use weneed_config_adapter::parse_native_config_json;
use weneed_routing_core::FirstAddress;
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

/// Formats a whole-second UTC RFC3339 timestamp guaranteed to be at least
/// `min_offset_secs` in the future (rounding up past the current fractional
/// second so sub-second truncation never collapses the window).
fn expires_at_after(min_offset_secs: u64) -> (String, SystemTime) {
    let target_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("system clock must be after UNIX_EPOCH")
        .as_secs()
        + min_offset_secs
        + 1;
    let days = i64::try_from(target_secs / 86_400).expect("UTC day count fits in i64");
    let rem = target_secs % 86_400;
    let hour = rem / 3600;
    let min = (rem % 3600) / 60;
    let sec = rem % 60;
    // Howard Hinnant civil_from_days
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + i64::from(m <= 2);
    (
        format!("{year:04}-{m:02}-{d:02}T{hour:02}:{min:02}:{sec:02}Z"),
        UNIX_EPOCH + Duration::from_secs(target_secs),
    )
}

/// Sleeps in bounded steps until wall clock reaches `target`.
fn wait_until_wall_time(target: SystemTime) {
    while let Ok(rem) = target.duration_since(SystemTime::now()) {
        if rem.is_zero() {
            break;
        }
        thread::sleep(rem.min(Duration::from_millis(50)));
    }
}

/// Attempts one SOCKS5 TCP CONNECT + echo round-trip through `socks_port`.
/// Returns `true` only if the tunnel connects and echoes `payload` intact.
fn probe_socks_tcp_echo(
    socks_port: u16,
    target_ip: Ipv4Addr,
    target_port: u16,
    payload: &[u8],
    timeout: Duration,
) -> bool {
    let Ok(mut stream) = TcpStream::connect((Ipv4Addr::LOCALHOST, socks_port)) else {
        return false;
    };
    if stream.set_read_timeout(Some(timeout)).is_err()
        || stream.set_write_timeout(Some(timeout)).is_err()
    {
        return false;
    }
    if stream.write_all(&[0x05, 0x01, 0x00]).is_err() {
        return false;
    }
    let mut method = [0u8; 2];
    if stream.read_exact(&mut method).is_err() || method != [0x05, 0x00] {
        return false;
    }
    let mut req = Vec::with_capacity(10);
    req.extend_from_slice(&[0x05, 0x01, 0x00, 0x01]);
    req.extend_from_slice(&target_ip.octets());
    req.extend_from_slice(&target_port.to_be_bytes());
    if stream.write_all(&req).is_err() {
        return false;
    }
    let mut rep = [0u8; 10];
    if stream.read_exact(&mut rep).is_err() || rep[1] != 0x00 {
        return false;
    }
    if stream.write_all(payload).is_err() {
        return false;
    }
    let mut got = vec![0u8; payload.len()];
    stream.read_exact(&mut got).is_ok() && got == payload
}

/// Polls a VLESS inbound server's `active` session count until it drops to
/// zero (confirming active teardown at `expiresAt`), with a bounded deadline
/// relative to `expires_wall`.
fn wait_until_vless_active_zero(core: &CoreInstance, expires_wall: SystemTime, grace: Duration) {
    let control = core.control();
    let grace_end = expires_wall + grace;
    loop {
        let snap = control
            .native_vless_server_snapshot()
            .expect("VLESS inbound snapshot must be available");
        if snap.active == 0 && SystemTime::now() >= expires_wall {
            return;
        }
        assert!(
            SystemTime::now() < grace_end,
            "VLESS inbound active sessions did not drop to 0 after expiresAt: {snap:?}"
        );
        thread::sleep(Duration::from_millis(25));
    }
}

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

use weneed_platform_net::test_support::UdpEchoServer;

struct TcpEchoServer {
    addr: SocketAddr,
    stop: Arc<AtomicBool>,
    join: Option<thread::JoinHandle<()>>,
}

impl TcpEchoServer {
    fn start() -> Self {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let addr = listener.local_addr().unwrap();
        listener.set_nonblocking(true).unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let stop_c = Arc::clone(&stop);
        let join = thread::spawn(move || {
            let mut workers = Vec::new();
            while !stop_c.load(Ordering::Acquire) {
                match listener.accept() {
                    Ok((mut s, _)) => {
                        workers.push(thread::spawn(move || {
                            let _ = s.set_nonblocking(false);
                            let _ = s.set_read_timeout(Some(Duration::from_secs(3)));
                            let mut buf = [0u8; 1024];
                            while let Ok(n) = s.read(&mut buf) {
                                if n == 0 || s.write_all(&buf[..n]).is_err() {
                                    break;
                                }
                            }
                        }));
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(10));
                    }
                    Err(_) => break,
                }
            }
            for w in workers {
                let _ = w.join();
            }
        });
        Self {
            addr,
            stop,
            join: Some(join),
        }
    }
}

impl Drop for TcpEchoServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(j) = self.join.take() {
            let _ = j.join();
        }
    }
}

fn encode_vless_header(cmd: u8, dest_domain_or_ip: Result<Ipv4Addr, &str>, port: u16) -> Vec<u8> {
    let mut out = Vec::new();
    out.push(0x00); // VLESS version 0
    out.extend_from_slice(&TEST_UUID_BYTES);
    out.push(0x00); // addons len = 0
    out.push(cmd);
    if cmd != 0x03 {
        out.extend_from_slice(&port.to_be_bytes());
        match dest_domain_or_ip {
            Ok(ip) => {
                out.push(0x01);
                out.extend_from_slice(&ip.octets());
            }
            Err(dom) => {
                out.push(0x02);
                out.push(u8::try_from(dom.len()).unwrap());
                out.extend_from_slice(dom.as_bytes());
            }
        }
    }
    out
}

fn read_vless_response_header(stream: &mut TcpStream) {
    let mut hdr = [0u8; 2];
    stream.read_exact(&mut hdr).unwrap();
    assert_eq!(hdr, [0x00, 0x00]);
}

fn write_vless_udp_frame(stream: &mut TcpStream, payload: &[u8]) {
    let len = u16::try_from(payload.len()).unwrap();
    stream.write_all(&len.to_be_bytes()).unwrap();
    stream.write_all(payload).unwrap();
    stream.flush().unwrap();
}

fn read_vless_udp_frame(stream: &mut TcpStream) -> std::io::Result<Vec<u8>> {
    let mut len_buf = [0u8; 2];
    stream.read_exact(&mut len_buf)?;
    let len = usize::from(u16::from_be_bytes(len_buf));
    let mut buf = vec![0u8; len];
    stream.read_exact(&mut buf)?;
    Ok(buf)
}

fn wait_for_tcp_eof(stream: &mut TcpStream, max_wait: Duration) -> bool {
    stream
        .set_read_timeout(Some(Duration::from_millis(200)))
        .unwrap();
    let deadline = Instant::now() + max_wait;
    let mut byte = [0u8; 1];
    while Instant::now() < deadline {
        match stream.read(&mut byte) {
            Ok(0) => return true,
            Ok(_) => {}
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                ) => {}
            Err(_) => return true,
        }
    }
    false
}

/// Encode a single Mux.Cool UDP frame (New / Keep / End).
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

fn encode_mux_cool_end(sid: u16) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&4u16.to_be_bytes());
    out.extend_from_slice(&sid.to_be_bytes());
    out.push(0x03); // End
    out.push(0x00); // opt
    out
}

/// Read one Mux.Cool frame from server and return `(sid, status, payload)`.
fn read_mux_cool_frame(stream: &mut TcpStream) -> std::io::Result<(u16, u8, Option<Vec<u8>>)> {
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
    reason = "end-to-end fixture validates both native UDP and packetAddr UDP against expiresAt and evictOldest"
)]
fn vless_native_and_packet_addr_udp_enforce_expires_at_and_evict_oldest() {
    let echo = UdpEchoServer::start();
    let vless_port = free_tcp_port();
    let (expires_at, _expires_wall) = expires_at_after(4);

    // 1. Test `expiresAt` on BOTH native VLESS UDP and `packetAddr` VLESS UDP
    let cfg_exp = json!({
        "inbound": [{
            "tag": "vless-in",
            "protocol": "vless",
            "listen": {"address": "127.0.0.1", "port": vless_port},
            "settings": {
                "users": [{
                    "uuid": TEST_UUID_STR,
                    "name": "exp-user",
                    "expiresAt": expires_at
                }],
                "udpRelay": true
            }
        }],
        "outbound": [{"tag": "direct", "protocol": "direct"}],
        "route": {"final": "direct"}
    });
    let core = start_native_core(&cfg_exp);

    // Native VLESS UDP session
    let mut native_client = TcpStream::connect((Ipv4Addr::LOCALHOST, vless_port)).unwrap();
    native_client
        .set_read_timeout(Some(Duration::from_secs(3)))
        .unwrap();
    let IpAddr::V4(echo_v4) = echo.addr().ip() else {
        panic!("expected ipv4");
    };
    let mut hdr = encode_vless_header(0x02, Ok(echo_v4), echo.port);
    hdr.extend_from_slice(&(4u16.to_be_bytes()));
    hdr.extend_from_slice(b"ping");
    native_client.write_all(&hdr).unwrap();
    read_vless_response_header(&mut native_client);
    assert_eq!(read_vless_udp_frame(&mut native_client).unwrap(), b"ping");

    // PacketAddr VLESS UDP session
    let mut pa_client = TcpStream::connect((Ipv4Addr::LOCALHOST, vless_port)).unwrap();
    pa_client
        .set_read_timeout(Some(Duration::from_secs(3)))
        .unwrap();
    let pa_hdr = encode_vless_header(0x02, Err(weneed_vmess_wire::PACKET_ADDR_MAGIC_DOMAIN), 443);
    pa_client.write_all(&pa_hdr).unwrap();
    let pa_pkt = weneed_vmess_wire::encode_packet_addr(echo.addr(), b"pa-ok");
    write_vless_udp_frame(&mut pa_client, &pa_pkt);
    read_vless_response_header(&mut pa_client);
    let pa_reply = read_vless_udp_frame(&mut pa_client).unwrap();
    let (src_addr, pa_body) = weneed_vmess_wire::decode_packet_addr(&pa_reply).unwrap();
    assert_eq!(src_addr, echo.addr());
    assert_eq!(pa_body, b"pa-ok");

    // Both active VLESS UDP sessions must actively close once `expiresAt` passes!
    assert!(
        wait_for_tcp_eof(&mut native_client, Duration::from_secs(10)),
        "active VLESS native UDP session must actively close when expiresAt is reached"
    );
    assert!(
        wait_for_tcp_eof(&mut pa_client, Duration::from_secs(10)),
        "active VLESS packetAddr UDP session must actively close when expiresAt is reached"
    );
    core.control().shutdown_and_wait().unwrap();

    // 2. Test `ipLimit: { maxIps: 1, action: "evictOldest" }` on VLESS UDP
    let vless_evict_port = free_tcp_port();
    let cfg_evict = json!({
        "general": {
            "connectionPolicy": {
                "ipLimit": {"maxIps": 1, "action": "evictOldest"}
            }
        },
        "inbound": [{
            "tag": "vless-evict",
            "protocol": "vless",
            "listen": {
                "address": "127.0.0.1",
                "port": vless_evict_port,
                "acceptProxyProtocol": true,
                "allowUntrustedProxyProtocol": true
            },
            "settings": {
                "users": [{"uuid": TEST_UUID_STR, "name": "evict-user"}],
                "udpRelay": true
            }
        }],
        "outbound": [{"tag": "direct", "protocol": "direct"}],
        "route": {"final": "direct"}
    });
    let core2 = start_native_core(&cfg_evict);

    let mut c1 = TcpStream::connect((Ipv4Addr::LOCALHOST, vless_evict_port)).unwrap();
    c1.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
    let pp1 = format!("PROXY TCP4 198.51.100.1 127.0.0.1 40001 {vless_evict_port}\r\n");
    c1.write_all(pp1.as_bytes()).unwrap();
    let mut h1 = encode_vless_header(0x02, Ok(echo_v4), echo.port);
    h1.extend_from_slice(&(2u16.to_be_bytes()));
    h1.extend_from_slice(b"c1");
    c1.write_all(&h1).unwrap();
    read_vless_response_header(&mut c1);
    assert_eq!(read_vless_udp_frame(&mut c1).unwrap(), b"c1");

    // Second client from distinct IP evicts c1
    let mut c2 = TcpStream::connect((Ipv4Addr::LOCALHOST, vless_evict_port)).unwrap();
    c2.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
    let pp2 = format!("PROXY TCP4 198.51.100.2 127.0.0.1 40002 {vless_evict_port}\r\n");
    c2.write_all(pp2.as_bytes()).unwrap();
    let mut h2 = encode_vless_header(0x02, Ok(echo_v4), echo.port);
    h2.extend_from_slice(&(2u16.to_be_bytes()));
    h2.extend_from_slice(b"c2");
    c2.write_all(&h2).unwrap();
    read_vless_response_header(&mut c2);
    assert_eq!(read_vless_udp_frame(&mut c2).unwrap(), b"c2");

    assert!(
        wait_for_tcp_eof(&mut c1, Duration::from_secs(3)),
        "older VLESS UDP session must be actively evicted by ipLimit.evictOldest"
    );
    drop(c2);
    core2.control().shutdown_and_wait().unwrap();
}

#[test]
fn vless_mux_cool_udp_and_xudp_substreams_enforce_max_conns_and_expires_at() {
    let echo = UdpEchoServer::start();
    let IpAddr::V4(echo_v4) = echo.addr().ip() else {
        panic!("expected ipv4");
    };
    let vless_port = free_tcp_port();
    let (expires_at, _expires_wall) = expires_at_after(5);

    // The outer VLESS Command::Mux carrier does not occupy a
    // maxUserConnections slot; only inner logical substreams count. With maxUserConnections=1:
    // substream 1 succeeds (no self-lock), concurrent substream 2 is rejected with MuxStatus::End,
    // and releasing substream 1 frees the slot for substream 3.
    let cfg = json!({
        "general": {
            "connectionPolicy": {
                "maxUserConnections": 1
            }
        },
        "inbound": [{
            "tag": "vless-mux",
            "protocol": "vless",
            "listen": {"address": "127.0.0.1", "port": vless_port},
            "settings": {
                "users": [{
                    "uuid": TEST_UUID_STR,
                    "name": "mux-user",
                    "expiresAt": expires_at
                }],
                "udpRelay": true
            }
        }],
        "outbound": [{"tag": "direct", "protocol": "direct"}],
        "route": {"final": "direct"}
    });
    let core = start_native_core(&cfg);

    let mut client = TcpStream::connect((Ipv4Addr::LOCALHOST, vless_port)).unwrap();
    client
        .set_read_timeout(Some(Duration::from_secs(3)))
        .unwrap();
    let hdr = encode_vless_header(0x03, Ok(Ipv4Addr::LOCALHOST), 0);
    client.write_all(&hdr).unwrap();
    read_vless_response_header(&mut client);

    // Substream 1 (local UDP): admitted (uses the 1 substream slot; carrier is uncounted) and echoes!
    let f1 = encode_mux_cool_udp_new(1, echo_v4, echo.port, None, b"sub1");
    client.write_all(&f1).unwrap();
    client.flush().unwrap();
    let (sid1, status1, payload1) = read_mux_cool_frame(&mut client).unwrap();
    assert_eq!(sid1, 1);
    assert_eq!(status1, 0x02, "substream 1 should receive Keep reply");
    assert_eq!(payload1.as_deref(), Some(b"sub1".as_slice()));

    // Substream 2 (XUDP global ID) while substream 1 is still active: MUST be rejected by maxUserConnections=1!
    let f2 = encode_mux_cool_udp_new(2, echo_v4, echo.port, Some([7u8; 8]), b"sub2");
    client.write_all(&f2).unwrap();
    client.flush().unwrap();
    let (sid2, status2, _) = read_mux_cool_frame(&mut client).unwrap();
    assert_eq!(sid2, 2);
    assert_eq!(
        status2, 0x03,
        "2nd concurrent Mux.Cool UDP/XUDP substream must be rejected with MuxStatus::End under maxUserConnections=1"
    );

    // End substream 1 -> wait explicitly for server's End ack (which is sent
    // after the policy slot is released) -> XUDP substream 3 now succeeds!
    client.write_all(&encode_mux_cool_end(1)).expect("write mux End for sid 1");
    client.flush().expect("flush mux End for sid 1");
    let (end_sid, end_status, _) =
        read_mux_cool_frame(&mut client).expect("read mux End ack for sid 1");
    assert_eq!(end_sid, 1, "expected End ack for sid 1");
    assert_eq!(end_status, 0x03, "expected MuxStatus::End for sid 1");

    let f3 = encode_mux_cool_udp_new(3, echo_v4, echo.port, Some([9u8; 8]), b"xudp3");
    client.write_all(&f3).expect("write mux New for sid 3");
    client.flush().expect("flush mux New for sid 3");
    let (sid, status, payload) =
        read_mux_cool_frame(&mut client).expect("read mux Keep reply for sid 3");
    assert_eq!(sid, 3);
    assert_eq!(status, 0x02, "XUDP substream 3 must succeed after sid 1 freed slot");
    assert_eq!(payload.as_deref(), Some(b"xudp3".as_slice()));

    // Now wait until past `expiresAt`: outer VLESS Mux carrier & active XUDP substream must actively close!
    assert!(
        wait_for_tcp_eof(&mut client, Duration::from_secs(10)),
        "active VLESS Command::Mux carrier + XUDP substream must actively close at expiresAt"
    );
    core.control().shutdown_and_wait().unwrap();
}

#[test]
fn vless_sing_mux_udp_substream_closes_on_expires_at() {
    let echo = UdpEchoServer::start();
    let vless_port = free_tcp_port();
    let socks_port = free_tcp_port();
    let (expires_at, expires_wall) = expires_at_after(5);

    let server_cfg = json!({
        "inbound": [{
            "tag": "vless-smux-srv",
            "protocol": "vless",
            "listen": {"address": "127.0.0.1", "port": vless_port},
            "settings": {
                "users": [{
                    "uuid": TEST_UUID_STR,
                    "name": "smux-user",
                    "expiresAt": expires_at
                }],
                "udpRelay": true
            },
            "multiplex": {"enabled": true}
        }],
        "outbound": [{"tag": "direct", "protocol": "direct"}],
        "route": {"final": "direct"}
    });
    let client_cfg = json!({
        "inbound": [{
            "tag": "socks-in",
            "protocol": "socks",
            "listen": {"address": "127.0.0.1", "port": socks_port},
            "settings": {"versions": ["5"], "udpRelay": true}
        }],
        "outbound": [{
            "tag": "vless-out",
            "protocol": "vless",
            "server": {"address": "127.0.0.1", "port": vless_port},
            "settings": {"uuid": TEST_UUID_STR, "udpRelay": true},
            "multiplex": {
                "enabled": true,
                "protocol": "h2mux",
                "maxConnections": 1
            }
        }],
        "route": {"final": "vless-out"}
    });

    let server = start_native_core(&server_cfg);
    let client_core = start_native_core(&client_cfg);

    // SOCKS5 UDP ASSOCIATE through client Core -> VLESS sing-mux UDP substream -> server Core -> UDP echo
    let mut ctrl = TcpStream::connect((Ipv4Addr::LOCALHOST, socks_port)).unwrap();
    ctrl.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
    ctrl.write_all(&[0x05, 0x01, 0x00]).unwrap();
    let mut m = [0u8; 2];
    ctrl.read_exact(&mut m).unwrap();
    assert_eq!(m, [0x05, 0x00]);
    ctrl.write_all(&[0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
        .unwrap();
    let mut rep = [0u8; 10];
    ctrl.read_exact(&mut rep).unwrap();
    assert_eq!(rep[1], 0x00);
    let relay_addr = SocketAddr::new(
        IpAddr::V4(Ipv4Addr::new(rep[4], rep[5], rep[6], rep[7])),
        u16::from_be_bytes([rep[8], rep[9]]),
    );

    let udp = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind udp client");
    udp.set_read_timeout(Some(Duration::from_secs(4)))
        .expect("set initial udp read timeout");
    let IpAddr::V4(echo_v4) = echo.addr().ip() else {
        panic!("expected ipv4");
    };
    let mut dgram = vec![0, 0, 0, 1];
    dgram.extend_from_slice(&echo_v4.octets());
    dgram.extend_from_slice(&echo.port.to_be_bytes());
    dgram.extend_from_slice(b"smux-udp-ok");
    udp.send_to(&dgram, relay_addr).expect("send initial sing-mux udp datagram");
    let mut recv_buf = [0u8; 256];
    let (n, _) = udp
        .recv_from(&mut recv_buf)
        .expect("receive initial sing-mux udp echo before expiresAt");
    assert_eq!(&recv_buf[10..n], b"smux-udp-ok");

    // Confirm the sing-mux carrier is counted as active before waiting for
    // active teardown at `expiresAt` (state-driven: waiting for active == 0
    // avoids racing an in-flight UDP probe against outbound NAT socket teardown).
    let before_snap = server
        .control()
        .native_vless_server_snapshot()
        .expect("VLESS inbound snapshot must be available before expiresAt");
    assert_eq!(
        before_snap.active, 1,
        "sing-mux carrier must be counted active before expiresAt: {before_snap:?}"
    );
    wait_until_vless_active_zero(&server, expires_wall, Duration::from_secs(5));
    udp.set_read_timeout(Some(Duration::from_millis(500)))
        .expect("set post-expiry udp read timeout");
    udp.send_to(&dgram, relay_addr)
        .expect("send post-expiry sing-mux probe");
    let after = udp.recv_from(&mut recv_buf);
    assert!(
        after.is_err(),
        "sing-mux UDP substream must stop relaying after account expiresAt, got {after:?}"
    );

    drop(ctrl);
    client_core.control().shutdown_and_wait().unwrap();
    server.control().shutdown_and_wait().unwrap();
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "end-to-end fixture coordinates portal, bridge, maxUserConnections slot contention, and expiresAt"
)]
fn vless_reverse_tunnel_holds_max_user_connections_and_closes_on_expires_at() {
    let echo = TcpEchoServer::start();
    let portal_vless_port = free_tcp_port();
    let portal_socks_port = free_tcp_port();
    let (expires_at, expires_wall) = expires_at_after(5);

    // Portal enforces maxUserConnections: 1 AND expiresAt on the reverse tunnel user!
    let portal_cfg = json!({
        "general": {
            "connectionPolicy": {
                "maxUserConnections": 1
            }
        },
        "inbound": [
            {
                "tag": "portal-vless",
                "protocol": "vless",
                "listen": {"address": "127.0.0.1", "port": portal_vless_port},
                "settings": {
                    "users": [{
                        "uuid": TEST_UUID_STR,
                        "name": "rev-user",
                        "expiresAt": expires_at
                    }]
                }
            },
            {
                "tag": "portal-socks",
                "protocol": "socks",
                "listen": {"address": "127.0.0.1", "port": portal_socks_port},
                "settings": {"versions": ["5"], "udpRelay": false}
            }
        ],
        "outbound": [{
            "tag": "rev-out",
            "protocol": "vlessReverse",
            "settings": {
                "inbound": "portal-vless",
                "users": [TEST_UUID_STR],
                "maxWorkers": 2,
                "maxDrainingWorkers": 1,
                "drainTimeoutSecs": 1
            }
        }],
        "route": {"final": "rev-out"}
    });
    let bridge_cfg = json!({
        "inbound": [{
            "tag": "rev-in",
            "protocol": "vlessReverse",
            "settings": {
                "outbound": "to-portal",
                "minWorkers": 1,
                "maxWorkers": 1,
                "maxDrainingWorkers": 1,
                "drainTimeoutSecs": 1,
                "reconnectIntervalSecs": 1
            }
        }],
        "outbound": [
            {
                "tag": "to-portal",
                "protocol": "vless",
                "server": {"address": "127.0.0.1", "port": portal_vless_port},
                "settings": {"uuid": TEST_UUID_STR}
            },
            {"tag": "direct", "protocol": "direct"}
        ],
        "route": {"final": "direct"}
    });

    let portal = start_native_core(&portal_cfg);
    let bridge = start_native_core(&bridge_cfg);

    let IpAddr::V4(echo_v4) = echo.addr.ip() else {
        panic!("expected ipv4");
    };

    // Wait for bridge reverse tunnel to connect and relay TCP through portal SOCKS5
    let mut established = false;
    for _ in 0..25 {
        if probe_socks_tcp_echo(
            portal_socks_port,
            echo_v4,
            echo.addr.port(),
            b"rev-ok",
            Duration::from_millis(800),
        ) {
            established = true;
            break;
        }
        thread::sleep(Duration::from_millis(100));
    }
    assert!(established, "reverse tunnel must establish and relay before expiresAt");

    // While reverse tunnel is alive, maxUserConnections=1 slot MUST STILL BE HELD!
    // Opening a direct VLESS TCP connection with the same UUID must be rejected immediately.
    let mut extra = TcpStream::connect((Ipv4Addr::LOCALHOST, portal_vless_port)).unwrap();
    extra
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    let extra_hdr = encode_vless_header(0x01, Ok(echo_v4), echo.addr.port());
    extra.write_all(&extra_hdr).unwrap();
    let mut extra_rep = [0u8; 2];
    assert!(
        extra.read_exact(&mut extra_rep).is_err(),
        "second VLESS session must be blocked while reverse tunnel holds maxUserConnections=1 slot, got {extra_rep:?}"
    );

    // Command::Reverse hands the worker off to portal_registry and returns from
    // the VLESS inbound session handler immediately, so wait past expiresAt and
    // poll SOCKS5 TCP relay convergence (bounded grace covers OS timer jitter
    // such as Windows 15.6 ms clock ticks while strictly failing if the expired
    // worker keeps relaying).
    wait_until_wall_time(expires_wall);
    let grace_end = expires_wall + Duration::from_secs(5);
    let mut rejected = false;
    let mut after_echo = true;
    while SystemTime::now() < grace_end {
        after_echo = probe_socks_tcp_echo(
            portal_socks_port,
            echo_v4,
            echo.addr.port(),
            b"rev-expired",
            Duration::from_millis(800),
        );
        if !after_echo {
            rejected = true;
            break;
        }
        thread::sleep(Duration::from_millis(100));
    }
    let after_snapshot = portal.control().native_vless_server_snapshot();
    // A successful CONNECT reply alone is only an optimistic acknowledgment.
    // The expired reverse worker must also be unable to relay the echo payload.
    assert!(
        rejected,
        "portal must tear down expired reverse tunnel worker and reject traffic after expiresAt: after_echo={after_echo}, snapshot={after_snapshot:?}"
    );

    bridge.control().shutdown_and_wait().unwrap();
    portal.control().shutdown_and_wait().unwrap();
}
