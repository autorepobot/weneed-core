#![forbid(unsafe_code)]
// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

#![cfg(all(
    feature = "tun-tcp",
    feature = "experimental-vless-raw-async",
    feature = "transport-anytls",
    feature = "transport-hysteria2",
    feature = "transport-tuic"
))]

//! End-to-end Full-Cone multi-target UDP verification across ALL 8 outbound
//! protocol categories:
//! 1. VLESS (`xudp` solo + `xudpMux`, `packetAddr` IP + domain NAT, `native` single-target fallback)
//! 2. `VMess` (`xudp`, `packetAddr` IP + domain NAT, `native` single-target fallback)
//! 3. Hysteria 2 (QUIC UDP associated session)
//! 4. TUIC v5 (`native`, `quic`, `sing-UoTv2`, `sing-UoTv1`)
//! 5. SOCKS & Shadowsocks `sing-UoTv2` (`isConnect=0` multi-target vs `isConnect=1` isolation)
//! 6. `AnyTLS` `sing-UoTv1` (plus `perTarget` & `udpConnect` isolation)
//! 7. `multiplex` (`sing-mux` `h2mux`/`smux` with `STREAM_FLAG_ADDR`, plus `muxCool`)
//! 8. `WireGuard` outbound (virtual `WgUdpSocket` port sharing + domain NAT + APDM/`udpConnect` isolation)

use std::collections::VecDeque;
use std::fmt::Write as _;
use std::io::{self, Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4, TcpStream, UdpSocket};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use base64ct::{Base64, Encoding};
use rcgen::{
    BasicConstraints, CertificateParams, CertifiedIssuer, ExtendedKeyUsagePurpose, IsCa, KeyPair,
    PKCS_ECDSA_P256_SHA256,
};
use serde_json::{Value, json};
use weneed_config_adapter::{load_core_config_json_at, parse_native_config_json};
use weneed_protocols::wireguard::WgSecretKey;
use weneed_routing_core::{DomainName, FirstAddress, ResolveError, ResolveQuery, Resolver};
use weneed_runtime::tun_core::{PreparedTunCore, TunCore};
use weneed_runtime::{
    AllowAllSocketPolicy, ConfiguredCoreInstanceBuilder, CoreHostPolicy, CoreInstance,
    CoreVlessClientConfig, PlatformNetwork, PlatformNetworkCoverage, SocksHandshakePolicy,
    SocksListenerPolicy, SocksSessionPolicy,
};
use weneed_tun_tcp::{MemoryPacketIo, PacketIo, TunTcpConfig};

const IO_BOUND: Duration = Duration::from_secs(8);
const TEST_UUID_PLAIN: &str = "b831381d-6324-4d53-ad4f-8cda48b30811";
const TEST_UUID_VISION: &str = "33445566-7788-499a-bbcc-ddeeff001122";
const TEST_UUID_TUIC: &str = "550e8400-e29b-41d4-a716-446655440000";

struct LiteralOnlyDns;

impl Resolver for LiteralOnlyDns {
    fn lookup(&self, _: &DomainName, _: ResolveQuery) -> Result<Vec<IpAddr>, ResolveError> {
        Err(ResolveError::failed(
            "offline test forbids external OS DNS",
        ))
    }
}

fn test_policy() -> CoreHostPolicy {
    let poll = Duration::from_millis(15);
    let session = SocksSessionPolicy::new(
        SocksHandshakePolicy::new(Duration::from_secs(5), poll).unwrap(),
        Duration::from_secs(20),
        poll,
    )
    .unwrap();
    let listener = SocksListenerPolicy::new(64, 64, poll, Duration::from_secs(8), session).unwrap();
    CoreHostPolicy::new(64, listener, poll, poll, Duration::from_secs(12)).unwrap()
}

fn test_platform() -> PlatformNetwork {
    PlatformNetwork::new(
        Arc::new(AllowAllSocketPolicy),
        PlatformNetworkCoverage::all(),
    )
}

fn free_tcp_port() -> u16 {
    weneed_protocols::test_ports::free_v4_tcp_port()
}

fn free_udp_port() -> u16 {
    weneed_protocols::test_ports::free_v4_udp_port()
}

fn free_tcp_udp_port() -> u16 {
    weneed_protocols::test_ports::free_v4_tcp_udp_port()
}

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new(name: &str) -> Self {
        let dir = std::env::temp_dir().join(format!(
            "weneed_b2_fcudp_{name}_{}_{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn encode_pem(label: &str, der: &[u8]) -> String {
    let b64 = Base64::encode_string(der);
    let mut out = format!("-----BEGIN {label}-----\n");
    for chunk in b64.as_bytes().chunks(64) {
        out.push_str(std::str::from_utf8(chunk).unwrap());
        out.push('\n');
    }
    let _ = writeln!(out, "-----END {label}-----");
    out
}

struct LoopbackPki {
    ca_path: String,
    srv_cert_pem: String,
    srv_key_pem: String,
}

impl LoopbackPki {
    fn build(dir: &TempDirGuard, sans: &[&str]) -> Self {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        let ca_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
        let mut ca_params = CertificateParams::new(Vec::<String>::new()).unwrap();
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        let issuer = CertifiedIssuer::self_signed(ca_params, ca_key).unwrap();
        let ca_pem = encode_pem("CERTIFICATE", issuer.der().as_ref());
        let ca_file = dir.0.join("ca.pem");
        std::fs::write(&ca_file, &ca_pem).unwrap();

        let srv_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
        let mut srv_params = CertificateParams::new(
            sans.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>(),
        )
        .unwrap();
        srv_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        let leaf = srv_params.signed_by(&srv_key, &issuer).unwrap();
        Self {
            ca_path: ca_file.to_string_lossy().into_owned(),
            srv_cert_pem: encode_pem("CERTIFICATE", leaf.der().as_ref()),
            srv_key_pem: encode_pem("PRIVATE KEY", &srv_key.serialize_der()),
        }
    }

    fn server_security_json(&self) -> Value {
        json!({
            "type": "tls",
            "settings": {
                "maxVersion": "1.3",
                "certificates": [{
                    "cert": self.srv_cert_pem,
                    "key": self.srv_key_pem
                }]
            }
        })
    }

    fn client_security_json(&self, server_name: &str) -> Value {
        json!({
            "type": "tls",
            "settings": {
                "serverName": server_name,
                "trustAutoReload": false,
                "trust": {
                    "caCertFiles": [self.ca_path]
                }
            }
        })
    }

    fn client_tls13_security_json(&self, server_name: &str) -> Value {
        json!({
            "type": "tls",
            "settings": {
                "serverName": server_name,
                "minVersion": "1.3",
                "maxVersion": "1.3",
                "trustAutoReload": false,
                "trust": {
                    "caCertFiles": [self.ca_path]
                }
            }
        })
    }
}

/// UDP echo server replying `"<tag>|<peer_port>|<payload_utf8>"` so tests can verify both
/// exact original remote source preservation and whether 2 targets shared 1 server egress port.
struct TaggedUdpEcho {
    addr: SocketAddrV4,
    hits: Arc<AtomicUsize>,
    recv_errors: Arc<AtomicUsize>,
    send_errors: Arc<AtomicUsize>,
    last_error: Arc<Mutex<Option<String>>>,
    exited: Arc<AtomicBool>,
    stop: Arc<AtomicBool>,
    handle: Option<thread::JoinHandle<()>>,
}

impl TaggedUdpEcho {
    fn start(tag: &'static str) -> Self {
        let sock = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        sock.set_read_timeout(Some(Duration::from_millis(25)))
            .unwrap();
        let SocketAddr::V4(addr) = sock.local_addr().unwrap() else {
            unreachable!();
        };
        let hits = Arc::new(AtomicUsize::new(0));
        let hits_c = Arc::clone(&hits);
        let recv_errors = Arc::new(AtomicUsize::new(0));
        let recv_errors_c = Arc::clone(&recv_errors);
        let send_errors = Arc::new(AtomicUsize::new(0));
        let send_errors_c = Arc::clone(&send_errors);
        let last_error = Arc::new(Mutex::new(None));
        let last_error_c = Arc::clone(&last_error);
        let exited = Arc::new(AtomicBool::new(false));
        let exited_c = Arc::clone(&exited);
        let stop = Arc::new(AtomicBool::new(false));
        let stop_flag = Arc::clone(&stop);
        let handle = thread::spawn(move || {
            let mut buf = [0u8; 4096];
            while !stop_flag.load(Ordering::Relaxed) {
                match sock.recv_from(&mut buf) {
                    Ok((n, peer)) => {
                        hits_c.fetch_add(1, Ordering::Relaxed);
                        let msg = format!(
                            "{tag}|{}|{}",
                            peer.port(),
                            String::from_utf8_lossy(&buf[..n])
                        );
                        if let Err(err) = sock.send_to(msg.as_bytes(), peer) {
                            send_errors_c.fetch_add(1, Ordering::Relaxed);
                            *last_error_c
                                .lock()
                                .unwrap_or_else(std::sync::PoisonError::into_inner) =
                                Some(format!("send_to({peer}): {err}"));
                        }
                    }
                    Err(e)
                        if matches!(
                            e.kind(),
                            io::ErrorKind::WouldBlock
                                | io::ErrorKind::TimedOut
                                | io::ErrorKind::Interrupted
                        ) => {}
                    // Windows UDP sockets may surface WSAECONNRESET (10054) from a prior ICMP
                    // Port Unreachable; keep the shared echo thread alive across probes.
                    Err(e) if cfg!(windows) && e.kind() == io::ErrorKind::ConnectionReset => {
                        recv_errors_c.fetch_add(1, Ordering::Relaxed);
                        *last_error_c
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner) =
                            Some(format!("recv_from transient reset: {e}"));
                    }
                    Err(e) => {
                        recv_errors_c.fetch_add(1, Ordering::Relaxed);
                        *last_error_c
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner) =
                            Some(format!("recv_from exit: {e}"));
                        break;
                    }
                }
            }
            exited_c.store(true, Ordering::Release);
        });
        Self {
            addr,
            hits,
            recv_errors,
            send_errors,
            last_error,
            exited,
            stop,
            handle: Some(handle),
        }
    }

    fn diag(&self, hits_before: usize) -> String {
        let total_hits = self.hits.load(Ordering::Relaxed);
        let hits_delta = total_hits.saturating_sub(hits_before);
        let recv_errors = self.recv_errors.load(Ordering::Relaxed);
        let send_errors = self.send_errors.load(Ordering::Relaxed);
        let exited = self.exited.load(Ordering::Acquire);
        let last_error = self
            .last_error
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        format!(
            "hits_delta={hits_delta}, total_hits={total_hits}, recv_errors={recv_errors}, send_errors={send_errors}, exited={exited}, last_error={last_error:?}"
        )
    }
}

impl Drop for TaggedUdpEcho {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

fn parse_tagged_port(bytes: &[u8], expected_tag: &str, expected_body: &str) -> u16 {
    let text = String::from_utf8_lossy(bytes);
    let mut parts = text.splitn(3, '|');
    assert_eq!(parts.next(), Some(expected_tag), "unexpected reply: {text}");
    let port: u16 = parts
        .next()
        .unwrap_or_else(|| panic!("missing port in {text}"))
        .parse()
        .unwrap_or_else(|e| panic!("invalid port in {text}: {e}"));
    assert_eq!(parts.next(), Some(expected_body), "unexpected body: {text}");
    port
}

fn internet_checksum(mut sum: u32, data: &[u8]) -> u16 {
    let (chunks, remainder) = data.as_chunks::<2>();
    for &chunk in chunks {
        sum += u32::from(u16::from_be_bytes(chunk));
    }
    if let Some(&last) = remainder.first() {
        sum += u32::from(u16::from_be_bytes([last, 0]));
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !u16::try_from(sum).unwrap()
}

fn build_ipv4_udp(src: SocketAddrV4, dst: SocketAddrV4, payload: &[u8]) -> Vec<u8> {
    let udp_len = u16::try_from(8 + payload.len()).unwrap();
    let total_len = u16::try_from(20 + usize::from(udp_len)).unwrap();
    let mut pkt = vec![0u8; usize::from(total_len)];
    pkt[0] = 0x45;
    pkt[2..4].copy_from_slice(&total_len.to_be_bytes());
    pkt[4..6].copy_from_slice(&0x1234u16.to_be_bytes());
    pkt[6..8].copy_from_slice(&0x4000u16.to_be_bytes());
    pkt[8] = 64;
    pkt[9] = 17;
    pkt[12..16].copy_from_slice(&src.ip().octets());
    pkt[16..20].copy_from_slice(&dst.ip().octets());
    let ip_cksum = internet_checksum(0, &pkt[..20]);
    pkt[10..12].copy_from_slice(&ip_cksum.to_be_bytes());

    pkt[20..22].copy_from_slice(&src.port().to_be_bytes());
    pkt[22..24].copy_from_slice(&dst.port().to_be_bytes());
    pkt[24..26].copy_from_slice(&udp_len.to_be_bytes());
    pkt[28..].copy_from_slice(payload);

    let mut pseudo = [0u8; 12];
    pseudo[0..4].copy_from_slice(&src.ip().octets());
    pseudo[4..8].copy_from_slice(&dst.ip().octets());
    pseudo[9] = 17;
    pseudo[10..12].copy_from_slice(&udp_len.to_be_bytes());
    let mut pseudo_sum = 0u32;
    for &chunk in pseudo.as_chunks::<2>().0 {
        pseudo_sum += u32::from(u16::from_be_bytes(chunk));
    }
    let udp_cksum = match internet_checksum(pseudo_sum, &pkt[20..]) {
        0 => 0xffff,
        v => v,
    };
    pkt[26..28].copy_from_slice(&udp_cksum.to_be_bytes());
    pkt
}

fn parse_ipv4_udp(frame: &[u8]) -> Option<(SocketAddrV4, SocketAddrV4, Vec<u8>)> {
    if frame.len() < 28 || (frame[0] >> 4) != 4 {
        return None;
    }
    let ihl = usize::from(frame[0] & 0x0f) * 4;
    if ihl < 20 || frame.len() < ihl + 8 || frame[9] != 17 {
        return None;
    }
    let src_ip = Ipv4Addr::new(frame[12], frame[13], frame[14], frame[15]);
    let dst_ip = Ipv4Addr::new(frame[16], frame[17], frame[18], frame[19]);
    let src_port = u16::from_be_bytes([frame[ihl], frame[ihl + 1]]);
    let dst_port = u16::from_be_bytes([frame[ihl + 2], frame[ihl + 3]]);
    let udp_len = usize::from(u16::from_be_bytes([frame[ihl + 4], frame[ihl + 5]]));
    if udp_len < 8 || frame.len() < ihl + udp_len {
        return None;
    }
    Some((
        SocketAddrV4::new(src_ip, src_port),
        SocketAddrV4::new(dst_ip, dst_port),
        frame[ihl + 8..ihl + udp_len].to_vec(),
    ))
}

fn start_core_instance(cfg: &Value, dir: &TempDirGuard) -> CoreInstance {
    let plan = load_core_config_json_at(&cfg.to_string(), &dir.0)
        .unwrap_or_else(|e| panic!("failed to parse config: {e}\n{cfg}"));
    let client_cfg = CoreVlessClientConfig::standard(None).unwrap();
    ConfiguredCoreInstanceBuilder::new(plan, FirstAddress, test_platform(), test_policy())
        .with_vless_client(client_cfg)
        .prepare()
        .unwrap_or_else(|e| panic!("core prepare failed: {e:?}"))
        .start()
        .unwrap_or_else(|e| panic!("core start failed: {e:?}"))
}

fn connect_retry(port: u16) -> TcpStream {
    let deadline = Instant::now() + IO_BOUND;
    loop {
        match TcpStream::connect((Ipv4Addr::LOCALHOST, port)) {
            Ok(s) => {
                s.set_read_timeout(Some(IO_BOUND)).unwrap();
                s.set_write_timeout(Some(IO_BOUND)).unwrap();
                s.set_nodelay(true).unwrap();
                return s;
            }
            Err(_) if Instant::now() < deadline => thread::sleep(Duration::from_millis(15)),
            Err(e) => panic!("failed to connect 127.0.0.1:{port}: {e}"),
        }
    }
}

fn socks5_udp_associate(stream: &mut TcpStream) -> SocketAddr {
    stream.write_all(&[0x05, 0x01, 0x00]).unwrap();
    let mut rep = [0u8; 2];
    stream.read_exact(&mut rep).unwrap();
    assert_eq!(rep, [0x05, 0x00], "SOCKS5 no-auth failed");
    stream
        .write_all(&[0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
        .unwrap();
    let mut head = [0u8; 4];
    stream.read_exact(&mut head).unwrap();
    assert_eq!(head[0], 0x05);
    assert_eq!(head[1], 0x00, "UDP ASSOCIATE rejected: {}", head[1]);
    assert_eq!(head[3], 0x01, "expected IPv4 BND.ADDR");
    let mut body = [0u8; 6];
    stream.read_exact(&mut body).unwrap();
    let ip = Ipv4Addr::new(body[0], body[1], body[2], body[3]);
    let port = u16::from_be_bytes([body[4], body[5]]);
    SocketAddr::new(IpAddr::V4(ip), port)
}

fn encode_socks5_udp_v4(dst: SocketAddrV4, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(10 + payload.len());
    out.extend_from_slice(&[0, 0, 0, 1]);
    out.extend_from_slice(&dst.ip().octets());
    out.extend_from_slice(&dst.port().to_be_bytes());
    out.extend_from_slice(payload);
    out
}

fn decode_socks5_udp_v4(pkt: &[u8]) -> (SocketAddrV4, Vec<u8>) {
    assert!(
        pkt.len() >= 10 && pkt[0] == 0 && pkt[1] == 0 && pkt[2] == 0 && pkt[3] == 1,
        "unexpected SOCKS5 IPv4 UDP packet header: {:?}",
        &pkt[..pkt.len().min(10)]
    );
    let ip = Ipv4Addr::new(pkt[4], pkt[5], pkt[6], pkt[7]);
    let port = u16::from_be_bytes([pkt[8], pkt[9]]);
    (SocketAddrV4::new(ip, port), pkt[10..].to_vec())
}

fn encode_socks5_udp_domain(domain: &str, port: u16, payload: &[u8]) -> Vec<u8> {
    let bytes = domain.as_bytes();
    let mut out = Vec::with_capacity(7 + bytes.len() + payload.len());
    out.extend_from_slice(&[0, 0, 0, 3, u8::try_from(bytes.len()).unwrap()]);
    out.extend_from_slice(bytes);
    out.extend_from_slice(&port.to_be_bytes());
    out.extend_from_slice(payload);
    out
}

fn decode_socks5_udp_domain(pkt: &[u8]) -> (String, u16, Vec<u8>) {
    assert!(
        pkt.len() >= 7 && pkt[0] == 0 && pkt[1] == 0 && pkt[2] == 0 && pkt[3] == 3,
        "expected SOCKS5 domain UDP header, got atyp={:?}",
        pkt.get(3)
    );
    let len = usize::from(pkt[4]);
    assert!(pkt.len() >= 7 + len);
    let domain = String::from_utf8(pkt[5..5 + len].to_vec()).unwrap();
    let port = u16::from_be_bytes([pkt[5 + len], pkt[6 + len]]);
    (domain, port, pkt[7 + len..].to_vec())
}

#[allow(
    clippy::too_many_arguments,
    clippy::too_many_lines,
    reason = "shared TUN Full-Cone UDP probe helper taking explicit per-case routing, NAT, and echo fixture parameters"
)]
fn run_tun_probe(
    rt: &tokio::runtime::Runtime,
    label: &str,
    outbound_tag: &str,
    outbounds_json: &Value,
    endpoints_json: Option<Value>,
    tun_nat_mapping: &str,
    udp_connect_rule: bool,
    echo_a: &TaggedUdpEcho,
    echo_b: &TaggedUdpEcho,
) -> (u16, u16) {
    let mut rules = Vec::new();
    if udp_connect_rule {
        rules.push(json!({
            "when": {"network": ["udp"]},
            "action": {"type": "setOptions", "udpConnect": true}
        }));
    }
    let mut cfg = json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "inbound": [{
            "tag": "tun-in",
            "protocol": "tun",
            "settings": {
                "address": ["10.250.0.2/24"],
                "dns": {"mode": "disabled"},
                "udpNat": {
                    "mapping": tun_nat_mapping,
                    "filtering": "endpointIndependent"
                }
            }
        }],
        "outbound": outbounds_json,
        "route": {
            "rules": rules,
            "final": outbound_tag
        }
    });
    if let Some(eps) = endpoints_json {
        cfg.as_object_mut()
            .unwrap()
            .insert("endpoints".to_owned(), eps);
    }

    rt.block_on(async {
        let plan = Arc::new(
            parse_native_config_json(&cfg.to_string())
                .unwrap_or_else(|e| panic!("{label}: config parse failed: {e}\n{cfg}")),
        );
        let client_cfg = CoreVlessClientConfig::standard(None).unwrap();
        let prepared = PreparedTunCore::prepare_shared(
            &plan,
            LiteralOnlyDns,
            FirstAddress,
            test_platform(),
            test_policy(),
            Some(&client_cfg),
        )
        .unwrap_or_else(|e| panic!("{label}: TUN prepare failed: {e:?}"));
        let (server_io, mut client_io) = MemoryPacketIo::pair(1500, 256).unwrap();
        let core: TunCore = prepared
            .start(server_io, TunTcpConfig::default())
            .await
            .unwrap_or_else(|e| panic!("{label}: TUN start failed: {e:?}"));

        let tun_src = SocketAddrV4::new(Ipv4Addr::new(10, 250, 0, 2), 45001);
        let mut pending = VecDeque::new();

        client_io
            .try_send(&build_ipv4_udp(tun_src, echo_a.addr, b"hello-a"))
            .unwrap();
        let deadline_a = Instant::now() + IO_BOUND;
        let mut last_send_a = Instant::now();
        let mut reply_a = None;
        while Instant::now() < deadline_a {
            if let Ok(Some(raw)) = client_io.try_recv()
                && let Some(parsed) = parse_ipv4_udp(&raw)
            {
                if parsed.0 == echo_a.addr && parsed.1 == tun_src {
                    reply_a = Some(parsed.2);
                    break;
                }
                pending.push_back(parsed);
            }
            if last_send_a.elapsed() >= Duration::from_millis(300) {
                let _ = client_io.try_send(&build_ipv4_udp(tun_src, echo_a.addr, b"hello-a"));
                last_send_a = Instant::now();
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        let reply_a = reply_a.unwrap_or_else(|| {
            panic!(
                "{label}: timed out waiting for echo_a (echo_a.hits={})",
                echo_a.hits.load(Ordering::Relaxed)
            )
        });
        let port_a = parse_tagged_port(&reply_a, "A", "hello-a");

        client_io
            .try_send(&build_ipv4_udp(tun_src, echo_b.addr, b"hello-b"))
            .unwrap();
        let deadline_b = Instant::now() + IO_BOUND;
        let mut last_send_b = Instant::now();
        let mut reply_b = None;
        while Instant::now() < deadline_b {
            if let Some(pos) = pending
                .iter()
                .position(|(s, d, _)| *s == echo_b.addr && *d == tun_src)
            {
                reply_b = Some(pending.remove(pos).unwrap().2);
                break;
            }
            if let Ok(Some(raw)) = client_io.try_recv()
                && let Some(parsed) = parse_ipv4_udp(&raw)
            {
                if parsed.0 == echo_b.addr && parsed.1 == tun_src {
                    reply_b = Some(parsed.2);
                    break;
                }
                pending.push_back(parsed);
            }
            if last_send_b.elapsed() >= Duration::from_millis(300) {
                let _ = client_io.try_send(&build_ipv4_udp(tun_src, echo_b.addr, b"hello-b"));
                last_send_b = Instant::now();
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        let reply_b = reply_b.unwrap_or_else(|| {
            panic!(
                "{label}: timed out waiting for echo_b (echo_b.hits={})",
                echo_b.hits.load(Ordering::Relaxed)
            )
        });
        let port_b = parse_tagged_port(&reply_b, "B", "hello-b");

        let report = core.stop().await.unwrap();
        assert!(report.cleanup_clean, "{label}: TUN cleanup not clean");
        (port_a, port_b)
    })
}

struct MixedProbeCtx<'a> {
    udp: &'a UdpSocket,
    relay: SocketAddr,
    label: &'a str,
    echo_a: &'a TaggedUdpEcho,
    echo_b: &'a TaggedUdpEcho,
    first_echo_hits: usize,
    second_echo_hits: usize,
}

fn probe_mixed_udp_target<F: FnMut(&[u8]) -> Option<u16>>(
    ctx: &MixedProbeCtx<'_>,
    pkt: &[u8],
    tag_label: &str,
    mut accept: F,
) -> u16 {
    let mut buf = [0u8; 2048];
    let deadline = Instant::now() + IO_BOUND;
    let retry_interval = Duration::from_millis(300);
    let mut attempts = 0usize;
    let mut last_send: Option<Instant> = None;
    let mut last_err: Option<String> = None;
    loop {
        if last_send.is_none_or(|t| t.elapsed() >= retry_interval) {
            ctx.udp.send_to(pkt, ctx.relay).unwrap();
            attempts += 1;
            last_send = Some(Instant::now());
        }
        match ctx.udp.recv_from(&mut buf) {
            Ok((n, peer)) => {
                if Instant::now() >= deadline {
                    last_err = Some("received reply after probe deadline".to_owned());
                } else if peer != ctx.relay {
                    last_err = Some(format!(
                        "ignored unexpected UDP peer {peer} != {}",
                        ctx.relay
                    ));
                } else if let Some(port) = accept(&buf[..n]) {
                    return port;
                }
            }
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::WouldBlock
                        | io::ErrorKind::TimedOut
                        | io::ErrorKind::Interrupted
                ) || (cfg!(windows) && e.kind() == io::ErrorKind::ConnectionReset) =>
            {
                last_err = Some(format!(
                    "kind={:?}, raw_os_error={:?}, msg={e}",
                    e.kind(),
                    e.raw_os_error()
                ));
            }
            Err(e) => panic!(
                "{}: {tag_label} recv failed after {attempts} attempts: {e} (echo_a=[{}], echo_b=[{}])",
                ctx.label,
                ctx.echo_a.diag(ctx.first_echo_hits),
                ctx.echo_b.diag(ctx.second_echo_hits),
            ),
        }
        assert!(
            Instant::now() < deadline,
            "{}: {tag_label} timed out after {attempts} attempts (last_err={last_err:?}, echo_a=[{}], echo_b=[{}])",
            ctx.label,
            ctx.echo_a.diag(ctx.first_echo_hits),
            ctx.echo_b.diag(ctx.second_echo_hits),
        );
    }
}

#[allow(
    clippy::too_many_arguments,
    clippy::too_many_lines,
    reason = "shared mixed-in SOCKS5 Full-Cone UDP probe helper taking explicit per-case routing, DNS, and echo fixture parameters"
)]
fn run_mixed_socks5_probe(
    dir: &TempDirGuard,
    label: &str,
    outbound_tag: &str,
    outbounds_json: &Value,
    endpoints_json: Option<Value>,
    dns_json: Option<Value>,
    echo_a: &TaggedUdpEcho,
    echo_b: &TaggedUdpEcho,
    use_domains: bool,
) -> (u16, u16) {
    let mixed_port = free_tcp_port();
    let mut cfg = json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "inbound": [{
            "tag": "mixed-in",
            "protocol": "mixed",
            "listen": {"address": "127.0.0.1", "port": mixed_port},
            "settings": {
                "udpRelay": true,
                "udpNat": {
                    "mapping": "endpointIndependent",
                    "filtering": "endpointIndependent"
                }
            }
        }],
        "outbound": outbounds_json,
        "route": {"final": outbound_tag}
    });
    if let Some(eps) = endpoints_json {
        cfg.as_object_mut()
            .unwrap()
            .insert("endpoints".to_owned(), eps);
    }
    if let Some(dns) = dns_json {
        cfg.as_object_mut().unwrap().insert("dns".to_owned(), dns);
    }
    let client = start_core_instance(&cfg, dir);
    let mut ctrl = connect_retry(mixed_port);
    let relay = socks5_udp_associate(&mut ctrl);
    let udp = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    udp.set_read_timeout(Some(Duration::from_millis(300)))
        .unwrap();
    let ctx = MixedProbeCtx {
        udp: &udp,
        relay,
        label,
        echo_a,
        echo_b,
        first_echo_hits: echo_a.hits.load(Ordering::Relaxed),
        second_echo_hits: echo_b.hits.load(Ordering::Relaxed),
    };

    let (port_a, port_b) = if use_domains {
        let first_expected_port = echo_a.addr.port();
        let second_expected_port = echo_b.addr.port();
        let port_a = probe_mixed_udp_target(
            &ctx,
            &encode_socks5_udp_domain("echo-a.test", first_expected_port, b"dom-a"),
            "domain echo_a",
            |raw| {
                let (dom, reply_port, pay) = decode_socks5_udp_domain(raw);
                assert_eq!(dom, "echo-a.test", "{label}: wrong reply domain for A");
                assert_eq!(
                    reply_port, first_expected_port,
                    "{label}: wrong reply port for A"
                );
                Some(parse_tagged_port(&pay, "A", "dom-a"))
            },
        );
        let port_b = probe_mixed_udp_target(
            &ctx,
            &encode_socks5_udp_domain("echo-b.test", second_expected_port, b"dom-b"),
            "domain echo_b",
            |raw| {
                let (dom, reply_port, pay) = decode_socks5_udp_domain(raw);
                if dom == "echo-a.test" && reply_port == first_expected_port {
                    // Only skip a genuine late duplicate reply from echo_a (tag, body, and port must all match).
                    assert_eq!(
                        parse_tagged_port(&pay, "A", "dom-a"),
                        port_a,
                        "{label}: unexpected payload on echo-a.test source while waiting for echo_b"
                    );
                    return None;
                }
                assert_eq!(dom, "echo-b.test", "{label}: wrong reply domain for B");
                assert_eq!(
                    reply_port, second_expected_port,
                    "{label}: wrong reply port for B"
                );
                Some(parse_tagged_port(&pay, "B", "dom-b"))
            },
        );
        (port_a, port_b)
    } else {
        let first_addr = echo_a.addr;
        let second_addr = echo_b.addr;
        let port_a = probe_mixed_udp_target(
            &ctx,
            &encode_socks5_udp_v4(first_addr, b"mix-a"),
            "echo_a",
            |raw| {
                let (src, pay) = decode_socks5_udp_v4(raw);
                assert_eq!(src, first_addr, "{label}: wrong reply source for A");
                Some(parse_tagged_port(&pay, "A", "mix-a"))
            },
        );
        let port_b = probe_mixed_udp_target(
            &ctx,
            &encode_socks5_udp_v4(second_addr, b"mix-b"),
            "echo_b",
            |raw| {
                let (src, pay) = decode_socks5_udp_v4(raw);
                if src == first_addr {
                    // Only skip a genuine late duplicate reply from echo_a (tag, body, and port must all match).
                    assert_eq!(
                        parse_tagged_port(&pay, "A", "mix-a"),
                        port_a,
                        "{label}: unexpected payload on echo_a source while waiting for echo_b"
                    );
                    return None;
                }
                assert_eq!(src, second_addr, "{label}: wrong reply source for B");
                Some(parse_tagged_port(&pay, "B", "mix-b"))
            },
        );
        (port_a, port_b)
    };

    drop(ctrl);
    client.shutdown().unwrap();
    (port_a, port_b)
}

fn wg_key_pair(seed: u8) -> (String, String) {
    let mut raw = [seed; 32];
    raw[0] |= 1;
    let sk = WgSecretKey::from_raw_bytes(raw).expect("valid wg seed key");
    let pk = sk.public_key().expect("wg public key");
    (Base64::encode_string(&raw), Base64::encode_string(&pk))
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "sequential E2E Full-Cone UDP test matrix for VLESS xudp, xudpMux, packetAddr, and native fallback"
)]
fn vless_fullcone_xudp_packet_addr_and_native_fallback() {
    let dir = TempDirGuard::new("cat1-vless");
    let pki = LoopbackPki::build(&dir, &["vless.fc.test", "127.0.0.1"]);
    let echo_a = TaggedUdpEcho::start("A");
    let echo_b = TaggedUdpEcho::start("B");
    let srv_port = free_tcp_port();

    let srv_cfg = json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "inbound": [{
            "tag": "vless-in",
            "protocol": "vless",
            "listen": {"address": "127.0.0.1", "port": srv_port},
            "security": pki.server_security_json(),
            "settings": {
                "udpRelay": true,
                "udpNat": {
                    "mapping": "endpointIndependent",
                    "filtering": "endpointIndependent"
                },
                "users": [
                    {"uuid": TEST_UUID_PLAIN, "flow": ""},
                    {"uuid": TEST_UUID_VISION, "flow": "vision"}
                ]
            }
        }],
        "outbound": [{"tag": "direct", "protocol": "direct"}],
        "route": {"final": "direct"}
    });
    let server = start_core_instance(&srv_cfg, &dir);
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .unwrap();

    // 1A. VLESS xudp (solo, xudpMux disabled): Full-Cone auto vs perTarget vs udpConnect
    let mk_vless_xudp = |assoc_mode: &str| {
        json!([{
            "tag": "vless-out",
            "protocol": "vless",
            "server": {"address": "127.0.0.1", "port": srv_port},
            "security": pki.client_security_json("vless.fc.test"),
            "settings": {
                "uuid": TEST_UUID_PLAIN,
                "udpRelay": true,
                "udpEncoding": "xudp",
                "udpAssociationMode": assoc_mode
            }
        }])
    };
    let (a, b) = run_tun_probe(
        &rt,
        "vless-xudp-auto",
        "vless-out",
        &mk_vless_xudp("auto"),
        None,
        "endpointIndependent",
        false,
        &echo_a,
        &echo_b,
    );
    assert_eq!(a, b, "VLESS xudp auto MUST share 1 session/port: {a} vs {b}");

    let (ma, mb) = run_mixed_socks5_probe(
        &dir,
        "vless-xudp-mixed",
        "vless-out",
        &mk_vless_xudp("auto"),
        None,
        None,
        &echo_a,
        &echo_b,
        false,
    );
    assert_eq!(ma, mb, "VLESS xudp mixed MUST share 1 session/port: {ma} vs {mb}");

    let (pt_a, pt_b) = run_tun_probe(
        &rt,
        "vless-xudp-perTarget",
        "vless-out",
        &mk_vless_xudp("perTarget"),
        None,
        "endpointIndependent",
        false,
        &echo_a,
        &echo_b,
    );
    assert_ne!(pt_a, pt_b, "VLESS xudp perTarget MUST isolate sessions: {pt_a}");

    let (uc_a, uc_b) = run_tun_probe(
        &rt,
        "vless-xudp-udpConnect",
        "vless-out",
        &mk_vless_xudp("auto"),
        None,
        "endpointIndependent",
        true,
        &echo_a,
        &echo_b,
    );
    assert_ne!(uc_a, uc_b, "VLESS xudp udpConnect MUST isolate sessions: {uc_a}");

    // 1B. VLESS Vision + xudpMux enabled: Full-Cone auto vs perTarget
    let mk_vless_vision_xudp_mux = |assoc_mode: &str| {
        json!([{
            "tag": "vless-out",
            "protocol": "vless",
            "server": {"address": "127.0.0.1", "port": srv_port},
            "security": pki.client_tls13_security_json("vless.fc.test"),
            "settings": {
                "uuid": TEST_UUID_VISION,
                "flow": "vision",
                "udpRelay": true,
                "udpEncoding": "xudp",
                "xudpMux": {"enabled": true, "maxConnections": 1},
                "udpAssociationMode": assoc_mode
            }
        }])
    };
    let (a, b) = run_tun_probe(
        &rt,
        "vless-vision-xudpmux-auto",
        "vless-out",
        &mk_vless_vision_xudp_mux("auto"),
        None,
        "endpointIndependent",
        false,
        &echo_a,
        &echo_b,
    );
    assert_eq!(a, b, "VLESS Vision xudpMux auto MUST share 1 session/port: {a} vs {b}");

    let (pt_a, pt_b) = run_tun_probe(
        &rt,
        "vless-vision-xudpmux-perTarget",
        "vless-out",
        &mk_vless_vision_xudp_mux("perTarget"),
        None,
        "endpointIndependent",
        false,
        &echo_a,
        &echo_b,
    );
    assert_ne!(pt_a, pt_b, "VLESS Vision xudpMux perTarget MUST isolate: {pt_a}");

    // 1C. VLESS packetAddr: Full-Cone IP + domain NAT vs perTarget
    let mk_vless_paddr = |assoc_mode: &str| {
        json!([{
            "tag": "vless-out",
            "protocol": "vless",
            "server": {"address": "127.0.0.1", "port": srv_port},
            "security": pki.client_security_json("vless.fc.test"),
            "settings": {
                "uuid": TEST_UUID_PLAIN,
                "udpRelay": true,
                "udpEncoding": "packetAddr",
                "udpAssociationMode": assoc_mode
            }
        }])
    };
    let (a, b) = run_tun_probe(
        &rt,
        "vless-paddr-auto",
        "vless-out",
        &mk_vless_paddr("auto"),
        None,
        "endpointIndependent",
        false,
        &echo_a,
        &echo_b,
    );
    assert_eq!(a, b, "VLESS packetAddr auto MUST share 1 session/port: {a} vs {b}");

    let hosts_dns = json!({
        "resolvers": [{
            "tag": "hosts-res",
            "type": "hosts",
            "settings": {
                "entries": {
                    "echo-a.test": ["127.0.0.1"],
                    "echo-b.test": ["127.0.0.1"]
                }
            }
        }],
        "final": "hosts-res"
    });
    let (da, db) = run_mixed_socks5_probe(
        &dir,
        "vless-paddr-domain",
        "vless-out",
        &mk_vless_paddr("auto"),
        None,
        Some(hosts_dns),
        &echo_a,
        &echo_b,
        true,
    );
    assert_eq!(da, db, "VLESS packetAddr domain NAT MUST share 1 session/port: {da} vs {db}");

    let (pt_a, pt_b) = run_tun_probe(
        &rt,
        "vless-paddr-perTarget",
        "vless-out",
        &mk_vless_paddr("perTarget"),
        None,
        "endpointIndependent",
        false,
        &echo_a,
        &echo_b,
    );
    assert_ne!(pt_a, pt_b, "VLESS packetAddr perTarget MUST isolate: {pt_a}");

    // 1D. VLESS native (strictly single-target-only fallback)
    let vless_native = json!([{
        "tag": "vless-out",
        "protocol": "vless",
        "server": {"address": "127.0.0.1", "port": srv_port},
        "security": pki.client_security_json("vless.fc.test"),
        "settings": {
            "uuid": TEST_UUID_PLAIN,
            "udpRelay": true,
            "udpEncoding": "native"
        }
    }]);
    let (nat_a, nat_b) = run_tun_probe(
        &rt,
        "vless-native-fallback",
        "vless-out",
        &vless_native,
        None,
        "endpointIndependent",
        false,
        &echo_a,
        &echo_b,
    );
    assert_ne!(
        nat_a, nat_b,
        "VLESS native MUST fall back to per-target single-target streams: {nat_a}"
    );

    server.shutdown().unwrap();
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "sequential E2E Full-Cone UDP test matrix for VMess xudp, packetAddr, and native fallback"
)]
fn vmess_fullcone_xudp_packet_addr_and_native_fallback() {
    let dir = TempDirGuard::new("cat2-vmess");
    let echo_a = TaggedUdpEcho::start("A");
    let echo_b = TaggedUdpEcho::start("B");
    let srv_port = free_tcp_port();

    let srv_cfg = json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "inbound": [{
            "tag": "vmess-in",
            "protocol": "vmess",
            "listen": {"address": "127.0.0.1", "port": srv_port},
            "settings": {
                "udpRelay": true,
                "udpNat": {
                    "mapping": "endpointIndependent",
                    "filtering": "endpointIndependent"
                },
                "users": [{"uuid": TEST_UUID_PLAIN}]
            }
        }],
        "outbound": [{"tag": "direct", "protocol": "direct"}],
        "route": {"final": "direct"}
    });
    let server = start_core_instance(&srv_cfg, &dir);
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .unwrap();

    // 2A. VMess xudp
    let mk_vmess = |enc: &str, assoc_mode: Option<&str>| {
        let mut settings = json!({
            "uuid": TEST_UUID_PLAIN,
            "udpRelay": true,
            "udpEncoding": enc
        });
        if let Some(m) = assoc_mode {
            settings
                .as_object_mut()
                .unwrap()
                .insert("udpAssociationMode".to_owned(), json!(m));
        }
        json!([{
            "tag": "vmess-out",
            "protocol": "vmess",
            "server": {"address": "127.0.0.1", "port": srv_port},
            "settings": settings
        }])
    };
    let (a, b) = run_tun_probe(
        &rt,
        "vmess-xudp-auto",
        "vmess-out",
        &mk_vmess("xudp", Some("auto")),
        None,
        "endpointIndependent",
        false,
        &echo_a,
        &echo_b,
    );
    assert_eq!(a, b, "VMess xudp auto MUST share 1 session/port: {a} vs {b}");

    let (ma, mb) = run_mixed_socks5_probe(
        &dir,
        "vmess-xudp-mixed",
        "vmess-out",
        &mk_vmess("xudp", Some("auto")),
        None,
        None,
        &echo_a,
        &echo_b,
        false,
    );
    assert_eq!(ma, mb, "VMess xudp mixed MUST share 1 session/port: {ma} vs {mb}");

    let (pt_a, pt_b) = run_tun_probe(
        &rt,
        "vmess-xudp-perTarget",
        "vmess-out",
        &mk_vmess("xudp", Some("perTarget")),
        None,
        "endpointIndependent",
        false,
        &echo_a,
        &echo_b,
    );
    assert_ne!(pt_a, pt_b, "VMess xudp perTarget MUST isolate: {pt_a}");

    // 2B. VMess packetAddr (IP + domain NAT vs perTarget)
    let (a, b) = run_tun_probe(
        &rt,
        "vmess-paddr-auto",
        "vmess-out",
        &mk_vmess("packetAddr", Some("auto")),
        None,
        "endpointIndependent",
        false,
        &echo_a,
        &echo_b,
    );
    assert_eq!(a, b, "VMess packetAddr auto MUST share 1 session/port: {a} vs {b}");

    let hosts_dns = json!({
        "resolvers": [{
            "tag": "hosts-res",
            "type": "hosts",
            "settings": {
                "entries": {
                    "echo-a.test": ["127.0.0.1"],
                    "echo-b.test": ["127.0.0.1"]
                }
            }
        }],
        "final": "hosts-res"
    });
    let (da, db) = run_mixed_socks5_probe(
        &dir,
        "vmess-paddr-domain",
        "vmess-out",
        &mk_vmess("packetAddr", Some("auto")),
        None,
        Some(hosts_dns),
        &echo_a,
        &echo_b,
        true,
    );
    assert_eq!(da, db, "VMess packetAddr domain NAT MUST share 1 session/port: {da} vs {db}");

    let (pt_a, pt_b) = run_tun_probe(
        &rt,
        "vmess-paddr-perTarget",
        "vmess-out",
        &mk_vmess("packetAddr", Some("perTarget")),
        None,
        "endpointIndependent",
        false,
        &echo_a,
        &echo_b,
    );
    assert_ne!(pt_a, pt_b, "VMess packetAddr perTarget MUST isolate: {pt_a}");

    // 2C. VMess native (strictly single-target-only fallback)
    let (nat_a, nat_b) = run_tun_probe(
        &rt,
        "vmess-native-fallback",
        "vmess-out",
        &mk_vmess("native", None),
        None,
        "endpointIndependent",
        false,
        &echo_a,
        &echo_b,
    );
    assert_ne!(
        nat_a, nat_b,
        "VMess native MUST fall back to per-target single-target streams: {nat_a}"
    );

    server.shutdown().unwrap();
}

#[test]
fn hysteria2_fullcone_and_isolation() {
    let dir = TempDirGuard::new("cat3-hy2");
    let pki = LoopbackPki::build(&dir, &["hy2.fc.test", "127.0.0.1"]);
    let echo_a = TaggedUdpEcho::start("A");
    let echo_b = TaggedUdpEcho::start("B");
    let srv_port = free_udp_port();

    let srv_cfg = json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "inbound": [{
            "tag": "hy2-in",
            "protocol": "hysteria2",
            "listen": {"address": "127.0.0.1", "port": srv_port},
            "security": pki.server_security_json(),
            "settings": {
                "users": [{"name": "u1", "password": "hy2-fc-password"}],
                "udpNat": {
                    "mapping": "endpointIndependent",
                    "filtering": "endpointIndependent"
                }
            }
        }],
        "outbound": [{"tag": "direct", "protocol": "direct"}],
        "route": {"final": "direct"}
    });
    let server = start_core_instance(&srv_cfg, &dir);
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .unwrap();

    let mk_hy2 = |assoc_mode: &str| {
        json!([{
            "tag": "hy2-out",
            "protocol": "hysteria2",
            "server": {"address": "127.0.0.1", "port": srv_port},
            "security": pki.client_tls13_security_json("hy2.fc.test"),
            "settings": {
                "password": "hy2-fc-password",
                "udpRelay": true,
                "udpAssociationMode": assoc_mode
            }
        }])
    };

    let (a, b) = run_tun_probe(
        &rt,
        "hy2-auto",
        "hy2-out",
        &mk_hy2("auto"),
        None,
        "endpointIndependent",
        false,
        &echo_a,
        &echo_b,
    );
    assert_eq!(a, b, "Hysteria 2 auto MUST share 1 session_id/egress port: {a} vs {b}");

    let (ma, mb) = run_mixed_socks5_probe(
        &dir,
        "hy2-mixed",
        "hy2-out",
        &mk_hy2("auto"),
        None,
        None,
        &echo_a,
        &echo_b,
        false,
    );
    assert_eq!(ma, mb, "Hysteria 2 mixed MUST share 1 session_id/egress port: {ma} vs {mb}");

    let (pt_a, pt_b) = run_tun_probe(
        &rt,
        "hy2-perTarget",
        "hy2-out",
        &mk_hy2("perTarget"),
        None,
        "endpointIndependent",
        false,
        &echo_a,
        &echo_b,
    );
    assert_ne!(pt_a, pt_b, "Hysteria 2 perTarget MUST isolate session_ids: {pt_a}");

    let (uc_a, uc_b) = run_tun_probe(
        &rt,
        "hy2-udpConnect",
        "hy2-out",
        &mk_hy2("auto"),
        None,
        "endpointIndependent",
        true,
        &echo_a,
        &echo_b,
    );
    assert_ne!(uc_a, uc_b, "Hysteria 2 udpConnect MUST isolate session_ids: {uc_a}");

    server.shutdown().unwrap();
}

#[test]
fn tuic_fullcone_all_four_modes_and_isolation() {
    let dir = TempDirGuard::new("cat4-tuic");
    let pki = LoopbackPki::build(&dir, &["tuic.fc.test", "127.0.0.1"]);
    let echo_a = TaggedUdpEcho::start("A");
    let echo_b = TaggedUdpEcho::start("B");
    let srv_port = free_udp_port();

    let srv_cfg = json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "inbound": [{
            "tag": "tuic-in",
            "protocol": "tuic",
            "listen": {"address": "127.0.0.1", "port": srv_port},
            "security": pki.server_security_json(),
            "settings": {
                "users": [{"name": "u1", "uuid": TEST_UUID_TUIC, "password": "tuic-fc-password"}],
                "udpNat": {
                    "mapping": "endpointIndependent",
                    "filtering": "endpointIndependent"
                }
            }
        }],
        "outbound": [{"tag": "direct", "protocol": "direct"}],
        "route": {"final": "direct"}
    });
    let server = start_core_instance(&srv_cfg, &dir);
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .unwrap();

    let mk_tuic = |enc: &str, assoc_mode: &str| {
        json!([{
            "tag": "tuic-out",
            "protocol": "tuic",
            "server": {"address": "127.0.0.1", "port": srv_port},
            "security": pki.client_tls13_security_json("tuic.fc.test"),
            "settings": {
                "uuid": TEST_UUID_TUIC,
                "password": "tuic-fc-password",
                "udpRelay": true,
                "udpEncoding": enc,
                "udpAssociationMode": assoc_mode
            }
        }])
    };

    for enc in ["native", "quic", "sing-UoTv2", "sing-UoTv1"] {
        let (a, b) = run_tun_probe(
            &rt,
            &format!("tuic-{enc}-auto"),
            "tuic-out",
            &mk_tuic(enc, "auto"),
            None,
            "endpointIndependent",
            false,
            &echo_a,
            &echo_b,
        );
        assert_eq!(a, b, "TUIC {enc} auto MUST share 1 association/port: {a} vs {b}");

        let (pt_a, pt_b) = run_tun_probe(
            &rt,
            &format!("tuic-{enc}-perTarget"),
            "tuic-out",
            &mk_tuic(enc, "perTarget"),
            None,
            "endpointIndependent",
            false,
            &echo_a,
            &echo_b,
        );
        assert_ne!(pt_a, pt_b, "TUIC {enc} perTarget MUST isolate associations: {pt_a}");
    }

    // Also verify mixed-in SOCKS5 UDP ASSOCIATE + udpConnect isolation on TUIC native & sing-UoTv2.
    let (ma, mb) = run_mixed_socks5_probe(
        &dir,
        "tuic-native-mixed",
        "tuic-out",
        &mk_tuic("native", "auto"),
        None,
        None,
        &echo_a,
        &echo_b,
        false,
    );
    assert_eq!(ma, mb, "TUIC native mixed MUST share 1 assoc_id/port: {ma} vs {mb}");

    let (uc_a, uc_b) = run_tun_probe(
        &rt,
        "tuic-uotv2-udpConnect",
        "tuic-out",
        &mk_tuic("sing-UoTv2", "auto"),
        None,
        "endpointIndependent",
        true,
        &echo_a,
        &echo_b,
    );
    assert_ne!(uc_a, uc_b, "TUIC sing-UoTv2 udpConnect MUST isolate (isConnect=1): {uc_a}");

    server.shutdown().unwrap();
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "sequential E2E Full-Cone UDP test matrix for SOCKS5 and Shadowsocks sing-UoTv2 isolation"
)]
fn socks_and_shadowsocks_uotv2_fullcone_and_isolation() {
    let dir = TempDirGuard::new("cat5-socks-ss");
    let echo_a = TaggedUdpEcho::start("A");
    let echo_b = TaggedUdpEcho::start("B");
    let socks_port = free_tcp_port();
    let ss_port = free_tcp_udp_port();

    let srv_cfg = json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "inbound": [
            {
                "tag": "socks-in",
                "protocol": "socks",
                "listen": {"address": "127.0.0.1", "port": socks_port},
                "settings": {
                    "udpRelay": true,
                    "udpNat": {
                        "mapping": "endpointIndependent",
                        "filtering": "endpointIndependent"
                    }
                }
            },
            {
                "tag": "ss-in",
                "protocol": "shadowsocks",
                "listen": {"address": "127.0.0.1", "port": ss_port},
                "settings": {
                    "method": "aes-128-gcm",
                    "password": "ss-fc-password",
                    "udpNat": {
                        "mapping": "endpointIndependent",
                        "filtering": "endpointIndependent"
                    }
                }
            }
        ],
        "outbound": [{"tag": "direct", "protocol": "direct"}],
        "route": {"final": "direct"}
    });
    let server = start_core_instance(&srv_cfg, &dir);
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .unwrap();

    // 5A. SOCKS sing-UoTv2
    let mk_socks = |assoc_mode: &str| {
        json!([{
            "tag": "socks-out",
            "protocol": "socks",
            "server": {"address": "127.0.0.1", "port": socks_port},
            "settings": {
                "version": "5",
                "udpRelay": true,
                "udpEncoding": "sing-UoTv2",
                "udpAssociationMode": assoc_mode
            }
        }])
    };
    let (a, b) = run_tun_probe(
        &rt,
        "socks-uotv2-auto",
        "socks-out",
        &mk_socks("auto"),
        None,
        "endpointIndependent",
        false,
        &echo_a,
        &echo_b,
    );
    assert_eq!(a, b, "SOCKS sing-UoTv2 auto MUST use isConnect=0 & share 1 port: {a} vs {b}");

    let (ma, mb) = run_mixed_socks5_probe(
        &dir,
        "socks-uotv2-mixed",
        "socks-out",
        &mk_socks("auto"),
        None,
        None,
        &echo_a,
        &echo_b,
        false,
    );
    assert_eq!(ma, mb, "SOCKS sing-UoTv2 mixed MUST share 1 port: {ma} vs {mb}");

    let (pt_a, pt_b) = run_tun_probe(
        &rt,
        "socks-uotv2-perTarget",
        "socks-out",
        &mk_socks("perTarget"),
        None,
        "endpointIndependent",
        false,
        &echo_a,
        &echo_b,
    );
    assert_ne!(pt_a, pt_b, "SOCKS sing-UoTv2 perTarget MUST isolate (isConnect=1): {pt_a}");

    let (uc_a, uc_b) = run_tun_probe(
        &rt,
        "socks-uotv2-udpConnect",
        "socks-out",
        &mk_socks("auto"),
        None,
        "endpointIndependent",
        true,
        &echo_a,
        &echo_b,
    );
    assert_ne!(uc_a, uc_b, "SOCKS sing-UoTv2 udpConnect MUST isolate (isConnect=1): {uc_a}");

    // 5B. Shadowsocks sing-UoTv2
    let mk_ss = |assoc_mode: &str| {
        json!([{
            "tag": "ss-out",
            "protocol": "shadowsocks",
            "server": {"address": "127.0.0.1", "port": ss_port},
            "settings": {
                "method": "aes-128-gcm",
                "password": "ss-fc-password",
                "udpRelay": true,
                "udpEncoding": "sing-UoTv2",
                "udpAssociationMode": assoc_mode
            }
        }])
    };
    let (a, b) = run_tun_probe(
        &rt,
        "ss-uotv2-auto",
        "ss-out",
        &mk_ss("auto"),
        None,
        "endpointIndependent",
        false,
        &echo_a,
        &echo_b,
    );
    assert_eq!(a, b, "Shadowsocks sing-UoTv2 auto MUST use isConnect=0 & share 1 port: {a} vs {b}");

    let (ma, mb) = run_mixed_socks5_probe(
        &dir,
        "ss-uotv2-mixed",
        "ss-out",
        &mk_ss("auto"),
        None,
        None,
        &echo_a,
        &echo_b,
        false,
    );
    assert_eq!(ma, mb, "Shadowsocks sing-UoTv2 mixed MUST share 1 port: {ma} vs {mb}");

    let (pt_a, pt_b) = run_tun_probe(
        &rt,
        "ss-uotv2-perTarget",
        "ss-out",
        &mk_ss("perTarget"),
        None,
        "endpointIndependent",
        false,
        &echo_a,
        &echo_b,
    );
    assert_ne!(pt_a, pt_b, "Shadowsocks sing-UoTv2 perTarget MUST isolate (isConnect=1): {pt_a}");

    let (uc_a, uc_b) = run_tun_probe(
        &rt,
        "ss-uotv2-udpConnect",
        "ss-out",
        &mk_ss("auto"),
        None,
        "endpointIndependent",
        true,
        &echo_a,
        &echo_b,
    );
    assert_ne!(uc_a, uc_b, "Shadowsocks sing-UoTv2 udpConnect MUST isolate (isConnect=1): {uc_a}");

    server.shutdown().unwrap();
}

#[test]
fn anytls_uotv1_fullcone_and_isolation() {
    let dir = TempDirGuard::new("cat6-anytls-v1");
    let pki = LoopbackPki::build(&dir, &["anytls.fc.test", "127.0.0.1"]);
    let echo_a = TaggedUdpEcho::start("A");
    let echo_b = TaggedUdpEcho::start("B");
    let srv_port = free_tcp_port();

    let srv_cfg = json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "inbound": [{
            "tag": "anytls-in",
            "protocol": "anytls",
            "listen": {"address": "127.0.0.1", "port": srv_port},
            "security": pki.server_security_json(),
            "settings": {
                "users": [{"name": "u1", "password": "anytls-fc-password"}],
                "udpNat": {
                    "mapping": "endpointIndependent",
                    "filtering": "endpointIndependent"
                }
            }
        }],
        "outbound": [{"tag": "direct", "protocol": "direct"}],
        "route": {"final": "direct"}
    });
    let server = start_core_instance(&srv_cfg, &dir);
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .unwrap();

    let mk_anytls_v1 = |assoc_mode: &str| {
        json!([{
            "tag": "anytls-out",
            "protocol": "anytls",
            "server": {"address": "127.0.0.1", "port": srv_port},
            "security": pki.client_security_json("anytls.fc.test"),
            "settings": {
                "password": "anytls-fc-password",
                "udpRelay": true,
                "udpEncoding": "sing-UoTv1",
                "udpAssociationMode": assoc_mode
            }
        }])
    };

    let (a, b) = run_tun_probe(
        &rt,
        "anytls-uotv1-auto",
        "anytls-out",
        &mk_anytls_v1("auto"),
        None,
        "endpointIndependent",
        false,
        &echo_a,
        &echo_b,
    );
    assert_eq!(a, b, "AnyTLS sing-UoTv1 auto MUST share 1 multi-target stream/port: {a} vs {b}");

    let (ma, mb) = run_mixed_socks5_probe(
        &dir,
        "anytls-uotv1-mixed",
        "anytls-out",
        &mk_anytls_v1("auto"),
        None,
        None,
        &echo_a,
        &echo_b,
        false,
    );
    assert_eq!(ma, mb, "AnyTLS sing-UoTv1 mixed MUST share 1 stream/port: {ma} vs {mb}");

    let (pt_a, pt_b) = run_tun_probe(
        &rt,
        "anytls-uotv1-perTarget",
        "anytls-out",
        &mk_anytls_v1("perTarget"),
        None,
        "endpointIndependent",
        false,
        &echo_a,
        &echo_b,
    );
    assert_ne!(pt_a, pt_b, "AnyTLS sing-UoTv1 perTarget MUST isolate streams: {pt_a}");

    let (uc_a, uc_b) = run_tun_probe(
        &rt,
        "anytls-uotv1-udpConnect",
        "anytls-out",
        &mk_anytls_v1("auto"),
        None,
        "endpointIndependent",
        true,
        &echo_a,
        &echo_b,
    );
    assert_ne!(uc_a, uc_b, "AnyTLS sing-UoTv1 udpConnect MUST isolate streams: {uc_a}");

    server.shutdown().unwrap();
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "sequential E2E Full-Cone UDP test matrix for sing-mux h2mux/smux and muxCool isolation"
)]
fn multiplex_sing_mux_and_mux_cool_fullcone_and_isolation() {
    let dir = TempDirGuard::new("cat7-mux");
    let echo_a = TaggedUdpEcho::start("A");
    let echo_b = TaggedUdpEcho::start("B");
    let vless_port = free_tcp_port();
    let ss_port = free_tcp_udp_port();

    let srv_cfg = json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "inbound": [
            {
                "tag": "vless-mux-in",
                "protocol": "vless",
                "listen": {"address": "127.0.0.1", "port": vless_port},
                "multiplex": {"enabled": true},
                "settings": {
                    "udpRelay": true,
                    "udpNat": {
                        "mapping": "endpointIndependent",
                        "filtering": "endpointIndependent"
                    },
                    "users": [{"uuid": TEST_UUID_PLAIN}]
                }
            },
            {
                "tag": "ss-mux-in",
                "protocol": "shadowsocks",
                "listen": {"address": "127.0.0.1", "port": ss_port},
                "multiplex": {"enabled": true},
                "settings": {
                    "method": "aes-128-gcm",
                    "password": "ss-mux-password",
                    "udpNat": {
                        "mapping": "endpointIndependent",
                        "filtering": "endpointIndependent"
                    }
                }
            }
        ],
        "outbound": [{"tag": "direct", "protocol": "direct"}],
        "route": {"final": "direct"}
    });
    let server = start_core_instance(&srv_cfg, &dir);
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .unwrap();

    // 7A. VLESS + sing-mux (h2mux)
    let mk_vless_mux = |proto: &str, assoc_mode: &str| {
        json!([{
            "tag": "mux-out",
            "protocol": "vless",
            "server": {"address": "127.0.0.1", "port": vless_port},
            "multiplex": {
                "enabled": true,
                "protocol": proto,
                "onlyTcp": false
            },
            "settings": {
                "uuid": TEST_UUID_PLAIN,
                "udpRelay": true,
                "udpAssociationMode": assoc_mode
            }
        }])
    };

    let (a, b) = run_tun_probe(
        &rt,
        "vless-h2mux-auto",
        "mux-out",
        &mk_vless_mux("h2mux", "auto"),
        None,
        "endpointIndependent",
        false,
        &echo_a,
        &echo_b,
    );
    assert_eq!(a, b, "VLESS sing-mux h2mux auto MUST share 1 STREAM_FLAG_ADDR stream/port: {a} vs {b}");

    let (ma, mb) = run_mixed_socks5_probe(
        &dir,
        "vless-h2mux-mixed",
        "mux-out",
        &mk_vless_mux("h2mux", "auto"),
        None,
        None,
        &echo_a,
        &echo_b,
        false,
    );
    assert_eq!(ma, mb, "VLESS sing-mux h2mux mixed MUST share 1 port: {ma} vs {mb}");

    let (pt_a, pt_b) = run_tun_probe(
        &rt,
        "vless-h2mux-perTarget",
        "mux-out",
        &mk_vless_mux("h2mux", "perTarget"),
        None,
        "endpointIndependent",
        false,
        &echo_a,
        &echo_b,
    );
    assert_ne!(pt_a, pt_b, "VLESS sing-mux h2mux perTarget MUST isolate streams: {pt_a}");

    let (uc_a, uc_b) = run_tun_probe(
        &rt,
        "vless-h2mux-udpConnect",
        "mux-out",
        &mk_vless_mux("h2mux", "auto"),
        None,
        "endpointIndependent",
        true,
        &echo_a,
        &echo_b,
    );
    assert_ne!(uc_a, uc_b, "VLESS sing-mux h2mux udpConnect MUST isolate streams: {uc_a}");

    // 7B. Shadowsocks + sing-mux (smux)
    let mk_ss_smux = |assoc_mode: &str| {
        json!([{
            "tag": "mux-out",
            "protocol": "shadowsocks",
            "server": {"address": "127.0.0.1", "port": ss_port},
            "multiplex": {
                "enabled": true,
                "protocol": "smux",
                "onlyTcp": false
            },
            "settings": {
                "method": "aes-128-gcm",
                "password": "ss-mux-password",
                "udpRelay": true,
                "udpAssociationMode": assoc_mode
            }
        }])
    };
    let (a, b) = run_tun_probe(
        &rt,
        "ss-smux-auto",
        "mux-out",
        &mk_ss_smux("auto"),
        None,
        "endpointIndependent",
        false,
        &echo_a,
        &echo_b,
    );
    assert_eq!(a, b, "Shadowsocks sing-mux smux auto MUST share 1 STREAM_FLAG_ADDR stream/port: {a} vs {b}");

    let (pt_a, pt_b) = run_tun_probe(
        &rt,
        "ss-smux-perTarget",
        "mux-out",
        &mk_ss_smux("perTarget"),
        None,
        "endpointIndependent",
        false,
        &echo_a,
        &echo_b,
    );
    assert_ne!(pt_a, pt_b, "Shadowsocks sing-mux smux perTarget MUST isolate streams: {pt_a}");

    // 7C. VLESS + multiplex muxCool
    let (a, b) = run_tun_probe(
        &rt,
        "vless-muxcool-auto",
        "mux-out",
        &mk_vless_mux("muxCool", "auto"),
        None,
        "endpointIndependent",
        false,
        &echo_a,
        &echo_b,
    );
    assert_eq!(a, b, "VLESS multiplex muxCool auto MUST share 1 session/port: {a} vs {b}");

    let (pt_a, pt_b) = run_tun_probe(
        &rt,
        "vless-muxcool-perTarget",
        "mux-out",
        &mk_vless_mux("muxCool", "perTarget"),
        None,
        "endpointIndependent",
        false,
        &echo_a,
        &echo_b,
    );
    assert_ne!(pt_a, pt_b, "VLESS multiplex muxCool perTarget MUST isolate sessions: {pt_a}");

    server.shutdown().unwrap();
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "sequential E2E Full-Cone UDP test matrix for WireGuard outbound virtual port sharing, domain NAT, APDM, and udpConnect"
)]
fn wireguard_outbound_fullcone_and_isolation() {
    let dir = TempDirGuard::new("cat8-wg");
    let echo_a = TaggedUdpEcho::start("A");
    let echo_b = TaggedUdpEcho::start("B");
    let (sk_srv, pk_srv) = wg_key_pair(41);
    let (sk_cli, pk_cli) = wg_key_pair(42);
    let wg_srv_port = free_udp_port();

    let srv_cfg = json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "endpoints": [{
            "tag": "wg-srv",
            "type": "wireguard",
            "settings": {
                "privateKey": sk_srv,
                "address": ["10.78.0.2/24"],
                "listen": {"address": "127.0.0.1", "port": wg_srv_port},
                "acceptInbound": true,
                "udpNat": {
                    "mapping": "endpointIndependent",
                    "filtering": "endpointIndependent"
                },
                "peers": [{
                    "publicKey": pk_cli,
                    "allowedIps": ["10.78.0.1/32"],
                    "name": "cli-peer"
                }]
            }
        }],
        "outbound": [{"tag": "direct", "protocol": "direct"}],
        "route": {"final": "direct"}
    });
    let server = start_core_instance(&srv_cfg, &dir);
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .unwrap();

    let mk_wg_endpoints = |domain_resolver: Option<&str>| {
        let mut settings = json!({
            "privateKey": sk_cli,
            "address": ["10.78.0.1/24"],
            "peers": [{
                "publicKey": pk_srv,
                "endpoint": {"address": "127.0.0.1", "port": wg_srv_port},
                "allowedIps": ["0.0.0.0/0"],
                "persistentKeepaliveSecs": 25,
                "name": "srv-peer"
            }]
        });
        if let Some(res) = domain_resolver {
            settings
                .as_object_mut()
                .unwrap()
                .insert("domainResolver".to_owned(), json!(res));
        }
        json!([{
            "tag": "wg-out",
            "type": "wireguard",
            "settings": settings
        }])
    };
    let direct_fallback = json!([{"tag": "direct", "protocol": "direct"}]);

    // 8A. TUN EIM => shares 1 virtual WgUdpSocket local port => WG server uses 1 Full-Cone egress port!
    let (a, b) = run_tun_probe(
        &rt,
        "wg-eim-auto",
        "wg-out",
        &direct_fallback,
        Some(mk_wg_endpoints(None)),
        "endpointIndependent",
        false,
        &echo_a,
        &echo_b,
    );
    assert_eq!(a, b, "WireGuard EIM outbound MUST share 1 virtual port/egress port: {a} vs {b}");

    // 8B. mixed-in SOCKS5 UDP ASSOCIATE EIM (IP targets + domain targets via settings.domainResolver)
    let (ma, mb) = run_mixed_socks5_probe(
        &dir,
        "wg-mixed-ip",
        "wg-out",
        &direct_fallback,
        Some(mk_wg_endpoints(None)),
        None,
        &echo_a,
        &echo_b,
        false,
    );
    assert_eq!(ma, mb, "WireGuard mixed IP MUST share 1 virtual/egress port: {ma} vs {mb}");

    let hosts_dns = json!({
        "resolvers": [{
            "tag": "hosts-res",
            "type": "hosts",
            "settings": {
                "entries": {
                    "echo-a.test": ["127.0.0.1"],
                    "echo-b.test": ["127.0.0.1"]
                }
            }
        }],
        "final": "hosts-res"
    });
    let (da, db) = run_mixed_socks5_probe(
        &dir,
        "wg-mixed-domain",
        "wg-out",
        &direct_fallback,
        Some(mk_wg_endpoints(Some("hosts-res"))),
        Some(hosts_dns),
        &echo_a,
        &echo_b,
        true,
    );
    assert_eq!(da, db, "WireGuard mixed domain NAT MUST share 1 virtual/egress port: {da} vs {db}");

    // 8C. TUN APDM (addressAndPortDependent) => separate virtual WgUdpSockets => different egress ports!
    let (pt_a, pt_b) = run_tun_probe(
        &rt,
        "wg-apdm",
        "wg-out",
        &direct_fallback,
        Some(mk_wg_endpoints(None)),
        "addressAndPortDependent",
        false,
        &echo_a,
        &echo_b,
    );
    assert_ne!(pt_a, pt_b, "WireGuard APDM MUST isolate virtual sockets/egress ports: {pt_a}");

    // 8D. TUN EIM + route setOptions(udpConnect: true) => separate virtual WgUdpSockets!
    let (uc_a, uc_b) = run_tun_probe(
        &rt,
        "wg-udpConnect",
        "wg-out",
        &direct_fallback,
        Some(mk_wg_endpoints(None)),
        "endpointIndependent",
        true,
        &echo_a,
        &echo_b,
    );
    assert_ne!(uc_a, uc_b, "WireGuard udpConnect MUST isolate virtual sockets/egress ports: {uc_a}");

    server.shutdown().unwrap();
}
