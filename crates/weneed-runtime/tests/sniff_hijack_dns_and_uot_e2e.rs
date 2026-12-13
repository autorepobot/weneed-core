#![forbid(unsafe_code)]
// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

#![cfg(all(
    feature = "tun-tcp",
    feature = "experimental-vless-raw-async",
    feature = "transport-anytls"
))]

//! Sniff, hijack-DNS, and `UoT` runtime wiring end-to-end tests:
//! 1. Online `drive_native_route_steps` across `mixed-in` (SOCKS5 + HTTP CONNECT/Forward),
//!    `tun-in` (TCP + UDP), and `direct-in` (TCP + UDP):
//!    - `connectReply: "onDial"` + `sniff` anti-deadlock & lossless prefix replay
//!    - Single-reply invariant on post-sniff `reject`, exact error on static pre-sniff `reject`,
//!      and silent drop on `reject(method: "drop")`
//!    - High-trust original domain protection (`overrideDest: false` preserves explicit client
//!      domain and FakeIP-restored domain while enriching `protocol`/`client`/`httpAttrs`)
//!    - `protocol: ["dns"] -> hijackDns` on non-53 TCP & UDP ports
//! 2. `mixed-in` `DnsIntercept` (`hijackDns`) for TCP 53, TCP sniff `dns`, SOCKS5 `UDP ASSOCIATE`
//!    53, and SOCKS5 `UDP ASSOCIATE` sniff `dns`, verifying `externalClientQuery: true` (`FakeIP` &
//!    inbound-scoped DNS rules).
//! 3. `anytls` client outbound `sing-UoTv2` adaptive `isConnect = 0` multi-target Full-Cone NAT
//!    (live interop with `anytls_inbound` verifying identical server egress port across 2 targets
//!    over `tun-in` and `mixed-in`), plus `perTarget` / `udpConnect` (`isConnect = 1`) and
//!    `sing-UoTv1` regressions.

use std::collections::VecDeque;
use std::fmt::Write as _;
use std::io::{self, Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4, TcpListener, TcpStream, UdpSocket};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use base64ct::{Base64, Encoding};
use rcgen::{
    BasicConstraints, CertificateParams, CertifiedIssuer, ExtendedKeyUsagePurpose, IsCa, KeyPair,
    PKCS_ECDSA_P256_SHA256,
};
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use weneed_config_adapter::{load_core_config_json_at, parse_native_config_json};
use weneed_routing_core::{DomainName, FirstAddress, ResolveError, ResolveQuery, Resolver};
use weneed_runtime::tun_core::{PreparedTunCore, TunCore};
use weneed_runtime::{
    AllowAllSocketPolicy, ConfiguredCoreInstanceBuilder, CoreHostPolicy, CoreInstance,
    CoreVlessClientConfig, PlatformNetwork, PlatformNetworkCoverage, SocksHandshakePolicy,
    SocksListenerPolicy, SocksSessionPolicy,
};
use weneed_tun_tcp::test_support::spawn_client;
use weneed_tun_tcp::{MemoryPacketIo, PacketIo, TunTcpConfig};

const IO_BOUND: Duration = Duration::from_secs(6);
const TUN_DNS_ADDR: SocketAddrV4 = SocketAddrV4::new(Ipv4Addr::new(10, 250, 0, 1), 53);

struct LiteralOnlyDns;

impl Resolver for LiteralOnlyDns {
    fn lookup(&self, _: &DomainName, _: ResolveQuery) -> Result<Vec<IpAddr>, ResolveError> {
        Err(ResolveError::failed("offline test forbids external OS DNS"))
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
    let listener = SocksListenerPolicy::new(32, 32, poll, Duration::from_secs(8), session).unwrap();
    CoreHostPolicy::new(32, listener, poll, poll, Duration::from_secs(12)).unwrap()
}

fn test_platform() -> PlatformNetwork {
    PlatformNetwork::new(
        Arc::new(AllowAllSocketPolicy),
        PlatformNetworkCoverage::all(),
    )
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

fn free_udp_port() -> u16 {
    weneed_protocols::test_ports::free_v4_udp_port()
}

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new(name: &str) -> Self {
        let dir = std::env::temp_dir().join(format!(
            "weneed_s2s4_{name}_{}_{}",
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
                "trust": {
                    "caCertFiles": [self.ca_path]
                }
            }
        })
    }
}

struct EchoTcpServer {
    port: u16,
    stop: Arc<AtomicBool>,
    handle: Option<thread::JoinHandle<()>>,
}

impl EchoTcpServer {
    fn start() -> Self {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        listener.set_nonblocking(true).unwrap();
        let port = listener.local_addr().unwrap().port();
        let stop = Arc::new(AtomicBool::new(false));
        let stop_flag = Arc::clone(&stop);
        let handle = thread::spawn(move || {
            let mut workers = Vec::new();
            while !stop_flag.load(Ordering::Acquire) {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        if stop_flag.load(Ordering::Acquire) {
                            break;
                        }
                        workers.push(thread::spawn(move || {
                            // On Windows (Winsock2), accepted sockets inherit the listening
                            // socket's non-blocking mode; switch explicitly to blocking before
                            // issuing blocking `read`/`write_all` calls so the worker does not
                            // exit prematurely on `WouldBlock` before the first payload arrives.
                            let _ = stream.set_nonblocking(false);
                            let _ = stream.set_nodelay(true);
                            let _ = stream.set_read_timeout(Some(Duration::from_secs(3)));
                            let _ = stream.set_write_timeout(Some(Duration::from_secs(3)));
                            let mut buf = [0u8; 4096];
                            loop {
                                match stream.read(&mut buf) {
                                    Ok(0) => break,
                                    Ok(n) => {
                                        if stream.write_all(&buf[..n]).is_err() {
                                            break;
                                        }
                                        let _ = stream.flush();
                                    }
                                    Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                                    Err(_) => break,
                                }
                            }
                        }));
                    }
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(5));
                    }
                    Err(_) => break,
                }
            }
            for worker in workers {
                let _ = worker.join();
            }
        });
        Self {
            port,
            stop,
            handle: Some(handle),
        }
    }
}

impl Drop for EchoTcpServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        let _ = TcpStream::connect((Ipv4Addr::LOCALHOST, self.port));
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

/// UDP echo server that replies with `"<tag>|<peer_port>|<payload_utf8>"` so callers can verify
/// both payload integrity and whether two distinct targets observed the exact same remote UDP
/// source port (true Full-Cone EIM port sharing).
struct TaggedUdpEcho {
    tag: &'static str,
    addr: SocketAddrV4,
    stop: Arc<AtomicBool>,
    echoed_packets: Arc<AtomicUsize>,
    windows_connreset_count: Arc<AtomicUsize>,
    handle: Option<thread::JoinHandle<()>>,
}

fn is_windows_udp_connreset(err: &io::Error) -> bool {
    cfg!(windows) && err.raw_os_error() == Some(10054)
}

impl TaggedUdpEcho {
    fn start(tag: &'static str) -> Self {
        let sock = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        // On Windows a datagram can be lost at the end of a timed recv_from.
        // Keep the application deadline independent of echo thread shutdown.
        sock.set_nonblocking(true).unwrap();
        let SocketAddr::V4(addr) = sock.local_addr().unwrap() else {
            unreachable!();
        };
        let stop = Arc::new(AtomicBool::new(false));
        let stop_flag = Arc::clone(&stop);
        let echoed_packets = Arc::new(AtomicUsize::new(0));
        let echoed_flag = Arc::clone(&echoed_packets);
        let windows_connreset_count = Arc::new(AtomicUsize::new(0));
        let win_connreset_flag = Arc::clone(&windows_connreset_count);
        let handle = thread::spawn(move || {
            let mut buf = [0u8; 4096];
            let mut echoed = 0usize;
            let mut win_connreset = 0usize;
            while !stop_flag.load(Ordering::Acquire) {
                match sock.recv_from(&mut buf) {
                    Ok((n, peer)) => {
                        let msg = format!(
                            "{tag}|{}|{}",
                            peer.port(),
                            String::from_utf8_lossy(&buf[..n])
                        );
                        let written = loop {
                            match sock.send_to(msg.as_bytes(), peer) {
                                Ok(sent) => break sent,
                                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                                Err(e) => panic!(
                                    "UDP echo[{tag}] on {addr} send_to({peer}) failed after echoed={echoed}, win_10054={win_connreset}: kind={:?}, raw_os_error={:?}, err={e}",
                                    e.kind(),
                                    e.raw_os_error(),
                                ),
                            }
                        };
                        assert_eq!(
                            written,
                            msg.len(),
                            "UDP echo[{tag}] on {addr} short write to {peer}: wrote {written} of {} bytes",
                            msg.len(),
                        );
                        echoed += 1;
                        echoed_flag.store(echoed, Ordering::Release);
                    }
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                        thread::park_timeout(Duration::from_millis(1));
                    }
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                    // On Windows, a late reply to an already-closed peer UDP port surfaces
                    // as WSAECONNRESET (10054) on a subsequent recv_from. Bound tolerance to
                    // at most one reset per reply already sent; never swallow unexpected errors.
                    Err(e) if is_windows_udp_connreset(&e) => {
                        assert!(
                            echoed > 0 && win_connreset < echoed,
                            "UDP echo[{tag}] on {addr} unexpected Windows WSAECONNRESET(10054): echoed={echoed}, win_10054={win_connreset}, err={e}",
                        );
                        win_connreset += 1;
                        win_connreset_flag.store(win_connreset, Ordering::Release);
                    }
                    Err(e) => panic!(
                        "UDP echo[{tag}] on {addr} recv_from failed after echoed={echoed}, win_10054={win_connreset}: kind={:?}, raw_os_error={:?}, err={e}",
                        e.kind(),
                        e.raw_os_error(),
                    ),
                }
            }
        });
        Self {
            tag,
            addr,
            stop,
            echoed_packets,
            windows_connreset_count,
            handle: Some(handle),
        }
    }

    fn stop_and_join(&mut self) -> (usize, usize) {
        self.stop.store(true, Ordering::Release);
        if let Some(handle) = self.handle.take() {
            handle.thread().unpark();
            let result = handle.join();
            if !thread::panicking() {
                result.unwrap_or_else(|_| {
                    panic!(
                        "UDP echo[{}] on {} thread panicked (echoed={}, win_10054={})",
                        self.tag,
                        self.addr,
                        self.echoed_packets.load(Ordering::Acquire),
                        self.windows_connreset_count.load(Ordering::Acquire),
                    )
                });
            }
        }
        (
            self.echoed_packets.load(Ordering::Acquire),
            self.windows_connreset_count.load(Ordering::Acquire),
        )
    }

    fn finish(mut self, min_expected_packets: usize) {
        let (echoed, win_connreset) = self.stop_and_join();
        assert!(
            echoed >= min_expected_packets,
            "UDP echo[{}] on {} echoed {echoed} packets (< expected minimum {min_expected_packets}; win_10054={win_connreset})",
            self.tag,
            self.addr,
        );
        assert!(
            win_connreset <= echoed,
            "UDP echo[{}] on {} observed more Windows 10054 resets ({win_connreset}) than echoed replies ({echoed})",
            self.tag,
            self.addr,
        );
    }
}

impl Drop for TaggedUdpEcho {
    fn drop(&mut self) {
        let _ = self.stop_and_join();
    }
}

fn build_tls_client_hello(sni: &str) -> Vec<u8> {
    let name_bytes = sni.as_bytes();
    let sni_entry_len = 1 + 2 + name_bytes.len();
    let mut sni_ext = Vec::with_capacity(4 + 2 + sni_entry_len);
    sni_ext.extend_from_slice(&0x0000u16.to_be_bytes()); // server_name extension
    sni_ext.extend_from_slice(&u16::try_from(2 + sni_entry_len).unwrap().to_be_bytes());
    sni_ext.extend_from_slice(&u16::try_from(sni_entry_len).unwrap().to_be_bytes());
    sni_ext.push(0x00); // host_name
    sni_ext.extend_from_slice(&u16::try_from(name_bytes.len()).unwrap().to_be_bytes());
    sni_ext.extend_from_slice(name_bytes);

    let mut body = Vec::new();
    body.extend_from_slice(&[0x03, 0x03]); // TLS 1.2 legacy version
    body.extend_from_slice(&[0x11; 32]); // random
    body.push(0x00); // session_id len
    body.extend_from_slice(&2u16.to_be_bytes()); // cipher suites len
    body.extend_from_slice(&[0x13, 0x01]); // TLS_AES_128_GCM_SHA256
    body.push(1); // compression methods len
    body.push(0); // null compression
    body.extend_from_slice(&u16::try_from(sni_ext.len()).unwrap().to_be_bytes());
    body.extend_from_slice(&sni_ext);

    let body_len = body.len();
    let mut hs = Vec::with_capacity(4 + body_len);
    hs.push(0x01); // ClientHello
    hs.extend_from_slice(&u32::try_from(body_len).unwrap().to_be_bytes()[1..]);
    hs.extend_from_slice(&body);

    let mut record = Vec::with_capacity(5 + hs.len());
    record.push(0x16); // Handshake
    record.extend_from_slice(&[0x03, 0x01]); // TLS 1.0 record layer
    record.extend_from_slice(&u16::try_from(hs.len()).unwrap().to_be_bytes());
    record.extend_from_slice(&hs);
    record
}

fn build_dns_a_query(txid: u16, domain: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(64);
    out.extend_from_slice(&txid.to_be_bytes());
    out.extend_from_slice(&0x0100u16.to_be_bytes()); // RD=1
    out.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT=1
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    for label in domain.trim_end_matches('.').split('.') {
        out.push(u8::try_from(label.len()).unwrap());
        out.extend_from_slice(label.as_bytes());
    }
    out.push(0);
    out.extend_from_slice(&1u16.to_be_bytes()); // QTYPE=A
    out.extend_from_slice(&1u16.to_be_bytes()); // QCLASS=IN
    out
}

fn parse_dns_a_reply(msg: &[u8], expected_txid: u16) -> Option<Ipv4Addr> {
    if msg.len() < 12 {
        return None;
    }
    if u16::from_be_bytes([msg[0], msg[1]]) != expected_txid {
        return None;
    }
    if (msg[2] & 0x80) == 0 || (msg[3] & 0x0f) != 0 {
        return None;
    }
    let qdcount = u16::from_be_bytes([msg[4], msg[5]]);
    let ancount = u16::from_be_bytes([msg[6], msg[7]]);
    if ancount == 0 {
        return None;
    }
    let mut pos = 12usize;
    for _ in 0..qdcount {
        pos = skip_dns_name(msg, pos)?;
        pos = pos.checked_add(4)?;
        if pos > msg.len() {
            return None;
        }
    }
    for _ in 0..ancount {
        pos = skip_dns_name(msg, pos)?;
        if pos + 10 > msg.len() {
            return None;
        }
        let rtype = u16::from_be_bytes([msg[pos], msg[pos + 1]]);
        let rdlen = usize::from(u16::from_be_bytes([msg[pos + 8], msg[pos + 9]]));
        pos += 10;
        if pos + rdlen > msg.len() {
            return None;
        }
        if rtype == 1 && rdlen == 4 {
            return Some(Ipv4Addr::new(
                msg[pos],
                msg[pos + 1],
                msg[pos + 2],
                msg[pos + 3],
            ));
        }
        pos += rdlen;
    }
    None
}

fn skip_dns_name(msg: &[u8], mut pos: usize) -> Option<usize> {
    loop {
        let len = *msg.get(pos)?;
        if len == 0 {
            return Some(pos + 1);
        }
        if (len & 0xc0) == 0xc0 {
            return (pos + 2 <= msg.len()).then_some(pos + 2);
        }
        pos = pos.checked_add(1 + usize::from(len))?;
        if pos > msg.len() {
            return None;
        }
    }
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

fn socks5_greet(stream: &mut TcpStream) {
    stream.write_all(&[0x05, 0x01, 0x00]).unwrap();
    let mut rep = [0u8; 2];
    stream.read_exact(&mut rep).unwrap();
    assert_eq!(rep, [0x05, 0x00], "SOCKS5 no-auth failed");
}

fn socks5_connect_ipv4(stream: &mut TcpStream, ip: Ipv4Addr, port: u16) -> io::Result<u8> {
    let mut req = vec![0x05, 0x01, 0x00, 0x01];
    req.extend_from_slice(&ip.octets());
    req.extend_from_slice(&port.to_be_bytes());
    stream.write_all(&req)?;
    let mut head = [0u8; 4];
    stream.read_exact(&mut head)?;
    assert_eq!(head[0], 0x05);
    let rest_len = match head[3] {
        0x01 => 6,
        0x04 => 18,
        0x03 => {
            let mut l = [0u8; 1];
            stream.read_exact(&mut l)?;
            usize::from(l[0]) + 2
        }
        other => panic!("unexpected SOCKS5 ATYP {other}"),
    };
    let mut rest = vec![0u8; rest_len];
    stream.read_exact(&mut rest)?;
    Ok(head[1])
}

fn socks5_connect_domain(stream: &mut TcpStream, domain: &str, port: u16) -> io::Result<u8> {
    let mut req = vec![0x05, 0x01, 0x00, 0x03, u8::try_from(domain.len()).unwrap()];
    req.extend_from_slice(domain.as_bytes());
    req.extend_from_slice(&port.to_be_bytes());
    stream.write_all(&req)?;
    let mut head = [0u8; 4];
    stream.read_exact(&mut head)?;
    assert_eq!(head[0], 0x05);
    let rest_len = match head[3] {
        0x01 => 6,
        0x04 => 18,
        0x03 => {
            let mut l = [0u8; 1];
            stream.read_exact(&mut l)?;
            usize::from(l[0]) + 2
        }
        other => panic!("unexpected SOCKS5 ATYP {other}"),
    };
    let mut rest = vec![0u8; rest_len];
    stream.read_exact(&mut rest)?;
    Ok(head[1])
}

fn socks5_udp_associate(stream: &mut TcpStream) -> SocketAddr {
    socks5_greet(stream);
    stream
        .write_all(&[0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
        .unwrap();
    let mut head = [0u8; 4];
    stream.read_exact(&mut head).unwrap();
    assert_eq!(head[0], 0x05);
    assert_eq!(head[1], 0x00, "UDP ASSOCIATE rejected: {}", head[1]);
    match head[3] {
        0x01 => {
            let mut body = [0u8; 6];
            stream.read_exact(&mut body).unwrap();
            let ip = Ipv4Addr::new(body[0], body[1], body[2], body[3]);
            let port = u16::from_be_bytes([body[4], body[5]]);
            SocketAddr::new(IpAddr::V4(ip), port)
        }
        other => panic!("unexpected UDP ASSOCIATE ATYP {other}"),
    }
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
    assert!(pkt.len() >= 10 && pkt[0] == 0 && pkt[1] == 0 && pkt[2] == 0 && pkt[3] == 1);
    let ip = Ipv4Addr::new(pkt[4], pkt[5], pkt[6], pkt[7]);
    let port = u16::from_be_bytes([pkt[8], pkt[9]]);
    (SocketAddrV4::new(ip, port), pkt[10..].to_vec())
}

fn read_http_head(stream: &mut TcpStream) -> io::Result<String> {
    let mut buf = Vec::new();
    let mut byte = [0u8; 1];
    while buf.len() < 4096 {
        let n = stream.read(&mut byte)?;
        if n == 0 {
            break;
        }
        buf.push(byte[0]);
        if buf.ends_with(b"\r\n\r\n") {
            break;
        }
    }
    Ok(String::from_utf8_lossy(&buf).into_owned())
}

fn send_tcp_dns_query(stream: &mut TcpStream, txid: u16, domain: &str) -> Ipv4Addr {
    let q = build_dns_a_query(txid, domain);
    let len = u16::try_from(q.len()).unwrap().to_be_bytes();
    stream.write_all(&len).unwrap();
    stream.write_all(&q).unwrap();
    let mut rlen = [0u8; 2];
    stream.read_exact(&mut rlen).unwrap();
    let mut resp = vec![0u8; usize::from(u16::from_be_bytes(rlen))];
    stream.read_exact(&mut resp).unwrap();
    parse_dns_a_reply(&resp, txid)
        .unwrap_or_else(|| panic!("invalid TCP DNS A reply for {domain}: {resp:?}"))
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "sequential E2E test verifying mixed-in onDial sniff anti-deadlock, lossless replay, and single-reply invariants"
)]
fn mixed_in_ondial_sniff_anti_deadlock_replay_and_single_reply() {
    let dir = TempDirGuard::new("mixed-sniff");
    let echo = EchoTcpServer::start();
    let mixed_port = free_tcp_port();

    let cfg = json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "inbound": [{
            "tag": "mixed-in",
            "protocol": "mixed",
            "listen": {"address": "127.0.0.1", "port": mixed_port},
            "settings": {"connectReply": "onDial", "udpRelay": false}
        }],
        "outbound": [{"tag": "direct", "protocol": "direct"}],
        "route": {
            "rules": [
                {
                    "when": {"dstIp": ["198.18.99.1/32"]},
                    "action": {"type": "reject", "method": "default"}
                },
                {
                    "when": {"dstIp": ["198.18.99.2/32"]},
                    "action": {"type": "reject", "method": "drop"}
                },
                {
                    "when": {"inbound": ["mixed-in"]},
                    "action": {"type": "sniff", "overrideDest": false, "timeoutMs": 1000}
                },
                {
                    "when": {"domain": ["blocked-sni.example"]},
                    "action": {"type": "reject"}
                },
                {
                    "when": {"all": [{"protocol": ["tls"]}, {"domain": ["allowed-sni.example"]}]},
                    "action": {"type": "route", "outbound": "direct"}
                },
                {
                    "when": {"all": [{"protocol": ["http"]}, {"domain": ["http-routed.example"]}]},
                    "action": {"type": "route", "outbound": "direct"}
                }
            ],
            "final": "direct"
        }
    });

    let instance = start_core_instance(&cfg, &dir);

    // 1. Static pre-sniff reject(default) returns exact SOCKS5 0x02 & HTTP 403.
    {
        let mut s = connect_retry(mixed_port);
        socks5_greet(&mut s);
        let code = socks5_connect_ipv4(&mut s, Ipv4Addr::new(198, 18, 99, 1), 443).unwrap();
        assert_eq!(code, 0x02, "static pre-sniff reject(default) must return 0x02");
    }
    {
        let mut s = connect_retry(mixed_port);
        write!(
            s,
            "CONNECT 198.18.99.1:443 HTTP/1.1\r\nHost: 198.18.99.1:443\r\n\r\n"
        )
        .unwrap();
        let resp = read_http_head(&mut s).unwrap();
        assert!(resp.starts_with("HTTP/1.1 403"), "expected 403, got {resp:?}");
    }

    // 2. Static pre-sniff reject(drop) closes silently without sending 0x02 / 403.
    {
        let mut s = connect_retry(mixed_port);
        socks5_greet(&mut s);
        let mut req = vec![0x05, 0x01, 0x00, 0x01, 198, 18, 99, 2];
        req.extend_from_slice(&443u16.to_be_bytes());
        s.write_all(&req).unwrap();
        let mut buf = [0u8; 16];
        let n = s.read(&mut buf).unwrap_or(0);
        assert_eq!(n, 0, "reject(drop) must close silently without reply bytes");
    }

    // 3. SOCKS5 onDial + sniff anti-deadlock & lossless TLS ClientHello replay.
    {
        let mut s = connect_retry(mixed_port);
        socks5_greet(&mut s);
        // Wait for CONNECT reply BEFORE sending TLS ClientHello (anti-deadlock proof!).
        let code = socks5_connect_ipv4(&mut s, Ipv4Addr::LOCALHOST, echo.port).unwrap();
        assert_eq!(code, 0x00, "onDial+sniff must reply Succeeded before sniffing");

        let mut payload = build_tls_client_hello("allowed-sni.example");
        payload.extend_from_slice(b"-trailing-payload-bytes");
        s.write_all(&payload).unwrap();
        let mut got = vec![0u8; payload.len()];
        s.read_exact(&mut got).unwrap();
        assert_eq!(got, payload, "sniffed ClientHello + trailing bytes must replay losslessly");
    }

    // 4. SOCKS5 onDial + sniff post-sniff reject single-reply invariant (no second 0x02).
    {
        let mut s = connect_retry(mixed_port);
        socks5_greet(&mut s);
        let code = socks5_connect_ipv4(&mut s, Ipv4Addr::LOCALHOST, echo.port).unwrap();
        assert_eq!(code, 0x00);
        let ch = build_tls_client_hello("blocked-sni.example");
        s.write_all(&ch).unwrap();
        let mut extra = Vec::new();
        let _ = s.read_to_end(&mut extra);
        assert!(
            extra.is_empty(),
            "post-sniff reject must close silently without a second SOCKS reply, got {extra:?}"
        );
    }

    // 5. HTTP CONNECT onDial + sniff anti-deadlock & lossless HTTP request replay.
    {
        let mut s = connect_retry(mixed_port);
        write!(
            s,
            "CONNECT 127.0.0.1:{} HTTP/1.1\r\nHost: 127.0.0.1:{}\r\n\r\n",
            echo.port, echo.port
        )
        .unwrap();
        let head = read_http_head(&mut s).unwrap();
        assert!(
            head.starts_with("HTTP/1.1 200"),
            "onDial+sniff HTTP CONNECT must reply 200 before sniffing, got {head:?}"
        );
        let http_payload = b"GET /ping HTTP/1.1\r\nHost: http-routed.example\r\n\r\n";
        s.write_all(http_payload).unwrap();
        let mut got = vec![0u8; http_payload.len()];
        s.read_exact(&mut got).unwrap();
        assert_eq!(got.as_slice(), http_payload);
    }

    // 6. HTTP CONNECT post-sniff reject single-reply invariant (no second 403).
    {
        let mut s = connect_retry(mixed_port);
        write!(
            s,
            "CONNECT 127.0.0.1:{} HTTP/1.1\r\nHost: 127.0.0.1:{}\r\n\r\n",
            echo.port, echo.port
        )
        .unwrap();
        let head = read_http_head(&mut s).unwrap();
        assert!(head.starts_with("HTTP/1.1 200"));
        s.write_all(&build_tls_client_hello("blocked-sni.example"))
            .unwrap();
        let mut extra = Vec::new();
        let _ = s.read_to_end(&mut extra);
        assert!(
            extra.is_empty(),
            "HTTP post-sniff reject must not write second 403 reply, got {extra:?}"
        );
    }

    instance.shutdown().unwrap();
}

#[test]
fn high_trust_original_domain_protection_override_dest_false_vs_true() {
    let dir = TempDirGuard::new("high-trust");
    let echo = EchoTcpServer::start();

    let run_case = |override_dest: bool| -> bool {
        let port = free_tcp_port();
        let cfg = json!({
            "general": {"schema": {"major": 1, "minor": 0}},
            "dns": {
                "resolvers": [{
                    "tag": "hosts",
                    "type": "hosts",
                    "settings": {
                        "entries": {
                            "trusted.example": ["127.0.0.1"],
                            "spoofed.example": ["127.0.0.1"]
                        }
                    }
                }],
                "final": "hosts"
            },
            "inbound": [{
                "tag": "mixed-in",
                "protocol": "mixed",
                "listen": {"address": "127.0.0.1", "port": port},
                "settings": {"connectReply": "onDial", "udpRelay": false}
            }],
            "outbound": [
                {"tag": "direct", "protocol": "direct"}
            ],
            "route": {
                "rules": [
                    {
                        "when": {"inbound": ["mixed-in"]},
                        "action": {"type": "sniff", "overrideDest": override_dest, "timeoutMs": 1000}
                    },
                    {
                        "when": {"domain": ["spoofed.example"]},
                        "action": {"type": "reject"}
                    },
                    {
                        "when": {"all": [{"protocol": ["tls"]}, {"domain": ["trusted.example"]}]},
                        "action": {"type": "route", "outbound": "direct"}
                    },
                    {
                        "when": {"network": ["tcp", "udp"]},
                        "action": {"type": "reject"}
                    }
                ],
                "final": "direct"
            }
        });
        let inst = start_core_instance(&cfg, &dir);
        let mut s = connect_retry(port);
        socks5_greet(&mut s);
        let code = socks5_connect_domain(&mut s, "trusted.example", echo.port).unwrap();
        assert_eq!(code, 0x00);
        let ch = build_tls_client_hello("spoofed.example");
        s.write_all(&ch).unwrap();
        let mut got = vec![0u8; ch.len()];
        let echoed = s.read_exact(&mut got).is_ok() && got == ch;
        inst.shutdown().unwrap();
        echoed
    };

    assert!(
        run_case(false),
        "overrideDest: false MUST preserve high-trust client domain 'trusted.example' while populating protocol=['tls']"
    );
    assert!(
        !run_case(true),
        "overrideDest: true MUST allow sniffed SNI 'spoofed.example' to override and hit reject"
    );
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "sequential E2E test verifying mixed-in TCP and UDP DNS hijack with externalClientQuery semantics"
)]
fn mixed_in_hijack_dns_tcp_and_udp_with_external_client_query() {
    let dir = TempDirGuard::new("mixed-dns-hijack");
    let mixed_port = free_tcp_port();

    let cfg = json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "dns": {
            "resolvers": [
                {
                    "tag": "hosts-default",
                    "type": "hosts",
                    "settings": {
                        "entries": {
                            "ext-check.example": ["203.0.113.11"],
                            "fake-via-mixed.example": ["203.0.113.22"]
                        }
                    }
                },
                {
                    "tag": "fake-res",
                    "type": "fakeIp",
                    "settings": {
                        "ipv4Range": "198.18.55.0/24",
                        "maxEntries": 64,
                        "ttlSecs": 60
                    }
                }
            ],
            "rules": [
                {
                    "when": {"all": [{"inbound": ["mixed-in"]}, {"domain": ["fake-via-mixed.example"]}]},
                    "action": {"type": "route", "resolver": "fake-res"}
                },
                {
                    "when": {"all": [{"inbound": ["mixed-in"]}, {"domain": ["ext-check.example"]}]},
                    "action": {
                        "type": "predefined",
                        "rcode": "NOERROR",
                        "answer": ["ext-check.example. 60 IN A 203.0.113.77"]
                    }
                }
            ],
            "final": "hosts-default"
        },
        "inbound": [{
            "tag": "mixed-in",
            "protocol": "mixed",
            "listen": {"address": "127.0.0.1", "port": mixed_port},
            "settings": {"connectReply": "onDial", "udpRelay": true}
        }],
        "outbound": [{"tag": "direct", "protocol": "direct"}],
        "route": {
            "rules": [
                {
                    "when": {"inbound": ["mixed-in"]},
                    "action": {"type": "sniff", "overrideDest": false, "timeoutMs": 1000}
                },
                {
                    "when": {"dstPort": [53]},
                    "action": {"type": "hijackDns"}
                },
                {
                    "when": {"protocol": ["dns"]},
                    "action": {"type": "hijackDns"}
                }
            ],
            "final": "direct"
        }
    });

    let instance = start_core_instance(&cfg, &dir);

    // 1. SOCKS5 TCP port 53 -> hijackDns (both predefined inbound rule AND FakeIP proving externalClientQuery: true)
    {
        let mut s = connect_retry(mixed_port);
        socks5_greet(&mut s);
        let code = socks5_connect_ipv4(&mut s, Ipv4Addr::new(198, 18, 0, 53), 53).unwrap();
        assert_eq!(code, 0x00);
        let ip1 = send_tcp_dns_query(&mut s, 0x1001, "ext-check.example");
        assert_eq!(ip1, Ipv4Addr::new(203, 0, 113, 77));
        let fake_ip = send_tcp_dns_query(&mut s, 0x1002, "fake-via-mixed.example");
        assert_eq!(
            &fake_ip.octets()[..3],
            &[198, 18, 55],
            "FakeIP reply proves externalClientQuery: true on mixed-in TCP hijackDns, got {fake_ip}"
        );
    }

    // 2. HTTP CONNECT TCP port 53 -> hijackDns
    {
        let mut s = connect_retry(mixed_port);
        write!(
            s,
            "CONNECT 198.18.0.53:53 HTTP/1.1\r\nHost: 198.18.0.53:53\r\n\r\n"
        )
        .unwrap();
        let head = read_http_head(&mut s).unwrap();
        assert!(head.starts_with("HTTP/1.1 200"), "got {head:?}");
        let ip = send_tcp_dns_query(&mut s, 0x1003, "ext-check.example");
        assert_eq!(ip, Ipv4Addr::new(203, 0, 113, 77));
    }

    // 3. SOCKS5 TCP non-53 port 5353 -> sniff protocol=["dns"] -> hijackDns
    {
        let mut s = connect_retry(mixed_port);
        socks5_greet(&mut s);
        let code = socks5_connect_ipv4(&mut s, Ipv4Addr::new(198, 18, 0, 53), 5353).unwrap();
        assert_eq!(code, 0x00);
        let ip = send_tcp_dns_query(&mut s, 0x1004, "ext-check.example");
        assert_eq!(ip, Ipv4Addr::new(203, 0, 113, 77));
    }

    // 4. SOCKS5 UDP ASSOCIATE port 53 AND non-53 port 5353 (protocol=["dns"]) -> hijackDns
    {
        let mut ctrl = connect_retry(mixed_port);
        let relay = socks5_udp_associate(&mut ctrl);
        let udp = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        udp.set_read_timeout(Some(IO_BOUND)).unwrap();

        // Port 53 (dstPort rule + FakeIP proving externalClientQuery: true)
        let dst53 = SocketAddrV4::new(Ipv4Addr::new(198, 18, 0, 53), 53);
        let q1 = build_dns_a_query(0x2001, "fake-via-mixed.example");
        udp.send_to(&encode_socks5_udp_v4(dst53, &q1), relay)
            .unwrap();
        let mut buf = [0u8; 2048];
        let (n, _) = udp.recv_from(&mut buf).unwrap();
        let (src, payload) = decode_socks5_udp_v4(&buf[..n]);
        assert_eq!(src, dst53);
        let fake_ip = parse_dns_a_reply(&payload, 0x2001).unwrap();
        assert_eq!(
            &fake_ip.octets()[..3],
            &[198, 18, 55],
            "FakeIP reply proves externalClientQuery: true on mixed-in UDP hijackDns, got {fake_ip}"
        );

        // Non-53 port 5353 -> sniff protocol=["dns"] -> hijackDns
        let dst5353 = SocketAddrV4::new(Ipv4Addr::new(198, 18, 0, 53), 5353);
        let q2 = build_dns_a_query(0x2002, "ext-check.example");
        udp.send_to(&encode_socks5_udp_v4(dst5353, &q2), relay)
            .unwrap();
        let (n, _) = udp.recv_from(&mut buf).unwrap();
        let (src, payload) = decode_socks5_udp_v4(&buf[..n]);
        assert_eq!(src, dst5353);
        let ip = parse_dns_a_reply(&payload, 0x2002).unwrap();
        assert_eq!(ip, Ipv4Addr::new(203, 0, 113, 77));
    }

    instance.shutdown().unwrap();
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "sequential E2E test verifying TUN TCP/UDP sniff, non-53 DNS hijack, and FakeIP high-trust domain protection"
)]
fn tun_in_tcp_udp_online_sniff_protocol_dns_and_fakeip_high_trust() {
    let echo = EchoTcpServer::start();

    let cfg = json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "dns": {
            "resolvers": [
                {
                    "tag": "hosts-res",
                    "type": "hosts",
                    "settings": {
                        "entries": {
                            "fake-trusted.example": ["127.0.0.1"],
                            "hijacked-dns.example": ["203.0.113.88"]
                        }
                    }
                },
                {
                    "tag": "fake-res",
                    "type": "fakeIp",
                    "settings": {
                        "ipv4Range": "198.18.10.0/24",
                        "maxEntries": 128,
                        "ttlSecs": 60
                    }
                }
            ],
            "rules": [
                {
                    "when": {"all": [{"inbound": ["tun-in"]}, {"domain": ["fake-trusted.example"]}]},
                    "action": {"type": "route", "resolver": "fake-res"}
                }
            ],
            "final": "hosts-res"
        },
        "inbound": [{
            "tag": "tun-in",
            "protocol": "tun",
            "settings": {
                "address": ["10.250.0.1/24"],
                "dns": {"mode": "hijackOnly", "addresses": ["10.250.0.1"]},
                "udpNat": {"mapping": "endpointIndependent", "filtering": "endpointIndependent"}
            }
        }],
        "outbound": [
            {"tag": "direct", "protocol": "direct"}
        ],
        "route": {
            "rules": [
                {
                    "when": {"inbound": ["tun-in"]},
                    "action": {"type": "sniff", "overrideDest": false, "timeoutMs": 1000}
                },
                {
                    "when": {"protocol": ["dns"]},
                    "action": {"type": "hijackDns"}
                },
                {
                    "when": {"domain": ["spoofed-tun.example"]},
                    "action": {"type": "reject"}
                },
                {
                    "when": {"all": [{"protocol": ["tls"]}, {"domain": ["tun-sni.example"]}]},
                    "action": {"type": "route", "outbound": "direct"}
                },
                {
                    "when": {"all": [{"protocol": ["tls"]}, {"domain": ["fake-trusted.example"]}]},
                    "action": {"type": "route", "outbound": "direct"}
                },
                {
                    "when": {"network": ["tcp", "udp"]},
                    "action": {"type": "reject"}
                }
            ],
            "final": "direct"
        }
    });

    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .unwrap();

    rt.block_on(async {
        let plan = Arc::new(parse_native_config_json(&cfg.to_string()).unwrap());
        let client_cfg = CoreVlessClientConfig::standard(None).unwrap();

        // Part A: TUN UDP first-packet sniff (protocol=["dns"] on non-53 port 5353 -> hijackDns)
        // plus FakeIP query over TUN DNS.
        {
            let prepared = PreparedTunCore::prepare_shared(
                &plan,
                LiteralOnlyDns,
                FirstAddress,
                test_platform(),
                test_policy(),
                Some(&client_cfg),
            )
            .unwrap();
            let (server_io, mut client_io) = MemoryPacketIo::pair(1500, 256).unwrap();
            let core: TunCore = prepared
                .start(server_io, TunTcpConfig::default())
                .await
                .unwrap();

            let src = SocketAddrV4::new(Ipv4Addr::new(10, 250, 0, 2), 41111);
            let dst_non53 = SocketAddrV4::new(Ipv4Addr::new(198, 18, 0, 53), 5353);
            let q = build_dns_a_query(0x3001, "hijacked-dns.example");
            let pkt = build_ipv4_udp(src, dst_non53, &q);
            client_io.try_send(&pkt).unwrap();

            let deadline = Instant::now() + IO_BOUND;
            let mut got_ip = None;
            while Instant::now() < deadline {
                if let Ok(Some(raw)) = client_io.try_recv()
                    && let Some((r_src, r_dst, payload)) = parse_ipv4_udp(&raw)
                    && r_src == dst_non53
                    && r_dst == src
                {
                    got_ip = parse_dns_a_reply(&payload, 0x3001);
                    break;
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            assert_eq!(
                got_ip,
                Some(Ipv4Addr::new(203, 0, 113, 88)),
                "TUN UDP first-packet sniff protocol=['dns'] on non-53 port must hit hijackDns"
            );

            let report = core.stop().await.unwrap();
            assert!(report.cleanup_clean);
        }

        // Part B: TUN TCP TLS SNI sniff + lossless replay to echo server
        {
            let prepared = PreparedTunCore::prepare_shared(
                &plan,
                LiteralOnlyDns,
                FirstAddress,
                test_platform(),
                test_policy(),
                Some(&client_cfg),
            )
            .unwrap();
            let (server_io, client_io) = MemoryPacketIo::pair(1500, 256).unwrap();
            let core: TunCore = prepared
                .start(server_io, TunTcpConfig::default())
                .await
                .unwrap();

            let src = SocketAddrV4::new(Ipv4Addr::new(10, 250, 0, 2), 42222);
            let dst = SocketAddrV4::new(Ipv4Addr::LOCALHOST, echo.port);
            let (client, mut stream, _abort) =
                spawn_client(client_io, TunTcpConfig::default(), src, dst).unwrap();
            let mut ch = build_tls_client_hello("tun-sni.example");
            ch.extend_from_slice(b"-tun-tcp-replay");
            tokio::time::timeout(IO_BOUND, async {
                stream.write_all(&ch).await.unwrap();
                let mut got = vec![0u8; ch.len()];
                stream.read_exact(&mut got).await.unwrap();
                assert_eq!(got, ch, "TUN TCP sniffed ClientHello must replay losslessly");
                stream.shutdown().await.unwrap();
            })
            .await
            .unwrap();

            let report = core.stop().await.unwrap();
            assert!(report.cleanup_clean);
            client.stop().await.unwrap();
        }

        // Part C: TUN TCP non-53 port 5353 DNS query -> sniff protocol=["dns"] -> hijackDns
        {
            let prepared = PreparedTunCore::prepare_shared(
                &plan,
                LiteralOnlyDns,
                FirstAddress,
                test_platform(),
                test_policy(),
                Some(&client_cfg),
            )
            .unwrap();
            let (server_io, client_io) = MemoryPacketIo::pair(1500, 256).unwrap();
            let core: TunCore = prepared
                .start(server_io, TunTcpConfig::default())
                .await
                .unwrap();

            let src = SocketAddrV4::new(Ipv4Addr::new(10, 250, 0, 2), 42223);
            let dst = SocketAddrV4::new(Ipv4Addr::new(198, 18, 0, 53), 5353);
            let (client, mut stream, _abort) =
                spawn_client(client_io, TunTcpConfig::default(), src, dst).unwrap();
            let q = build_dns_a_query(0x3002, "hijacked-dns.example");
            let qlen = u16::try_from(q.len()).unwrap().to_be_bytes();
            tokio::time::timeout(IO_BOUND, async {
                stream.write_all(&qlen).await.unwrap();
                stream.write_all(&q).await.unwrap();
                let mut rlen = [0u8; 2];
                stream.read_exact(&mut rlen).await.unwrap();
                let mut resp = vec![0u8; usize::from(u16::from_be_bytes(rlen))];
                stream.read_exact(&mut resp).await.unwrap();
                assert_eq!(
                    parse_dns_a_reply(&resp, 0x3002),
                    Some(Ipv4Addr::new(203, 0, 113, 88)),
                    "TUN TCP sniff protocol=['dns'] on non-53 port must hit hijackDns"
                );
                stream.shutdown().await.unwrap();
            })
            .await
            .unwrap();

            let report = core.stop().await.unwrap();
            assert!(report.cleanup_clean);
            client.stop().await.unwrap();
        }

        // Part D: TUN FakeIP high-trust domain protection (overrideDest: false)
        {
            let prepared = PreparedTunCore::prepare_shared(
                &plan,
                LiteralOnlyDns,
                FirstAddress,
                test_platform(),
                test_policy(),
                Some(&client_cfg),
            )
            .unwrap();
            let (server_io, mut client_io) = MemoryPacketIo::pair(1500, 256).unwrap();
            let core: TunCore = prepared
                .start(server_io, TunTcpConfig::default())
                .await
                .unwrap();

            // Allocate FakeIP for fake-trusted.example via TUN DNS first.
            let dns_src = SocketAddrV4::new(Ipv4Addr::new(10, 250, 0, 2), 43001);
            let q = build_dns_a_query(0x3003, "fake-trusted.example");
            client_io
                .try_send(&build_ipv4_udp(dns_src, TUN_DNS_ADDR, &q))
                .unwrap();
            let deadline = Instant::now() + IO_BOUND;
            let mut fake_ip = None;
            while Instant::now() < deadline {
                if let Ok(Some(raw)) = client_io.try_recv()
                    && let Some((r_src, r_dst, payload)) = parse_ipv4_udp(&raw)
                    && r_src == TUN_DNS_ADDR
                    && r_dst == dns_src
                {
                    fake_ip = parse_dns_a_reply(&payload, 0x3003);
                    break;
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            let fake_ip = fake_ip.expect("FakeIP allocation for fake-trusted.example");
            assert_eq!(&fake_ip.octets()[..3], &[198, 18, 10]);

            // Now connect over TUN TCP to FakeIP:<echo.port> carrying spoofed SNI "spoofed-tun.example".
            // With overrideDest: false, FakeIP high-trust domain "fake-trusted.example" MUST NOT be overwritten!
            let tcp_src = SocketAddrV4::new(Ipv4Addr::new(10, 250, 0, 2), 43002);
            let tcp_dst = SocketAddrV4::new(fake_ip, echo.port);
            let (client, mut stream, _abort) =
                spawn_client(client_io, TunTcpConfig::default(), tcp_src, tcp_dst).unwrap();
            let ch = build_tls_client_hello("spoofed-tun.example");
            tokio::time::timeout(IO_BOUND, async {
                stream.write_all(&ch).await.unwrap();
                let mut got = vec![0u8; ch.len()];
                stream.read_exact(&mut got).await.unwrap();
                assert_eq!(
                    got, ch,
                    "FakeIP high-trust domain must remain protected under overrideDest: false"
                );
                stream.shutdown().await.unwrap();
            })
            .await
            .unwrap();

            let report = core.stop().await.unwrap();
            assert!(report.cleanup_clean);
            client.stop().await.unwrap();
        }
    });
}

#[test]
fn direct_in_tcp_and_udp_online_sniff() {
    let dir = TempDirGuard::new("direct-sniff");
    let echo = EchoTcpServer::start();
    let direct_tcp_port = free_tcp_port();
    let direct_udp_port = free_udp_port();

    let cfg = json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "dns": {
            "resolvers": [{
                "tag": "hosts-res",
                "type": "hosts",
                "settings": {"entries": {"direct-dns.example": ["203.0.113.99"]}}
            }],
            "final": "hosts-res"
        },
        "inbound": [
            {
                "tag": "direct-tcp-in",
                "protocol": "direct",
                "listen": {"address": "127.0.0.1", "port": direct_tcp_port, "networks": ["tcp"]},
                "settings": {
                    "overrideAddress": "127.0.0.1",
                    "overridePort": echo.port
                }
            },
            {
                "tag": "direct-udp-in",
                "protocol": "direct",
                "listen": {"address": "127.0.0.1", "port": direct_udp_port, "networks": ["udp"]},
                "settings": {
                    "overrideAddress": "198.18.0.53",
                    "overridePort": 5353
                }
            }
        ],
        "outbound": [
            {"tag": "direct", "protocol": "direct"}
        ],
        "route": {
            "rules": [
                {
                    "when": {"inbound": ["direct-tcp-in", "direct-udp-in"]},
                    "action": {"type": "sniff", "overrideDest": false, "timeoutMs": 1000}
                },
                {
                    "when": {"protocol": ["dns"]},
                    "action": {"type": "hijackDns"}
                },
                {
                    "when": {"all": [{"protocol": ["tls"]}, {"domain": ["direct-sni.example"]}]},
                    "action": {"type": "route", "outbound": "direct"}
                },
                {
                    "when": {"network": ["tcp", "udp"]},
                    "action": {"type": "reject"}
                }
            ],
            "final": "direct"
        }
    });

    let instance = start_core_instance(&cfg, &dir);

    // TCP direct-in sniff + lossless replay
    {
        let mut s = connect_retry(direct_tcp_port);
        let ch = build_tls_client_hello("direct-sni.example");
        s.write_all(&ch).unwrap();
        let mut got = vec![0u8; ch.len()];
        s.read_exact(&mut got).unwrap();
        assert_eq!(got, ch);
    }

    // UDP direct-in sniff protocol=["dns"] -> hijackDns
    {
        let udp = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        udp.set_read_timeout(Some(IO_BOUND)).unwrap();
        let q = build_dns_a_query(0x4001, "direct-dns.example");
        udp.send_to(&q, (Ipv4Addr::LOCALHOST, direct_udp_port))
            .unwrap();
        let mut buf = [0u8; 1024];
        let (n, _) = udp.recv_from(&mut buf).unwrap();
        let ip = parse_dns_a_reply(&buf[..n], 0x4001).unwrap();
        assert_eq!(ip, Ipv4Addr::new(203, 0, 113, 99));
    }

    instance.shutdown().unwrap();
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "sequential E2E test verifying AnyTLS sing-UoTv2 adaptive isConnect=0 Full-Cone NAT and perTarget/v1 regressions"
)]
fn anytls_client_sing_uot_v2_adaptive_is_connect_and_regressions() {
    let dir = TempDirGuard::new("anytls-uotv2");
    let pki = LoopbackPki::build(&dir, &["anytls.loopback.test", "127.0.0.1"]);
    let echo_a = TaggedUdpEcho::start("A");
    let echo_b = TaggedUdpEcho::start("B");
    let anytls_port = free_tcp_port();

    // Start live AnyTLS server with Full-Cone EIM/EIF UDP NAT.
    let srv_cfg = json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "inbound": [{
            "tag": "anytls-in",
            "protocol": "anytls",
            "listen": {"address": "127.0.0.1", "port": anytls_port},
            "security": pki.server_security_json(),
            "settings": {
                "users": [{"name": "u1", "password": "test-anytls-password"}],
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

    let parse_tagged_port = |bytes: &[u8], expected_tag: &str, expected_body: &str| -> u16 {
        let text = String::from_utf8_lossy(bytes);
        let mut parts = text.splitn(3, '|');
        assert_eq!(parts.next(), Some(expected_tag), "unexpected reply: {text}");
        let port: u16 = parts.next().unwrap().parse().unwrap();
        assert_eq!(parts.next(), Some(expected_body), "unexpected body: {text}");
        port
    };

    // Helper: run TUN UDP EIM client -> AnyTLS outbound with specified settings & optional udpConnect.
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .unwrap();

    let run_tun_anytls = |udp_encoding: &str,
                          udp_assoc_mode: &str,
                          udp_connect_rule: bool|
     -> (u16, u16) {
        let mut rules = Vec::new();
        if udp_connect_rule {
            rules.push(json!({
                "when": {"network": ["udp"]},
                "action": {"type": "setOptions", "udpConnect": true}
            }));
        }
        let client_cfg_json = json!({
            "general": {"schema": {"major": 1, "minor": 0}},
            "inbound": [{
                "tag": "tun-in",
                "protocol": "tun",
                "settings": {
                    "address": ["10.250.0.2/24"],
                    "dns": {"mode": "disabled"},
                    "udpNat": {
                        "mapping": "endpointIndependent",
                        "filtering": "endpointIndependent"
                    }
                }
            }],
            "outbound": [{
                "tag": "anytls-out",
                "protocol": "anytls",
                "server": {"address": "127.0.0.1", "port": anytls_port},
                "security": pki.client_security_json("anytls.loopback.test"),
                "settings": {
                    "password": "test-anytls-password",
                    "udpRelay": true,
                    "udpEncoding": udp_encoding,
                    "udpAssociationMode": udp_assoc_mode
                }
            }],
            "route": {
                "rules": rules,
                "final": "anytls-out"
            }
        });

        rt.block_on(async {
            let plan = Arc::new(parse_native_config_json(&client_cfg_json.to_string()).unwrap());
            let client_cfg = CoreVlessClientConfig::standard(None).unwrap();
            let prepared = PreparedTunCore::prepare_shared(
                &plan,
                LiteralOnlyDns,
                FirstAddress,
                test_platform(),
                test_policy(),
                Some(&client_cfg),
            )
            .unwrap();
            let (server_io, mut client_io) = MemoryPacketIo::pair(1500, 256).unwrap();
            let core: TunCore = prepared
                .start(server_io, TunTcpConfig::default())
                .await
                .unwrap();

            let tun_src = SocketAddrV4::new(Ipv4Addr::new(10, 250, 0, 2), 45001);
            let mut pending = VecDeque::new();

            client_io
                .try_send(&build_ipv4_udp(tun_src, echo_a.addr, b"hello-a"))
                .unwrap();
            let deadline_a = Instant::now() + IO_BOUND;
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
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            let reply_a = reply_a.expect("reply from echo_a over AnyTLS");
            let port_a = parse_tagged_port(&reply_a, "A", "hello-a");

            client_io
                .try_send(&build_ipv4_udp(tun_src, echo_b.addr, b"hello-b"))
                .unwrap();
            let deadline_b = Instant::now() + IO_BOUND;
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
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            let reply_b = reply_b.expect("reply from echo_b over AnyTLS");
            let port_b = parse_tagged_port(&reply_b, "B", "hello-b");

            let report = core.stop().await.unwrap();
            assert!(report.cleanup_clean);
            (port_a, port_b)
        })
    };

    // 1. TUN EIM + sing-UoTv2 + auto => single isConnect=0 stream => SAME remote egress port!
    let (port_a, port_b) = run_tun_anytls("sing-UoTv2", "auto", false);
    assert_eq!(
        port_a, port_b,
        "sing-UoTv2 EIM/auto MUST reuse 1 isConnect=0 multi-target stream (true Full-Cone: same server egress port), got {port_a} vs {port_b}"
    );

    // 2. TUN EIM + sing-UoTv2 + perTarget => isConnect=1 per-target streams => DIFFERENT remote egress ports!
    let (pt_a, pt_b) = run_tun_anytls("sing-UoTv2", "perTarget", false);
    assert_ne!(
        pt_a, pt_b,
        "sing-UoTv2 perTarget MUST tighten to isConnect=1 single-target streams, got identical port {pt_a}"
    );

    // 3. TUN EIM + sing-UoTv2 + route setOptions(udpConnect: true) => isConnect=1 => DIFFERENT remote egress ports!
    let (uc_a, uc_b) = run_tun_anytls("sing-UoTv2", "auto", true);
    assert_ne!(
        uc_a, uc_b,
        "sing-UoTv2 with udpConnect=true MUST use isConnect=1 single-target streams, got identical port {uc_a}"
    );

    // 4. sing-UoTv1 regression works end-to-end against anytls_inbound.
    let (_v1_a, _v1_b) = run_tun_anytls("sing-UoTv1", "auto", false);

    // 5. mixed-in SOCKS5 UDP ASSOCIATE EIM + sing-UoTv2 + auto => single isConnect=0 stream => SAME server egress port!
    {
        let mixed_port = free_tcp_port();
        let mixed_client_cfg = json!({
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
            "outbound": [{
                "tag": "anytls-out",
                "protocol": "anytls",
                "server": {"address": "127.0.0.1", "port": anytls_port},
                "security": pki.client_security_json("anytls.loopback.test"),
                "settings": {
                    "password": "test-anytls-password",
                    "udpRelay": true,
                    "udpEncoding": "sing-UoTv2"
                }
            }],
            "route": {"final": "anytls-out"}
        });
        let mixed_client = start_core_instance(&mixed_client_cfg, &dir);
        let mut ctrl = connect_retry(mixed_port);
        let relay = socks5_udp_associate(&mut ctrl);
        let udp = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        udp.set_read_timeout(Some(IO_BOUND)).unwrap();
        let mut buf = [0u8; 2048];

        udp.send_to(&encode_socks5_udp_v4(echo_a.addr, b"mix-a"), relay)
            .unwrap();
        let (n, _) = udp.recv_from(&mut buf).unwrap();
        let (src_a, pay_a) = decode_socks5_udp_v4(&buf[..n]);
        assert_eq!(src_a, echo_a.addr);
        let ma = parse_tagged_port(&pay_a, "A", "mix-a");

        udp.send_to(&encode_socks5_udp_v4(echo_b.addr, b"mix-b"), relay)
            .unwrap();
        let (n, _) = udp.recv_from(&mut buf).unwrap();
        let (src_b, pay_b) = decode_socks5_udp_v4(&buf[..n]);
        assert_eq!(src_b, echo_b.addr);
        let mb = parse_tagged_port(&pay_b, "B", "mix-b");

        assert_eq!(
            ma, mb,
            "mixed-in SOCKS5 UDP ASSOCIATE EIM over AnyTLS sing-UoTv2 MUST share 1 isConnect=0 stream (same remote port), got {ma} vs {mb}"
        );
        mixed_client.shutdown().unwrap();
    }

    // Explicit teardown order: stop all clients first, then the AnyTLS server,
    // and only verify/stop the UDP echo fixtures once no proxy sockets remain active.
    server.shutdown().unwrap();
    echo_a.finish(5);
    echo_b.finish(5);
}
