// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Unified Sync/PreparedNativeRawCore hub, /dev/pf redirect config,
//! mixed Vision/non-Vision TLS 1.2..=1.3, ML-KEM-768, routeId, packetAddr, Vision XUDP/xudpMux,
//! and VLESS pure-TCP fallbacks end-to-end tests.

#![forbid(unsafe_code)]
#![cfg(all(
    feature = "tun-tcp",
    feature = "experimental-vless-raw-async",
    feature = "transport-ws",
    feature = "transport-grpc",
    feature = "transport-httpupgrade",
    feature = "transport-xhttp"
))]

use std::fmt::Write as _;
use std::io::{self, Read as _, Write as _};
use std::net::{Ipv4Addr, Shutdown, TcpListener, TcpStream, UdpSocket};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use base64ct::{Base64, Base64UrlUnpadded, Encoding};
use rcgen::{
    BasicConstraints, CertificateParams, CertifiedIssuer, ExtendedKeyUsagePurpose, IsCa, KeyPair,
    PKCS_ECDSA_P256_SHA256,
};
use rustls::pki_types::{CertificateDer, ServerName};
use rustls::{ClientConfig, ClientConnection, RootCertStore, StreamOwned};
use serde_json::json;
use weneed_config_adapter::load_core_config_json_at;
use weneed_routing_core::FirstAddress;
use weneed_runtime::{
    AllowAllSocketPolicy, ConfiguredCoreInstanceBuilder, CoreHostPolicy, CoreInstance,
    CoreSocksExecutionMode, CoreVlessClientConfig, GrpcCorePolicy, GrpcResponsePolicy,
    PlatformNetwork, PlatformNetworkCoverage, SocksHandshakePolicy, SocksListenerPolicy,
    SocksSessionPolicy,
};
use weneed_vless_encryption::mlkem768_public_key_from_seed;
use weneed_vless_session::{Account, OutboundSession, RequestMetadata};
use weneed_vless_wire::{Address, Command, Destination, HeaderAddons};

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new(name: &str) -> Self {
        let dir = std::env::temp_dir().join(format!(
            "weneed_d5_hub_{name}_{}_{}",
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

fn free_v4_port() -> u16 {
    weneed_protocols::test_ports::free_v4_tcp_port()
}

fn free_v4_udp_port() -> u16 {
    weneed_protocols::test_ports::free_v4_udp_port()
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
    ca_pem: String,
    ca_der: CertificateDer<'static>,
    srv_cert_pem: String,
    srv_key_pem: String,
}

impl LoopbackPki {
    fn build(sans: &[&str]) -> Self {
        let ca_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
        let mut ca_params = CertificateParams::new(Vec::<String>::new()).unwrap();
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        let issuer = CertifiedIssuer::self_signed(ca_params, ca_key).unwrap();
        let ca_der = issuer.der().clone();
        let ca_pem = encode_pem("CERTIFICATE", ca_der.as_ref());

        let srv_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
        let mut srv_params = CertificateParams::new(
            sans.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>(),
        )
        .unwrap();
        srv_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        let leaf = srv_params.signed_by(&srv_key, &issuer).unwrap();
        Self {
            ca_pem,
            ca_der,
            srv_cert_pem: encode_pem("CERTIFICATE", leaf.der().as_ref()),
            srv_key_pem: encode_pem("PRIVATE KEY", &srv_key.serialize_der()),
        }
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
    let listener = SocksListenerPolicy::new(128, 128, poll, Duration::from_secs(8), session).unwrap();
    CoreHostPolicy::new(64, listener, poll, poll, Duration::from_secs(12))
        .unwrap()
        .with_grpc(GrpcCorePolicy {
            response: GrpcResponsePolicy::Strict,
            rpc_timeout: None,
            idle_retention: Duration::from_secs(15),
            max_connections: 1,
            max_streams_per_connection: 64,
        })
}

/// Boots a Core instance using **default `CoreSocksExecutionMode::Sync`** (verifying unified
/// routing onto `PreparedNativeRawCore` without `NativeVlessRawExperimental`).
fn start_sync_core(cfg_json: &str, dir: &Path) -> CoreInstance {
    assert_eq!(CoreSocksExecutionMode::default(), CoreSocksExecutionMode::Sync);
    let plan = load_core_config_json_at(cfg_json, dir).unwrap();
    let platform = PlatformNetwork::new(
        Arc::new(AllowAllSocketPolicy),
        PlatformNetworkCoverage::all(),
    );
    let policy = test_policy();
    let client_cfg = CoreVlessClientConfig::standard(None).unwrap();
    let prepared = ConfiguredCoreInstanceBuilder::new(plan, FirstAddress, platform, policy)
        .with_vless_client(client_cfg)
        .prepare()
        .unwrap();
    prepared.start().unwrap()
}

struct EchoTcpServer {
    port: u16,
    hits: Arc<AtomicUsize>,
    stop: Arc<AtomicBool>,
    join: Option<thread::JoinHandle<()>>,
}

impl EchoTcpServer {
    fn start_with_prefix(prefix: &'static [u8]) -> Self {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        listener.set_nonblocking(true).unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let hits = Arc::new(AtomicUsize::new(0));
        let stop_flag = Arc::clone(&stop);
        let hits_flag = Arc::clone(&hits);
        let join = thread::Builder::new()
            .name("d5-tcp-echo".to_owned())
            .spawn(move || {
                let mut workers = Vec::new();
                while !stop_flag.load(Ordering::Acquire) {
                    match listener.accept() {
                        Ok((mut stream, _)) => {
                            if stop_flag.load(Ordering::Acquire) {
                                break;
                            }
                            hits_flag.fetch_add(1, Ordering::AcqRel);
                            let h = thread::spawn(move || {
                                let _ = stream.set_nonblocking(false);
                                let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
                                let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));
                                let mut buf = [0u8; 16384];
                                while let Ok(n) = stream.read(&mut buf) {
                                    if n == 0 {
                                        break;
                                    }
                                    if !prefix.is_empty() && stream.write_all(prefix).is_err() {
                                        break;
                                    }
                                    if stream.write_all(&buf[..n]).is_err() {
                                        break;
                                    }
                                    let _ = stream.flush();
                                }
                            });
                            workers.push(h);
                        }
                        Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                            thread::sleep(Duration::from_millis(8));
                        }
                        Err(_) => break,
                    }
                }
                for h in workers {
                    let _ = h.join();
                }
            })
            .unwrap();
        Self {
            port,
            hits,
            stop,
            join: Some(join),
        }
    }

    fn start() -> Self {
        Self::start_with_prefix(b"")
    }
}

impl Drop for EchoTcpServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        let _ = TcpStream::connect((Ipv4Addr::LOCALHOST, self.port));
        if let Some(h) = self.join.take() {
            let _ = h.join();
        }
    }
}

struct EchoUdpServer {
    port: u16,
    stop: Arc<AtomicBool>,
    join: Option<thread::JoinHandle<()>>,
}

impl EchoUdpServer {
    fn start(prefix: &'static [u8]) -> Self {
        let sock = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let port = sock.local_addr().unwrap().port();
        sock.set_read_timeout(Some(Duration::from_millis(40))).unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let stop_flag = Arc::clone(&stop);
        let join = thread::Builder::new()
            .name("d5-udp-echo".to_owned())
            .spawn(move || {
                let mut buf = vec![0u8; 65535];
                while !stop_flag.load(Ordering::Acquire) {
                    match sock.recv_from(&mut buf) {
                        Ok((n, peer)) => {
                            let mut rsp = Vec::with_capacity(prefix.len() + n);
                            rsp.extend_from_slice(prefix);
                            rsp.extend_from_slice(&buf[..n]);
                            let _ = sock.send_to(&rsp, peer);
                        }
                        Err(e)
                            if matches!(
                                e.kind(),
                                io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                            ) => {}
                        Err(_) => break,
                    }
                }
            })
            .unwrap();
        Self {
            port,
            stop,
            join: Some(join),
        }
    }
}

impl Drop for EchoUdpServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Ok(poke) = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)) {
            let _ = poke.send_to(b"", (Ipv4Addr::LOCALHOST, self.port));
        }
        if let Some(h) = self.join.take() {
            let _ = h.join();
        }
    }
}

struct StaticHttpServer {
    port: u16,
    stop: Arc<AtomicBool>,
    join: Option<thread::JoinHandle<()>>,
}

impl StaticHttpServer {
    fn start(body: &'static str) -> Self {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        listener.set_nonblocking(true).unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let stop_flag = Arc::clone(&stop);
        let join = thread::Builder::new()
            .name("d5-fallback-http".to_owned())
            .spawn(move || {
                while !stop_flag.load(Ordering::Acquire) {
                    match listener.accept() {
                        Ok((mut stream, _)) => {
                            if stop_flag.load(Ordering::Acquire) {
                                break;
                            }
                            let _ = stream.set_nonblocking(false);
                            let _ = stream.set_read_timeout(Some(Duration::from_secs(4)));
                            let mut head = Vec::new();
                            let mut chunk = [0u8; 1024];
                            while head.len() < 16 * 1024 {
                                let Ok(n) = stream.read(&mut chunk) else { break };
                                if n == 0 {
                                    break;
                                }
                                head.extend_from_slice(&chunk[..n]);
                                if head.windows(4).any(|w| w == b"\r\n\r\n") {
                                    break;
                                }
                            }
                            if head.len() > 16 * 1024 || !head.ends_with(b"\r\n\r\n") {
                                continue;
                            }
                            let rsp = format!(
                                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                                body.len(),
                                body
                            );
                            let _ = stream.write_all(rsp.as_bytes());
                            let _ = stream.flush();
                            let _ = stream.shutdown(Shutdown::Both);
                        }
                        Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                            thread::sleep(Duration::from_millis(8));
                        }
                        Err(_) => break,
                    }
                }
            })
            .unwrap();
        Self {
            port,
            stop,
            join: Some(join),
        }
    }
}

impl Drop for StaticHttpServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        let _ = TcpStream::connect((Ipv4Addr::LOCALHOST, self.port));
        if let Some(h) = self.join.take() {
            let _ = h.join();
        }
    }
}

fn socks5_connect_target(socks_port: u16, target_port: u16) -> io::Result<TcpStream> {
    let mut stream = TcpStream::connect((Ipv4Addr::LOCALHOST, socks_port))?;
    stream.set_read_timeout(Some(Duration::from_secs(6)))?;
    stream.set_write_timeout(Some(Duration::from_secs(6)))?;
    stream.write_all(&[0x05, 0x01, 0x00])?;
    let mut greet = [0u8; 2];
    stream.read_exact(&mut greet)?;
    if greet != [0x05, 0x00] {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("unexpected socks greeting reply: {greet:?}"),
        ));
    }
    let mut req = Vec::with_capacity(10);
    req.extend_from_slice(&[0x05, 0x01, 0x00, 0x01, 127, 0, 0, 1]);
    req.extend_from_slice(&target_port.to_be_bytes());
    stream.write_all(&req)?;
    stream.flush()?;
    let mut head = [0u8; 4];
    stream.read_exact(&mut head)?;
    if head[1] != 0x00 {
        return Err(io::Error::new(
            io::ErrorKind::ConnectionRefused,
            format!("socks5 connect failed with code {}", head[1]),
        ));
    }
    match head[3] {
        0x01 => {
            let mut rest = [0u8; 6];
            stream.read_exact(&mut rest)?;
        }
        0x04 => {
            let mut rest = [0u8; 18];
            stream.read_exact(&mut rest)?;
        }
        0x03 => {
            let mut len = [0u8; 1];
            stream.read_exact(&mut len)?;
            let mut rest = vec![0u8; usize::from(len[0]) + 2];
            stream.read_exact(&mut rest)?;
        }
        atyp => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("unsupported socks5 atyp {atyp}"),
            ));
        }
    }
    Ok(stream)
}

fn socks5_tcp_echo_len_retry(
    socks_port: u16,
    target_port: u16,
    payload: &[u8],
    expected_len: usize,
) -> Vec<u8> {
    let deadline = Instant::now() + Duration::from_secs(8);
    loop {
        let attempt = (|| -> io::Result<Vec<u8>> {
            let mut stream = socks5_connect_target(socks_port, target_port)?;
            stream.write_all(payload)?;
            stream.flush()?;
            let mut out = vec![0u8; expected_len];
            stream.read_exact(&mut out)?;
            Ok(out)
        })();
        match attempt {
            Ok(out) => return out,
            Err(_) if Instant::now() < deadline => thread::sleep(Duration::from_millis(35)),
            Err(err) => panic!(
                "socks5_tcp_echo_len_retry(socks={socks_port}, target={target_port}) failed: {err}"
            ),
        }
    }
}

fn socks5_tcp_echo_retry(socks_port: u16, target_port: u16, payload: &[u8]) -> Vec<u8> {
    socks5_tcp_echo_len_retry(socks_port, target_port, payload, payload.len())
}

fn http_connect_echo_retry(http_port: u16, target_port: u16, payload: &[u8]) -> Vec<u8> {
    let deadline = Instant::now() + Duration::from_secs(8);
    loop {
        let attempt = (|| -> io::Result<Vec<u8>> {
            let mut stream = TcpStream::connect((Ipv4Addr::LOCALHOST, http_port))?;
            stream.set_read_timeout(Some(Duration::from_secs(6)))?;
            stream.set_write_timeout(Some(Duration::from_secs(6)))?;
            let req = format!(
                "CONNECT 127.0.0.1:{target_port} HTTP/1.1\r\nHost: 127.0.0.1:{target_port}\r\n\r\n"
            );
            stream.write_all(req.as_bytes())?;
            stream.flush()?;
            let mut head = Vec::new();
            let mut byte = [0u8; 1];
            loop {
                stream.read_exact(&mut byte)?;
                head.push(byte[0]);
                if head.ends_with(b"\r\n\r\n") {
                    break;
                }
                if head.len() > 4096 {
                    return Err(io::Error::new(io::ErrorKind::InvalidData, "oversized CONNECT reply"));
                }
            }
            let head_str = String::from_utf8_lossy(&head);
            if !head_str.starts_with("HTTP/1.1 200") && !head_str.starts_with("HTTP/1.0 200") {
                return Err(io::Error::new(
                    io::ErrorKind::ConnectionRefused,
                    format!("http connect failed: {head_str}"),
                ));
            }
            stream.write_all(payload)?;
            stream.flush()?;
            let mut out = vec![0u8; payload.len()];
            stream.read_exact(&mut out)?;
            Ok(out)
        })();
        match attempt {
            Ok(out) => return out,
            Err(_) if Instant::now() < deadline => thread::sleep(Duration::from_millis(35)),
            Err(err) => panic!("http_connect_echo_retry({http_port}) failed: {err}"),
        }
    }
}

fn udp_direct_echo_retry(udp_in_port: u16, payload: &[u8]) -> Vec<u8> {
    let deadline = Instant::now() + Duration::from_secs(8);
    loop {
        let attempt = (|| -> io::Result<Vec<u8>> {
            let sock = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))?;
            sock.set_read_timeout(Some(Duration::from_secs(2)))?;
            sock.send_to(payload, (Ipv4Addr::LOCALHOST, udp_in_port))?;
            let mut buf = vec![0u8; 65535];
            let (n, _) = sock.recv_from(&mut buf)?;
            Ok(buf[..n].to_vec())
        })();
        match attempt {
            Ok(out) => return out,
            Err(_) if Instant::now() < deadline => thread::sleep(Duration::from_millis(45)),
            Err(err) => panic!("udp_direct_echo_retry({udp_in_port}) failed: {err}"),
        }
    }
}

fn encode_trojan_addr_header(password: &str, cmd: u8, host: &str, port: u16) -> Vec<u8> {
    let hash = weneed_config_adapter::trojan_password_sha224_hex(password);
    let mut out = Vec::with_capacity(72 + host.len());
    out.extend_from_slice(&hash);
    out.extend_from_slice(b"\r\n");
    out.push(cmd);
    if let Ok(ip) = host.parse::<Ipv4Addr>() {
        out.push(0x01);
        out.extend_from_slice(&ip.octets());
    } else {
        out.push(0x03);
        out.push(u8::try_from(host.len()).unwrap());
        out.extend_from_slice(host.as_bytes());
    }
    out.extend_from_slice(&port.to_be_bytes());
    out.extend_from_slice(b"\r\n");
    out
}

fn trojan_udp_open(port: u16, password: &str, init_port: u16) -> TcpStream {
    let deadline = Instant::now() + Duration::from_secs(8);
    loop {
        if let Ok(mut s) = TcpStream::connect((Ipv4Addr::LOCALHOST, port)) {
            s.set_read_timeout(Some(Duration::from_secs(6))).unwrap();
            s.set_write_timeout(Some(Duration::from_secs(6))).unwrap();
            let hdr = encode_trojan_addr_header(password, 0x03, "127.0.0.1", init_port);
            if s.write_all(&hdr).is_ok() && s.flush().is_ok() {
                return s;
            }
        }
        assert!(Instant::now() < deadline, "trojan_udp_open({port}) timed out");
        thread::sleep(Duration::from_millis(30));
    }
}

fn trojan_udp_roundtrip(
    stream: &mut TcpStream,
    target_port: u16,
    payload: &[u8],
) -> (u16, Vec<u8>) {
    let mut pkt = Vec::with_capacity(11 + payload.len());
    pkt.extend_from_slice(&[0x01, 127, 0, 0, 1]);
    pkt.extend_from_slice(&target_port.to_be_bytes());
    pkt.extend_from_slice(&u16::try_from(payload.len()).unwrap().to_be_bytes());
    pkt.extend_from_slice(b"\r\n");
    pkt.extend_from_slice(payload);
    stream.write_all(&pkt).unwrap();
    stream.flush().unwrap();

    let mut hdr = [0u8; 1];
    stream.read_exact(&mut hdr).unwrap();
    assert_eq!(hdr[0], 0x01, "expected IPv4 ATYP in Trojan UDP reply");
    let mut ip_port_len_crlf = [0u8; 10];
    stream.read_exact(&mut ip_port_len_crlf).unwrap();
    let src_port = u16::from_be_bytes([ip_port_len_crlf[4], ip_port_len_crlf[5]]);
    let plen = usize::from(u16::from_be_bytes([ip_port_len_crlf[6], ip_port_len_crlf[7]]));
    assert_eq!(&ip_port_len_crlf[8..10], b"\r\n");
    let mut body = vec![0u8; plen];
    stream.read_exact(&mut body).unwrap();
    (src_port, body)
}

fn tls_client_cfg(
    ca_der: CertificateDer<'static>,
    versions: &[&'static rustls::SupportedProtocolVersion],
    alpn: &[&[u8]],
) -> Arc<ClientConfig> {
    let mut roots = RootCertStore::empty();
    roots.add(ca_der).unwrap();
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut cfg = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(versions)
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    cfg.alpn_protocols = alpn.iter().map(|a| (*a).to_vec()).collect();
    Arc::new(cfg)
}

/// Splits the first outgoing TLS Handshake `ClientHello` record into two TLS records on the wire to
/// exercise multi-record TLS `ClientHello` reassembly in `sniRouter`.
struct FragmentedClientHelloStream {
    inner: TcpStream,
    did_split_first_record: bool,
}

impl io::Read for FragmentedClientHelloStream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.inner.read(buf)
    }
}

impl io::Write for FragmentedClientHelloStream {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if !self.did_split_first_record && buf.len() >= 45 && buf[0] == 22 {
            let rec_len = usize::from(u16::from_be_bytes([buf[3], buf[4]]));
            if buf.len() >= 5 + rec_len && rec_len > 24 {
                self.did_split_first_record = true;
                let split_at = 20usize;
                let mut rec1 = Vec::with_capacity(5 + split_at);
                rec1.extend_from_slice(&[buf[0], buf[1], buf[2]]);
                rec1.extend_from_slice(&u16::try_from(split_at).unwrap().to_be_bytes());
                rec1.extend_from_slice(&buf[5..5 + split_at]);

                let rest_len = rec_len - split_at;
                let mut rec2 = Vec::with_capacity(5 + rest_len);
                rec2.extend_from_slice(&[buf[0], buf[1], buf[2]]);
                rec2.extend_from_slice(&u16::try_from(rest_len).unwrap().to_be_bytes());
                rec2.extend_from_slice(&buf[5 + split_at..5 + rec_len]);

                self.inner.write_all(&rec1)?;
                self.inner.flush()?;
                thread::sleep(Duration::from_millis(15));
                self.inner.write_all(&rec2)?;
                self.inner.write_all(&buf[5 + rec_len..])?;
                self.inner.flush()?;
                return Ok(buf.len());
            }
        }
        self.inner.write_all(buf)?;
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

fn parse_uuid_bytes(uuid: &str) -> [u8; 16] {
    let hex: String = uuid.chars().filter(|c| *c != '-').collect();
    assert_eq!(hex.len(), 32);
    let mut out = [0u8; 16];
    for (i, byte) in out.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).unwrap();
    }
    out
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "sequential E2E test exercising co-hosted multiprotocol runtime and fragmented sniRouter ClientHello"
)]
fn cohosted_multiprotocol_runtime_and_sni_router_fragmented_client_hello() {
    let dir = TempDirGuard::new("cohost");
    let pki = LoopbackPki::build(&["hub.test", "sni.hub.test"]);
    let ca_path = dir.0.join("ca.crt");
    std::fs::write(&ca_path, &pki.ca_pem).unwrap();

    let echo = EchoTcpServer::start();

    let p_ws = free_v4_port();
    let p_grpc = free_v4_port();
    let p_hu = free_v4_port();
    let p_xh = free_v4_port();
    let p_vmess = free_v4_port();
    let p_trojan = free_v4_port();
    let p_ss_none = free_v4_port();
    let p_ss_2022 = free_v4_port();
    let p_socks_srv = free_v4_port();
    let p_http_srv = free_v4_port();
    let p_sni = free_v4_port();

    let vless_uuid = "b831381d-6324-4d53-ad4f-8cda48b30811";
    let vmess_client_id = "d1a4c5e8-2b60-4f42-9c9a-33221100ffaa";
    let psk16 = Base64::encode_string(&[0x55u8; 16]);

    let srv_cfg = json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "inbound": [
            {
                "tag": "vless-ws", "protocol": "vless",
                "listen": {"address": "127.0.0.1", "port": p_ws},
                "transport": {"type": "ws", "settings": {"path": "/ws"}},
                "security": {"type": "tls", "settings": {"certificates": [{"cert": pki.srv_cert_pem, "key": pki.srv_key_pem}]}},
                "settings": {"users": [{"uuid": vless_uuid}]}
            },
            {
                "tag": "vless-grpc", "protocol": "vless",
                "listen": {"address": "127.0.0.1", "port": p_grpc},
                "transport": {"type": "grpc", "settings": {"serviceName": "vless.Service"}},
                "security": {"type": "tls", "settings": {"certificates": [{"cert": pki.srv_cert_pem, "key": pki.srv_key_pem}]}},
                "settings": {"users": [{"uuid": vless_uuid}]}
            },
            {
                "tag": "vless-hu", "protocol": "vless",
                "listen": {"address": "127.0.0.1", "port": p_hu},
                "transport": {"type": "httpupgrade", "settings": {"path": "/hu"}},
                "security": {"type": "tls", "settings": {"certificates": [{"cert": pki.srv_cert_pem, "key": pki.srv_key_pem}]}},
                "settings": {"users": [{"uuid": vless_uuid}]}
            },
            {
                "tag": "vless-xhttp", "protocol": "vless",
                "listen": {"address": "127.0.0.1", "port": p_xh},
                "transport": {"type": "xhttp", "settings": {"host": "hub.test", "path": "/xh", "mode": "stream-one"}},
                "security": {"type": "tls", "settings": {"certificates": [{"cert": pki.srv_cert_pem, "key": pki.srv_key_pem}]}},
                "settings": {"users": [{"uuid": vless_uuid}]}
            },
            {
                "tag": "vmess-in", "protocol": "vmess",
                "listen": {"address": "127.0.0.1", "port": p_vmess},
                "security": {"type": "tls", "settings": {"certificates": [{"cert": pki.srv_cert_pem, "key": pki.srv_key_pem}]}},
                "settings": {"users": [{"uuid": vmess_client_id}]}
            },
            {
                "tag": "trojan-in", "protocol": "trojan",
                "listen": {"address": "127.0.0.1", "port": p_trojan},
                "security": {"type": "tls", "settings": {"certificates": [{"cert": pki.srv_cert_pem, "key": pki.srv_key_pem}]}},
                "settings": {"users": [{"password": "trj-cohost-pw"}]}
            },
            {
                "tag": "ss-none", "protocol": "shadowsocks",
                "listen": {"address": "127.0.0.1", "port": p_ss_none},
                "transport": {"type": "ws", "settings": {"path": "/ss-none"}},
                "security": {"type": "tls", "settings": {"certificates": [{"cert": pki.srv_cert_pem, "key": pki.srv_key_pem}]}},
                "settings": {"method": "none"}
            },
            {
                "tag": "ss-2022", "protocol": "shadowsocks",
                "listen": {"address": "127.0.0.1", "port": p_ss_2022},
                "security": {"type": "tls", "settings": {"certificates": [{"cert": pki.srv_cert_pem, "key": pki.srv_key_pem}]}},
                "settings": {"method": "2022-blake3-aes-128-gcm", "password": psk16}
            },
            {
                "tag": "socks-srv", "protocol": "socks",
                "listen": {"address": "127.0.0.1", "port": p_socks_srv},
                "settings": {"versions": ["5"], "udpRelay": false}
            },
            {
                "tag": "http-srv", "protocol": "http",
                "listen": {"address": "127.0.0.1", "port": p_http_srv}
            },
            {
                "tag": "sni-in", "protocol": "sniRouter",
                "listen": {"address": "127.0.0.1", "port": p_sni},
                "settings": {"rules": [{"sni": ["sni.hub.test"], "inbound": "in-sni-vless"}]}
            },
            {
                "tag": "in-sni-vless", "protocol": "vless",
                "security": {"type": "tls", "settings": {"certificates": [{"cert": pki.srv_cert_pem, "key": pki.srv_key_pem}]}},
                "settings": {"users": [{"uuid": vless_uuid}]}
            }
        ],
        "outbound": [{"tag": "direct", "protocol": "direct"}],
        "route": {"final": "direct"}
    })
    .to_string();
    let srv = start_sync_core(&srv_cfg, &dir.0);

    let l_ws = free_v4_port();
    let l_grpc = free_v4_port();
    let l_hu = free_v4_port();
    let l_xh = free_v4_port();
    let l_vm = free_v4_port();
    let l_trj = free_v4_port();
    let socks_ss_none_port = free_v4_port();
    let socks_ss_2022_port = free_v4_port();
    let l_sni = free_v4_port();

    let tls_trust = json!({"serverName": "hub.test", "trust": {"caCertFiles": ["ca.crt"]}, "trustAutoReload": false});
    let cli_cfg = json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "inbound": [
            {"tag": "l-ws", "protocol": "socks", "listen": {"address": "127.0.0.1", "port": l_ws}, "settings": {"udpRelay": false}},
            {"tag": "l-grpc", "protocol": "socks", "listen": {"address": "127.0.0.1", "port": l_grpc}, "settings": {"udpRelay": false}},
            {"tag": "l-hu", "protocol": "socks", "listen": {"address": "127.0.0.1", "port": l_hu}, "settings": {"udpRelay": false}},
            {"tag": "l-xh", "protocol": "socks", "listen": {"address": "127.0.0.1", "port": l_xh}, "settings": {"udpRelay": false}},
            {"tag": "l-vm", "protocol": "socks", "listen": {"address": "127.0.0.1", "port": l_vm}, "settings": {"udpRelay": false}},
            {"tag": "l-trj", "protocol": "socks", "listen": {"address": "127.0.0.1", "port": l_trj}, "settings": {"udpRelay": false}},
            {"tag": "l-ssn", "protocol": "socks", "listen": {"address": "127.0.0.1", "port": socks_ss_none_port}, "settings": {"udpRelay": false}},
            {"tag": "l-ss2", "protocol": "socks", "listen": {"address": "127.0.0.1", "port": socks_ss_2022_port}, "settings": {"udpRelay": false}},
            {"tag": "l-sni", "protocol": "socks", "listen": {"address": "127.0.0.1", "port": l_sni}, "settings": {"udpRelay": false}}
        ],
        "outbound": [
            {"tag": "o-ws", "protocol": "vless", "server": {"address": "127.0.0.1", "port": p_ws}, "transport": {"type": "ws", "settings": {"path": "/ws"}}, "security": {"type": "tls", "settings": tls_trust}, "settings": {"uuid": vless_uuid}},
            {"tag": "o-grpc", "protocol": "vless", "server": {"address": "127.0.0.1", "port": p_grpc}, "transport": {"type": "grpc", "settings": {"serviceName": "vless.Service"}}, "security": {"type": "tls", "settings": tls_trust}, "settings": {"uuid": vless_uuid}},
            {"tag": "o-hu", "protocol": "vless", "server": {"address": "127.0.0.1", "port": p_hu}, "transport": {"type": "httpupgrade", "settings": {"path": "/hu"}}, "security": {"type": "tls", "settings": tls_trust}, "settings": {"uuid": vless_uuid}},
            {"tag": "o-xh", "protocol": "vless", "server": {"address": "127.0.0.1", "port": p_xh}, "transport": {"type": "xhttp", "settings": {"host": "hub.test", "path": "/xh", "mode": "stream-one"}}, "security": {"type": "tls", "settings": tls_trust}, "settings": {"uuid": vless_uuid}},
            {"tag": "o-vm", "protocol": "vmess", "server": {"address": "127.0.0.1", "port": p_vmess}, "security": {"type": "tls", "settings": tls_trust}, "settings": {"uuid": vmess_client_id, "cipher": "aes-128-gcm"}},
            {"tag": "o-trj", "protocol": "trojan", "server": {"address": "127.0.0.1", "port": p_trojan}, "security": {"type": "tls", "settings": tls_trust}, "settings": {"password": "trj-cohost-pw"}},
            {"tag": "o-ssn", "protocol": "shadowsocks", "server": {"address": "127.0.0.1", "port": p_ss_none}, "transport": {"type": "ws", "settings": {"path": "/ss-none"}}, "security": {"type": "tls", "settings": tls_trust}, "settings": {"method": "none"}},
            {"tag": "o-ss2", "protocol": "shadowsocks", "server": {"address": "127.0.0.1", "port": p_ss_2022}, "security": {"type": "tls", "settings": tls_trust}, "settings": {"method": "2022-blake3-aes-128-gcm", "password": psk16}},
            {"tag": "o-sni", "protocol": "vless", "server": {"address": "127.0.0.1", "port": p_sni}, "security": {"type": "tls", "settings": {"serverName": "sni.hub.test", "trust": {"caCertFiles": ["ca.crt"]}, "trustAutoReload": false}}, "settings": {"uuid": vless_uuid}}
        ],
        "route": {
            "rules": [
                {"when": {"inbound": ["l-ws"]}, "action": {"type": "route", "outbound": "o-ws"}},
                {"when": {"inbound": ["l-grpc"]}, "action": {"type": "route", "outbound": "o-grpc"}},
                {"when": {"inbound": ["l-hu"]}, "action": {"type": "route", "outbound": "o-hu"}},
                {"when": {"inbound": ["l-xh"]}, "action": {"type": "route", "outbound": "o-xh"}},
                {"when": {"inbound": ["l-vm"]}, "action": {"type": "route", "outbound": "o-vm"}},
                {"when": {"inbound": ["l-trj"]}, "action": {"type": "route", "outbound": "o-trj"}},
                {"when": {"inbound": ["l-ssn"]}, "action": {"type": "route", "outbound": "o-ssn"}},
                {"when": {"inbound": ["l-ss2"]}, "action": {"type": "route", "outbound": "o-ss2"}},
                {"when": {"inbound": ["l-sni"]}, "action": {"type": "route", "outbound": "o-sni"}}
            ],
            "final": "o-ws"
        }
    })
    .to_string();
    let cli = start_sync_core(&cli_cfg, &dir.0);

    for (label, socks_p) in [
        ("vless-ws", l_ws),
        ("vless-grpc", l_grpc),
        ("vless-hu", l_hu),
        ("vless-xhttp", l_xh),
        ("vmess", l_vm),
        ("trojan", l_trj),
        ("ss-none", socks_ss_none_port),
        ("ss-2022", socks_ss_2022_port),
        ("sni-router-vless", l_sni),
        ("srv-socks", p_socks_srv),
    ] {
        let msg = format!("cohost-{label}");
        assert_eq!(
            socks5_tcp_echo_retry(socks_p, echo.port, msg.as_bytes()),
            msg.as_bytes(),
            "failed co-hosted roundtrip for {label}"
        );
    }

    assert_eq!(
        http_connect_echo_retry(p_http_srv, echo.port, b"cohost-http-connect"),
        b"cohost-http-connect"
    );

    // Multi-record fragmented TLS ClientHello sent directly to `sniRouter` (`sni-in`).
    {
        let deadline = Instant::now() + Duration::from_secs(6);
        let tcp = loop {
            match TcpStream::connect((Ipv4Addr::LOCALHOST, p_sni)) {
                Ok(s) => break s,
                Err(_) if Instant::now() < deadline => thread::sleep(Duration::from_millis(25)),
                Err(e) => panic!("connect to sniRouter failed: {e}"),
            }
        };
        tcp.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        tcp.set_write_timeout(Some(Duration::from_secs(5))).unwrap();
        let frag = FragmentedClientHelloStream {
            inner: tcp,
            did_split_first_record: false,
        };
        let cfg = tls_client_cfg(pki.ca_der.clone(), &[&rustls::version::TLS13], &[b"http/1.1"]);
        let conn = ClientConnection::new(cfg, ServerName::try_from("sni.hub.test".to_owned()).unwrap()).unwrap();
        let mut tls = StreamOwned::new(conn, frag);
        while tls.conn.is_handshaking() {
            tls.conn.complete_io(&mut tls.sock).unwrap();
        }
        assert!(tls.sock.did_split_first_record);

        let acct = Arc::new(Account::new(parse_uuid_bytes(vless_uuid), String::new(), 0, String::new()));
        let sess = OutboundSession::new(
            acct,
            RequestMetadata::new(
                Command::Tcp,
                Some(Destination {
                    address: Address::Ipv4(Ipv4Addr::LOCALHOST),
                    port: echo.port,
                }),
                HeaderAddons::default(),
            ),
        );
        let sess = sess.send_request(&mut tls).unwrap();
        let payload = b"sni-fragmented-record-ok";
        tls.write_all(payload).unwrap();
        tls.flush().unwrap();
        let mut resp_buf = [0u8; 64];
        sess.read_response(&mut tls).unwrap();
        let mut total = Vec::new();
        while total.len() < payload.len() {
            let n = tls.read(&mut resp_buf).unwrap();
            assert!(n > 0);
            total.extend_from_slice(&resp_buf[..n]);
        }
        assert_eq!(&total[..payload.len()], payload);
    }

    let _ = cli.shutdown();
    let _ = srv.shutdown();
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "sequential E2E test verifying mixed VLESS Vision and plain accounts across TLS 1.2 and TLS 1.3"
)]
fn mixed_vless_vision_and_plain_on_tls12_to_tls13() {
    let dir = TempDirGuard::new("mixed_tls");
    let pki = LoopbackPki::build(&["mixed.hub.test"]);
    std::fs::write(dir.0.join("ca.crt"), &pki.ca_pem).unwrap();

    let echo = EchoTcpServer::start();
    let guarded = EchoTcpServer::start();

    let srv_port = free_v4_port();
    let u_plain = "b831381d-6324-4d53-ad4f-8cda48b30811";
    let u_vis = "11223344-5566-4778-99aa-bbccddeeff00";

    let srv_cfg = json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "inbound": [{
            "tag": "vless-mixed",
            "protocol": "vless",
            "listen": {"address": "127.0.0.1", "port": srv_port},
            "security": {
                "type": "tls",
                "settings": {
                    "minVersion": "1.2",
                    "maxVersion": "1.3",
                    "certificates": [{"cert": pki.srv_cert_pem, "key": pki.srv_key_pem}]
                }
            },
            "settings": {
                "users": [
                    {"uuid": u_plain, "name": "plain", "flow": ""},
                    {"uuid": u_vis, "name": "vision", "flow": "vision"}
                ]
            }
        }],
        "outbound": [{"tag": "direct", "protocol": "direct"}],
        "route": {"final": "direct"}
    })
    .to_string();
    let srv = start_sync_core(&srv_cfg, &dir.0);

    let s_plain = free_v4_port();
    let s_vis = free_v4_port();
    let cli_cfg = json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "inbound": [
            {"tag": "in-plain", "protocol": "socks", "listen": {"address": "127.0.0.1", "port": s_plain}, "settings": {"udpRelay": false}},
            {"tag": "in-vis", "protocol": "socks", "listen": {"address": "127.0.0.1", "port": s_vis}, "settings": {"udpRelay": false}}
        ],
        "outbound": [
            {
                "tag": "out-plain", "protocol": "vless",
                "server": {"address": "127.0.0.1", "port": srv_port},
                "security": {"type": "tls", "settings": {"minVersion": "1.2", "maxVersion": "1.2", "serverName": "mixed.hub.test", "trust": {"caCertFiles": ["ca.crt"]}, "trustAutoReload": false}},
                "settings": {"uuid": u_plain}
            },
            {
                "tag": "out-vis", "protocol": "vless",
                "server": {"address": "127.0.0.1", "port": srv_port},
                "security": {"type": "tls", "settings": {"minVersion": "1.3", "serverName": "mixed.hub.test", "trust": {"caCertFiles": ["ca.crt"]}, "trustAutoReload": false}},
                "settings": {"uuid": u_vis, "flow": "vision"}
            }
        ],
        "route": {
            "rules": [
                {"when": {"inbound": ["in-plain"]}, "action": {"type": "route", "outbound": "out-plain"}},
                {"when": {"inbound": ["in-vis"]}, "action": {"type": "route", "outbound": "out-vis"}}
            ],
            "final": "out-plain"
        }
    })
    .to_string();
    let cli = start_sync_core(&cli_cfg, &dir.0);

    // 1. Plain account succeeds over TLS 1.2
    assert_eq!(socks5_tcp_echo_retry(s_plain, echo.port, b"tls12-plain-ok"), b"tls12-plain-ok");

    // 2. Raw TLS 1.2 + Vision account MUST fail closed post-auth with 0 guarded backend connects
    {
        let tls12 = tls_client_cfg(pki.ca_der.clone(), &[&rustls::version::TLS12], &[b"http/1.1"]);
        let tcp = TcpStream::connect((Ipv4Addr::LOCALHOST, srv_port)).unwrap();
        tcp.set_read_timeout(Some(Duration::from_secs(4))).unwrap();
        tcp.set_write_timeout(Some(Duration::from_secs(4))).unwrap();
        let conn = ClientConnection::new(tls12, ServerName::try_from("mixed.hub.test".to_owned()).unwrap()).unwrap();
        let mut tls = StreamOwned::new(conn, tcp);
        while tls.conn.is_handshaking() {
            tls.conn.complete_io(&mut tls.sock).unwrap();
        }
        let acct = Arc::new(Account::new(
            parse_uuid_bytes(u_vis),
            "xtls-rprx-vision".to_owned(),
            0,
            String::new(),
        ));
        let sess = OutboundSession::new(
            acct,
            RequestMetadata::new(
                Command::Tcp,
                Some(Destination {
                    address: Address::Ipv4(Ipv4Addr::LOCALHOST),
                    port: guarded.port,
                }),
                HeaderAddons {
                    flow: "xtls-rprx-vision".to_owned(),
                    seed: Vec::new(),
                },
            ),
        );
        let _ = sess.send_request(&mut tls);
        let mut rsp = [0u8; 64];
        assert!(matches!(tls.read(&mut rsp), Ok(0) | Err(_)));
    }
    assert_eq!(guarded.hits.load(Ordering::Acquire), 0);

    // 3. Vision account succeeds over TLS 1.3 and listener remains healthy
    assert_eq!(socks5_tcp_echo_retry(s_vis, echo.port, b"tls13-vision-ok"), b"tls13-vision-ok");
    assert_eq!(socks5_tcp_echo_retry(s_plain, echo.port, b"tls12-after-ok"), b"tls12-after-ok");

    let _ = cli.shutdown();
    let _ = srv.shutdown();
}

#[test]
fn vless_mlkem768_decryption_encryption_tcp_vision_and_udp() {
    let dir = TempDirGuard::new("mlkem");
    let mlkem_seed = [0x5Au8; 64];
    let mlkem_pub = mlkem768_public_key_from_seed(&mlkem_seed).unwrap();
    let secret_b64 = Base64UrlUnpadded::encode_string(&mlkem_seed);
    let public_b64 = Base64UrlUnpadded::encode_string(mlkem_pub.as_slice());

    let echo_tcp = EchoTcpServer::start();
    let echo_udp = EchoUdpServer::start(b"MLKEM:");

    let srv_port = free_v4_port();
    let u_plain = "b831381d-6324-4d53-ad4f-8cda48b30811";
    let u_vis = "22334455-6677-4889-aabb-ccddeeff0011";

    let srv_cfg = json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "inbound": [{
            "tag": "vless-mlkem",
            "protocol": "vless",
            "listen": {"address": "127.0.0.1", "port": srv_port},
            "settings": {
                "udpRelay": true,
                "decryption": {
                    "scheme": "mlkem768x25519plus",
                    "mode": "random",
                    "privateKeys": [secret_b64],
                    "ticketSecs": 60
                },
                "users": [
                    {"uuid": u_plain, "flow": ""},
                    {"uuid": u_vis, "flow": "vision"}
                ]
            }
        }],
        "outbound": [{"tag": "direct", "protocol": "direct"}],
        "route": {"final": "direct"}
    })
    .to_string();
    let srv = start_sync_core(&srv_cfg, &dir.0);

    let s_plain = free_v4_port();
    let s_vis = free_v4_port();
    let u_native_in = free_v4_udp_port();
    let u_xudp_in = free_v4_udp_port();

    let enc_obj = json!({
        "scheme": "mlkem768x25519plus",
        "mode": "random",
        "rtt": "0rtt",
        "publicKeys": [public_b64]
    });
    let cli_cfg = json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "inbound": [
            {"tag": "in-plain", "protocol": "socks", "listen": {"address": "127.0.0.1", "port": s_plain}, "settings": {"udpRelay": false}},
            {"tag": "in-vis", "protocol": "socks", "listen": {"address": "127.0.0.1", "port": s_vis}, "settings": {"udpRelay": false}},
            {"tag": "in-udp-nat", "protocol": "direct", "listen": {"address": "127.0.0.1", "port": u_native_in, "networks": ["udp"]}, "settings": {"overrideAddress": "127.0.0.1", "overridePort": echo_udp.port, "udpTimeoutSecs": 5}},
            {"tag": "in-udp-xudp", "protocol": "direct", "listen": {"address": "127.0.0.1", "port": u_xudp_in, "networks": ["udp"]}, "settings": {"overrideAddress": "127.0.0.1", "overridePort": echo_udp.port, "udpTimeoutSecs": 5}}
        ],
        "outbound": [
            {
                "tag": "out-plain", "protocol": "vless",
                "server": {"address": "127.0.0.1", "port": srv_port},
                "settings": {"uuid": u_plain, "encryption": enc_obj, "udpEncoding": "native"}
            },
            {
                "tag": "out-vis", "protocol": "vless",
                "server": {"address": "127.0.0.1", "port": srv_port},
                "settings": {"uuid": u_vis, "flow": "vision", "encryption": enc_obj, "udpEncoding": "xudp"}
            }
        ],
        "route": {
            "rules": [
                {"when": {"inbound": ["in-plain", "in-udp-nat"]}, "action": {"type": "route", "outbound": "out-plain"}},
                {"when": {"inbound": ["in-vis", "in-udp-xudp"]}, "action": {"type": "route", "outbound": "out-vis"}}
            ],
            "final": "out-plain"
        }
    })
    .to_string();
    let cli = start_sync_core(&cli_cfg, &dir.0);

    assert_eq!(socks5_tcp_echo_retry(s_plain, echo_tcp.port, b"mlkem-plain-tcp"), b"mlkem-plain-tcp");
    assert_eq!(socks5_tcp_echo_retry(s_vis, echo_tcp.port, b"mlkem-vision-tcp"), b"mlkem-vision-tcp");
    assert_eq!(udp_direct_echo_retry(u_native_in, b"nat-ok"), b"MLKEM:nat-ok");
    assert_eq!(udp_direct_echo_retry(u_xudp_in, b"xudp-ok"), b"MLKEM:xudp-ok");

    let _ = cli.shutdown();
    let _ = srv.shutdown();
}

#[test]
fn vless_route_id_from_uuid_and_outbound_route_id() {
    let dir = TempDirGuard::new("route_id");
    let echo_101 = EchoTcpServer::start_with_prefix(b"R101:");
    let echo_202 = EchoTcpServer::start_with_prefix(b"R202:");
    let echo_bob = EchoTcpServer::start_with_prefix(b"RBOB:");

    let srv_port = free_v4_port();
    let u_alice = "9a3420a3-f126-4a7e-a8b0-c1c05f2d1111";
    let u_bob = "b1223344-5566-4778-99aa-bbccddeeff00";

    let srv_cfg = json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "inbound": [{
            "tag": "vless-rid",
            "protocol": "vless",
            "listen": {"address": "127.0.0.1", "port": srv_port},
            "settings": {
                "routeIdFromUuid": true,
                "users": [
                    {"uuid": u_alice, "name": "alice"},
                    {"uuid": u_bob, "name": "bob"}
                ]
            }
        }],
        "outbound": [{"tag": "direct", "protocol": "direct"}],
        "route": {
            "rules": [
                {"when": {"all": [{"inboundUser": ["alice"]}, {"inboundRouteId": [101]}]}, "action": {"type": "route", "outbound": "direct", "overrideAddress": "127.0.0.1", "overridePort": echo_101.port}},
                {"when": {"all": [{"inboundUser": ["alice"]}, {"inboundRouteId": [202]}]}, "action": {"type": "route", "outbound": "direct", "overrideAddress": "127.0.0.1", "overridePort": echo_202.port}},
                {"when": {"inboundUser": ["bob"]}, "action": {"type": "route", "outbound": "direct", "overrideAddress": "127.0.0.1", "overridePort": echo_bob.port}}
            ],
            "final": "direct"
        }
    })
    .to_string();
    let srv = start_sync_core(&srv_cfg, &dir.0);

    let s_101 = free_v4_port();
    let s_202 = free_v4_port();
    let s_bob = free_v4_port();

    let cli_cfg = json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "inbound": [
            {"tag": "in-101", "protocol": "socks", "listen": {"address": "127.0.0.1", "port": s_101}, "settings": {"udpRelay": false}},
            {"tag": "in-202", "protocol": "socks", "listen": {"address": "127.0.0.1", "port": s_202}, "settings": {"udpRelay": false}},
            {"tag": "in-bob", "protocol": "socks", "listen": {"address": "127.0.0.1", "port": s_bob}, "settings": {"udpRelay": false}}
        ],
        "outbound": [
            {"tag": "out-101", "protocol": "vless", "server": {"address": "127.0.0.1", "port": srv_port}, "settings": {"uuid": u_alice, "routeId": 101}},
            {"tag": "out-202", "protocol": "vless", "server": {"address": "127.0.0.1", "port": srv_port}, "settings": {"uuid": u_alice, "routeId": 202}},
            {"tag": "out-bob", "protocol": "vless", "server": {"address": "127.0.0.1", "port": srv_port}, "settings": {"uuid": u_bob}}
        ],
        "route": {
            "rules": [
                {"when": {"inbound": ["in-101"]}, "action": {"type": "route", "outbound": "out-101"}},
                {"when": {"inbound": ["in-202"]}, "action": {"type": "route", "outbound": "out-202"}},
                {"when": {"inbound": ["in-bob"]}, "action": {"type": "route", "outbound": "out-bob"}}
            ],
            "final": "out-101"
        }
    })
    .to_string();
    let cli = start_sync_core(&cli_cfg, &dir.0);

    assert_eq!(socks5_tcp_echo_len_retry(s_101, 9999, b"ping", 9), b"R101:ping");
    assert_eq!(socks5_tcp_echo_len_retry(s_202, 9999, b"ping", 9), b"R202:ping");
    assert_eq!(socks5_tcp_echo_len_retry(s_bob, 9999, b"ping", 9), b"RBOB:ping");

    let _ = cli.shutdown();
    let _ = srv.shutdown();
}

#[test]
fn vless_udp_packet_addr_and_vision_xudp_mux() {
    let dir = TempDirGuard::new("udp_mux");
    let pki = LoopbackPki::build(&["udp.hub.test"]);
    std::fs::write(dir.0.join("ca.crt"), &pki.ca_pem).unwrap();

    let echo_u1 = EchoUdpServer::start(b"U1:");
    let echo_u2 = EchoUdpServer::start(b"U2:");

    let srv_port = free_v4_port();
    let u_plain = "b831381d-6324-4d53-ad4f-8cda48b30811";
    let u_vis = "33445566-7788-499a-bbcc-ddeeff001122";

    let srv_cfg = json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "inbound": [{
            "tag": "vless-udp",
            "protocol": "vless",
            "listen": {"address": "127.0.0.1", "port": srv_port},
            "security": {"type": "tls", "settings": {"maxVersion": "1.3", "certificates": [{"cert": pki.srv_cert_pem, "key": pki.srv_key_pem}]}},
            "settings": {
                "udpRelay": true,
                "users": [
                    {"uuid": u_plain, "flow": ""},
                    {"uuid": u_vis, "flow": "vision"}
                ]
            }
        }],
        "outbound": [{"tag": "direct", "protocol": "direct"}],
        "route": {"final": "direct"}
    })
    .to_string();
    let srv = start_sync_core(&srv_cfg, &dir.0);

    let l_paddr = free_v4_port();
    let l_xudp_solo = free_v4_port();
    let l_xudp_mux = free_v4_port();
    let feed_pw = "local-udp-feeder";
    let tls_trust = json!({"serverName": "udp.hub.test", "trust": {"caCertFiles": ["ca.crt"]}, "trustAutoReload": false});

    let cli_cfg = json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "inbound": [
            {"tag": "in-paddr", "protocol": "trojan", "listen": {"address": "127.0.0.1", "port": l_paddr}, "security": {"type": "none"}, "settings": {"users": [{"password": feed_pw}]}},
            {"tag": "in-solo", "protocol": "trojan", "listen": {"address": "127.0.0.1", "port": l_xudp_solo}, "security": {"type": "none"}, "settings": {"users": [{"password": feed_pw}]}},
            {"tag": "in-mux", "protocol": "trojan", "listen": {"address": "127.0.0.1", "port": l_xudp_mux}, "security": {"type": "none"}, "settings": {"users": [{"password": feed_pw}]}}
        ],
        "outbound": [
            {
                "tag": "out-paddr", "protocol": "vless",
                "server": {"address": "127.0.0.1", "port": srv_port},
                "security": {"type": "tls", "settings": tls_trust},
                "settings": {"uuid": u_plain, "udpEncoding": "packetAddr"}
            },
            {
                "tag": "out-solo", "protocol": "vless",
                "server": {"address": "127.0.0.1", "port": srv_port},
                "security": {"type": "tls", "settings": tls_trust},
                "settings": {"uuid": u_vis, "flow": "vision", "udpEncoding": "xudp"}
            },
            {
                "tag": "out-mux", "protocol": "vless",
                "server": {"address": "127.0.0.1", "port": srv_port},
                "security": {"type": "tls", "settings": tls_trust},
                "settings": {
                    "uuid": u_vis,
                    "flow": "vision",
                    "udpEncoding": "xudp",
                    "xudpMux": {"enabled": true, "maxConnections": 1}
                }
            }
        ],
        "route": {
            "rules": [
                {"when": {"inbound": ["in-paddr"]}, "action": {"type": "route", "outbound": "out-paddr"}},
                {"when": {"inbound": ["in-solo"]}, "action": {"type": "route", "outbound": "out-solo"}},
                {"when": {"inbound": ["in-mux"]}, "action": {"type": "route", "outbound": "out-mux"}}
            ],
            "final": "out-paddr"
        }
    })
    .to_string();
    let cli = start_sync_core(&cli_cfg, &dir.0);

    for (label, local_port) in [
        ("packetAddr", l_paddr),
        ("vision-xudp-solo", l_xudp_solo),
        ("vision-xudp-mux", l_xudp_mux),
    ] {
        let mut s = trojan_udp_open(local_port, feed_pw, echo_u1.port);
        let (p1, r1) = trojan_udp_roundtrip(&mut s, echo_u1.port, b"alpha");
        assert_eq!(p1, echo_u1.port, "{label} U1 port mismatch");
        assert_eq!(r1, b"U1:alpha", "{label} U1 payload mismatch");

        let (p2, r2) = trojan_udp_roundtrip(&mut s, echo_u2.port, b"beta");
        assert_eq!(p2, echo_u2.port, "{label} U2 port mismatch");
        assert_eq!(r2, b"U2:beta", "{label} U2 payload mismatch");
    }

    let _ = cli.shutdown();
    let _ = srv.shutdown();
}

#[test]
fn vless_pure_tcp_fallbacks_path_and_default() {
    let dir = TempDirGuard::new("fallbacks");
    let pki = LoopbackPki::build(&["fb.hub.test"]);
    std::fs::write(dir.0.join("ca.crt"), &pki.ca_pem).unwrap();

    let echo = EchoTcpServer::start();
    let fb_secret = StaticHttpServer::start("FB-SECRET");
    let fb_default = StaticHttpServer::start("FB-DEFAULT");

    let srv_port = free_v4_port();
    let u_plain = "b831381d-6324-4d53-ad4f-8cda48b30811";

    let srv_cfg = json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "inbound": [{
            "tag": "vless-fb",
            "protocol": "vless",
            "listen": {"address": "127.0.0.1", "port": srv_port},
            "security": {
                "type": "tls",
                "settings": {
                    "alpn": ["http/1.1"],
                    "certificates": [{"cert": pki.srv_cert_pem, "key": pki.srv_key_pem}]
                }
            },
            "settings": {
                "users": [{"uuid": u_plain}],
                "fallbacks": [
                    {"path": "/secret", "dest": format!("127.0.0.1:{}", fb_secret.port)},
                    {"dest": format!("127.0.0.1:{}", fb_default.port)}
                ]
            }
        }],
        "outbound": [{"tag": "direct", "protocol": "direct"}],
        "route": {"final": "direct"}
    })
    .to_string();
    let srv = start_sync_core(&srv_cfg, &dir.0);

    let s_cli = free_v4_port();
    let cli_cfg = json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "inbound": [{
            "tag": "socks-in", "protocol": "socks",
            "listen": {"address": "127.0.0.1", "port": s_cli},
            "settings": {"udpRelay": false}
        }],
        "outbound": [{
            "tag": "vless-out", "protocol": "vless",
            "server": {"address": "127.0.0.1", "port": srv_port},
            "security": {"type": "tls", "settings": {"serverName": "fb.hub.test", "trust": {"caCertFiles": ["ca.crt"]}, "trustAutoReload": false}},
            "settings": {"uuid": u_plain}
        }],
        "route": {"final": "vless-out"}
    })
    .to_string();
    let cli = start_sync_core(&cli_cfg, &dir.0);

    let raw_http_over_tls = |path: &str| -> String {
        let tls_cfg = tls_client_cfg(pki.ca_der.clone(), &[&rustls::version::TLS13], &[b"http/1.1"]);
        let deadline = Instant::now() + Duration::from_secs(6);
        let tcp = loop {
            match TcpStream::connect((Ipv4Addr::LOCALHOST, srv_port)) {
                Ok(s) => break s,
                Err(_) if Instant::now() < deadline => thread::sleep(Duration::from_millis(25)),
                Err(e) => panic!("raw fallback connect failed: {e}"),
            }
        };
        tcp.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        tcp.set_write_timeout(Some(Duration::from_secs(5))).unwrap();
        let conn = ClientConnection::new(tls_cfg, ServerName::try_from("fb.hub.test".to_owned()).unwrap()).unwrap();
        let mut tls = StreamOwned::new(conn, tcp);
        let req = format!("GET {path} HTTP/1.1\r\nHost: fb.hub.test\r\nConnection: close\r\n\r\n");
        tls.write_all(req.as_bytes()).unwrap();
        tls.flush().unwrap();
        let mut raw = Vec::new();
        let _ = tls.read_to_end(&mut raw);
        String::from_utf8_lossy(&raw).into_owned()
    };

    let rsp_secret = raw_http_over_tls("/secret");
    assert!(rsp_secret.contains("FB-SECRET"), "expected path fallback response, got {rsp_secret:?}");

    let rsp_default = raw_http_over_tls("/other");
    assert!(rsp_default.contains("FB-DEFAULT"), "expected default fallback response, got {rsp_default:?}");

    assert_eq!(
        socks5_tcp_echo_retry(s_cli, echo.port, b"vless-over-fallback-port"),
        b"vless-over-fallback-port"
    );

    let _ = cli.shutdown();
    let _ = srv.shutdown();
}

#[cfg(feature = "tun-tcp")]
#[test]
#[allow(
    clippy::too_many_lines,
    reason = "sequential E2E test verifying TUN and standalone proxy inbounds coexisting on the unified hub"
)]
fn tun_and_standalone_proxy_inbounds_coexist_on_unified_hub() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use weneed_routing_core::{DomainName, ResolveError, ResolveQuery, Resolver};
    use weneed_runtime::tun_core::PreparedTunCore;
    use weneed_tun_tcp::test_support::spawn_client;
    use weneed_tun_tcp::{MemoryPacketIo, TunTcpConfig};

    struct LiteralOnlyDns;
    impl Resolver for LiteralOnlyDns {
        fn lookup(&self, _: &DomainName, _: ResolveQuery) -> Result<Vec<std::net::IpAddr>, ResolveError> {
            Err(ResolveError::failed("LiteralOnlyDns in cohost test"))
        }
    }

    let dir = TempDirGuard::new("tun-cohost");
    let echo = EchoTcpServer::start();
    let socks_port = free_v4_port();
    let mixed_port = free_v4_port();
    let vless_port = free_v4_port();

    let cfg_json = json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "inbound": [
            {
                "tag": "tun-in",
                "protocol": "tun",
                "settings": {
                    "address": ["198.18.0.1/24"],
                    "dns": {"mode": "disabled"}
                }
            },
            {
                "tag": "socks-in",
                "protocol": "socks",
                "listen": {"address": "127.0.0.1", "port": socks_port},
                "settings": {"udpRelay": false}
            },
            {
                "tag": "mixed-in",
                "protocol": "mixed",
                "listen": {"address": "127.0.0.1", "port": mixed_port},
                "settings": {"udpRelay": false}
            },
            {
                "tag": "vless-in",
                "protocol": "vless",
                "listen": {"address": "127.0.0.1", "port": vless_port},
                "settings": {"users": [{"uuid": "b831381d-6324-4d53-ad4f-8cda48b30811"}]}
            }
        ],
        "outbound": [{"tag": "direct", "protocol": "direct"}],
        "route": {"final": "direct"}
    })
    .to_string();

    let plan = Arc::new(load_core_config_json_at(&cfg_json, &dir.0).unwrap());
    let platform = PlatformNetwork::new(
        Arc::new(AllowAllSocketPolicy),
        PlatformNetworkCoverage::all(),
    );
    let client_cfg = CoreVlessClientConfig::standard(None).unwrap();
    let prepared = PreparedTunCore::prepare_shared(
        &plan,
        LiteralOnlyDns,
        FirstAddress,
        platform,
        test_policy(),
        Some(&client_cfg),
    )
    .unwrap();

    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .unwrap();
    let (server_link, client_link) = MemoryPacketIo::pair(1500, 64).unwrap();
    let core = rt
        .block_on(prepared.start(server_link, TunTcpConfig::default()))
        .unwrap();

    let addrs = core.listener_addrs();
    assert!(
        addrs.contains(&std::net::SocketAddr::from(([127, 0, 0, 1], socks_port))),
        "missing socks-in in listener_addrs: {addrs:?}"
    );
    assert!(
        addrs.contains(&std::net::SocketAddr::from(([127, 0, 0, 1], mixed_port))),
        "missing mixed-in in listener_addrs: {addrs:?}"
    );
    assert!(
        addrs.contains(&std::net::SocketAddr::from(([127, 0, 0, 1], vless_port))),
        "missing vless-in in listener_addrs: {addrs:?}"
    );

    let tun_client = rt.block_on(async {
        let src = std::net::SocketAddrV4::new(Ipv4Addr::new(198, 18, 0, 2), 23456);
        let dst = std::net::SocketAddrV4::new(Ipv4Addr::LOCALHOST, echo.port);
        let (client, mut stream, _abort) =
            spawn_client(client_link, TunTcpConfig::default(), src, dst).unwrap();
        let tun_payload = b"cohost-tun-packet-echo";
        tokio::time::timeout(Duration::from_secs(8), async {
            stream.write_all(tun_payload).await.unwrap();
            stream.shutdown().await.unwrap();
            let mut got = Vec::new();
            stream.read_to_end(&mut got).await.unwrap();
            assert_eq!(got, tun_payload, "TUN packet flow echo mismatch");
            while core.snapshot().tasks_joined < 1 {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .unwrap();
        client
    });

    assert_eq!(
        socks5_tcp_echo_retry(socks_port, echo.port, b"cohost-socks-echo"),
        b"cohost-socks-echo"
    );
    assert_eq!(
        http_connect_echo_retry(mixed_port, echo.port, b"cohost-mixed-echo"),
        b"cohost-mixed-echo"
    );

    let report = rt.block_on(core.stop()).unwrap();
    assert!(report.cleanup_clean, "unexpected unclean TUN hub stop: {report:#?}");
    rt.block_on(tun_client.stop()).unwrap();
}
