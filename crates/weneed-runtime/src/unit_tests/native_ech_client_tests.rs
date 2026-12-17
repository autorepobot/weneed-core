// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::fs;
use std::io::{self, Read as _, Write as _};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::task::{Context, Poll, ready};
use std::thread;
use std::time::{Duration, Instant};

use base64ct::{Base64, Encoding};
use bytes::{Buf, Bytes};
use http::{Response, StatusCode};
use rcgen::{
    BasicConstraints, CertificateParams, CertifiedIssuer, ExtendedKeyUsagePurpose, IsCa, KeyPair,
    SanType,
};
use rustls::crypto::aws_lc_rs::hpke::ALL_SUPPORTED_SUITES;
use rustls::crypto::aws_lc_rs::sign::any_supported_type;
use rustls::crypto::hpke::HpkePrivateKey;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::server::{ResolvesServerCert, ServerEchConfig, ServerEchObservation};
use rustls::sign::CertifiedKey;
use rustls::{ServerConfig, ServerConnection, StreamOwned};
use serde_json::json;
use tokio::io::{AsyncBufReadExt as _, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::TcpStream as TokioTcpStream;
use weneed_config_adapter::parse_native_config_json;
use weneed_reality_server_flight::CancellationToken;
use weneed_routing_core::{DomainName, FirstAddress, ResolveQuery, Resolver};

use crate::config_driven_dns::{prepare_dns_plan_with_remote_and_quic, spawn_configured_network_with_platform};
use crate::rule_set_fetcher::{FetchOutcome, fetch_group};

#[cfg(feature = "transport-xhttp-h3")]
#[path = "ech_h3_split_tests.rs"]
mod ech_h3_split_tests;
use crate::{
    AllowAllSocketPolicy, ConfiguredCoreInstanceBuilder, CoreHostPolicy,
    CoreVlessClientConfig, GrpcCorePolicy, GrpcResponsePolicy, PlatformNetwork,
    PlatformNetworkCoverage, SocksHandshakePolicy, SocksListenerPolicy, SocksSessionPolicy,
};

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new(label: &str) -> Self {
        static SEQ: AtomicUsize = AtomicUsize::new(0);
        let id = SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "weneed-ech-test-{label}-{}-{id}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn permissive_platform() -> PlatformNetwork {
    PlatformNetwork::new(
        Arc::new(AllowAllSocketPolicy),
        PlatformNetworkCoverage::all(),
    )
}

fn test_policy() -> CoreHostPolicy {
    let poll = Duration::from_millis(10);
    let handshake = SocksHandshakePolicy::new(Duration::from_secs(8), poll).unwrap();
    let session = SocksSessionPolicy::new(handshake, Duration::from_secs(12), poll).unwrap();
    let listener = SocksListenerPolicy::new(16, 16, poll, Duration::from_secs(5), session).unwrap();
    CoreHostPolicy::new(8, listener, poll, poll, Duration::from_secs(8))
        .unwrap()
        .with_grpc(GrpcCorePolicy {
            response: GrpcResponsePolicy::Strict,
            rpc_timeout: None,
            idle_retention: Duration::from_secs(15),
            max_connections: 2,
            max_streams_per_connection: 16,
        })
}

fn pem_block(label: &str, der: &[u8]) -> String {
    use std::fmt::Write as _;
    let b64 = Base64::encode_string(der);
    let mut out = format!("-----BEGIN {label}-----\n");
    for chunk in b64.as_bytes().chunks(64) {
        out.push_str(std::str::from_utf8(chunk).unwrap());
        out.push('\n');
    }
    let _ = writeln!(out, "-----END {label}-----");
    out
}

fn pem_ech_list(raw: &[u8]) -> String {
    pem_block("ECH CONFIGS", raw)
}

fn pem_cert(der: &[u8]) -> String {
    pem_block("CERTIFICATE", der)
}

fn clone_sk(sk: &HpkePrivateKey) -> HpkePrivateKey {
    HpkePrivateKey::from(sk.secret_bytes().to_vec())
}

fn issue_ca(cn: &str) -> CertifiedIssuer<'static, KeyPair> {
    let mut p = CertificateParams::new(vec![]).unwrap();
    p.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    p.distinguished_name.push(rcgen::DnType::CommonName, cn);
    let key = KeyPair::generate().unwrap();
    CertifiedIssuer::self_signed(p, key).unwrap()
}

fn issue_leaf(
    issuer: &CertifiedIssuer<'static, KeyPair>,
    dns_names: &[&str],
    include_loopback_ip: bool,
) -> (CertifiedKey, CertificateDer<'static>, String, String) {
    let mut p = CertificateParams::new(
        dns_names.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>(),
    )
    .unwrap();
    if include_loopback_ip {
        p.subject_alt_names
            .push(SanType::IpAddress(IpAddr::V4(Ipv4Addr::LOCALHOST)));
    }
    p.extended_key_usages = vec![
        ExtendedKeyUsagePurpose::ServerAuth,
        ExtendedKeyUsagePurpose::ClientAuth,
    ];
    let key = KeyPair::generate().unwrap();
    let cert = p.signed_by(&key, issuer).unwrap();
    let cert_der = CertificateDer::from(cert.der().to_vec());
    let key_pem = pem_block("PRIVATE KEY", &key.serialize_der());
    let signing = any_supported_type(&PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
        key.serialize_der(),
    )))
    .unwrap();
    (
        CertifiedKey::new(vec![cert_der.clone()], signing),
        cert_der,
        pem_cert(cert.der().as_ref()),
        key_pem,
    )
}

fn new_ech_keypair(
    config_id: u8,
    public_name: &str,
) -> (Vec<u8>, rustls::crypto::hpke::HpkePrivateKey, &'static dyn rustls::crypto::hpke::Hpke) {
    let suite = ALL_SUPPORTED_SUITES[0];
    let (pk, sk) = suite.generate_key_pair().unwrap();
    let list = ServerEchConfig::encode_v18_config_list(
        config_id,
        suite,
        pk.0.as_ref(),
        32,
        public_name,
    )
    .unwrap();
    (list, sk, suite)
}

#[derive(Debug)]
struct MockSniCertResolver {
    inner_name: String,
    inner_ck: Arc<CertifiedKey>,
    outer_ck: Arc<CertifiedKey>,
}

impl ResolvesServerCert for MockSniCertResolver {
    fn resolve(&self, client_hello: rustls::server::ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        if client_hello
            .server_name()
            .is_some_and(|sni| sni.eq_ignore_ascii_case(&self.inner_name))
        {
            Some(Arc::clone(&self.inner_ck))
        } else {
            Some(Arc::clone(&self.outer_ck))
        }
    }
}

fn build_tls_server_config(
    _outer_name: &str,
    outer_ck: CertifiedKey,
    inner_name: &str,
    inner_ck: CertifiedKey,
    alpn: Vec<Vec<u8>>,
    ech: Option<Arc<ServerEchConfig>>,
) -> Arc<ServerConfig> {
    let resolver = MockSniCertResolver {
        inner_name: inner_name.to_owned(),
        inner_ck: Arc::new(inner_ck),
        outer_ck: Arc::new(outer_ck),
    };
    let mut cfg = ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_protocol_versions(&[&rustls::version::TLS13])
    .unwrap()
    .with_no_client_auth()
    .with_cert_resolver(Arc::new(resolver));
    cfg.alpn_protocols = alpn;
    cfg.ech_config = ech;
    Arc::new(cfg)
}

struct TcpShim<'a>(&'a TokioTcpStream);

impl io::Read for TcpShim<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.0.try_read(buf)
    }
}

impl io::Write for TcpShim<'_> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.0.try_write(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

struct AsyncMockTls {
    stream: TokioTcpStream,
    conn: ServerConnection,
    eof: bool,
    closed_notify: bool,
}

impl AsyncMockTls {
    fn drain_write(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while self.conn.wants_write() {
            match self.conn.write_tls(&mut TcpShim(&self.stream)) {
                Ok(0) => return Poll::Ready(Err(io::Error::from(io::ErrorKind::WriteZero))),
                Ok(_) => {}
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    ready!(self.stream.poll_write_ready(cx))?;
                }
                Err(e) => return Poll::Ready(Err(e)),
            }
        }
        Poll::Ready(Ok(()))
    }

    async fn handshake(&mut self) -> io::Result<()> {
        while self.conn.is_handshaking() {
            while self.conn.wants_write() {
                self.stream.writable().await?;
                match self.conn.write_tls(&mut TcpShim(&self.stream)) {
                    Ok(0) => return Err(io::Error::from(io::ErrorKind::WriteZero)),
                    Ok(_) => {}
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
                    Err(e) => return Err(e),
                }
            }
            if self.conn.wants_read() {
                self.stream.readable().await?;
                let AsyncMockTls { stream, conn, .. } = &mut *self;
            match conn.read_tls(&mut TcpShim(stream)) {
                    Ok(0) => return Err(io::Error::from(io::ErrorKind::UnexpectedEof)),
                    Ok(_) => {
                        self.conn.process_new_packets().map_err(io::Error::other)?;
                    }
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
                    Err(e) => return Err(e),
                }
            }
        }
        while self.conn.wants_write() {
            self.stream.writable().await?;
            match self.conn.write_tls(&mut TcpShim(&self.stream)) {
                Ok(0) => return Err(io::Error::from(io::ErrorKind::WriteZero)),
                Ok(_) => {}
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
                Err(e) => return Err(e),
            }
        }
        Ok(())
    }
}

impl AsyncRead for AsyncMockTls {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        loop {
            match self.conn.reader().read(buf.initialize_unfilled()) {
                Ok(0) => return Poll::Ready(Ok(())),
                Ok(n) => {
                    buf.advance(n);
                    return Poll::Ready(Ok(()));
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
                Err(e) => return Poll::Ready(Err(e)),
            }
            if self.eof {
                return Poll::Ready(Ok(()));
            }
            if self.conn.wants_write() {
                let _ = self.drain_write(cx)?;
            }
            let AsyncMockTls { stream, conn, .. } = &mut *self;
            match conn.read_tls(&mut TcpShim(stream)) {
                Ok(0) => {
                    self.eof = true;
                    return Poll::Ready(Ok(()));
                }
                Ok(_) => {
                    self.conn.process_new_packets().map_err(io::Error::other)?;
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    ready!(self.stream.poll_read_ready(cx))?;
                }
                Err(e) => return Poll::Ready(Err(e)),
            }
        }
    }
}

impl AsyncWrite for AsyncMockTls {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let written = match self.conn.writer().write(buf) {
            Ok(n) => n,
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                ready!(self.drain_write(cx))?;
                self.conn.writer().write(buf)?
            }
            Err(e) => return Poll::Ready(Err(e)),
        };
        let _ = self.drain_write(cx)?;
        Poll::Ready(Ok(written))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        ready!(self.drain_write(cx))?;
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if !self.closed_notify {
            self.conn.send_close_notify();
            self.closed_notify = true;
        }
        ready!(self.drain_write(cx))?;
        Pin::new(&mut self.stream).poll_shutdown(cx)
    }
}

fn spawn_echo_server() -> (SocketAddr, Arc<AtomicBool>, thread::JoinHandle<()>) {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let addr = listener.local_addr().unwrap();
    listener.set_nonblocking(true).unwrap();
    let stop = Arc::new(AtomicBool::new(false));
    let stop_flag = Arc::clone(&stop);
    let handle = thread::spawn(move || {
        while !stop_flag.load(Ordering::Acquire) {
            match listener.accept() {
                Ok((mut s, _)) => {
                    s.set_nonblocking(false).unwrap();
                    let _ = s.set_read_timeout(Some(Duration::from_secs(3)));
                    let _ = s.set_write_timeout(Some(Duration::from_secs(3)));
                    thread::spawn(move || {
                        let mut buf = [0u8; 1024];
                        while let Ok(n) = s.read(&mut buf) {
                            if n == 0 {
                                break;
                            }
                            if s.write_all(&buf[..n]).is_err() {
                                break;
                            }
                        }
                    });
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(10));
                }
                Err(_) => break,
            }
        }
    });
    (addr, stop, handle)
}

fn socks5_connect_and_echo(socks_addr: SocketAddr, target: SocketAddr, payload: &[u8]) -> io::Result<Vec<u8>> {
    let mut stream = TcpStream::connect_timeout(&socks_addr, Duration::from_secs(4))?;
    stream.set_read_timeout(Some(Duration::from_secs(5)))?;
    stream.set_write_timeout(Some(Duration::from_secs(5)))?;
    stream.write_all(&[0x05, 0x01, 0x00])?;
    let mut greet = [0u8; 2];
    stream.read_exact(&mut greet)?;
    if greet != [0x05, 0x00] {
        return Err(io::Error::other("SOCKS5 greeting rejected"));
    }
    let IpAddr::V4(ip) = target.ip() else {
        unreachable!();
    };
    let mut req = vec![0x05, 0x01, 0x00, 0x01];
    req.extend_from_slice(&ip.octets());
    req.extend_from_slice(&target.port().to_be_bytes());
    stream.write_all(&req)?;
    let mut rep = [0u8; 10];
    stream.read_exact(&mut rep)?;
    if rep[1] != 0x00 {
        return Err(io::Error::new(io::ErrorKind::ConnectionRefused, format!("SOCKS5 rep={}", rep[1])));
    }
    stream.write_all(payload)?;
    stream.flush()?;
    let mut out = vec![0u8; payload.len()];
    stream.read_exact(&mut out)?;
    Ok(out)
}

fn spawn_http_connect_ech_server(
    cfg_slot: Arc<RwLock<Arc<ServerConfig>>>,
) -> (SocketAddr, Arc<AtomicBool>, thread::JoinHandle<()>) {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let addr = listener.local_addr().unwrap();
    listener.set_nonblocking(true).unwrap();
    let stop = Arc::new(AtomicBool::new(false));
    let stop_flag = Arc::clone(&stop);
    let handle = thread::spawn(move || {
        while !stop_flag.load(Ordering::Acquire) {
            match listener.accept() {
                Ok((stream, _)) => {
                    stream.set_nonblocking(false).unwrap();
                    let _ = stream.set_read_timeout(Some(Duration::from_secs(4)));
                    let _ = stream.set_write_timeout(Some(Duration::from_secs(4)));
                    let cfg = Arc::clone(&cfg_slot.read().unwrap());
                    thread::spawn(move || {
                        let Ok(conn) = ServerConnection::new(cfg) else { return };
                        let mut tls = StreamOwned::new(conn, stream);
                        let mut hdrs = Vec::new();
                        let mut buf = [0u8; 1];
                        while hdrs.len() < 4096 {
                            match tls.read(&mut buf) {
                                Ok(0) | Err(_) => return,
                                Ok(_) => {
                                    hdrs.push(buf[0]);
                                    if hdrs.ends_with(b"\r\n\r\n") {
                                        break;
                                    }
                                }
                            }
                        }
                        let text = String::from_utf8_lossy(&hdrs);
                        let first = text.lines().next().unwrap_or("");
                        let mut parts = first.split_whitespace();
                        if parts.next() != Some("CONNECT") {
                            let _ = tls.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 15\r\n\r\n198.51.100.0/24\n");
                            let _ = tls.flush();
                            return;
                        }
                        let Ok(target) = parts.next().unwrap_or("").parse::<SocketAddr>() else { return };
                        let Ok(mut upstream) = TcpStream::connect_timeout(&target, Duration::from_secs(3)) else { return };
                        let _ = upstream.set_read_timeout(Some(Duration::from_secs(4)));
                        if tls.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n").is_err() || tls.flush().is_err() {
                            return;
                        }
                        let _ = tls.get_mut().set_nonblocking(true);
                        let _ = upstream.set_nonblocking(true);
                        let mut cbuf = [0u8; 1024];
                        let mut ubuf = [0u8; 1024];
                        let deadline = Instant::now() + Duration::from_secs(5);
                        while Instant::now() < deadline {
                            let mut progressed = false;
                            match tls.read(&mut cbuf) {
                                Ok(0) => break,
                                Ok(n) => {
                                    let _ = upstream.write_all(&cbuf[..n]);
                                    progressed = true;
                                }
                                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
                                Err(_) => break,
                            }
                            match upstream.read(&mut ubuf) {
                                Ok(0) => break,
                                Ok(n) => {
                                    let _ = tls.write_all(&ubuf[..n]);
                                    let _ = tls.flush();
                                    progressed = true;
                                }
                                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
                                Err(_) => break,
                            }
                            if !progressed {
                                thread::sleep(Duration::from_millis(5));
                            }
                        }
                    });
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(10));
                }
                Err(_) => break,
            }
        }
    });
    (addr, stop, handle)
}

#[derive(Clone)]
enum MockDnsReply {
    PriorityHttps { high_prio_dead: Vec<u8>, low_prio_active: Vec<u8>, ip: [u8; 4] },
    Empty,
    Nxdomain,
    Servfail,
}

fn spawn_udp_ech_dns(
    mode: Arc<Mutex<MockDnsReply>>,
) -> (SocketAddr, Arc<AtomicBool>, thread::JoinHandle<()>) {
    let udp = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let addr = udp.local_addr().unwrap();
    udp.set_nonblocking(true).unwrap();
    let stop = Arc::new(AtomicBool::new(false));
    let stop_flag = Arc::clone(&stop);
    let handle = thread::spawn(move || {
        let mut buf = [0u8; 2048];
        while !stop_flag.load(Ordering::Acquire) {
            match udp.recv_from(&mut buf) {
                Ok((len, peer)) => {
                    if let Some(resp) = encode_mock_dns_response(&buf[..len], &mode.lock().unwrap()) {
                        let _ = udp.send_to(&resp, peer);
                    }
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(5));
                }
                Err(_) => break,
            }
        }
    });
    (addr, stop, handle)
}

fn encode_mock_dns_response(query: &[u8], mode: &MockDnsReply) -> Option<Vec<u8>> {
    if query.len() < 12 || u16::from_be_bytes([query[4], query[5]]) == 0 {
        return None;
    }
    let mut pos = 12usize;
    while pos < query.len() {
        let l = usize::from(query[pos]);
        pos += 1;
        if l == 0 {
            break;
        }
        if pos + l > query.len() {
            return None;
        }
        pos += l;
    }
    if pos + 4 > query.len() {
        return None;
    }
    let qtype = u16::from_be_bytes([query[pos], query[pos + 1]]);
    let q_end = pos + 4;

    let mut out = Vec::with_capacity(512);
    out.extend_from_slice(&query[..2]);
    let rcode: u16 = match mode {
        MockDnsReply::PriorityHttps { .. } | MockDnsReply::Empty => 0,
        MockDnsReply::Nxdomain => 3,
        MockDnsReply::Servfail => 2,
    };
    out.extend_from_slice(&(0x8180u16 | rcode).to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes());
    let mut ancount = 0u16;
    let mut answers = Vec::new();
    if let MockDnsReply::PriorityHttps {
        high_prio_dead,
        low_prio_active,
        ip,
    } = mode
    {
        if qtype == 65 {
            ancount = 2;
            for (prio, ech) in [(20u16, high_prio_dead), (10u16, low_prio_active)] {
                let mut rdata = Vec::new();
                rdata.extend_from_slice(&prio.to_be_bytes());
                rdata.push(0);
                rdata.extend_from_slice(&5u16.to_be_bytes());
                rdata.extend_from_slice(&u16::try_from(ech.len()).unwrap().to_be_bytes());
                rdata.extend_from_slice(ech);
                answers.extend_from_slice(&[0xc0, 0x0c]);
                answers.extend_from_slice(&65u16.to_be_bytes());
                answers.extend_from_slice(&1u16.to_be_bytes());
                answers.extend_from_slice(&60u32.to_be_bytes());
                answers.extend_from_slice(&u16::try_from(rdata.len()).unwrap().to_be_bytes());
                answers.extend_from_slice(&rdata);
            }
        } else if qtype == 1 {
            ancount = 1;
            answers.extend_from_slice(&[0xc0, 0x0c]);
            answers.extend_from_slice(&1u16.to_be_bytes());
            answers.extend_from_slice(&1u16.to_be_bytes());
            answers.extend_from_slice(&60u32.to_be_bytes());
            answers.extend_from_slice(&4u16.to_be_bytes());
            answers.extend_from_slice(ip);
        }
    }
    out.extend_from_slice(&ancount.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(&query[12..q_end]);
    out.extend_from_slice(&answers);
    Some(out)
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "end-to-end ECH static formats and file autoReload integration test"
)]
fn ech_static_formats_and_file_autoreload() {
    let dir = TempDirGuard::new("static-reload");
    let ca = issue_ca("ECH Test CA");
    let (primary_outer_ck, _, _, _) = issue_leaf(&ca, &["outer-a.example"], false);
    let (rotated_outer_ck, _, _, _) = issue_leaf(&ca, &["outer-b.example"], false);
    let (inner_ck, _, _, _) = issue_leaf(&ca, &["secret.example"], false);

    let (primary_ech_bytes, primary_sk, primary_suite) = new_ech_keypair(17, "outer-a.example");
    let (rotated_ech_bytes, rotated_sk, rotated_suite) = new_ech_keypair(18, "outer-b.example");

    let obs: Arc<Mutex<Vec<ServerEchObservation>>> = Arc::new(Mutex::new(Vec::new()));
    let make_srv_cfg = |outer_name: &str, outer_ck: CertifiedKey, list: &[u8], sk: rustls::crypto::hpke::HpkePrivateKey, suite: &'static dyn rustls::crypto::hpke::Hpke| {
        let obs_cb = Arc::clone(&obs);
        let server_ech = Arc::new(
            ServerEchConfig::from_config_list_bytes(
                list,
                suite,
                sk,
                Some(list),
                Some(Arc::new(move |o: &ServerEchObservation| {
                    obs_cb.lock().unwrap().push(o.clone());
                })),
            )
            .unwrap(),
        );
        build_tls_server_config(
            outer_name,
            outer_ck,
            "secret.example",
            inner_ck.clone(),
            vec![b"http/1.1".to_vec()],
            Some(server_ech),
        )
    };

    let cfg_slot = Arc::new(RwLock::new(make_srv_cfg(
        "outer-a.example",
        primary_outer_ck,
        &primary_ech_bytes,
        primary_sk,
        primary_suite,
    )));
    let (proxy_addr, proxy_stop, proxy_join) = spawn_http_connect_ech_server(Arc::clone(&cfg_slot));
    let (echo_addr, echo_stop, echo_join) = spawn_echo_server();

    let ech_file = dir.0.join("ech-live.pem");
    let ca_file = dir.0.join("ca.pem");
    fs::write(&ca_file, pem_cert(ca.der().as_ref())).unwrap();
    fs::write(&ech_file, pem_ech_list(&primary_ech_bytes)).unwrap();

    // Test static Base64, RFC 9934 PEM, and sing-box PEM variants plus StaticFile autoReload.
    let pem_rfc = pem_ech_list(&primary_ech_bytes);
    let b64_raw = Base64::encode_string(&primary_ech_bytes);
    let socks_base: u16 = 18410;
    let cfg = json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "inbound": [
            {"tag": "in-b64", "protocol": "socks", "listen": {"address": "127.0.0.1", "port": socks_base}, "settings": {"udpRelay": false}},
            {"tag": "in-pem", "protocol": "socks", "listen": {"address": "127.0.0.1", "port": socks_base + 1}, "settings": {"udpRelay": false}},
            {"tag": "in-file", "protocol": "socks", "listen": {"address": "127.0.0.1", "port": socks_base + 2}, "settings": {"udpRelay": false}}
        ],
        "outbound": [
            {
                "tag": "out-b64", "protocol": "http",
                "server": {"address": "127.0.0.1", "port": proxy_addr.port()},
                "security": {"type": "tls", "settings": {"serverName": "secret.example", "trust": {"caCertFiles": [ca_file.to_string_lossy()]}, "ech": {"enabled": true, "config": b64_raw}}}
            },
            {
                "tag": "out-pem", "protocol": "http",
                "server": {"address": "127.0.0.1", "port": proxy_addr.port()},
                "security": {"type": "tls", "settings": {"serverName": "secret.example", "trust": {"caCertFiles": [ca_file.to_string_lossy()]}, "ech": {"enabled": true, "config": pem_rfc}}}
            },
            {
                "tag": "out-file", "protocol": "http",
                "server": {"address": "127.0.0.1", "port": proxy_addr.port()},
                "security": {"type": "tls", "settings": {"serverName": "secret.example", "trust": {"caCertFiles": [ca_file.to_string_lossy()]}, "ech": {"enabled": true, "configFile": ech_file.to_string_lossy(), "autoReload": true}}}
            }
        ],
        "route": {
            "rules": [
                {"when": {"inbound": ["in-b64"]}, "action": {"type": "route", "outbound": "out-b64"}},
                {"when": {"inbound": ["in-pem"]}, "action": {"type": "route", "outbound": "out-pem"}}
            ],
            "final": "out-file"
        }
    });

    let plan = parse_native_config_json(&cfg.to_string()).unwrap();
    let prepared = ConfiguredCoreInstanceBuilder::new(plan, FirstAddress, permissive_platform(), test_policy())
        .with_vless_client(CoreVlessClientConfig::standard(None).unwrap())
        .prepare()
        .unwrap();
    let core = prepared.start().unwrap();
    let addrs = core.listener_addrs().to_vec();

    assert_eq!(socks5_connect_and_echo(addrs[0], echo_addr, b"b64-ok").unwrap(), b"b64-ok");
    assert_eq!(socks5_connect_and_echo(addrs[1], echo_addr, b"pem-ok").unwrap(), b"pem-ok");
    assert_eq!(socks5_connect_and_echo(addrs[2], echo_addr, b"file-a").unwrap(), b"file-a");

    let gen_before = core.control().resource_reload_snapshot().tls_auth_gen;

    // Write corrupt content -> autoReload must retain key_a and keep working.
    fs::write(&ech_file, "NOT-VALID-ECH").unwrap();
    thread::sleep(Duration::from_millis(350));
    assert_eq!(core.control().resource_reload_snapshot().tls_auth_gen, gen_before);
    assert_eq!(socks5_connect_and_echo(addrs[2], echo_addr, b"still-a").unwrap(), b"still-a");

    // Rotate to key_b on disk and server -> tls_auth_gen bumps and outer_sni switches to outer-b.example.
    *cfg_slot.write().unwrap() = make_srv_cfg(
        "outer-b.example",
        rotated_outer_ck,
        &rotated_ech_bytes,
        rotated_sk,
        rotated_suite,
    );
    fs::write(&ech_file, pem_ech_list(&rotated_ech_bytes)).unwrap();
    let deadline = Instant::now() + Duration::from_secs(3);
    while core.control().resource_reload_snapshot().tls_auth_gen <= gen_before && Instant::now() < deadline {
        thread::sleep(Duration::from_millis(40));
    }
    assert!(core.control().resource_reload_snapshot().tls_auth_gen > gen_before);
    assert_eq!(socks5_connect_and_echo(addrs[2], echo_addr, b"file-b").unwrap(), b"file-b");

    let recorded = obs.lock().unwrap();
    assert!(recorded.len() >= 5);
    assert!(recorded.iter().all(|o| o.accepted && o.inner_sni.as_deref() == Some("secret.example")));
    assert_eq!(recorded.last().unwrap().outer_sni.as_deref(), Some("outer-b.example"));

    core.shutdown().unwrap();
    proxy_stop.store(true, Ordering::Release);
    echo_stop.store(true, Ordering::Release);
    let _ = proxy_join.join();
    let _ = echo_join.join();
}

#[test]
fn ech_outer_alpn_three_state_matrix() {
    let dir = TempDirGuard::new("outer-alpn");
    let ca = issue_ca("Outer ALPN CA");
    let (outer_ck, _, _, _) = issue_leaf(&ca, &["outer.example"], false);
    let (inner_ck, _, _, _) = issue_leaf(&ca, &["secret.example"], false);
    let (ech_bytes, sk, suite) = new_ech_keypair(21, "outer.example");

    let obs: Arc<Mutex<Vec<ServerEchObservation>>> = Arc::new(Mutex::new(Vec::new()));
    let obs_cb = Arc::clone(&obs);
    let server_ech = Arc::new(
        ServerEchConfig::from_config_list_bytes(
            &ech_bytes,
            suite,
            sk,
            Some(&ech_bytes),
            Some(Arc::new(move |o: &ServerEchObservation| {
                obs_cb.lock().unwrap().push(o.clone());
            })),
        )
        .unwrap(),
    );
    let srv_cfg = build_tls_server_config(
        "outer.example",
        outer_ck,
        "secret.example",
        inner_ck,
        vec![b"http/1.1".to_vec()],
        Some(server_ech),
    );
    let (proxy_addr, proxy_stop, proxy_join) =
        spawn_http_connect_ech_server(Arc::new(RwLock::new(srv_cfg)));
    let (echo_addr, echo_stop, echo_join) = spawn_echo_server();

    let ca_file = dir.0.join("ca.pem");
    fs::write(&ca_file, pem_cert(ca.der().as_ref())).unwrap();
    let b64 = Base64::encode_string(&ech_bytes);

    let cfg = json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "inbound": [
            {"tag": "in-def", "protocol": "socks", "listen": {"address": "127.0.0.1", "port": 18420}, "settings": {"udpRelay": false}},
            {"tag": "in-omit", "protocol": "socks", "listen": {"address": "127.0.0.1", "port": 18421}, "settings": {"udpRelay": false}},
            {"tag": "in-exp", "protocol": "socks", "listen": {"address": "127.0.0.1", "port": 18422}, "settings": {"udpRelay": false}}
        ],
        "outbound": [
            {
                "tag": "out-def", "protocol": "http",
                "server": {"address": "127.0.0.1", "port": proxy_addr.port()},
                "security": {"type": "tls", "settings": {"serverName": "secret.example", "trust": {"caCertFiles": [ca_file.to_string_lossy()]}, "ech": {"enabled": true, "config": b64}}}
            },
            {
                "tag": "out-omit", "protocol": "http",
                "server": {"address": "127.0.0.1", "port": proxy_addr.port()},
                "security": {"type": "tls", "settings": {"serverName": "secret.example", "trust": {"caCertFiles": [ca_file.to_string_lossy()]}, "ech": {"enabled": true, "config": b64, "outerAlpn": []}}}
            },
            {
                "tag": "out-exp", "protocol": "http",
                "server": {"address": "127.0.0.1", "port": proxy_addr.port()},
                "security": {"type": "tls", "settings": {"serverName": "secret.example", "trust": {"caCertFiles": [ca_file.to_string_lossy()]}, "ech": {"enabled": true, "config": b64, "outerAlpn": ["h3", "http/1.1"]}}}
            }
        ],
        "route": {
            "rules": [
                {"when": {"inbound": ["in-def"]}, "action": {"type": "route", "outbound": "out-def"}},
                {"when": {"inbound": ["in-omit"]}, "action": {"type": "route", "outbound": "out-omit"}}
            ],
            "final": "out-exp"
        }
    });

    let plan = parse_native_config_json(&cfg.to_string()).unwrap();
    let prepared = ConfiguredCoreInstanceBuilder::new(plan, FirstAddress, permissive_platform(), test_policy())
        .with_vless_client(CoreVlessClientConfig::standard(None).unwrap())
        .prepare()
        .unwrap();
    let core = prepared.start().unwrap();
    let addrs = core.listener_addrs().to_vec();

    assert_eq!(socks5_connect_and_echo(addrs[0], echo_addr, b"def").unwrap(), b"def");
    assert_eq!(socks5_connect_and_echo(addrs[1], echo_addr, b"omit").unwrap(), b"omit");
    assert_eq!(socks5_connect_and_echo(addrs[2], echo_addr, b"exp").unwrap(), b"exp");

    let recorded = obs.lock().unwrap();
    assert_eq!(recorded.len(), 3);
    assert!(recorded.iter().all(|o| o.accepted && o.inner_alpn == vec![b"http/1.1".to_vec()]));
    // Route B: omitted outerAlpn follows the inner ALPN and compresses ALPN (16) into 0xfd00.
    assert_eq!(recorded[0].outer_alpn, vec![b"http/1.1".to_vec()]);
    assert!(recorded[0].inner_outer_extension_refs.contains(&16));
    assert!(
        recorded[1].outer_alpn.is_empty(),
        "expected empty outer_alpn, got: {:?}",
        recorded[1].outer_alpn
    );
    assert!(!recorded[1].inner_outer_extension_refs.contains(&16));
    assert_eq!(recorded[2].outer_alpn, vec![b"h3".to_vec(), b"http/1.1".to_vec()]);
    assert!(!recorded[2].inner_outer_extension_refs.contains(&16));

    core.shutdown().unwrap();
    proxy_stop.store(true, Ordering::Release);
    echo_stop.store(true, Ordering::Release);
    let _ = proxy_join.join();
    let _ = echo_join.join();
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "end-to-end ECH dynamic DNS HTTPS record priority and fallback matrix test"
)]
fn ech_dynamic_dns_https_and_fallback_matrix() {
    let dir = TempDirGuard::new("dyn-dns");
    let ca = issue_ca("Dynamic DNS ECH CA");
    let (outer_ck, _, _, _) = issue_leaf(&ca, &["outer.example"], false);
    let (inner_ck, _, _, _) = issue_leaf(&ca, &["secret.example"], false);
    let (active_ech, sk, suite) = new_ech_keypair(31, "outer.example");
    let (dead_ech, _, _) = new_ech_keypair(99, "dead.example");

    let dns_mode = Arc::new(Mutex::new(MockDnsReply::PriorityHttps {
        high_prio_dead: dead_ech.clone(),
        low_prio_active: active_ech.clone(),
        ip: [127, 0, 0, 1],
    }));
    let (dns_addr, dns_stop, dns_join) = spawn_udp_ech_dns(Arc::clone(&dns_mode));

    let obs: Arc<Mutex<Vec<ServerEchObservation>>> = Arc::new(Mutex::new(Vec::new()));
    let conn_count = Arc::new(AtomicUsize::new(0));
    let obs_cb = Arc::clone(&obs);
    let server_ech = Arc::new(
        ServerEchConfig::from_config_list_bytes(
            &active_ech,
            suite,
            sk,
            Some(&active_ech),
            Some(Arc::new(move |o: &ServerEchObservation| {
                obs_cb.lock().unwrap().push(o.clone());
            })),
        )
        .unwrap(),
    );

    let srv_cfg = build_tls_server_config(
        "outer.example",
        outer_ck,
        "secret.example",
        inner_ck,
        vec![b"http/1.1".to_vec()],
        Some(server_ech),
    );

    let srv_cfg_c = Arc::clone(&srv_cfg);
    let conn_count_c = Arc::clone(&conn_count);
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let https_addr = listener.local_addr().unwrap();
    listener.set_nonblocking(true).unwrap();
    let srv_stop = Arc::new(AtomicBool::new(false));
    let srv_stop_c = Arc::clone(&srv_stop);
    let srv_join = thread::spawn(move || {
        while !srv_stop_c.load(Ordering::Acquire) {
            match listener.accept() {
                Ok((s, _)) => {
                    conn_count_c.fetch_add(1, Ordering::AcqRel);
                    s.set_nonblocking(false).unwrap();
                    let _ = s.set_read_timeout(Some(Duration::from_secs(3)));
                    let cfg = Arc::clone(&srv_cfg_c);
                    thread::spawn(move || {
                        if let Ok(conn) = ServerConnection::new(cfg) {
                            let mut tls = StreamOwned::new(conn, s);
                            let mut b = [0u8; 64];
                            let _ = tls.read(&mut b);
                            let _ = tls.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 15\r\n\r\n198.51.100.0/24\n");
                            let _ = tls.flush();
                        }
                    });
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => thread::sleep(Duration::from_millis(5)),
                Err(_) => break,
            }
        }
    });

    let ca_file = dir.0.join("ca.pem");
    fs::write(&ca_file, pem_cert(ca.der().as_ref())).unwrap();

    let cfg = json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "inbound": [
            {"tag": "in-strict", "protocol": "socks", "listen": {"address": "127.0.0.1", "port": 18430}, "settings": {"udpRelay": false}},
            {"tag": "in-fb", "protocol": "socks", "listen": {"address": "127.0.0.1", "port": 18431}, "settings": {"udpRelay": false}}
        ],
        "dns": {
            "cache": {"enabled": false},
            "resolvers": [
                {"tag": "udp-ech", "type": "udp", "server": {"address": "127.0.0.1", "port": dns_addr.port()}}
            ],
            "final": "udp-ech"
        },
        "outbound": [
            {
                "tag": "out-strict", "protocol": "http",
                "server": {"address": "127.0.0.1", "port": https_addr.port()},
                "security": {"type": "tls", "settings": {
                    "serverName": "secret.example",
                    "trust": {"caCertFiles": [ca_file.to_string_lossy()]},
                    "ech": {"enabled": true, "queryServerName": "secret.example", "domainResolver": "udp-ech", "allowNoRecordFallback": false}
                }}
            },
            {
                "tag": "out-fb", "protocol": "http",
                "server": {"address": "127.0.0.1", "port": https_addr.port()},
                "security": {"type": "tls", "settings": {
                    "serverName": "secret.example",
                    "trust": {"caCertFiles": [ca_file.to_string_lossy()]},
                    "ech": {"enabled": true, "queryServerName": "secret.example", "domainResolver": "udp-ech", "allowNoRecordFallback": true}
                }}
            }
        ],
        "route": {
            "rules": [{"when": {"inbound": ["in-strict"]}, "action": {"type": "route", "outbound": "out-strict"}}],
            "final": "out-fb"
        }
    });

    let plan = parse_native_config_json(&cfg.to_string()).unwrap();
    let prepared_dns = prepare_dns_plan_with_remote_and_quic(plan.dns(), plan.quic()).unwrap();
    let platform = permissive_platform();
    let parts = spawn_configured_network_with_platform(&prepared_dns, platform.clone()).unwrap();
    let registry =
        crate::live_reload::LiveReloadRegistry::new(&weneed_config_adapter::NativeTrustPlan::default())
            .unwrap();
    registry.set_ech_dns_backend(Arc::new(parts.resolver.clone()));
    let _scope = crate::live_reload::enter_prepare_scope(&registry);

    let mk_ech = |out_idx: usize| -> crate::ech_client::PreparedClientEch {
        let weneed_config_adapter::StreamSecurityPlan::Tls(tls) =
            plan.outbounds()[out_idx].stream().unwrap().security()
        else {
            panic!()
        };
        crate::ech_client::PreparedClientEch::prepare_raw(tls.raw_client().unwrap(), None, false, false)
            .unwrap()
            .unwrap()
    };
    let strict_ech = mk_ech(0);
    let fb_ech = mk_ech(1);
    let weneed_config_adapter::StreamSecurityPlan::Tls(strict_tls) =
        plan.outbounds()[0].stream().unwrap().security()
    else {
        panic!()
    };
    let base_tls = crate::raw_tls_config::prepared_client(strict_tls.raw_client().unwrap()).unwrap();
    let deadline = || Instant::now() + Duration::from_secs(4);
    let server_name: rustls::pki_types::ServerName<'static> = "secret.example".try_into().unwrap();

    // 1. Priority-sorted HTTPS (prio=10 chosen BEFORE prio=20 dead config) -> connects & ECH accepted!
    let a1 = strict_ech.resolve_sync(&base_tls, deadline()).unwrap();
    let sock = TcpStream::connect(https_addr).unwrap();
    let conn = rustls::ClientConnection::new(a1.config, server_name.clone()).unwrap();
    let mut io1 = StreamOwned::new(conn, sock);
    io1.write_all(b"GET / HTTP/1.1\r\nHost: secret.example\r\n\r\n").unwrap();
    let mut tmp = [0u8; 64];
    let _ = io1.read(&mut tmp).unwrap();
    assert!(obs.lock().unwrap().last().unwrap().accepted);

    // 2. Empty (rcode=0) and NXDOMAIN (rcode=3): strict rejects; fallback connects plaintext without ECH!
    for mode in [MockDnsReply::Empty, MockDnsReply::Nxdomain] {
        *dns_mode.lock().unwrap() = mode;
        let before_hits = conn_count.load(Ordering::Acquire);
        assert!(strict_ech.resolve_sync(&base_tls, deadline()).is_err());
        assert_eq!(conn_count.load(Ordering::Acquire), before_hits);

        let fb_attempt = fb_ech.resolve_sync(&base_tls, deadline()).unwrap();
        let sock = TcpStream::connect(https_addr).unwrap();
        let conn = rustls::ClientConnection::new(fb_attempt.config, server_name.clone()).unwrap();
        let mut io = StreamOwned::new(conn, sock);
        io.write_all(b"GET / HTTP/1.1\r\nHost: secret.example\r\n\r\n").unwrap();
        let _ = io.read(&mut tmp).unwrap();
        assert_eq!(conn_count.load(Ordering::Acquire), before_hits + 1);
    }

    // 3. SERVFAIL (rcode=2): even allowNoRecordFallback=true MUST fail closed!
    *dns_mode.lock().unwrap() = MockDnsReply::Servfail;
    let before_hits = conn_count.load(Ordering::Acquire);
    assert!(fb_ech.resolve_sync(&base_tls, deadline()).is_err());
    assert!(strict_ech.resolve_sync(&base_tls, deadline()).is_err());
    assert_eq!(conn_count.load(Ordering::Acquire), before_hits);

    parts.owner.finish().unwrap();
    srv_stop.store(true, Ordering::Release);
    dns_stop.store(true, Ordering::Release);
    let _ = srv_join.join();
    let _ = dns_join.join();
}

fn spawn_https_ruleset_server(
    cfg: Arc<ServerConfig>,
    body: &'static [u8],
    redirect_to: Option<String>,
) -> (SocketAddr, Arc<AtomicBool>, thread::JoinHandle<()>) {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let addr = listener.local_addr().unwrap();
    listener.set_nonblocking(true).unwrap();
    let stop = Arc::new(AtomicBool::new(false));
    let stop_flag = Arc::clone(&stop);
    let handle = thread::spawn(move || {
        while !stop_flag.load(Ordering::Acquire) {
            match listener.accept() {
                Ok((s, _)) => {
                    s.set_nonblocking(false).unwrap();
                    let _ = s.set_read_timeout(Some(Duration::from_secs(4)));
                    let cfg = Arc::clone(&cfg);
                    let redir = redirect_to.clone();
                    thread::spawn(move || {
                        let Ok(conn) = ServerConnection::new(cfg) else { return };
                        let mut tls = StreamOwned::new(conn, s);
                        let mut hdrs = Vec::new();
                        let mut b = [0u8; 1];
                        while hdrs.len() < 4096 {
                            match tls.read(&mut b) {
                                Ok(0) | Err(_) => return,
                                Ok(_) => {
                                    hdrs.push(b[0]);
                                    if hdrs.ends_with(b"\r\n\r\n") {
                                        break;
                                    }
                                }
                            }
                        }
                        if let Some(loc) = redir {
                            let resp = format!(
                                "HTTP/1.1 302 Found\r\nLocation: {loc}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                            );
                            let _ = tls.write_all(resp.as_bytes());
                        } else {
                            let resp = format!(
                                "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                                body.len()
                            );
                            let _ = tls.write_all(resp.as_bytes());
                            let _ = tls.write_all(body);
                        }
                        let _ = tls.flush();
                    });
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => thread::sleep(Duration::from_millis(5)),
                Err(_) => break,
            }
        }
    });
    (addr, stop, handle)
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "end-to-end ECH retry_configs CA trust and fail-closed verification matrix"
)]
fn ech_retry_configs_ca_trust_and_fail_closed() {
    let dir = TempDirGuard::new("retry-trust");
    let trusted_ca = issue_ca("Trusted Retry CA");
    let rogue_ca = issue_ca("Untrusted Outer CA");

    let (outer_trusted_ck, _, _, _) = issue_leaf(&trusted_ca, &["outer.example"], false);
    let (outer_untrusted_ck, _, _, _) = issue_leaf(&rogue_ca, &["outer.example"], false);
    let (outer_bad_san_ck, _, _, _) = issue_leaf(&trusted_ca, &["wrong-san.example"], false);
    let (inner_ck, inner_der, _, _) = issue_leaf(&trusted_ca, &["secret.example"], false);
    let (inner_override_ck, _, _, _) = issue_leaf(&trusted_ca, &["inner-san.example"], false);

    let (active_ech, active_sk, suite) = new_ech_keypair(41, "outer.example");
    let (wrong_ech, _, _) = new_ech_keypair(99, "outer.example");

    let run_ruleset_case = |outer_name: &str,
                            outer_ck: CertifiedKey,
                            inner_name: &str,
                            inner_cert: CertifiedKey,
                            tls_json: serde_json::Value,
                            ech_cfg: &[u8]|
     -> (Result<FetchOutcome, _>, Vec<ServerEchObservation>) {
        let obs = Arc::new(Mutex::new(Vec::new()));
        let obs_cb = Arc::clone(&obs);
        let server_ech = Arc::new(
            ServerEchConfig::from_config_list_bytes(
                &active_ech,
                suite,
                clone_sk(&active_sk),
                Some(&active_ech),
                Some(Arc::new(move |o: &ServerEchObservation| {
                    obs_cb.lock().unwrap().push(o.clone());
                })),
            )
            .unwrap(),
        );
        let srv_cfg = build_tls_server_config(
            outer_name,
            outer_ck,
            inner_name,
            inner_cert,
            vec![b"http/1.1".to_vec()],
            Some(server_ech),
        );
        let (addr, stop, join) =
            spawn_https_ruleset_server(srv_cfg, b"198.51.100.0/24\n", None);
        let mut tls_obj = tls_json.as_object().unwrap().clone();
        let ech_val = json!({"enabled": true, "config": Base64::encode_string(ech_cfg)});
        tls_obj.insert("ech".to_owned(), ech_val);
        let cfg = json!({
            "general": {"schema": {"major": 1, "minor": 0}},
            "ruleSets": [{
                "tag": "rs", "type": "remote",
                "settings": {
                    "url": format!("https://127.0.0.1:{}/list.txt", addr.port()),
                    "format": "textIp",
                    "tls": serde_json::Value::Object(tls_obj)
                }
            }],
            "inbound": [{"tag": "s", "protocol": "socks", "listen": {"address": "127.0.0.1", "port": 18440}, "settings": {"udpRelay": false}}],
            "outbound": [{"tag": "direct", "protocol": "direct"}],
            "route": {
                "final": "direct",
                "rules": [{"when": {"ruleSet": ["rs"]}, "action": {"type": "route", "outbound": "direct"}}]
            }
        });
        let plan = parse_native_config_json(&cfg.to_string()).unwrap();
        let group = &plan.rule_sets().unwrap().remote_groups[0];
        let platform = permissive_platform();
        let cancel = CancellationToken::new();
        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        let res = rt.block_on(fetch_group(group, None, None, &platform, None, &cancel));
        stop.store(true, Ordering::Release);
        let _ = join.join();
        let recorded = obs.lock().unwrap().clone();
        (res, recorded)
    };

    // Case A: CA-verified 1x retry_configs succeeds.
    let ca_pem = pem_cert(trusted_ca.der().as_ref());
    let (res, obs) = run_ruleset_case(
        "outer.example",
        outer_trusted_ck.clone(),
        "secret.example",
        inner_ck.clone(),
        json!({"serverName": "secret.example", "trust": {"caCerts": [ca_pem.clone()]}}),
        &wrong_ech,
    );
    assert!(matches!(res, Ok(FetchOutcome::Fetched { .. })));
    assert_eq!(obs.len(), 2);
    assert!(!obs[0].accepted);
    assert!(obs[1].accepted);

    // Case B: Untrusted outer CA rejects fail-closed with 0 retries.
    let (res, obs) = run_ruleset_case(
        "outer.example",
        outer_untrusted_ck,
        "secret.example",
        inner_ck.clone(),
        json!({"serverName": "secret.example", "trust": {"caCerts": [ca_pem.clone()]}}),
        &wrong_ech,
    );
    assert!(res.is_err());
    assert_eq!(obs.len(), 1);

    // Case C: Wrong outer SAN rejects fail-closed with 0 retries.
    let (res, obs) = run_ruleset_case(
        "outer.example",
        outer_bad_san_ck,
        "secret.example",
        inner_ck.clone(),
        json!({"serverName": "secret.example", "trust": {"caCerts": [ca_pem.clone()]}}),
        &wrong_ech,
    );
    assert!(res.is_err());
    assert_eq!(obs.len(), 1);

    // Case D: insecure=true rejects outer fallback/retry_configs while permitting accepted ECH.
    let (res_bad, obs_bad) = run_ruleset_case(
        "outer.example",
        outer_trusted_ck.clone(),
        "secret.example",
        inner_ck.clone(),
        json!({"serverName": "secret.example", "insecure": true}),
        &wrong_ech,
    );
    assert!(res_bad.is_err());
    assert_eq!(obs_bad.len(), 1);
    let (res_ok, obs_ok) = run_ruleset_case(
        "outer.example",
        outer_trusted_ck.clone(),
        "secret.example",
        inner_ck.clone(),
        json!({"serverName": "secret.example", "insecure": true}),
        &active_ech,
    );
    assert!(res_ok.is_ok());
    assert!(obs_ok[0].accepted);

    // Case E: pin-only trust (PinnedCertificate without CA) rejects outer fallback while permitting accepted ECH.
    let inner_hash = {
        use aws_lc_rs::digest::{SHA256, digest};
        Base64::encode_string(digest(&SHA256, inner_der.as_ref()).as_ref())
    };
    let (res_pin_bad, obs_pin_bad) = run_ruleset_case(
        "outer.example",
        outer_trusted_ck.clone(),
        "secret.example",
        inner_ck,
        json!({"serverName": "secret.example", "trust": {"pinnedCertSha256": [inner_hash.clone()]}}),
        &wrong_ech,
    );
    assert!(res_pin_bad.is_err());
    assert_eq!(obs_pin_bad.len(), 1);
    let (res_pin_ok, _) = run_ruleset_case(
        "outer.example",
        outer_trusted_ck.clone(),
        "secret.example",
        inner_override_ck.clone(),
        json!({
            "serverName": "secret.example",
            "verifyServerNames": ["inner-san.example"],
            "trust": {"caCerts": [ca_pem.clone()]}
        }),
        &wrong_ech,
    );
    assert!(res_pin_ok.is_ok());

    // Case F: verifyServerNames omitted on outer cert verification during retry.
    let (res_vsn, obs_vsn) = run_ruleset_case(
        "outer.example",
        outer_trusted_ck,
        "secret.example",
        inner_override_ck,
        json!({
            "serverName": "secret.example",
            "verifyServerNames": ["inner-san.example"],
            "trust": {"caCerts": [ca_pem]}
        }),
        &wrong_ech,
    );
    assert!(res_vsn.is_ok());
    assert_eq!(obs_vsn.len(), 2);
    assert!(obs_vsn[1].accepted);
    drop(dir);
}

fn build_a_dns_answer(query: &[u8], ip: [u8; 4]) -> Option<Vec<u8>> {
    encode_mock_dns_response(
        query,
        &MockDnsReply::PriorityHttps {
            high_prio_dead: Vec::new(),
            low_prio_active: Vec::new(),
            ip,
        },
    )
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "end-to-end ECH retry_configs test across DoT, DoH, DoQ, and DoH3 transports"
)]
fn ech_dns_transports_dot_doh_doq_doh3() {
    let dir = TempDirGuard::new("dns-transports");
    let ca = issue_ca("DNS ECH CA");
    let (outer_ck, _, _, _) = issue_leaf(&ca, &["outer-dns.example"], false);
    let (inner_ck, _, _, _) = issue_leaf(&ca, &["dns-secret.example"], true);
    let (active_ech, active_sk, suite) = new_ech_keypair(51, "outer-dns.example");
    let (wrong_ech, _, _) = new_ech_keypair(98, "outer-dns.example");

    let ca_file = dir.0.join("ca.pem");
    fs::write(&ca_file, pem_cert(ca.der().as_ref())).unwrap();

    // 1. DoT (TCP) server with ECH retry_configs.
    let tls_dns_obs = Arc::new(Mutex::new(Vec::new()));
    let tls_dns_cb = Arc::clone(&tls_dns_obs);
    let tls_dns_ech = Arc::new(
        ServerEchConfig::from_config_list_bytes(
            &active_ech,
            suite,
            clone_sk(&active_sk),
            Some(&active_ech),
            Some(Arc::new(move |o: &ServerEchObservation| tls_dns_cb.lock().unwrap().push(o.clone()))),
        )
        .unwrap(),
    );
    let tls_dns_cfg = build_tls_server_config(
        "outer-dns.example",
        outer_ck.clone(),
        "dns-secret.example",
        inner_ck.clone(),
        vec![b"dot".to_vec()],
        Some(tls_dns_ech),
    );
    let tls_dns_listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let tls_dns_addr = tls_dns_listener.local_addr().unwrap();
    tls_dns_listener.set_nonblocking(true).unwrap();
    let stop = Arc::new(AtomicBool::new(false));
    let tls_dns_stop = Arc::clone(&stop);
    let tls_dns_join = thread::spawn(move || {
        while !tls_dns_stop.load(Ordering::Acquire) {
            match tls_dns_listener.accept() {
                Ok((s, _)) => {
                    s.set_nonblocking(false).unwrap();
                    let _ = s.set_read_timeout(Some(Duration::from_secs(3)));
                    let cfg = Arc::clone(&tls_dns_cfg);
                    thread::spawn(move || {
                        if let Ok(conn) = ServerConnection::new(cfg) {
                            let mut tls = StreamOwned::new(conn, s);
                            let mut len_buf = [0u8; 2];
                            while tls.read_exact(&mut len_buf).is_ok() {
                                let len = usize::from(u16::from_be_bytes(len_buf));
                                let mut q = vec![0u8; len];
                                if tls.read_exact(&mut q).is_err() {
                                    break;
                                }
                                if let Some(ans) = build_a_dns_answer(&q, [127, 0, 0, 88]) {
                                    let _ = tls.write_all(&u16::try_from(ans.len()).unwrap().to_be_bytes());
                                    let _ = tls.write_all(&ans);
                                    let _ = tls.flush();
                                }
                            }
                        }
                    });
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => thread::sleep(Duration::from_millis(5)),
                Err(_) => break,
            }
        }
    });

    // 2. DoH (HTTP/2 + HTTP/1.1) server with ECH retry_configs.
    let https_dns_obs = Arc::new(Mutex::new(Vec::new()));
    let https_dns_cb = Arc::clone(&https_dns_obs);
    let https_dns_ech = Arc::new(
        ServerEchConfig::from_config_list_bytes(
            &active_ech,
            suite,
            clone_sk(&active_sk),
            Some(&active_ech),
            Some(Arc::new(move |o: &ServerEchObservation| https_dns_cb.lock().unwrap().push(o.clone()))),
        )
        .unwrap(),
    );
    let https_dns_cfg = build_tls_server_config(
        "outer-dns.example",
        outer_ck.clone(),
        "dns-secret.example",
        inner_ck.clone(),
        vec![b"h2".to_vec(), b"http/1.1".to_vec()],
        Some(https_dns_ech),
    );
    let rt = tokio::runtime::Builder::new_multi_thread().enable_all().build().unwrap();
    let https_dns_listener = rt.block_on(tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))).unwrap();
    let https_dns_addr = https_dns_listener.local_addr().unwrap();
    let https_dns_cancel = CancellationToken::new();
    let https_dns_cancel_srv = https_dns_cancel.clone();
    let https_dns_task = rt.spawn(async move {
        loop {
            tokio::select! {
                () = https_dns_cancel_srv.cancelled() => break,
                accepted = https_dns_listener.accept() => {
                    let Ok((stream, _)) = accepted else { break };
                    let cfg = Arc::clone(&https_dns_cfg);
                    tokio::spawn(async move {
                        let Ok(conn) = ServerConnection::new(cfg) else { return };
                        let mut tls = AsyncMockTls { stream, conn, eof: false, closed_notify: false };
                        if tls.handshake().await.is_err() {
                            return;
                        }
                        if tls.conn.alpn_protocol() == Some(b"h2") {
                            let Ok(mut h2) = h2::server::handshake(tls).await else { return };
                            while let Some(Ok((req, mut respond))) = h2.accept().await {
                                let mut body_s = req.into_body();
                                let mut q = Vec::new();
                                while let Some(Ok(c)) = body_s.data().await {
                                    let _ = body_s.flow_control().release_capacity(c.len());
                                    q.extend_from_slice(c.chunk());
                                }
                                let resp_bytes = build_a_dns_answer(&q, [127, 0, 0, 88]).unwrap_or_default();
                                let r = Response::builder()
                                    .status(StatusCode::OK)
                                    .header("content-type", "application/dns-message")
                                    .header("content-length", resp_bytes.len())
                                    .body(())
                                    .unwrap();
                                if let Ok(mut s) = respond.send_response(r, false) {
                                    let _ = s.send_data(Bytes::from(resp_bytes), true);
                                }
                            }
                        } else {
                            let mut reader = tokio::io::BufReader::new(tls);
                            let mut line = String::new();
                            let mut cl = 0usize;
                            while reader.read_line(&mut line).await.is_ok_and(|n| n > 0) {
                                if line == "\r\n" || line == "\n" {
                                    break;
                                }
                                if let Some((k, v)) = line.split_once(':')
                                    && k.trim().eq_ignore_ascii_case("content-length")
                                {
                                    cl = v.trim().parse().unwrap_or(0);
                                }
                                line.clear();
                            }
                            let mut q = vec![0u8; cl];
                            if reader.read_exact(&mut q).await.is_ok() {
                                let ans = build_a_dns_answer(&q, [127, 0, 0, 88]).unwrap_or_default();
                                let hdr = format!("HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", ans.len());
                                let io = reader.get_mut();
                                let _ = io.write_all(hdr.as_bytes()).await;
                                let _ = io.write_all(&ans).await;
                                let _ = io.flush().await;
                                let _ = io.shutdown().await;
                            }
                        }
                    });
                }
            }
        }
    });

    // 3. DoQ & DoH3 servers when QUIC/H3 feature enabled.
    #[cfg(feature = "transport-xhttp-h3")]
    let (quic_dns_addr, h3_dns_addr, quic_dns_obs, h3_dns_obs, _quinn_endpoints) = {
        let quic_dns_obs = Arc::new(Mutex::new(Vec::new()));
        let quic_dns_cb = Arc::clone(&quic_dns_obs);
        let quic_dns_ech = Arc::new(
            ServerEchConfig::from_config_list_bytes(
                &active_ech,
                suite,
                clone_sk(&active_sk),
                Some(&active_ech),
                Some(Arc::new(move |o: &ServerEchObservation| quic_dns_cb.lock().unwrap().push(o.clone()))),
            )
            .unwrap(),
        );
        let quic_dns_tls = build_tls_server_config(
            "outer-dns.example",
            outer_ck.clone(),
            "dns-secret.example",
            inner_ck.clone(),
            vec![b"doq".to_vec()],
            Some(quic_dns_ech),
        );
        let quic_dns_qcfg = quinn::ServerConfig::with_crypto(Arc::new(
            quinn::crypto::rustls::QuicServerConfig::try_from(Arc::unwrap_or_clone(quic_dns_tls)).unwrap(),
        ));
        let quic_dns_ep = rt
            .block_on(async { quinn::Endpoint::server(quic_dns_qcfg, (Ipv4Addr::LOCALHOST, 0).into()) })
            .unwrap();
        let quic_dns_addr = quic_dns_ep.local_addr().unwrap();
        let quic_dns_ep_srv = quic_dns_ep.clone();
        rt.spawn(async move {
            while let Some(connecting) = quic_dns_ep_srv.accept().await {
                tokio::spawn(async move {
                    if let Ok(conn) = connecting.await
                        && let Ok((mut send, mut recv)) = conn.accept_bi().await
                    {
                        let mut len_buf = [0u8; 2];
                        if recv.read_exact(&mut len_buf).await.is_ok() {
                            let mut q = vec![0u8; usize::from(u16::from_be_bytes(len_buf))];
                            if recv.read_exact(&mut q).await.is_ok()
                                && let Some(ans) = build_a_dns_answer(&q, [127, 0, 0, 88])
                            {
                                let _ = send
                                    .write_all(&u16::try_from(ans.len()).unwrap().to_be_bytes())
                                    .await;
                                let _ = send.write_all(&ans).await;
                                let _ = send.finish();
                                let _ = send.stopped().await;
                            }
                        }
                    }
                });
            }
        });

        let h3_dns_obs = Arc::new(Mutex::new(Vec::new()));
        let h3_dns_cb = Arc::clone(&h3_dns_obs);
        let h3_dns_ech = Arc::new(
            ServerEchConfig::from_config_list_bytes(
                &active_ech,
                suite,
                clone_sk(&active_sk),
                Some(&active_ech),
                Some(Arc::new(move |o: &ServerEchObservation| h3_dns_cb.lock().unwrap().push(o.clone()))),
            )
            .unwrap(),
        );
        let h3_dns_tls = build_tls_server_config(
            "outer-dns.example",
            outer_ck,
            "dns-secret.example",
            inner_ck,
            vec![b"h3".to_vec()],
            Some(h3_dns_ech),
        );
        let h3_dns_qcfg = weneed_h3_transport::tls::server_config_from_tls(Arc::unwrap_or_clone(h3_dns_tls)).unwrap();
        let h3_dns_ep = rt
            .block_on(async { quinn::Endpoint::server(h3_dns_qcfg, (Ipv4Addr::LOCALHOST, 0).into()) })
            .unwrap();
        let h3_dns_addr = h3_dns_ep.local_addr().unwrap();
        let h3_dns_ep_srv = h3_dns_ep.clone();
        rt.spawn(async move {
            while let Some(connecting) = h3_dns_ep_srv.accept().await {
                tokio::spawn(async move {
                    let Ok(conn) = connecting.await else { return };
                    let Ok(mut h3_conn): Result<
                        weneed_h3_transport::h3::server::Connection<
                            weneed_h3_transport::h3_quinn::Connection,
                            Bytes,
                        >,
                        _,
                    > = weneed_h3_transport::h3::server::builder()
                        .build(weneed_h3_transport::h3_quinn::Connection::new(conn))
                        .await
                    else {
                        return;
                    };
                    while let Ok(Some(resolver_req)) = h3_conn.accept().await {
                        if let Ok((_req, mut stream)) = resolver_req.resolve_request().await {
                            let mut q = Vec::new();
                            while let Ok(Some(mut chunk)) = stream.recv_data().await {
                                let bytes = chunk.copy_to_bytes(chunk.remaining());
                                q.extend_from_slice(&bytes);
                            }
                            let ans = build_a_dns_answer(&q, [127, 0, 0, 88]).unwrap_or_default();
                            let resp = Response::builder()
                                .status(StatusCode::OK)
                                .header("content-type", "application/dns-message")
                                .header("content-length", ans.len())
                                .body(())
                                .unwrap();
                            if stream.send_response(resp).await.is_ok() {
                                let _ = stream.send_data(Bytes::from(ans)).await;
                                let _ = stream.finish().await;
                            }
                        }
                    }
                });
            }
        });
        (quic_dns_addr, h3_dns_addr, quic_dns_obs, h3_dns_obs, (quic_dns_ep, h3_dns_ep))
    };

    let wrong_b64 = Base64::encode_string(&wrong_ech);
    let resolvers = vec![
        json!({
            "tag": "dot", "type": "tls",
            "server": {"address": "127.0.0.1", "port": tls_dns_addr.port()},
            "tls": {"serverName": "dns-secret.example", "trust": {"caCertFiles": [ca_file.to_string_lossy()]}, "ech": {"enabled": true, "config": wrong_b64, "outerAlpn": []}}
        }),
        json!({
            "tag": "doh-h2", "type": "https",
            "server": {"address": "127.0.0.1", "port": https_dns_addr.port()},
            "tls": {"serverName": "dns-secret.example", "alpn": ["h2"], "trust": {"caCertFiles": [ca_file.to_string_lossy()]}, "ech": {"enabled": true, "config": wrong_b64}}
        }),
        json!({
            "tag": "doh-h1", "type": "https",
            "server": {"address": "127.0.0.1", "port": https_dns_addr.port()},
            "tls": {"serverName": "dns-secret.example", "alpn": ["http/1.1"], "trust": {"caCertFiles": [ca_file.to_string_lossy()]}, "ech": {"enabled": true, "config": wrong_b64}}
        }),
    ];
    let rules = vec![
        json!({"when": {"domain": ["dot.test"]}, "action": {"type": "route", "resolver": "dot"}}),
        json!({"when": {"domain": ["doh-h2.test"]}, "action": {"type": "route", "resolver": "doh-h2"}}),
        json!({"when": {"domain": ["doh-h1.test"]}, "action": {"type": "route", "resolver": "doh-h1"}}),
    ];
    #[cfg(feature = "transport-xhttp-h3")]
    let (resolvers, rules) = {
        let mut resolvers = resolvers;
        let mut rules = rules;
        resolvers.push(json!({
            "tag": "doq", "type": "quic",
            "server": {"address": "127.0.0.1", "port": quic_dns_addr.port()},
            "tls": {"serverName": "dns-secret.example", "trust": {"caCertFiles": [ca_file.to_string_lossy()]}, "ech": {"enabled": true, "config": wrong_b64}}
        }));
        resolvers.push(json!({
            "tag": "doh3", "type": "h3",
            "server": {"address": "127.0.0.1", "port": h3_dns_addr.port()},
            "tls": {"serverName": "dns-secret.example", "trust": {"caCertFiles": [ca_file.to_string_lossy()]}, "ech": {"enabled": true, "config": wrong_b64}}
        }));
        rules.push(json!({"when": {"domain": ["doq.test"]}, "action": {"type": "route", "resolver": "doq"}}));
        rules.push(json!({"when": {"domain": ["doh3.test"]}, "action": {"type": "route", "resolver": "doh3"}}));
        (resolvers, rules)
    };

    let cfg = json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "inbound": [{"tag": "s", "protocol": "socks", "listen": {"address": "127.0.0.1", "port": 18450}, "settings": {"udpRelay": false}}],
        "dns": {"resolvers": resolvers, "rules": rules, "final": "dot"},
        "outbound": [{"tag": "direct", "protocol": "direct"}],
        "route": {"final": "direct"}
    });
    let plan = parse_native_config_json(&cfg.to_string()).unwrap();
    let prepared = prepare_dns_plan_with_remote_and_quic(plan.dns(), plan.quic()).unwrap();
    let parts = spawn_configured_network_with_platform(&prepared, permissive_platform()).unwrap();

    for host in ["dot.test", "doh-h2.test", "doh-h1.test"] {
        let ips = parts.resolver.lookup(&DomainName::new(host).unwrap(), ResolveQuery::IPV4).unwrap();
        assert_eq!(ips, vec![IpAddr::V4(Ipv4Addr::new(127, 0, 0, 88))], "failed for {host}");
    }
    assert!(tls_dns_obs.lock().unwrap().iter().any(|o| o.accepted));
    assert!(https_dns_obs.lock().unwrap().iter().filter(|o| o.accepted).count() >= 2);

    #[cfg(feature = "transport-xhttp-h3")]
    {
        for host in ["doq.test", "doh3.test"] {
            let ips = parts.resolver.lookup(&DomainName::new(host).unwrap(), ResolveQuery::IPV4).unwrap();
            assert_eq!(ips, vec![IpAddr::V4(Ipv4Addr::new(127, 0, 0, 88))], "failed for {host}");
        }
        assert!(quic_dns_obs.lock().unwrap().iter().any(|o| o.accepted));
        assert!(h3_dns_obs.lock().unwrap().iter().any(|o| o.accepted));
    }

    let report = parts.owner.finish().unwrap();
    #[cfg(feature = "transport-xhttp-h3")]
    {
        let drain = report.quic_drain().expect("DNS QUIC shutdown report");
        assert!(drain.clean, "{drain:?}");
        assert_eq!(drain.active_connections, 0);
        assert_eq!(drain.retiring_connections, 0);
        assert!(drain.peak_retiring_per_pool > 0);
        assert_eq!(drain.endpoint_idle_timeouts, 0);
        assert_eq!(drain.driver_drain_timeouts, 0);
        assert_eq!(drain.supervisor_drain_timeouts, 0);
    }
    #[cfg(not(feature = "transport-xhttp-h3"))]
    assert!(report.quic_drain().is_none());
    stop.store(true, Ordering::Release);
    https_dns_cancel.cancel();
    let _ = rt.block_on(https_dns_task);
    let _ = tls_dns_join.join();
}

#[test]
fn ech_rulesets_initial_origin_vs_cross_origin_redirect() {
    let ca = issue_ca("Redirect ECH CA");
    let (outer_a_ck, _, _, _) = issue_leaf(&ca, &["outer-a.example"], false);
    let (inner_a_ck, _, _, _) = issue_leaf(&ca, &["origin-a.example"], false);
    let (plain_b_ck, _, _, _) = issue_leaf(&ca, &["origin-b.example"], true);
    let (ech_a, sk_a, suite_a) = new_ech_keypair(61, "outer-a.example");

    let obs_a = Arc::new(Mutex::new(Vec::new()));
    let obs_b = Arc::new(Mutex::new(Vec::new()));
    let cb_a = Arc::clone(&obs_a);
    let cb_b = Arc::clone(&obs_b);

    let cfg_b = build_tls_server_config(
        "origin-b.example",
        plain_b_ck.clone(),
        "origin-b.example",
        plain_b_ck,
        vec![b"http/1.1".to_vec()],
        Some(Arc::new(
            ServerEchConfig::from_config_list_bytes(
                &new_ech_keypair(62, "outer-b.example").0,
                suite_a,
                new_ech_keypair(62, "outer-b.example").1,
                None,
                Some(Arc::new(move |o: &ServerEchObservation| cb_b.lock().unwrap().push(o.clone()))),
            )
            .unwrap(),
        )),
    );
    let (addr_b, stop_b, join_b) =
        spawn_https_ruleset_server(cfg_b, b"198.51.100.0/24\n", None);

    let cfg_a = build_tls_server_config(
        "outer-a.example",
        outer_a_ck,
        "origin-a.example",
        inner_a_ck,
        vec![b"http/1.1".to_vec()],
        Some(Arc::new(
            ServerEchConfig::from_config_list_bytes(
                &ech_a,
                suite_a,
                sk_a,
                Some(&ech_a),
                Some(Arc::new(move |o: &ServerEchObservation| cb_a.lock().unwrap().push(o.clone()))),
            )
            .unwrap(),
        )),
    );
    let (addr_a, stop_a, join_a) = spawn_https_ruleset_server(
        cfg_a,
        b"",
        Some(format!("https://127.0.0.1:{}/list.txt", addr_b.port())),
    );

    let cfg = json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "ruleSets": [{
            "tag": "rs-redir", "type": "remote",
            "settings": {
                "url": format!("https://127.0.0.1:{}/start", addr_a.port()),
                "format": "textIp",
                "tls": {
                    "serverName": "origin-a.example",
                    "trust": {"caCerts": [pem_cert(ca.der().as_ref())]},
                    "ech": {"enabled": true, "config": Base64::encode_string(&ech_a)}
                }
            }
        }],
        "inbound": [{"tag": "s", "protocol": "socks", "listen": {"address": "127.0.0.1", "port": 18460}, "settings": {"udpRelay": false}}],
        "outbound": [{"tag": "direct", "protocol": "direct"}],
        "route": {
            "final": "direct",
            "rules": [{"when": {"ruleSet": ["rs-redir"]}, "action": {"type": "route", "outbound": "direct"}}]
        }
    });
    let plan = parse_native_config_json(&cfg.to_string()).unwrap();
    let group = &plan.rule_sets().unwrap().remote_groups[0];
    let platform = permissive_platform();
    let cancel = CancellationToken::new();
    let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
    let out = rt.block_on(fetch_group(group, None, None, &platform, None, &cancel)).unwrap();
    assert!(matches!(out, FetchOutcome::Fetched { payload, .. } if payload == b"198.51.100.0/24\n"));
    assert_eq!(obs_a.lock().unwrap().len(), 1);
    assert!(obs_a.lock().unwrap()[0].accepted);
    assert!(obs_b.lock().unwrap().is_empty(), "cross-origin redirect must not receive initial ECH");

    stop_a.store(true, Ordering::Release);
    stop_b.store(true, Ordering::Release);
    let _ = join_a.join();
    let _ = join_b.join();
}

#[cfg(feature = "transport-xhttp")]
fn spawn_h2_xhttp_leg_server(
    cfg: Arc<ServerConfig>,
    tx_or_rx: Arc<Mutex<Option<tokio::sync::oneshot::Sender<Vec<u8>>>>>,
    rx_for_get: Arc<Mutex<Option<tokio::sync::oneshot::Receiver<Vec<u8>>>>>,
    seen_header: Arc<AtomicBool>,
    seen_client_cert: Arc<AtomicBool>,
    tls_handshakes: Arc<AtomicUsize>,
) -> (SocketAddr, CancellationToken, thread::JoinHandle<()>) {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let addr = listener.local_addr().unwrap();
    let cancel = CancellationToken::new();
    let cancel_c = cancel.clone();
    let handle = thread::spawn(move || {
        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        rt.block_on(async move {
            listener.set_nonblocking(true).unwrap();
            let listener = tokio::net::TcpListener::from_std(listener).unwrap();
            loop {
                tokio::select! {
                    () = cancel_c.cancelled() => break,
                    res = listener.accept() => {
                        let Ok((stream, _)) = res else { break };
                        let cfg = Arc::clone(&cfg);
                        let tx_s = Arc::clone(&tx_or_rx);
                        let rx_s = Arc::clone(&rx_for_get);
                        let hdr_flag = Arc::clone(&seen_header);
                        let cert_flag = Arc::clone(&seen_client_cert);
                        let hs_count = Arc::clone(&tls_handshakes);
                        let stream_cancel = cancel_c.clone();
                        tokio::spawn(async move {
                            hs_count.fetch_add(1, Ordering::AcqRel);
                            let Ok(conn) = ServerConnection::new(cfg) else { return };
                            let mut tls = AsyncMockTls { stream, conn, eof: false, closed_notify: false };
                            if tls.handshake().await.is_err() {
                                return;
                            }
                            if tls.conn.peer_certificates().is_some_and(|c| !c.is_empty()) {
                                cert_flag.store(true, Ordering::Release);
                            }
                            let Ok(mut h2) = h2::server::handshake(tls).await else { return };
                            while let Some(Ok((req, mut respond))) = h2.accept().await {
                                if req.headers().contains_key("x-main-secret") {
                                    hdr_flag.store(true, Ordering::Release);
                                }
                                let tx_s = Arc::clone(&tx_s);
                                let rx_s = Arc::clone(&rx_s);
                                let req_cancel = stream_cancel.clone();
                                tokio::spawn(async move {
                                    let method = req.method().clone();
                                    if method == http::Method::POST {
                                        let mut body_s = req.into_body();
                                        let mut collected = Vec::new();
                                        let r = Response::builder().status(StatusCode::OK).body(()).unwrap();
                                        let mut post_send = respond.send_response(r, false).ok();
                                        loop {
                                            tokio::select! {
                                                () = req_cancel.cancelled() => break,
                                                res = body_s.data() => {
                                                    let Some(Ok(chunk)) = res else { break };
                                                    let _ = body_s.flow_control().release_capacity(chunk.len());
                                                    collected.extend_from_slice(chunk.chunk());
                                                    // Decode standard IPv4 VLESS header (26 bytes) + full 9-byte test payload.
                                                    if collected.len() >= 35
                                                        && let Some(tx) = tx_s.lock().unwrap().take()
                                                    {
                                                        let _ = tx.send(collected[26..35].to_vec());
                                                    }
                                                }
                                            }
                                        }
                                        if let Some(mut s) = post_send.take() {
                                            let _ = s.send_data(Bytes::new(), true);
                                        }
                                    } else {
                                        let rx_opt = rx_s.lock().unwrap().take();
                                        let r = Response::builder().status(StatusCode::OK).body(()).unwrap();
                                        if let Ok(mut send) = respond.send_response(r, false) {
                                            let _ = send.send_data(Bytes::from_static(&[0x00, 0x00]), false);
                                            if let Some(rx) = rx_opt {
                                                tokio::select! {
                                                    () = req_cancel.cancelled() => {
                                                        let _ = send.send_data(Bytes::new(), true);
                                                    }
                                                    res = rx => {
                                                        if let Ok(payload) = res {
                                                            let _ = send.send_data(Bytes::from(payload), true);
                                                        } else {
                                                            let _ = send.send_data(Bytes::new(), true);
                                                        }
                                                    }
                                                }
                                            }
                                        }
                                    }
                                });
                            }
                        });
                    }
                }
            }
        });
    });
    (addr, cancel, handle)
}

#[cfg(feature = "transport-xhttp")]
#[test]
#[allow(
    clippy::too_many_lines,
    reason = "end-to-end ECH XHTTP download leg public_name gating matrix test"
)]
fn ech_xhttp_download_public_name_gate() {
    let dir = TempDirGuard::new("xhttp-gate");
    let ca = issue_ca("XHTTP Gate CA");
    let (outer_primary_ck, _, _, _) = issue_leaf(&ca, &["outer-a.example"], false);
    let (outer_dual_ck, _, _, _) = issue_leaf(&ca, &["outer-a.example", "outer-b.example"], false);
    let (outer_secondary_ck, _, _, _) = issue_leaf(&ca, &["outer-b.example"], false);
    let (inner_ck, _, _, _) = issue_leaf(&ca, &["inner.example"], false);
    let (_, _, cli_cert_pem, cli_key_pem) = issue_leaf(&ca, &["client.example"], false);

    let (ech_a, sk_a, suite) = new_ech_keypair(71, "outer-a.example");
    let (ech_b, sk_b, _) = new_ech_keypair(72, "outer-b.example");
    let b64_a = Base64::encode_string(&ech_a);
    let b64_b = Base64::encode_string(&ech_b);
    let ca_file = dir.0.join("ca.pem");
    fs::write(&ca_file, pem_cert(ca.der().as_ref())).unwrap();

    let run_xhttp_case = |dl_ech_json: Option<&str>,
                          omit_dl_security: bool,
                          dl_headers_json: Option<serde_json::Value>,
                          include_client_cert: bool,
                          server_dl_is_b: bool,
                          main_server_retries_to_b: bool|
     -> (Result<Vec<u8>, String>, bool, bool, usize) {
        let (tx, rx) = tokio::sync::oneshot::channel();
        let tx_slot = Arc::new(Mutex::new(Some(tx)));
        let rx_slot = Arc::new(Mutex::new(Some(rx)));
        let no_hdr = Arc::new(AtomicBool::new(false));
        let no_cert = Arc::new(AtomicBool::new(false));
        let main_hs = Arc::new(AtomicUsize::new(0));
        let dl_hdr_seen = Arc::new(AtomicBool::new(false));
        let dl_cert_seen = Arc::new(AtomicBool::new(false));
        let dl_hs = Arc::new(AtomicUsize::new(0));

        let main_ech = if main_server_retries_to_b {
            Arc::new(
                ServerEchConfig::from_config_list_bytes(
                    &ech_b,
                    suite,
                    clone_sk(&sk_b),
                    Some(&ech_b),
                    None,
                )
                .unwrap(),
            )
        } else {
            Arc::new(
                ServerEchConfig::from_config_list_bytes(
                    &ech_a,
                    suite,
                    clone_sk(&sk_a),
                    Some(&ech_a),
                    None,
                )
                .unwrap(),
            )
        };
        let main_outer_ck = if main_server_retries_to_b {
            outer_dual_ck.clone()
        } else {
            outer_primary_ck.clone()
        };
        let main_cfg = build_tls_server_config(
            "outer-a.example",
            main_outer_ck,
            "inner.example",
            inner_ck.clone(),
            vec![b"h2".to_vec()],
            Some(main_ech),
        );
        let (main_addr, c1, j1) = spawn_h2_xhttp_leg_server(
            main_cfg,
            tx_slot,
            Arc::new(Mutex::new(None)),
            no_hdr,
            no_cert,
            main_hs,
        );

        let dl_ech = if server_dl_is_b {
            Arc::new(
                ServerEchConfig::from_config_list_bytes(
                    &ech_b,
                    suite,
                    clone_sk(&sk_b),
                    Some(&ech_b),
                    None,
                )
                .unwrap(),
            )
        } else {
            Arc::new(
                ServerEchConfig::from_config_list_bytes(
                    &ech_a,
                    suite,
                    clone_sk(&sk_a),
                    Some(&ech_a),
                    None,
                )
                .unwrap(),
            )
        };
        let dl_outer_name = if server_dl_is_b {
            "outer-b.example"
        } else {
            "outer-a.example"
        };
        let dl_outer_ck = if server_dl_is_b {
            outer_secondary_ck.clone()
        } else {
            outer_primary_ck.clone()
        };
        let dl_cfg = build_tls_server_config(
            dl_outer_name,
            dl_outer_ck,
            "inner.example",
            inner_ck.clone(),
            vec![b"h2".to_vec()],
            Some(dl_ech),
        );
        let (dl_addr, c2, j2) = spawn_h2_xhttp_leg_server(
            dl_cfg,
            Arc::new(Mutex::new(None)),
            rx_slot,
            Arc::clone(&dl_hdr_seen),
            Arc::clone(&dl_cert_seen),
            Arc::clone(&dl_hs),
        );

        let mut dl_obj = json!({
            "host": "inner.example",
            "server": {"address": "127.0.0.1", "port": dl_addr.port()},
        });
        if !omit_dl_security {
            let mut dl_sec = json!({
                "type": "tls",
                "settings": {
                    "serverName": "inner.example",
                    "alpn": ["h2"],
                    "trustAutoReload": false,
                    "trust": {"caCertFiles": [ca_file.to_string_lossy()]}
                }
            });
            if include_client_cert {
                dl_sec["settings"]["clientCert"] = json!({"cert": cli_cert_pem, "key": cli_key_pem});
            }
            if let Some(b64) = dl_ech_json {
                dl_sec["settings"]["ech"] = json!({"enabled": true, "config": b64});
            }
            dl_obj["security"] = dl_sec;
        }
        if let Some(hdrs) = dl_headers_json {
            dl_obj["headers"] = hdrs;
        }
        let mut main_tls = json!({
            "serverName": "inner.example",
            "alpn": ["h2"],
            "trustAutoReload": false,
            "trust": {"caCertFiles": [ca_file.to_string_lossy()]},
            "ech": {"enabled": true, "config": b64_a}
        });
        if include_client_cert {
            main_tls["clientCert"] = json!({"cert": cli_cert_pem, "key": cli_key_pem});
        }
        let reservation = crate::test_ports::reserve_v4_tcp().unwrap();
        let socks_port = reservation.local_addr().unwrap().port();
        let cfg = json!({
            "general": {"schema": {"major": 1, "minor": 0}},
            "inbound": [{"tag": "s", "protocol": "socks", "listen": {"address": "127.0.0.1", "port": socks_port}, "settings": {"udpRelay": false}}],
            "outbound": [{
                "tag": "xhttp-out", "protocol": "vless",
                "server": {"address": "127.0.0.1", "port": main_addr.port()},
                "transport": {"type": "xhttp", "settings": {
                    "mode": "stream-up", "httpVersion": "h2", "path": "/x",
                    "headers": {"X-Main-Secret": "top-secret"},
                    "download": dl_obj
                }},
                "security": {"type": "tls", "settings": main_tls},
                "settings": {"uuid": "a3482e88-686a-4a58-8126-99c9034e4b09"}
            }],
            "route": {"final": "xhttp-out"}
        });
        let plan = parse_native_config_json(&cfg.to_string()).unwrap();
        let prepared = ConfiguredCoreInstanceBuilder::new(
            plan, FirstAddress, permissive_platform(), test_policy(),
        )
        .with_vless_client(CoreVlessClientConfig::standard(None).unwrap())
        .prepare()
        .unwrap();
        drop(reservation);
        let core = prepared.start().unwrap();
        assert!(core.control().native_raw_socks_snapshot().is_some());
        let result = socks5_connect_and_echo(
            core.listener_addrs()[0], (Ipv4Addr::LOCALHOST, 8080).into(), b"xhttp-ech",
        ).map_err(|error| error.to_string());
        core.shutdown().unwrap();
        c1.cancel();
        c2.cancel();
        let _ = j1.join();
        let _ = j2.join();
        (
            result,
            dl_hdr_seen.load(Ordering::Acquire),
            dl_cert_seen.load(Ordering::Acquire),
            dl_hs.load(Ordering::Acquire),
        )
    };

    // 1. Matching public_name ("outer-a.example") + inherited headers + clientCert -> succeeds!
    let (res_match, hdr_seen, _, dl_hs_1) = run_xhttp_case(Some(&b64_a), false, None, true, false, false);
    assert_eq!(res_match.unwrap(), b"xhttp-ech");
    assert!(hdr_seen);
    assert_eq!(dl_hs_1, 1);

    // 2. Initial public_name ("outer-a.example") + inherited headers, main retry_configs pivots a -> b -> REJECTED before download TLS!
    let (res_mismatch, hdr_seen_mismatch, _, dl_hs_2) =
        run_xhttp_case(Some(&b64_a), false, None, false, true, true);
    assert!(res_mismatch.is_err());
    assert!(!hdr_seen_mismatch, "inherited headers must not leak on ECH public_name mismatch");
    assert_eq!(dl_hs_2, 0, "download leg must be gated before starting TLS handshake");

    // 3. Inherited clientCert (download.security omitted) while main retry_configs switches outer name a -> b -> REJECTED before download TLS!
    let (res_cert_mismatch, _, cert_seen_mismatch, dl_hs_3) =
        run_xhttp_case(None, true, Some(json!({"X-Explicit": "ok"})), true, true, true);
    assert!(res_cert_mismatch.is_err());
    assert!(!cert_seen_mismatch, "inherited clientCert must not be presented when ECH mismatches");
    assert_eq!(dl_hs_3, 0, "download leg must be gated before presenting clientCert");

    // 4. Disjoint download (explicit headers, explicit security without clientCert inheritance, different public_name) -> ALLOWED!
    let (res_disjoint, hdr_disjoint, _, dl_hs_4) =
        run_xhttp_case(Some(&b64_b), false, Some(json!({"X-Own": "ok"})), false, true, false);
    assert_eq!(res_disjoint.unwrap(), b"xhttp-ech");
    assert!(!hdr_disjoint);
    assert_eq!(dl_hs_4, 1);
}

#[cfg(all(feature = "transport-quic", feature = "transport-xhttp-h3"))]
#[test]
fn ech_quic_outbound_retry_configs() {
    check_quic_ech_retry(1);
}

#[cfg(all(feature = "transport-quic", feature = "transport-xhttp-h3"))]
#[test]
fn ech_quic_retry_two_slots_one_window() {
    check_quic_ech_retry(2);
}

#[cfg(all(feature = "transport-quic", feature = "transport-xhttp-h3"))]
#[allow(
    clippy::too_many_lines,
    reason = "end-to-end QUIC outbound ECH retry_configs integration test"
)]
fn check_quic_ech_retry(capacity: usize) {
    let dir = TempDirGuard::new("quic-ech");
    let ca = issue_ca("QUIC ECH CA");
    let (outer_ck, _, _, _) = issue_leaf(&ca, &["outer-quic.example"], false);
    let (inner_ck, _, _, _) = issue_leaf(&ca, &["quic-secret.example"], false);
    let (active_ech, active_sk, suite) = new_ech_keypair(81, "outer-quic.example");
    let (wrong_ech, _, _) = new_ech_keypair(97, "outer-quic.example");
    let ca_file = dir.0.join("ca.pem");
    fs::write(&ca_file, pem_cert(ca.der().as_ref())).unwrap();

    let obs = Arc::new(Mutex::new(Vec::new()));
    let obs_cb = Arc::clone(&obs);
    let server_ech = Arc::new(
        ServerEchConfig::from_config_list_bytes(
            &active_ech,
            suite,
            clone_sk(&active_sk),
            Some(&active_ech),
            Some(Arc::new(move |o: &ServerEchObservation| obs_cb.lock().unwrap().push(o.clone()))),
        )
        .unwrap(),
    );
    let tls_srv = build_tls_server_config(
        "outer-quic.example",
        outer_ck,
        "quic-secret.example",
        inner_ck,
        vec![b"h2".to_vec(), b"h3".to_vec()],
        Some(server_ech),
    );
    let rt = tokio::runtime::Builder::new_multi_thread().enable_all().build().unwrap();
    let srv_qcfg = quinn::ServerConfig::with_crypto(Arc::new(
        quinn::crypto::rustls::QuicServerConfig::try_from(Arc::unwrap_or_clone(tls_srv)).unwrap(),
    ));
    let ep = rt
        .block_on(async { quinn::Endpoint::server(srv_qcfg, (Ipv4Addr::LOCALHOST, 0).into()) })
        .unwrap();
    let srv_addr = ep.local_addr().unwrap();
    let srv_ep = ep.clone();
    let srv_task = rt.spawn(async move {
        while let Some(connecting) = srv_ep.accept().await {
            tokio::spawn(async move {
                if let Ok(conn) = connecting.await
                    && let Ok((mut send, mut recv)) = conn.accept_bi().await
                {
                    let mut buf = [0u8; 9];
                    if recv.read_exact(&mut buf).await.is_ok() {
                        let _ = send.write_all(&buf).await;
                        let _ = send.finish();
                        let _ = send.stopped().await;
                    }
                }
            });
        }
    });

    let cfg = json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "inbound": [{"tag": "s", "protocol": "socks", "listen": {"address": "127.0.0.1", "port": 18480}, "settings": {"udpRelay": false}}],
        "outbound": [{
            "tag": "vless-quic",
            "protocol": "vless",
            "server": {"address": "127.0.0.1", "port": srv_addr.port()},
            "transport": {"type": "quic"},
            "security": {
                "type": "tls",
                "settings": {
                    "serverName": "quic-secret.example",
                    "alpn": ["h2"],
                    "trust": {"caCertFiles": [ca_file.to_string_lossy()]},
                    "ech": {"enabled": true, "config": Base64::encode_string(&wrong_ech)}
                }
            },
            "settings": {"uuid": "a3482e88-686a-4a58-8126-99c9034e4b09"}
        }],
        "route": {"final": "vless-quic"}
    });
    let plan = parse_native_config_json(&cfg.to_string()).unwrap();
    let stream = plan.outbounds()[0].stream().unwrap();
    let weneed_config_adapter::StreamSecurityPlan::Tls(tls) = stream.security() else {
        panic!();
    };
    let allowance = 8 * 1024 * 1024;
    let budget = weneed_platform_net::quic_memory_budget::QuicMemoryBudget::new(allowance);
    let quic_client =
        crate::vless_quic::client::Client::prepare(stream.quic().unwrap(), tls.raw_client().unwrap())
            .unwrap()
            .with_memory_cost(allowance);
    let registry = crate::vless_quic::client::ClientRegistry::new(capacity, 2)
        .with_shared_memory_budget(Arc::clone(&budget));
    let platform = permissive_platform();
    let cancel = CancellationToken::new();
    let dial = crate::vless_quic::client::Dial {
        platform: &platform,
        remote: srv_addr,
        detour_domain: None,
        source: None,
        deadline: Instant::now() + Duration::from_secs(5),
        cancel: &cancel,
        scope: None,
    };
    rt.block_on(async {
        let mut established = quic_client.dial(&registry, &dial).await.unwrap();
        established.stream.write_all(b"quic-ech!").await.unwrap();
        established.stream.flush().await.unwrap();
        let mut out = [0u8; 9];
        established.stream.read_exact(&mut out).await.unwrap();
        assert_eq!(&out, b"quic-ech!");
        assert_eq!(budget.used_bytes(), allowance);
        drop(established);
        registry.shutdown(Duration::from_secs(10)).await;
        assert_eq!(budget.used_bytes(), 0);
        let final_state = registry.snapshot();
        assert!(final_state.clean(), "{final_state:?}");
        assert_eq!(final_state.connections_established, 1);
    });
    drop(registry);
    ep.close(0u32.into(), b"done");
    srv_task.abort();
    let observations = obs.lock().unwrap();
    assert_eq!(observations.len(), 2, "expected wrong initial reject + 1x retry_configs accept");
    assert!(!observations[0].accepted);
    assert!(observations[1].accepted);
    assert_eq!(observations[1].inner_sni.as_deref(), Some("quic-secret.example"));
}

#[derive(Debug, Clone)]
struct CapturedChSummary {
    cipher_suites: Vec<u16>,
    ext_ids: Vec<u16>,
    alps: Option<Vec<u8>>,
    alpn: Vec<Vec<u8>>,
    supported_groups: Vec<u16>,
    key_share_groups: Vec<u16>,
}

fn is_grease_u16_wire(value: u16) -> bool {
    (value & 0x0f0f) == 0x0a0a && (value >> 8) == (value & 0xff)
}

fn parse_client_hello_body(body: &[u8]) -> CapturedChSummary {
    let mut p = 2 + 32; // legacy_version + random
    let sid_len = usize::from(body[p]);
    p += 1 + sid_len;
    let cs_len = usize::from(u16::from_be_bytes([body[p], body[p + 1]]));
    p += 2;
    let mut cipher_suites = Vec::new();
    for &chunk in body[p..p + cs_len].as_chunks::<2>().0 {
        cipher_suites.push(u16::from_be_bytes(chunk));
    }
    p += cs_len;
    let comp_len = usize::from(body[p]);
    p += 1 + comp_len;
    let ext_len = usize::from(u16::from_be_bytes([body[p], body[p + 1]]));
    p += 2;
    let end = p + ext_len;
    let mut ext_ids = Vec::new();
    let mut alps = None;
    let mut alpn_protocols = Vec::new();
    let mut supported_groups = Vec::new();
    let mut key_share_groups = Vec::new();
    while p < end {
        let ty = u16::from_be_bytes([body[p], body[p + 1]]);
        let len = usize::from(u16::from_be_bytes([body[p + 2], body[p + 3]]));
        p += 4;
        let data = &body[p..p + len];
        p += len;
        ext_ids.push(ty);
        match ty {
            0x44cd => alps = Some(data.to_vec()),
            16 if data.len() >= 2 => {
                let list_len = usize::from(u16::from_be_bytes([data[0], data[1]]));
                let mut q = 2;
                while q < 2 + list_len && q < data.len() {
                    let l = usize::from(data[q]);
                    q += 1;
                    alpn_protocols.push(data[q..q + l].to_vec());
                    q += l;
                }
            }
            10 if data.len() >= 2 => {
                let list_len = usize::from(u16::from_be_bytes([data[0], data[1]]));
                for &chunk in data[2..2 + list_len].as_chunks::<2>().0 {
                    supported_groups.push(u16::from_be_bytes(chunk));
                }
            }
            51 if data.len() >= 2 => {
                let list_len = usize::from(u16::from_be_bytes([data[0], data[1]]));
                let mut q = 2;
                while q + 4 <= 2 + list_len && q + 4 <= data.len() {
                    key_share_groups.push(u16::from_be_bytes([data[q], data[q + 1]]));
                    let klen = usize::from(u16::from_be_bytes([data[q + 2], data[q + 3]]));
                    q += 4 + klen;
                }
            }
            _ => {}
        }
    }
    CapturedChSummary {
        cipher_suites,
        ext_ids,
        alps,
        alpn: alpn_protocols,
        supported_groups,
        key_share_groups,
    }
}

fn parse_client_hello_record(record: &[u8]) -> CapturedChSummary {
    assert!(record.len() >= 9 && record[0] == 22 && record[5] == 1);
    let hs_len =
        (usize::from(record[6]) << 16) | (usize::from(record[7]) << 8) | usize::from(record[8]);
    parse_client_hello_body(&record[9..9 + hs_len])
}

fn read_first_tls_record_sync(stream: &mut TcpStream) -> io::Result<Vec<u8>> {
    let mut hdr = [0u8; 5];
    stream.read_exact(&mut hdr)?;
    let len = usize::from(u16::from_be_bytes([hdr[3], hdr[4]]));
    let mut rec = vec![0u8; 5 + len];
    rec[..5].copy_from_slice(&hdr);
    stream.read_exact(&mut rec[5..])?;
    Ok(rec)
}

async fn read_first_tls_record_async(stream: &mut TokioTcpStream) -> io::Result<Vec<u8>> {
    let mut hdr = [0u8; 5];
    stream.read_exact(&mut hdr).await?;
    let len = usize::from(u16::from_be_bytes([hdr[3], hdr[4]]));
    let mut rec = vec![0u8; 5 + len];
    rec[..5].copy_from_slice(&hdr);
    stream.read_exact(&mut rec[5..]).await?;
    Ok(rec)
}

fn feed_initial_record(conn: &mut ServerConnection, record: &[u8]) -> io::Result<()> {
    let mut cur = record;
    while !cur.is_empty() {
        let n = conn.read_tls(&mut cur)?;
        if n == 0 {
            return Err(io::Error::from(io::ErrorKind::UnexpectedEof));
        }
    }
    conn.process_new_packets().map_err(io::Error::other)?;
    Ok(())
}

fn assert_wire_fingerprint_matches(
    fp: &str,
    ch: &CapturedChSummary,
    expected_alpn: &[&[u8]],
    ctx: &str,
) {
    let actual_alpn: Vec<&[u8]> = ch.alpn.iter().map(Vec::as_slice).collect();
    assert_eq!(actual_alpn, expected_alpn, "{ctx}: wire ALPN mismatch");
    let offers_h2 = expected_alpn.contains(&&b"h2"[..]);
    let has_grease_cs = ch.cipher_suites.iter().any(|&c| is_grease_u16_wire(c));
    match fp {
        "chrome" => {
            assert!(has_grease_cs, "{ctx}: Chrome missing GREASE cipher");
            assert!(
                is_grease_u16_wire(*ch.ext_ids.first().unwrap())
                    && is_grease_u16_wire(*ch.ext_ids.last().unwrap()),
                "{ctx}: Chrome missing GREASE bookends: {:?}",
                ch.ext_ids
            );
            assert!(ch.ext_ids.contains(&27), "{ctx}: Chrome missing compress_certificate (27)");
            assert!(ch.ext_ids.contains(&65037), "{ctx}: Chrome missing GREASE ECH (0xfe0d)");
            assert_eq!(
                ch.alps.as_deref(),
                offers_h2.then_some(&[0x00, 0x03, 0x02, b'h', b'2'][..]),
                "{ctx}: Chrome P0-01 ALPS mismatch"
            );
        }
        "firefox" => {
            assert!(!has_grease_cs, "{ctx}: Firefox must not emit GREASE ciphers");
            assert!(ch.ext_ids.contains(&28), "{ctx}: Firefox missing record_size_limit (28)");
            assert!(ch.ext_ids.contains(&34), "{ctx}: Firefox missing delegated_credentials (34)");
            assert!(ch.ext_ids.contains(&27), "{ctx}: Firefox missing compress_certificate (27)");
            assert!(ch.alps.is_none(), "{ctx}: Firefox must not emit ALPS");
        }
        "safari" => {
            assert!(has_grease_cs, "{ctx}: Safari missing GREASE cipher");
            assert!(
                is_grease_u16_wire(*ch.ext_ids.first().unwrap()),
                "{ctx}: Safari missing leading GREASE ext: {:?}",
                ch.ext_ids
            );
            assert!(ch.ext_ids.contains(&27), "{ctx}: Safari missing compress_certificate (27)");
            assert!(!ch.ext_ids.contains(&28), "{ctx}: Safari must not emit RSL (28)");
            assert!(!ch.ext_ids.contains(&34), "{ctx}: Safari must not emit DC (34)");
            assert!(ch.alps.is_none(), "{ctx}: Safari must not emit ALPS");
        }
        "golang" => {
            assert!(!has_grease_cs, "{ctx}: Go must not emit GREASE ciphers");
            assert!(ch.ext_ids.iter().all(|&e| !is_grease_u16_wire(e)), "{ctx}: Go emitted GREASE ext");
            assert!(ch.ext_ids.contains(&18), "{ctx}: Go missing SCT (18)");
            assert!(ch.ext_ids.contains(&50), "{ctx}: Go missing sig_algs_cert (50)");
            assert!(!ch.ext_ids.contains(&27), "{ctx}: Go must not emit compress_cert");
            assert!(ch.alps.is_none(), "{ctx}: Go must not emit ALPS");
        }
        "randomized" => {
            assert!(!ch.supported_groups.is_empty() && !ch.key_share_groups.is_empty(), "{ctx}");
            let mut cursor = 0usize;
            for g in &ch.key_share_groups {
                let offset = ch.supported_groups[cursor..]
                    .iter()
                    .position(|cand| cand == g)
                    .unwrap_or_else(|| {
                        panic!("{ctx}: randomized KeyShare 0x{g:04x} not in SupportedGroups in order")
                    });
                cursor += offset + 1;
            }
            if !offers_h2 {
                assert!(ch.alps.is_none(), "{ctx}: randomized must not emit ALPS without h2");
            }
        }
        other => panic!("unexpected fingerprint {other}"),
    }
}

fn free_loopback_port() -> u16 {
    crate::test_ports::free_v4_tcp_port()
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "end-to-end browser TLS fingerprint matrix across DoH, DoT, and remote ruleSets"
)]
fn doh_dot_and_remote_ruleset_emit_real_browser_fingerprints() {
    type FingerprintAlpnCase<'a> = (&'a str, Option<serde_json::Value>, &'a [&'a [u8]]);

    let dir = TempDirGuard::new("fp-doh-dot-rs");
    let ca = issue_ca("TLS Fingerprint Test CA");
    let (leaf_ck, _, _, _) = issue_leaf(&ca, &["fp-target.example"], true);
    let ca_file = dir.0.join("ca.pem");
    let ca_pem = pem_cert(ca.der().as_ref());
    fs::write(&ca_file, &ca_pem).unwrap();

    let server_cfg = Arc::new({
        let mut cfg = ServerConfig::builder_with_provider(Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])
        .unwrap()
        .with_no_client_auth()
        .with_cert_resolver(Arc::new(MockSniCertResolver {
            inner_name: "fp-target.example".to_owned(),
            inner_ck: Arc::new(leaf_ck.clone()),
            outer_ck: Arc::new(leaf_ck),
        }));
        cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec(), b"dot".to_vec()];
        cfg
    });

    // 1. Capturing DoT server
    let tls_dns_captured: Arc<Mutex<Vec<CapturedChSummary>>> = Arc::new(Mutex::new(Vec::new()));
    let tls_dns_cap_c = Arc::clone(&tls_dns_captured);
    let tls_dns_cfg = Arc::clone(&server_cfg);
    let tls_dns_listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let tls_dns_addr = tls_dns_listener.local_addr().unwrap();
    tls_dns_listener.set_nonblocking(true).unwrap();
    let stop = Arc::new(AtomicBool::new(false));
    let stop_tls_dns = Arc::clone(&stop);
    let tls_dns_join = thread::spawn(move || {
        while !stop_tls_dns.load(Ordering::Acquire) {
            match tls_dns_listener.accept() {
                Ok((mut stream, _)) => {
                    stream.set_nonblocking(false).unwrap();
                    let _ = stream.set_read_timeout(Some(Duration::from_secs(4)));
                    let cfg = Arc::clone(&tls_dns_cfg);
                    let cap = Arc::clone(&tls_dns_cap_c);
                    thread::spawn(move || {
                        let Ok(rec) = read_first_tls_record_sync(&mut stream) else { return };
                        cap.lock().unwrap().push(parse_client_hello_record(&rec));
                        let Ok(mut conn) = ServerConnection::new(cfg) else { return };
                        if feed_initial_record(&mut conn, &rec).is_err() {
                            return;
                        }
                        let mut tls = StreamOwned::new(conn, stream);
                        let mut len_buf = [0u8; 2];
                        if tls.read_exact(&mut len_buf).is_ok() {
                            let mut q = vec![0u8; usize::from(u16::from_be_bytes(len_buf))];
                            if tls.read_exact(&mut q).is_ok()
                                && let Some(ans) = build_a_dns_answer(&q, [127, 0, 0, 77])
                            {
                                let _ = tls.write_all(&u16::try_from(ans.len()).unwrap().to_be_bytes());
                                let _ = tls.write_all(&ans);
                                let _ = tls.flush();
                            }
                        }
                    });
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(8));
                }
                Err(_) => break,
            }
        }
    });

    // 2. Capturing DoH server (supports H2 + H1)
    let https_dns_captured: Arc<Mutex<Vec<CapturedChSummary>>> = Arc::new(Mutex::new(Vec::new()));
    let https_dns_cap_c = Arc::clone(&https_dns_captured);
    let https_dns_cfg = Arc::clone(&server_cfg);
    let rt = tokio::runtime::Builder::new_multi_thread().enable_all().build().unwrap();
    let https_dns_listener = rt
        .block_on(tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)))
        .unwrap();
    let https_dns_addr = https_dns_listener.local_addr().unwrap();
    let https_dns_cancel = CancellationToken::new();
    let https_dns_cancel_c = https_dns_cancel.clone();
    let https_dns_task = rt.spawn(async move {
        loop {
            tokio::select! {
                () = https_dns_cancel_c.cancelled() => break,
                accepted = https_dns_listener.accept() => {
                    let Ok((mut stream, _)) = accepted else { break };
                    let cfg = Arc::clone(&https_dns_cfg);
                    let cap = Arc::clone(&https_dns_cap_c);
                    tokio::spawn(async move {
                        let Ok(rec) = read_first_tls_record_async(&mut stream).await else { return };
                        cap.lock().unwrap().push(parse_client_hello_record(&rec));
                        let Ok(mut conn) = ServerConnection::new(cfg) else { return };
                        if feed_initial_record(&mut conn, &rec).is_err() {
                            return;
                        }
                        let mut tls = AsyncMockTls { stream, conn, eof: false, closed_notify: false };
                        if tls.handshake().await.is_err() {
                            return;
                        }
                        if tls.conn.alpn_protocol() == Some(b"h2") {
                            let Ok(mut h2) = h2::server::handshake(tls).await else { return };
                            while let Some(Ok((req, mut respond))) = h2.accept().await {
                                let mut body_s = req.into_body();
                                let mut q = Vec::new();
                                while let Some(Ok(c)) = body_s.data().await {
                                    let _ = body_s.flow_control().release_capacity(c.len());
                                    q.extend_from_slice(c.chunk());
                                }
                                let resp_bytes = build_a_dns_answer(&q, [127, 0, 0, 77]).unwrap_or_default();
                                let r = Response::builder()
                                    .status(StatusCode::OK)
                                    .header("content-type", "application/dns-message")
                                    .header("content-length", resp_bytes.len())
                                    .body(())
                                    .unwrap();
                                if let Ok(mut s) = respond.send_response(r, false) {
                                    let _ = s.send_data(Bytes::from(resp_bytes), true);
                                }
                            }
                        } else {
                            let mut reader = tokio::io::BufReader::new(tls);
                            let mut line = String::new();
                            let mut cl = 0usize;
                            while reader.read_line(&mut line).await.is_ok_and(|n| n > 0) {
                                if line == "\r\n" || line == "\n" {
                                    break;
                                }
                                if let Some((k, v)) = line.split_once(':')
                                    && k.trim().eq_ignore_ascii_case("content-length")
                                {
                                    cl = v.trim().parse().unwrap_or(0);
                                }
                                line.clear();
                            }
                            let mut q = vec![0u8; cl];
                            if reader.read_exact(&mut q).await.is_ok() {
                                let ans = build_a_dns_answer(&q, [127, 0, 0, 77]).unwrap_or_default();
                                let hdr = format!("HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", ans.len());
                                let io = reader.get_mut();
                                let _ = io.write_all(hdr.as_bytes()).await;
                                let _ = io.write_all(&ans).await;
                                let _ = io.flush().await;
                                let _ = io.shutdown().await;
                            }
                        }
                    });
                }
            }
        }
    });

    // 3. Capturing remote ruleSets HTTPS server (serves H2 + H1)
    let rs_captured: Arc<Mutex<Vec<CapturedChSummary>>> = Arc::new(Mutex::new(Vec::new()));
    let rs_cap_c = Arc::clone(&rs_captured);
    let rs_cfg = Arc::clone(&server_cfg);
    let rs_listener = rt
        .block_on(tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)))
        .unwrap();
    let rs_addr = rs_listener.local_addr().unwrap();
    let rs_cancel = CancellationToken::new();
    let rs_cancel_c = rs_cancel.clone();
    let rs_task = rt.spawn(async move {
        loop {
            tokio::select! {
                () = rs_cancel_c.cancelled() => break,
                accepted = rs_listener.accept() => {
                    let Ok((mut stream, _)) = accepted else { break };
                    let cfg = Arc::clone(&rs_cfg);
                    let cap = Arc::clone(&rs_cap_c);
                    tokio::spawn(async move {
                        let Ok(rec) = read_first_tls_record_async(&mut stream).await else { return };
                        cap.lock().unwrap().push(parse_client_hello_record(&rec));
                        let Ok(mut conn) = ServerConnection::new(cfg) else { return };
                        if feed_initial_record(&mut conn, &rec).is_err() {
                            return;
                        }
                        let mut tls = AsyncMockTls { stream, conn, eof: false, closed_notify: false };
                        if tls.handshake().await.is_err() {
                            return;
                        }
                        let body: &[u8] = b"198.51.100.0/24\n";
                        if tls.conn.alpn_protocol() == Some(b"h2") {
                            let Ok(mut h2) = h2::server::handshake(tls).await else { return };
                            while let Some(Ok((_req, mut respond))) = h2.accept().await {
                                let r = Response::builder()
                                    .status(StatusCode::OK)
                                    .header("content-length", body.len())
                                    .body(())
                                    .unwrap();
                                if let Ok(mut s) = respond.send_response(r, false) {
                                    let _ = s.send_data(Bytes::from_static(body), true);
                                }
                            }
                        } else {
                            let mut reader = tokio::io::BufReader::new(tls);
                            let mut line = String::new();
                            while reader.read_line(&mut line).await.is_ok_and(|n| n > 0) {
                                if line == "\r\n" || line == "\n" {
                                    break;
                                }
                                line.clear();
                            }
                            let io = reader.get_mut();
                            let hdr = format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", body.len());
                            let _ = io.write_all(hdr.as_bytes()).await;
                            let _ = io.write_all(body).await;
                            let _ = io.flush().await;
                            let _ = io.shutdown().await;
                        }
                    });
                }
            }
        }
    });

    // Exercise all 5 fingerprints across DoH (default, explicit ["h2"], explicit ["http/1.1"]),
    // DoT (default [], explicit ["dot"]), and remote ruleSets (default, explicit ["http/1.1"]).
    for fp in ["chrome", "firefox", "safari", "golang", "randomized"] {
        // A. DoH & DoT
        let https_dns_cases: [FingerprintAlpnCase<'_>; 3] = [
            ("doh-def", None, &[b"h2", b"http/1.1"]),
            ("doh-h2", Some(json!(["h2"])), &[b"h2"]),
            ("doh-h1", Some(json!(["http/1.1"])), &[b"http/1.1"]),
        ];
        for (tag, alpn_opt, expected_alpn) in https_dns_cases {
            https_dns_captured.lock().unwrap().clear();
            let mut tls = json!({
                "serverName": "fp-target.example",
                "fingerprint": fp,
                "trust": {"caCertFiles": [ca_file.to_string_lossy()]}
            });
            if let Some(alpn) = alpn_opt {
                tls.as_object_mut().unwrap().insert("alpn".to_owned(), alpn);
            }
            let cfg = json!({
                "general": {"schema": {"major": 1, "minor": 0}},
                "inbound": [{"tag": "s", "protocol": "socks", "listen": {"address": "127.0.0.1", "port": free_loopback_port()}, "settings": {"udpRelay": false}}],
                "dns": {
                    "resolvers": [{
                        "tag": tag, "type": "https",
                        "server": {"address": "127.0.0.1", "port": https_dns_addr.port()},
                        "tls": tls
                    }],
                    "final": tag
                },
                "outbound": [{"tag": "direct", "protocol": "direct"}],
                "route": {"final": "direct"}
            });
            let plan = parse_native_config_json(&cfg.to_string()).unwrap();
            let prepared = prepare_dns_plan_with_remote_and_quic(plan.dns(), plan.quic()).unwrap();
            let parts = spawn_configured_network_with_platform(&prepared, permissive_platform()).unwrap();
            let ips = parts
                .resolver
                .lookup(&DomainName::new("fp.test").unwrap(), ResolveQuery::IPV4)
                .unwrap();
            assert_eq!(ips, vec![IpAddr::V4(Ipv4Addr::new(127, 0, 0, 77))], "{fp}/{tag}");
            parts.owner.finish().unwrap();

            let cap = https_dns_captured.lock().unwrap();
            assert_eq!(cap.len(), 1, "{fp}/{tag}: expected 1 DoH ClientHello");
            assert_wire_fingerprint_matches(fp, &cap[0], expected_alpn, &format!("{fp}/{tag}"));
        }

        let tls_dns_cases: [FingerprintAlpnCase<'_>; 2] = [
            ("dot-def", None, &[]),
            ("dot-alpn", Some(json!(["dot"])), &[b"dot"]),
        ];
        for (tag, alpn_opt, expected_alpn) in tls_dns_cases {
            tls_dns_captured.lock().unwrap().clear();
            let mut tls = json!({
                "serverName": "fp-target.example",
                "fingerprint": fp,
                "trust": {"caCertFiles": [ca_file.to_string_lossy()]}
            });
            if let Some(alpn) = alpn_opt {
                tls.as_object_mut().unwrap().insert("alpn".to_owned(), alpn);
            }
            let cfg = json!({
                "general": {"schema": {"major": 1, "minor": 0}},
                "inbound": [{"tag": "s", "protocol": "socks", "listen": {"address": "127.0.0.1", "port": free_loopback_port()}, "settings": {"udpRelay": false}}],
                "dns": {
                    "resolvers": [{
                        "tag": tag, "type": "tls",
                        "server": {"address": "127.0.0.1", "port": tls_dns_addr.port()},
                        "tls": tls
                    }],
                    "final": tag
                },
                "outbound": [{"tag": "direct", "protocol": "direct"}],
                "route": {"final": "direct"}
            });
            let plan = parse_native_config_json(&cfg.to_string()).unwrap();
            let prepared = prepare_dns_plan_with_remote_and_quic(plan.dns(), plan.quic()).unwrap();
            let parts = spawn_configured_network_with_platform(&prepared, permissive_platform()).unwrap();
            let ips = parts
                .resolver
                .lookup(&DomainName::new("fp-dot.test").unwrap(), ResolveQuery::IPV4)
                .unwrap();
            assert_eq!(ips, vec![IpAddr::V4(Ipv4Addr::new(127, 0, 0, 77))], "{fp}/{tag}");
            parts.owner.finish().unwrap();

            let cap = tls_dns_captured.lock().unwrap();
            assert_eq!(cap.len(), 1, "{fp}/{tag}: expected 1 DoT ClientHello");
            assert_wire_fingerprint_matches(fp, &cap[0], expected_alpn, &format!("{fp}/{tag}"));
        }

        // B. Remote ruleSets HTTPS fetch (default dual + explicit ["http/1.1"])
        let rs_cases: [FingerprintAlpnCase<'_>; 2] = [
            ("rs-def", None, &[b"h2", b"http/1.1"]),
            ("rs-h1", Some(json!(["http/1.1"])), &[b"http/1.1"]),
        ];
        for (tag, alpn_opt, expected_alpn) in rs_cases {
            rs_captured.lock().unwrap().clear();
            let mut tls = json!({
                "serverName": "fp-target.example",
                "fingerprint": fp,
                "trust": {"caCerts": [&ca_pem]}
            });
            if let Some(alpn) = alpn_opt {
                tls.as_object_mut().unwrap().insert("alpn".to_owned(), alpn);
            }
            let cfg = json!({
                "general": {"schema": {"major": 1, "minor": 0}},
                "ruleSets": [{
                    "tag": tag, "type": "remote",
                    "settings": {
                        "url": format!("https://127.0.0.1:{}/list.txt", rs_addr.port()),
                        "format": "textIp",
                        "tls": tls
                    }
                }],
                "inbound": [{"tag": "s", "protocol": "socks", "listen": {"address": "127.0.0.1", "port": free_loopback_port()}, "settings": {"udpRelay": false}}],
                "outbound": [{"tag": "direct", "protocol": "direct"}],
                "route": {
                    "final": "direct",
                    "rules": [{"when": {"ruleSet": [tag]}, "action": {"type": "route", "outbound": "direct"}}]
                }
            });
            let plan = parse_native_config_json(&cfg.to_string()).unwrap();
            let group = &plan.rule_sets().unwrap().remote_groups[0];
            let platform = permissive_platform();
            let cancel = CancellationToken::new();
            let out = rt
                .block_on(fetch_group(group, None, None, &platform, None, &cancel))
                .unwrap();
            assert!(
                matches!(out, FetchOutcome::Fetched { payload, .. } if payload == b"198.51.100.0/24\n"),
                "{fp}/{tag}"
            );
            let cap = rs_captured.lock().unwrap();
            assert_eq!(cap.len(), 1, "{fp}/{tag}: expected 1 ruleSets ClientHello");
            assert_wire_fingerprint_matches(fp, &cap[0], expected_alpn, &format!("{fp}/{tag}"));
        }

        // C. QUIC DoQ & DoH3 enable Chrome QUIC Parrot for "chrome" and stay
        // fail-closed for all other non-rustls fingerprints.
        for quic_dns_type in ["quic", "h3"] {
            let doc = json!({
                "general": {"schema": {"major": 1, "minor": 0}},
                "inbound": [{"tag": "s", "protocol": "socks", "listen": {"address": "127.0.0.1", "port": free_loopback_port()}, "settings": {"udpRelay": false}}],
                "dns": {
                    "resolvers": [{
                        "tag": "q", "type": quic_dns_type,
                        "server": {"address": "127.0.0.1", "port": 853},
                        "tls": {"serverName": "fp-target.example", "fingerprint": fp}
                    }],
                    "final": "q"
                },
                "outbound": [{"tag": "direct", "protocol": "direct"}],
                "route": {"final": "direct"}
            });
            let parsed = parse_native_config_json(&doc.to_string());
            if fp == "chrome" {
                assert!(
                    parsed.is_ok(),
                    "{quic_dns_type} must accept fingerprint=chrome (D-6b Chrome QUIC Parrot): {:?}",
                    parsed.err()
                );
            } else {
                assert!(
                    parsed.is_err(),
                    "{quic_dns_type} must reject fingerprint={fp}"
                );
            }
        }
    }

    stop.store(true, Ordering::Release);
    https_dns_cancel.cancel();
    rs_cancel.cancel();
    let _ = rt.block_on(https_dns_task);
    let _ = rt.block_on(rs_task);
    let _ = tls_dns_join.join();
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "end-to-end ECH matrix across all five fingerprints, HRR, and retry_configs"
)]
fn native_runtime_ech_all_five_fingerprints_hrr_and_retry() {
    let dir = TempDirGuard::new("c226-rt-matrix");
    let ca = issue_ca("ECH Runtime CA");
    let (outer_ck, _, _, _) = issue_leaf(&ca, &["outer.example"], false);
    let (inner_ck, _, _, _) = issue_leaf(&ca, &["secret.example"], false);
    let (active_ech, active_sk, suite) = new_ech_keypair(42, "outer.example");
    let (stale_ech, _, _) = new_ech_keypair(99, "outer.example");
    let ca_file = dir.0.join("ca.pem");
    let ca_pem = pem_cert(ca.der().as_ref());
    fs::write(&ca_file, &ca_pem).unwrap();
    let active_b64 = Base64::encode_string(&active_ech);
    let stale_b64 = Base64::encode_string(&stale_ech);

    let (echo_addr, echo_stop, echo_join) = spawn_echo_server();

    // Shared real ECH server for HTTP CONNECT outbounds (ALPN ["http/1.1"]).
    let obs: Arc<Mutex<Vec<ServerEchObservation>>> = Arc::new(Mutex::new(Vec::new()));
    let obs_cb = Arc::clone(&obs);
    let server_ech = Arc::new(
        ServerEchConfig::from_config_list_bytes(
            &active_ech,
            suite,
            clone_sk(&active_sk),
            Some(&active_ech),
            Some(Arc::new(move |o: &ServerEchObservation| {
                obs_cb.lock().unwrap().push(o.clone());
            })),
        )
        .unwrap(),
    );
    let srv_cfg = build_tls_server_config(
        "outer.example",
        outer_ck.clone(),
        "secret.example",
        inner_ck.clone(),
        vec![b"h2".to_vec(), b"http/1.1".to_vec()],
        Some(Arc::clone(&server_ech)),
    );
    let (proxy_addr, proxy_stop, proxy_join) =
        spawn_http_connect_ech_server(Arc::new(RwLock::new(Arc::clone(&srv_cfg))));

    // Shared real ECH HTTPS server for remote ruleSets (supports real H2 + HTTP/1.1).
    let rt = tokio::runtime::Builder::new_multi_thread().enable_all().build().unwrap();
    let rs_listener = rt
        .block_on(tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)))
        .unwrap();
    let rs_addr = rs_listener.local_addr().unwrap();
    let rs_cancel = CancellationToken::new();
    let rs_cancel_c = rs_cancel.clone();
    let rs_srv_cfg = Arc::clone(&srv_cfg);
    let rs_task = rt.spawn(async move {
        loop {
            tokio::select! {
                () = rs_cancel_c.cancelled() => break,
                accepted = rs_listener.accept() => {
                    let Ok((stream, _)) = accepted else { break };
                    let cfg = Arc::clone(&rs_srv_cfg);
                    tokio::spawn(async move {
                        let Ok(conn) = ServerConnection::new(cfg) else { return };
                        let mut tls = AsyncMockTls { stream, conn, eof: false, closed_notify: false };
                        if tls.handshake().await.is_err() {
                            return;
                        }
                        let body: &[u8] = b"198.51.100.0/24\n";
                        if tls.conn.alpn_protocol() == Some(b"h2") {
                            let Ok(mut h2) = h2::server::handshake(tls).await else { return };
                            while let Some(Ok((_req, mut respond))) = h2.accept().await {
                                let r = Response::builder()
                                    .status(StatusCode::OK)
                                    .header("content-length", body.len())
                                    .body(())
                                    .unwrap();
                                if let Ok(mut s) = respond.send_response(r, false) {
                                    let _ = s.send_data(Bytes::from_static(body), true);
                                }
                            }
                        } else {
                            let mut reader = tokio::io::BufReader::new(tls);
                            let mut line = String::new();
                            while reader.read_line(&mut line).await.is_ok_and(|n| n > 0) {
                                if line == "\r\n" || line == "\n" {
                                    break;
                                }
                                line.clear();
                            }
                            let io = reader.get_mut();
                            let hdr = format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", body.len());
                            let _ = io.write_all(hdr.as_bytes()).await;
                            let _ = io.write_all(body).await;
                            let _ = io.flush().await;
                            let _ = io.shutdown().await;
                        }
                    });
                }
            }
        }
    });

    // Part A: All 5 ECH-capable fingerprints across HTTPS (dual), HTTP/1.1 default, explicit outerAlpn ["h2","http/1.1"], and explicit outerAlpn [].
    for fp in ["rustls", "chrome", "firefox", "golang", "randomized"] {
        // HTTP/1.1 outbound (same ALPN shape as WSS): omitted outerAlpn, explicit ["h2","http/1.1"], explicit [].
        obs.lock().unwrap().clear();
        let p_def = free_loopback_port();
        let p_exp = free_loopback_port();
        let p_omit = free_loopback_port();
        let cfg = json!({
            "general": {"schema": {"major": 1, "minor": 0}},
            "inbound": [
                {"tag": "in-def", "protocol": "socks", "listen": {"address": "127.0.0.1", "port": p_def}, "settings": {"udpRelay": false}},
                {"tag": "in-exp", "protocol": "socks", "listen": {"address": "127.0.0.1", "port": p_exp}, "settings": {"udpRelay": false}},
                {"tag": "in-omit", "protocol": "socks", "listen": {"address": "127.0.0.1", "port": p_omit}, "settings": {"udpRelay": false}}
            ],
            "outbound": [
                {
                    "tag": "out-def", "protocol": "http",
                    "server": {"address": "127.0.0.1", "port": proxy_addr.port()},
                    "security": {"type": "tls", "settings": {
                        "serverName": "secret.example", "fingerprint": fp,
                        "trust": {"caCertFiles": [ca_file.to_string_lossy()]},
                        "ech": {"enabled": true, "config": &active_b64}
                    }}
                },
                {
                    "tag": "out-exp", "protocol": "http",
                    "server": {"address": "127.0.0.1", "port": proxy_addr.port()},
                    "security": {"type": "tls", "settings": {
                        "serverName": "secret.example", "fingerprint": fp,
                        "trust": {"caCertFiles": [ca_file.to_string_lossy()]},
                        "ech": {"enabled": true, "config": &active_b64, "outerAlpn": ["h2", "http/1.1"]}
                    }}
                },
                {
                    "tag": "out-omit", "protocol": "http",
                    "server": {"address": "127.0.0.1", "port": proxy_addr.port()},
                    "security": {"type": "tls", "settings": {
                        "serverName": "secret.example", "fingerprint": fp,
                        "trust": {"caCertFiles": [ca_file.to_string_lossy()]},
                        "ech": {"enabled": true, "config": &active_b64, "outerAlpn": []}
                    }}
                }
            ],
            "route": {
                "rules": [
                    {"when": {"inbound": ["in-def"]}, "action": {"type": "route", "outbound": "out-def"}},
                    {"when": {"inbound": ["in-exp"]}, "action": {"type": "route", "outbound": "out-exp"}}
                ],
                "final": "out-omit"
            }
        });
        let plan = parse_native_config_json(&cfg.to_string()).unwrap();
        let core = ConfiguredCoreInstanceBuilder::new(plan, FirstAddress, permissive_platform(), test_policy())
            .with_vless_client(CoreVlessClientConfig::standard(None).unwrap())
            .prepare()
            .unwrap()
            .start()
            .unwrap();
        let addrs = core.listener_addrs().to_vec();

        // Check each outbound individually so natural Randomized HRR (1 or 2 obs) maps cleanly.
        let checks: [(usize, &str, Vec<Vec<u8>>, bool); 3] = [
            (0, "h1-default", vec![b"http/1.1".to_vec()], true),
            (1, "h1-outer-dual", vec![b"h2".to_vec(), b"http/1.1".to_vec()], false),
            (2, "h1-outer-omit", vec![], false),
        ];
        for (idx, label, exp_outer_alpn, exp_alpn_comp) in checks {
            obs.lock().unwrap().clear();
            let echoed = socks5_connect_and_echo(addrs[idx], echo_addr, b"ech-ok").unwrap();
            assert_eq!(echoed, b"ech-ok", "{fp}/{label}");
            let recorded = obs.lock().unwrap();
            assert!(!recorded.is_empty(), "{fp}/{label}");
            let o = recorded.last().unwrap();
            assert!(o.accepted, "{fp}/{label}");
            assert_eq!(o.outer_sni.as_deref(), Some("outer.example"), "{fp}/{label}");
            assert_eq!(o.inner_sni.as_deref(), Some("secret.example"), "{fp}/{label}");
            assert_eq!(o.inner_alpn, vec![b"http/1.1".to_vec()], "{fp}/{label}");
            assert_eq!(o.outer_alpn, exp_outer_alpn, "{fp}/{label}");
            assert_eq!(
                o.inner_outer_extension_refs.contains(&16),
                exp_alpn_comp,
                "{fp}/{label}: ALPN compression mismatch; refs={:?}",
                o.inner_outer_extension_refs
            );
            let outer_hello = parse_client_hello_body(&o.outer_client_hello);
            let inner_hello = parse_client_hello_body(&o.inner_client_hello);
            if fp == "chrome" {
                let outer_h2 = exp_outer_alpn.iter().any(|p| p == b"h2");
                assert_eq!(outer_hello.alps.is_some(), outer_h2, "{fp}/{label} outer ALPS");
                assert!(inner_hello.alps.is_none(), "{fp}/{label} inner ALPS must be absent on H1");
                assert!(!o.inner_outer_extension_refs.contains(&0x44cd), "{fp}/{label}");
            } else if fp == "firefox" {
                assert!(!o.outer_extensions.contains(&35) && !o.outer_extensions.contains(&45));
                assert!(o.inner_outer_extension_refs.contains(&34));
                assert!(o.inner_outer_extension_refs.contains(&28));
                assert!(o.inner_outer_extension_refs.contains(&27));
            } else if fp == "golang" {
                assert!(o.outer_extensions.iter().all(|&e| !is_grease_u16_wire(e)));
                assert!(o.inner_outer_extension_refs.contains(&51));
            }
        }
        core.shutdown().unwrap();

        // HTTPS remote ruleSet (ALPN ["h2", "http/1.1"], omitted outerAlpn) -> Chrome Outer & Inner ALPS both present & compressed!
        obs.lock().unwrap().clear();
        let rs_cfg = json!({
            "general": {"schema": {"major": 1, "minor": 0}},
            "ruleSets": [{
                "tag": "rs-ech", "type": "remote",
                "settings": {
                    "url": format!("https://127.0.0.1:{}/list.txt", rs_addr.port()),
                    "format": "textIp",
                    "tls": {
                        "serverName": "secret.example",
                        "fingerprint": fp,
                        "trust": {"caCerts": [&ca_pem]},
                        "ech": {"enabled": true, "config": &active_b64}
                    }
                }
            }],
            "inbound": [{"tag": "s", "protocol": "socks", "listen": {"address": "127.0.0.1", "port": free_loopback_port()}, "settings": {"udpRelay": false}}],
            "outbound": [{"tag": "direct", "protocol": "direct"}],
            "route": {
                "final": "direct",
                "rules": [{"when": {"ruleSet": ["rs-ech"]}, "action": {"type": "route", "outbound": "direct"}}]
            }
        });
        let rs_plan = parse_native_config_json(&rs_cfg.to_string()).unwrap();
        let group = &rs_plan.rule_sets().unwrap().remote_groups[0];
        let platform = permissive_platform();
        let cancel = CancellationToken::new();
        let out = rt
            .block_on(fetch_group(group, None, None, &platform, None, &cancel))
            .unwrap();
        assert!(matches!(out, FetchOutcome::Fetched { payload, .. } if payload == b"198.51.100.0/24\n"));
        let recorded = obs.lock().unwrap();
        let o = recorded.last().unwrap();
        assert!(o.accepted, "{fp}/https-default");
        assert_eq!(o.outer_alpn, vec![b"h2".to_vec(), b"http/1.1".to_vec()], "{fp}/https-default");
        assert_eq!(o.inner_alpn, vec![b"h2".to_vec(), b"http/1.1".to_vec()], "{fp}/https-default");
        assert!(o.inner_outer_extension_refs.contains(&16), "{fp}/https-default ALPN must compress");
        if fp == "chrome" {
            let outer_hello = parse_client_hello_body(&o.outer_client_hello);
            let inner_hello = parse_client_hello_body(&o.inner_client_hello);
            assert!(outer_hello.alps.is_some() && inner_hello.alps.is_some(), "chrome/https-default ALPS");
            assert!(o.inner_outer_extension_refs.contains(&0x44cd), "chrome/https-default ALPS must compress");
        }
    }

    // Part B: general.defaults.outbound.fingerprint inheritance ("chrome" succeeds on wire; "safari" fails closed).
    obs.lock().unwrap().clear();
    let inherit_chrome = json!({
        "general": {
            "schema": {"major": 1, "minor": 0},
            "defaults": {"outbound": {"fingerprint": "chrome"}}
        },
        "inbound": [{"tag": "in", "protocol": "socks", "listen": {"address": "127.0.0.1", "port": free_loopback_port()}, "settings": {"udpRelay": false}}],
        "outbound": [{
            "tag": "out", "protocol": "http",
            "server": {"address": "127.0.0.1", "port": proxy_addr.port()},
            "security": {"type": "tls", "settings": {
                "serverName": "secret.example",
                "trust": {"caCertFiles": [ca_file.to_string_lossy()]},
                "ech": {"enabled": true, "config": &active_b64}
            }}
        }],
        "route": {"final": "out"}
    });
    let inherit_plan = parse_native_config_json(&inherit_chrome.to_string()).unwrap();
    let inherit_core = ConfiguredCoreInstanceBuilder::new(inherit_plan, FirstAddress, permissive_platform(), test_policy())
        .with_vless_client(CoreVlessClientConfig::standard(None).unwrap())
        .prepare()
        .unwrap()
        .start()
        .unwrap();
    assert_eq!(
        socks5_connect_and_echo(inherit_core.listener_addrs()[0], echo_addr, b"inh").unwrap(),
        b"inh"
    );
    inherit_core.shutdown().unwrap();
    {
        let rec = obs.lock().unwrap();
        assert_eq!(rec.len(), 1);
        assert!(rec[0].accepted);
        assert!(is_grease_u16_wire(*rec[0].outer_extensions.first().unwrap()), "inherited chrome must emit GREASE");
    }

    let inherit_safari = json!({
        "general": {
            "schema": {"major": 1, "minor": 0},
            "defaults": {"outbound": {"fingerprint": "safari"}}
        },
        "inbound": [{"tag": "in", "protocol": "socks", "listen": {"address": "127.0.0.1", "port": free_loopback_port()}, "settings": {"udpRelay": false}}],
        "outbound": [{
            "tag": "out", "protocol": "http",
            "server": {"address": "127.0.0.1", "port": proxy_addr.port()},
            "security": {"type": "tls", "settings": {
                "serverName": "secret.example",
                "trust": {"caCertFiles": [ca_file.to_string_lossy()]},
                "ech": {"enabled": true, "config": &active_b64}
            }}
        }],
        "route": {"final": "out"}
    });
    assert!(
        parse_native_config_json(&inherit_safari.to_string()).is_err(),
        "inherited safari + ECH without override must fail closed"
    );

    // Part C: Automatic 1x retry_configs reconnect across all 5 ECH-capable fingerprints.
    for fp in ["rustls", "chrome", "firefox", "golang", "randomized"] {
        obs.lock().unwrap().clear();
        let cfg = json!({
            "general": {"schema": {"major": 1, "minor": 0}},
            "inbound": [{"tag": "in", "protocol": "socks", "listen": {"address": "127.0.0.1", "port": free_loopback_port()}, "settings": {"udpRelay": false}}],
            "outbound": [{
                "tag": "out", "protocol": "http",
                "server": {"address": "127.0.0.1", "port": proxy_addr.port()},
                "security": {"type": "tls", "settings": {
                    "serverName": "secret.example", "fingerprint": fp,
                    "trust": {"caCertFiles": [ca_file.to_string_lossy()]},
                    "ech": {"enabled": true, "config": &stale_b64}
                }}
            }],
            "route": {"final": "out"}
        });
        let plan = parse_native_config_json(&cfg.to_string()).unwrap();
        let core = ConfiguredCoreInstanceBuilder::new(plan, FirstAddress, permissive_platform(), test_policy())
            .with_vless_client(CoreVlessClientConfig::standard(None).unwrap())
            .prepare()
            .unwrap()
            .start()
            .unwrap();
        let echoed = socks5_connect_and_echo(core.listener_addrs()[0], echo_addr, b"retry-ok").unwrap();
        assert_eq!(echoed, b"retry-ok", "{fp} retry_configs");
        core.shutdown().unwrap();

        let recorded = obs.lock().unwrap();
        assert!(
            recorded.len() >= 2 && !recorded[0].accepted && recorded.last().unwrap().accepted,
            "{fp} retry_configs observations mismatch: len={}",
            recorded.len()
        );
        assert_eq!(recorded.last().unwrap().inner_sni.as_deref(), Some("secret.example"), "{fp}");
    }

    // Part D: Real ECH + HRR with stateless cookie on server (SECP384R1-only forces HRR).
    let hrr_obs: Arc<Mutex<Vec<ServerEchObservation>>> = Arc::new(Mutex::new(Vec::new()));
    let hrr_cb = Arc::clone(&hrr_obs);
    let hrr_ech = Arc::new(
        ServerEchConfig::from_config_list_bytes(
            &active_ech,
            suite,
            clone_sk(&active_sk),
            Some(&active_ech),
            Some(Arc::new(move |o: &ServerEchObservation| {
                hrr_cb.lock().unwrap().push(o.clone());
            })),
        )
        .unwrap(),
    );
    let mut hrr_provider = rustls::crypto::aws_lc_rs::default_provider();
    hrr_provider.kx_groups = vec![rustls::crypto::aws_lc_rs::kx_group::SECP384R1];
    let mut hrr_srv_cfg = ServerConfig::builder_with_provider(Arc::new(hrr_provider))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_cert_resolver(Arc::new(MockSniCertResolver {
            inner_name: "secret.example".to_owned(),
            inner_ck: Arc::new(inner_ck),
            outer_ck: Arc::new(outer_ck),
        }));
    hrr_srv_cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    hrr_srv_cfg.ech_config = Some(hrr_ech);
    hrr_srv_cfg.hello_retry_request_cookie = Some(b"runtime-ech-hrr-cookie".to_vec());
    let (hrr_proxy_addr, hrr_stop, hrr_join) =
        spawn_http_connect_ech_server(Arc::new(RwLock::new(Arc::new(hrr_srv_cfg))));

    for fp in ["rustls", "chrome", "firefox", "golang"] {
        hrr_obs.lock().unwrap().clear();
        let cfg = json!({
            "general": {"schema": {"major": 1, "minor": 0}},
            "inbound": [{"tag": "in", "protocol": "socks", "listen": {"address": "127.0.0.1", "port": free_loopback_port()}, "settings": {"udpRelay": false}}],
            "outbound": [{
                "tag": "out", "protocol": "http",
                "server": {"address": "127.0.0.1", "port": hrr_proxy_addr.port()},
                "security": {"type": "tls", "settings": {
                    "serverName": "secret.example", "fingerprint": fp,
                    "trust": {"caCertFiles": [ca_file.to_string_lossy()]},
                    "ech": {"enabled": true, "config": &active_b64}
                }}
            }],
            "route": {"final": "out"}
        });
        let plan = parse_native_config_json(&cfg.to_string()).unwrap();
        let core = ConfiguredCoreInstanceBuilder::new(plan, FirstAddress, permissive_platform(), test_policy())
            .with_vless_client(CoreVlessClientConfig::standard(None).unwrap())
            .prepare()
            .unwrap()
            .start()
            .unwrap();
        let echoed = socks5_connect_and_echo(core.listener_addrs()[0], echo_addr, b"hrr-ok").unwrap();
        assert_eq!(echoed, b"hrr-ok", "{fp} ECH+HRR");
        core.shutdown().unwrap();

        let rec = hrr_obs.lock().unwrap();
        assert_eq!(rec.len(), 2, "{fp} ECH+HRR must record CH1 and CH2");
        assert!(!rec[0].after_hello_retry_request && rec[1].after_hello_retry_request, "{fp}");
        assert!(rec[0].accepted && rec[1].accepted, "{fp}");
        assert!(rec[1].outer_extensions.contains(&44), "{fp} CH2 outer missing cookie (44)");
        assert!(rec[1].inner_extensions.contains(&44), "{fp} CH2 inner missing cookie (44)");
        if fp == "firefox" {
            let sig_pos = rec[1].outer_extensions.iter().position(|&e| e == 13).unwrap();
            let cookie_pos = rec[1].outer_extensions.iter().position(|&e| e == 44).unwrap();
            assert_eq!(
                cookie_pos,
                sig_pos + 1,
                "Firefox ECH HRR cookie (44) must immediately follow signature_algorithms (13): {:?}",
                rec[1].outer_extensions
            );
        } else if fp == "chrome" {
            let cookie_pos = rec[1].outer_extensions.iter().position(|&e| e == 44).unwrap();
            assert!(
                cookie_pos >= 1 && cookie_pos < rec[1].outer_extensions.len() - 1,
                "Chrome ECH HRR cookie (44) must exclude leading & trailing GREASE: pos={cookie_pos}, exts={:?}",
                rec[1].outer_extensions
            );
        }
    }

    hrr_stop.store(true, Ordering::Release);
    rs_cancel.cancel();
    proxy_stop.store(true, Ordering::Release);
    echo_stop.store(true, Ordering::Release);
    let _ = rt.block_on(rs_task);
    let _ = hrr_join.join();
    let _ = proxy_join.join();
    let _ = echo_join.join();
}
