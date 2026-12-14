// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

#![allow(
    dead_code,
    reason = "Shared E2E fixture helpers imported selectively across separate integration test binaries"
)]

use std::fmt::Write as _;
use std::io::{self, Read as _, Write as _};
use std::net::{Ipv4Addr, Shutdown, SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use base64ct::{Base64, Base64UrlUnpadded, Encoding as _};
use rcgen::{
    BasicConstraints, CertificateParams, CertifiedIssuer, ExtendedKeyUsagePurpose, IsCa, KeyPair,
    PKCS_ECDSA_P256_SHA256,
};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
use rustls::{
    ClientConfig, ClientConnection, RootCertStore, ServerConfig, ServerConnection, StreamOwned,
};
use weneed_config_adapter::load_core_config_json_at;
use weneed_reality_server::{RealityServerAuthenticator, RealityServerPolicy};
use weneed_routing_core::FirstAddress;
use weneed_runtime::{
    AllowAllSocketPolicy, ConfiguredCoreInstanceBuilder, CoreHostPolicy, CoreInstance,
    CoreVlessClientConfig, GrpcCorePolicy, GrpcResponsePolicy, PlatformNetwork,
    PlatformNetworkCoverage, RealityClientDeadlinePolicy, SocksHandshakePolicy,
    SocksListenerPolicy, SocksSessionPolicy,
};

pub const IO_BOUND: Duration = Duration::from_secs(12);
pub const EOF_HOLD_DURATION: Duration = Duration::from_millis(1600);
pub const INNER_APP_PLAINTEXT_LEN: usize = 4000;
/// Raw TLS 1.3 record payload length for a 4000-byte `ApplicationData` record:
/// 4000 plaintext + 1 inner `ContentType` byte + 16 AEAD tag bytes = 4017.
pub const INNER_APP_WIRE_PAYLOAD_LEN: usize = INNER_APP_PLAINTEXT_LEN + 1 + 16;
/// TLS 1.3 outer encrypted `close_notify` alert wire record:
/// 5-byte header (`17 03 03 00 13`) + 2-byte alert + 1 inner `ContentType` + 16 tag = 24 bytes.
pub const TLS13_CLOSE_NOTIFY_HEADER: [u8; 5] = [0x17, 0x03, 0x03, 0x00, 0x13];
pub const TLS13_CLOSE_NOTIFY_WIRE_LEN: usize = 24;
/// RFC 8446 `HelloRetryRequest` special `ServerHello.random` sentinel.
pub const HRR_MAGIC_RANDOM: [u8; 32] = [
    0xCF, 0x21, 0xAD, 0x74, 0xE5, 0x9A, 0x61, 0x11, 0xBE, 0x1D, 0x8C, 0x02, 0x1E, 0x65, 0xB8, 0x91,
    0xC2, 0xA2, 0x11, 0x16, 0x7A, 0xBB, 0x8C, 0x5E, 0x07, 0x9E, 0x09, 0xE2, 0xC8, 0xA8, 0x33, 0x9C,
];

static TEMP_DIR_SEQ: AtomicU64 = AtomicU64::new(0);

pub struct TempDirGuard(pub PathBuf);

impl TempDirGuard {
    pub fn new(label: &str) -> Self {
        let seq = TEMP_DIR_SEQ.fetch_add(1, Ordering::Relaxed);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("system clock after UNIX_EPOCH")
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "weneed_vision_adv_{label}_{}_{}_{}",
            std::process::id(),
            nanos,
            seq
        ));
        std::fs::create_dir_all(&dir).expect("create temp test directory");
        Self(dir)
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

pub fn free_v4_port() -> u16 {
    weneed_protocols::test_ports::free_v4_tcp_port()
}

pub fn pem_encode(label: &str, der: &[u8]) -> String {
    let encoded = Base64::encode_string(der);
    let mut out = format!("-----BEGIN {label}-----\n");
    for chunk in encoded.as_bytes().chunks(64) {
        out.push_str(std::str::from_utf8(chunk).expect("base64 is valid utf8"));
        out.push('\n');
    }
    let _ = writeln!(out, "-----END {label}-----");
    out
}

pub struct TestLeaf {
    pub cert_der: CertificateDer<'static>,
    pub key_der: Vec<u8>,
    pub cert_pem: String,
    pub key_pem: String,
}

pub struct TestPki {
    issuer: CertifiedIssuer<'static, KeyPair>,
    pub ca_der: CertificateDer<'static>,
    pub ca_pem: String,
}

impl TestPki {
    pub fn generate(cn: &str) -> Self {
        let key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).expect("generate ECDSA CA key");
        let mut params = CertificateParams::new(Vec::<String>::new()).expect("CA params");
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        params
            .distinguished_name
            .push(rcgen::DnType::CommonName, cn);
        let issuer = CertifiedIssuer::self_signed(params, key).expect("self-sign CA");
        let ca_der = issuer.der().clone();
        let ca_pem = pem_encode("CERTIFICATE", ca_der.as_ref());
        Self {
            issuer,
            ca_der,
            ca_pem,
        }
    }

    pub fn mint_server_leaf(&self, sans: &[&str]) -> TestLeaf {
        let key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).expect("generate leaf key");
        let mut params =
            CertificateParams::new(sans.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>())
                .expect("leaf cert params");
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        let cert = params.signed_by(&key, &self.issuer).expect("sign leaf cert");
        let cert_der = cert.der().clone();
        let key_der = key.serialize_der();
        TestLeaf {
            cert_pem: pem_encode("CERTIFICATE", cert_der.as_ref()),
            key_pem: pem_encode("PRIVATE KEY", &key_der),
            cert_der,
            key_der,
        }
    }
}

pub fn generate_reality_keypair(sni: &str, short_id_hex: &str) -> (String, String) {
    let mut priv_bytes = [0u8; 32];
    for (idx, byte) in priv_bytes.iter_mut().enumerate() {
        *byte = u8::try_from(0x31usize + idx * 3).expect("key byte fits u8");
    }
    let mut short_id = [0u8; 8];
    for i in 0..8 {
        short_id[i] =
            u8::from_str_radix(&short_id_hex[2 * i..2 * i + 2], 16).expect("valid short_id hex");
    }
    let policy = RealityServerPolicy::new(vec![sni.to_owned()], vec![short_id]);
    let auth = RealityServerAuthenticator::new(&priv_bytes, policy).expect("REALITY authenticator");
    (
        Base64UrlUnpadded::encode_string(&priv_bytes),
        Base64UrlUnpadded::encode_string(&auth.public_key()),
    )
}

pub fn build_inner_tls13_configs(
    ca: &TestPki,
    leaf: &TestLeaf,
) -> (Arc<ClientConfig>, Arc<ServerConfig>) {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut roots = RootCertStore::empty();
    roots.add(ca.ca_der.clone()).expect("add inner CA root");
    let mut client = ClientConfig::builder_with_provider(Arc::clone(&provider))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .expect("inner client TLS 1.3")
        .with_root_certificates(roots)
        .with_no_client_auth();
    client.resumption = rustls::client::Resumption::disabled();

    let mut server = ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .expect("inner server TLS 1.3")
        .with_no_client_auth()
        .with_single_cert(
            vec![leaf.cert_der.clone()],
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(leaf.key_der.clone())),
        )
        .expect("inner server cert");
    server.send_tls13_tickets = 0;
    (Arc::new(client), Arc::new(server))
}

pub fn build_outer_tls_client_config(ca: &TestPki, tls13_only: bool) -> Arc<ClientConfig> {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut roots = RootCertStore::empty();
    roots.add(ca.ca_der.clone()).expect("add outer CA root");
    let versions: &[&'static rustls::SupportedProtocolVersion] = if tls13_only {
        &[&rustls::version::TLS13]
    } else {
        &[&rustls::version::TLS13, &rustls::version::TLS12]
    };
    let mut cfg = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(versions)
        .expect("outer TLS client versions")
        .with_root_certificates(roots)
        .with_no_client_auth();
    cfg.resumption = rustls::client::Resumption::disabled();
    cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    Arc::new(cfg)
}

pub fn start_core_instance(json_cfg: &str, base_dir: &Path) -> CoreInstance {
    start_core_instance_with_fallback_ca(json_cfg, base_dir, None)
}

pub fn start_core_instance_with_fallback_ca(
    json_cfg: &str,
    base_dir: &Path,
    extra_ca: Option<&CertificateDer<'static>>,
) -> CoreInstance {
    let plan = load_core_config_json_at(json_cfg, base_dir).expect("parse core JSON config");
    let poll = Duration::from_millis(15);
    let session = SocksSessionPolicy::new(
        SocksHandshakePolicy::new(Duration::from_secs(5), poll).expect("handshake policy"),
        Duration::from_secs(10),
        poll,
    )
    .expect("session policy");
    let listener =
        SocksListenerPolicy::new(64, 64, poll, Duration::from_secs(4), session).expect("listener policy");
    let policy = CoreHostPolicy::new(32, listener, poll, poll, Duration::from_secs(6))
        .expect("core host policy")
        .with_session_record_capacity(CoreHostPolicy::MAX_SESSION_RECORD_CAPACITY)
        .expect("session record capacity")
        .with_grpc(GrpcCorePolicy {
            response: GrpcResponsePolicy::Strict,
            rpc_timeout: None,
            idle_retention: Duration::from_secs(10),
            max_connections: 2,
            max_streams_per_connection: 64,
        });
    let reality = RealityClientDeadlinePolicy::new(
        Duration::from_secs(10),
        Duration::from_secs(3),
        Duration::from_secs(7),
        poll,
    )
    .expect("reality client deadline policy");
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut roots: RootCertStore = webpki_roots::TLS_SERVER_ROOTS.iter().cloned().collect();
    if let Some(ca_der) = extra_ca {
        roots.add(ca_der.clone()).expect("add extra fallback CA root");
    }
    let verifier = rustls::client::WebPkiServerVerifier::builder_with_provider(
        Arc::new(roots),
        Arc::clone(&provider),
    )
    .build()
    .expect("WebPKI verifier");
    let vless_client = CoreVlessClientConfig::new(reality, [26, 6, 27], provider, verifier);
    let platform = PlatformNetwork::new(
        Arc::new(AllowAllSocketPolicy),
        PlatformNetworkCoverage::all(),
    );
    let instance = ConfiguredCoreInstanceBuilder::new(plan, FirstAddress, platform, policy)
        .with_vless_client(vless_client)
        .prepare()
        .expect("prepare CoreInstance")
        .start()
        .expect("start CoreInstance");
    assert_eq!(
        instance.control().status().state(),
        weneed_runtime::CoreLifecycleState::Running,
        "CoreInstance must report running right after start"
    );
    instance
}

pub fn connect_tcp_with_retry(addr: SocketAddr, bound: Duration) -> TcpStream {
    let deadline = Instant::now() + bound;
    loop {
        match TcpStream::connect_timeout(&addr, Duration::from_secs(2)) {
            Ok(sock) => {
                let _ = sock.set_nodelay(true);
                let _ = sock.set_read_timeout(Some(IO_BOUND));
                let _ = sock.set_write_timeout(Some(IO_BOUND));
                return sock;
            }
            Err(err) if Instant::now() < deadline => {
                let _ = err;
                thread::sleep(Duration::from_millis(20));
            }
            Err(err) => panic!("connect_tcp_with_retry({addr}) failed: {err}"),
        }
    }
}

pub fn socks5_connect(socks_addr: SocketAddr, target_addr: SocketAddr) -> TcpStream {
    let mut sock = connect_tcp_with_retry(socks_addr, Duration::from_secs(8));
    sock.write_all(&[0x05, 0x01, 0x00])
        .expect("SOCKS5 greeting write");
    let mut method = [0u8; 2];
    sock.read_exact(&mut method).expect("SOCKS5 method reply");
    assert_eq!(method, [0x05, 0x00], "SOCKS5 no-auth required");

    let mut req = vec![0x05, 0x01, 0x00];
    match target_addr {
        SocketAddr::V4(v4) => {
            req.push(0x01);
            req.extend_from_slice(&v4.ip().octets());
            req.extend_from_slice(&v4.port().to_be_bytes());
        }
        SocketAddr::V6(v6) => {
            req.push(0x04);
            req.extend_from_slice(&v6.ip().octets());
            req.extend_from_slice(&v6.port().to_be_bytes());
        }
    }
    sock.write_all(&req).expect("SOCKS5 connect request");
    let mut head = [0u8; 4];
    sock.read_exact(&mut head).expect("SOCKS5 reply head");
    assert_eq!(head[0], 0x05, "SOCKS5 reply version");
    assert_eq!(head[1], 0x00, "SOCKS5 connect must succeed, got rep={}", head[1]);
    let rest_len = match head[3] {
        0x01 => 6,
        0x04 => 18,
        0x03 => {
            let mut l = [0u8; 1];
            sock.read_exact(&mut l).expect("SOCKS5 domain len");
            usize::from(l[0]) + 2
        }
        other => panic!("unexpected SOCKS5 atyp={other}"),
    };
    let mut rest = vec![0u8; rest_len];
    sock.read_exact(&mut rest).expect("SOCKS5 reply tail");
    sock
}

pub fn http_api_request(
    api_port: u16,
    method: &str,
    path: &str,
    secret: &str,
    body: Option<&str>,
) -> (u16, String) {
    let mut sock = connect_tcp_with_retry(
        SocketAddr::from((Ipv4Addr::LOCALHOST, api_port)),
        Duration::from_secs(5),
    );
    let body_str = body.unwrap_or("");
    let req = format!(
        "{method} {path} HTTP/1.1\r\nHost: 127.0.0.1:{api_port}\r\nAuthorization: Bearer {secret}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body_str}",
        body_str.len()
    );
    sock.write_all(req.as_bytes()).expect("write HTTP API request");
    sock.flush().expect("flush HTTP API request");
    let mut raw = Vec::new();
    sock.read_to_end(&mut raw).expect("read HTTP API response");
    let text = String::from_utf8_lossy(&raw).into_owned();
    let status = text
        .lines()
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .and_then(|code| code.parse::<u16>().ok())
        .unwrap_or(0);
    let resp_body = text
        .split_once("\r\n\r\n")
        .map_or_else(String::new, |(_, b)| b.to_owned());
    (status, resp_body)
}

#[derive(Clone, Debug)]
pub struct WireSessionCapture {
    pub c2s: Vec<u8>,
    pub s2c: Vec<u8>,
}

/// Multi-connection directional outer TCP byte-level tee that preserves TCP `SHUT_WR`
/// half-close faithfully using a single socket handle per endpoint (zero `try_clone()` races).
pub struct DirectionalTcpTee {
    pub listen_addr: SocketAddr,
    stop: Arc<AtomicBool>,
    captures: Arc<Mutex<Vec<WireSessionCapture>>>,
    worker: Option<thread::JoinHandle<()>>,
}

impl DirectionalTcpTee {
    pub fn start(upstream: SocketAddr) -> Self {
        let listener =
            TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind DirectionalTcpTee listener");
        let listen_addr = listener.local_addr().expect("tee local_addr");
        listener
            .set_nonblocking(true)
            .expect("tee nonblocking listener");
        let stop = Arc::new(AtomicBool::new(false));
        let captures = Arc::new(Mutex::new(Vec::new()));
        let stop_bg = Arc::clone(&stop);
        let captures_bg = Arc::clone(&captures);

        let worker = thread::spawn(move || {
            let mut conns: Vec<thread::JoinHandle<()>> = Vec::new();
            while !stop_bg.load(Ordering::Acquire) {
                match listener.accept() {
                    Ok((client, _)) => {
                        let cap_list = Arc::clone(&captures_bg);
                        conns.push(thread::spawn(move || {
                            let _ = client.set_nonblocking(false);
                            let _ = client.set_nodelay(true);
                            let _ = client.set_read_timeout(Some(IO_BOUND));
                            let _ = client.set_write_timeout(Some(IO_BOUND));
                            let Ok(server) = TcpStream::connect_timeout(&upstream, IO_BOUND) else {
                                return;
                            };
                            let _ = server.set_nodelay(true);
                            let _ = server.set_read_timeout(Some(IO_BOUND));
                            let _ = server.set_write_timeout(Some(IO_BOUND));
                            let c2s = Mutex::new(Vec::<u8>::new());
                            let s2c = Mutex::new(Vec::<u8>::new());
                            thread::scope(|scope| {
                                let up = scope.spawn(|| tee_copy(&client, &server, &c2s));
                                let down = scope.spawn(|| tee_copy(&server, &client, &s2c));
                                let _ = up.join();
                                let _ = down.join();
                            });
                            cap_list.lock().expect("lock tee captures").push(WireSessionCapture {
                                c2s: c2s.into_inner().expect("take c2s"),
                                s2c: s2c.into_inner().expect("take s2c"),
                            });
                        }));
                    }
                    Err(err) if err.kind() == io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(5));
                    }
                    Err(_) => break,
                }
            }
            for h in conns {
                let _ = h.join();
            }
        });

        Self {
            listen_addr,
            stop,
            captures,
            worker: Some(worker),
        }
    }

    pub fn wait_for_sessions(&self, expected: usize, bound: Duration) -> Vec<WireSessionCapture> {
        let deadline = Instant::now() + bound;
        loop {
            {
                let guard = self.captures.lock().expect("lock tee captures");
                if guard.len() >= expected {
                    return guard.clone();
                }
            }
            assert!(
                Instant::now() < deadline,
                "timed out waiting for {expected} tee sessions"
            );
            thread::sleep(Duration::from_millis(15));
        }
    }

    pub fn stop_and_take(mut self) -> Vec<WireSessionCapture> {
        self.stop.store(true, Ordering::Release);
        let _ = TcpStream::connect_timeout(&self.listen_addr, Duration::from_millis(200));
        if let Some(worker) = self.worker.take() {
            worker.join().expect("join DirectionalTcpTee worker");
        }
        self.captures.lock().expect("lock tee captures").clone()
    }
}

impl Drop for DirectionalTcpTee {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        let _ = TcpStream::connect_timeout(&self.listen_addr, Duration::from_millis(100));
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
    }
}

fn tee_copy(mut from: &TcpStream, mut to: &TcpStream, sink: &Mutex<Vec<u8>>) {
    let mut buf = [0u8; 16 * 1024];
    loop {
        match from.read(&mut buf) {
            Ok(0) => {
                let _ = to.shutdown(Shutdown::Write);
                return;
            }
            Ok(n) => {
                sink.lock()
                    .expect("lock tee direction capture")
                    .extend_from_slice(&buf[..n]);
                if to.write_all(&buf[..n]).is_err() {
                    let _ = from.shutdown(Shutdown::Both);
                    let _ = to.shutdown(Shutdown::Both);
                    return;
                }
            }
            Err(_) => {
                let _ = to.shutdown(Shutdown::Both);
                return;
            }
        }
    }
}

#[derive(Clone, Debug)]
pub struct ParsedTlsRecord {
    pub content_type: u8,
    pub legacy_version: [u8; 2],
    pub payload: Vec<u8>,
}

/// Parses a complete wire byte stream as contiguous TLS records.
///
/// Returns `Err` if any record header is malformed or truncated, or if trailing bytes remain.
pub fn parse_tls_records(wire: &[u8]) -> Result<Vec<ParsedTlsRecord>, String> {
    let mut records = Vec::new();
    let mut pos = 0usize;
    while pos < wire.len() {
        if pos + 5 > wire.len() {
            return Err(format!(
                "truncated TLS record header at offset {pos} (total len {})",
                wire.len()
            ));
        }
        let ct = wire[pos];
        let ver = [wire[pos + 1], wire[pos + 2]];
        let len = usize::from(u16::from_be_bytes([wire[pos + 3], wire[pos + 4]]));
        if !(20..=23).contains(&ct) || ver[0] != 0x03 {
            return Err(format!(
                "invalid TLS record header at offset {pos}: ct={ct} ver={ver:02x?} len={len}"
            ));
        }
        let end = pos + 5 + len;
        if end > wire.len() {
            return Err(format!(
                "truncated TLS record payload at offset {pos}: need {len} bytes, remaining {}",
                wire.len() - (pos + 5)
            ));
        }
        records.push(ParsedTlsRecord {
            content_type: ct,
            legacy_version: ver,
            payload: wire[pos + 5..end].to_vec(),
        });
        pos = end;
    }
    Ok(records)
}

pub fn count_app_records_of_len(records: &[ParsedTlsRecord], payload_len: usize) -> usize {
    records
        .iter()
        .filter(|r| r.content_type == 0x17 && r.payload.len() == payload_len)
        .count()
}

pub fn has_trailing_close_notify_record(wire: &[u8]) -> bool {
    wire.len() >= TLS13_CLOSE_NOTIFY_WIRE_LEN
        && wire[wire.len() - TLS13_CLOSE_NOTIFY_WIRE_LEN..wire.len() - TLS13_CLOSE_NOTIFY_WIRE_LEN + 5]
            == TLS13_CLOSE_NOTIFY_HEADER
}

/// Inspects a TLS 1.3 `ServerHello` record payload for:
/// - `HelloRetryRequest` magic random
/// - Selected `key_share` group (extension `0x0033`)
pub fn parse_server_hello_details(records: &[ParsedTlsRecord]) -> Option<(bool, Option<u16>)> {
    for rec in records {
        if rec.content_type != 0x16 || rec.payload.len() < 4 + 2 + 32 + 1 {
            continue;
        }
        if rec.payload[0] != 0x02 {
            continue;
        }
        let random = &rec.payload[6..38];
        let is_hrr = random == HRR_MAGIC_RANDOM;
        let sid_len = usize::from(rec.payload[38]);
        let mut pos = 39 + sid_len + 2 + 1; // cipher_suite(2) + compression(1)
        let mut selected_group = None;
        if pos + 2 <= rec.payload.len() {
            let total_exts_len =
                usize::from(u16::from_be_bytes([rec.payload[pos], rec.payload[pos + 1]]));
            pos += 2;
            let exts_end = (pos + total_exts_len).min(rec.payload.len());
            while pos + 4 <= exts_end {
                let ext_type = u16::from_be_bytes([rec.payload[pos], rec.payload[pos + 1]]);
                let entry_len =
                    usize::from(u16::from_be_bytes([rec.payload[pos + 2], rec.payload[pos + 3]]));
                pos += 4;
                if pos + entry_len > exts_end {
                    break;
                }
                if ext_type == 0x0033 && entry_len >= 2 {
                    selected_group = Some(u16::from_be_bytes([rec.payload[pos], rec.payload[pos + 1]]));
                }
                pos += entry_len;
            }
        }
        return Some((is_hrr, selected_group));
    }
    None
}

pub fn synthetic_tls13_client_hello() -> Vec<u8> {
    let mut body = Vec::new();
    body.extend_from_slice(&[0x03, 0x03]);
    body.extend_from_slice(&[0x33; 32]);
    body.push(0);
    body.extend_from_slice(&[0x00, 0x02, 0x13, 0x01]);
    body.extend_from_slice(&[0x01, 0x00]);
    let exts = [0x00, 0x2b, 0x00, 0x03, 0x02, 0x03, 0x04];
    let ext_len = u16::try_from(exts.len()).expect("exts fit u16");
    body.extend_from_slice(&ext_len.to_be_bytes());
    body.extend_from_slice(&exts);

    let mut hs = Vec::with_capacity(4 + body.len());
    hs.push(0x01);
    let len_be = u32::try_from(body.len()).expect("ClientHello len fits u32").to_be_bytes();
    hs.extend_from_slice(&len_be[1..4]);
    hs.extend_from_slice(&body);
    let mut rec = Vec::with_capacity(5 + hs.len());
    rec.extend_from_slice(&[0x16, 0x03, 0x01]);
    let rec_len = u16::try_from(hs.len()).expect("ClientHello record fits u16");
    rec.extend_from_slice(&rec_len.to_be_bytes());
    rec.extend_from_slice(&hs);
    rec
}

pub fn synthetic_tls13_server_hello() -> Vec<u8> {
    let mut body = Vec::new();
    body.extend_from_slice(&[0x03, 0x03]);
    body.extend_from_slice(&[0x44; 32]);
    body.push(0);
    body.extend_from_slice(&[0x13, 0x01]);
    body.push(0);
    let exts = [0x00, 0x2b, 0x00, 0x02, 0x03, 0x04];
    let ext_len = u16::try_from(exts.len()).expect("exts fit u16");
    body.extend_from_slice(&ext_len.to_be_bytes());
    body.extend_from_slice(&exts);

    let mut hs = Vec::with_capacity(4 + body.len());
    hs.push(0x02);
    let len_be = u32::try_from(body.len()).expect("ServerHello len fits u32").to_be_bytes();
    hs.extend_from_slice(&len_be[1..4]);
    hs.extend_from_slice(&body);
    let mut rec = Vec::with_capacity(5 + hs.len());
    rec.extend_from_slice(&[0x16, 0x03, 0x03]);
    let rec_len = u16::try_from(hs.len()).expect("ServerHello record fits u16");
    rec.extend_from_slice(&rec_len.to_be_bytes());
    rec.extend_from_slice(&hs);
    rec
}

pub fn synthetic_tls13_app_record(payload: &[u8]) -> Vec<u8> {
    let mut rec = Vec::with_capacity(5 + payload.len());
    rec.extend_from_slice(&[0x17, 0x03, 0x03]);
    let len = u16::try_from(payload.len()).expect("app record payload fits u16");
    rec.extend_from_slice(&len.to_be_bytes());
    rec.extend_from_slice(payload);
    rec
}

pub const CAMOUFLAGE_HTTP_REQ: &[u8] = b"GET / HTTP/1.1\r\nHost: camouflage.test\r\nConnection: close\r\n\r\n";
pub const CAMOUFLAGE_HTTP_RESP: &[u8] =
    b"HTTP/1.1 200 OK\r\nContent-Length: 13\r\nConnection: close\r\n\r\ncamouflage-ok";

/// Standard TLS 1.3 camouflage `dest` server used for REALITY server tests.
pub struct CamouflageTlsServer {
    pub addr: SocketAddr,
    pub hits: Arc<AtomicUsize>,
    stop: Arc<AtomicBool>,
    worker: Option<thread::JoinHandle<()>>,
}

impl CamouflageTlsServer {
    pub fn start(leaf: &TestLeaf) -> Self {
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let mut cfg = ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .expect("camouflage TLS 1.3")
            .with_no_client_auth()
            .with_single_cert(
                vec![leaf.cert_der.clone()],
                PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(leaf.key_der.clone())),
            )
            .expect("camouflage cert");
        cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
        let cfg = Arc::new(cfg);

        let listener =
            TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind camouflage TLS server");
        let addr = listener.local_addr().expect("camouflage local_addr");
        listener
            .set_nonblocking(true)
            .expect("camouflage nonblocking");
        let hits = Arc::new(AtomicUsize::new(0));
        let stop = Arc::new(AtomicBool::new(false));
        let hits_bg = Arc::clone(&hits);
        let stop_bg = Arc::clone(&stop);

        let worker = thread::spawn(move || {
            let mut conns = Vec::new();
            while !stop_bg.load(Ordering::Acquire) {
                match listener.accept() {
                    Ok((tcp, _)) => {
                        hits_bg.fetch_add(1, Ordering::AcqRel);
                        let cfg = Arc::clone(&cfg);
                        conns.push(thread::spawn(move || {
                            let _ = tcp.set_nonblocking(false);
                            let _ = tcp.set_read_timeout(Some(Duration::from_secs(5)));
                            let _ = tcp.set_write_timeout(Some(Duration::from_secs(5)));
                            let Ok(conn) = ServerConnection::new(cfg) else {
                                return;
                            };
                            let mut tls = StreamOwned::new(conn, tcp);
                            let mut req = [0u8; 1024];
                            if let Ok(n) = tls.read(&mut req)
                                && n > 0
                            {
                                let _ = tls.write_all(CAMOUFLAGE_HTTP_RESP);
                                let _ = tls.flush();
                                tls.conn.send_close_notify();
                                let _ = tls.flush();
                                let _ = tls.sock.shutdown(Shutdown::Write);
                                let _ = tls.sock.set_read_timeout(Some(Duration::from_millis(200)));
                                let mut drain = [0u8; 512];
                                while matches!(tls.sock.read(&mut drain), Ok(read_n) if read_n > 0) {}
                            }
                        }));
                    }
                    Err(err) if err.kind() == io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(5));
                    }
                    Err(_) => break,
                }
            }
            for h in conns {
                let _ = h.join();
            }
        });

        Self {
            addr,
            hits,
            stop,
            worker: Some(worker),
        }
    }
}

impl Drop for CamouflageTlsServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        let _ = TcpStream::connect_timeout(&self.addr, Duration::from_millis(100));
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
    }
}

/// Runs one inner TLS 1.3 client session over `tcp`, verifying both:
/// - Client writes `INNER_APP_PLAINTEXT_LEN` bytes (producing an exact `23:4017` inner record)
/// - Target writes `INNER_APP_PLAINTEXT_LEN` bytes (producing an exact `23:4017` inner record)
/// - When `polite_close == false` (abrupt target FIN): client holds open for `eof_hold` after
///   reading the 4000-byte payload, then verifies clean EOF (`Ok(0)` or rustls `UnexpectedEof`
///   without any `InvalidData`/`BadRecordMac` corruption!).
/// - When `polite_close == true`: client holds open for `eof_hold` after reading target's
///   polite inner `close_notify` EOF, then sends its own inner `close_notify` and shuts down.
pub fn drive_inner_tls13_client(
    tcp: TcpStream,
    client_cfg: Arc<ClientConfig>,
    sni: &str,
    polite_close: bool,
    eof_hold: Duration,
) {
    let conn = ClientConnection::new(
        client_cfg,
        ServerName::try_from(sni.to_owned()).expect("inner SNI"),
    )
    .expect("create inner ClientConnection");
    let mut tls = StreamOwned::new(conn, tcp);

    // First inner TLS 1.3 application-data round-trip triggers Vision CMD=0x02 (Direct)
    // inside the padded Vision frame on both directions; subsequent records travel raw
    // on the outer wire when direct bypass is active.
    let warmup_req = [0x41u8; 64];
    tls.write_all(&warmup_req)
        .expect("inner client write warmup record");
    tls.flush().expect("inner client flush warmup");
    let mut warmup_resp = [0u8; 64];
    tls.read_exact(&mut warmup_resp)
        .expect("inner client read warmup record");
    assert_eq!(warmup_resp, [0x42u8; 64], "inner warmup response mismatch");

    let req_payload = vec![0x5Au8; INNER_APP_PLAINTEXT_LEN];
    tls.write_all(&req_payload)
        .expect("inner client write 4000B app record");
    tls.flush().expect("inner client flush");

    let mut resp_payload = vec![0u8; INNER_APP_PLAINTEXT_LEN];
    tls.read_exact(&mut resp_payload)
        .expect("inner client read 4000B app record");
    assert_eq!(
        resp_payload,
        vec![0xA5u8; INNER_APP_PLAINTEXT_LEN],
        "inner TLS 1.3 response payload mismatch"
    );

    if polite_close {
        // Expect clean inner TLS close_notify (Ok(0)).
        let mut eof_buf = [0u8; 32];
        let n = tls
            .read(&mut eof_buf)
            .expect("polite inner TLS close_notify must yield clean Ok(0)");
        assert_eq!(n, 0, "expected zero trailing bytes after inner close_notify");
        if !eof_hold.is_zero() {
            thread::sleep(eof_hold);
        }
        tls.conn.send_close_notify();
        tls.flush().expect("flush client inner close_notify");
        let _ = tls.sock.shutdown(Shutdown::Write);
    } else {
        // Linger while target has abruptly closed TCP without inner close_notify:
        // if outer proxy erroneously injects outer TLS close_notify (23:19), rustls
        // fails with InvalidData / decrypt_error instead of clean UnexpectedEof!
        if !eof_hold.is_zero() {
            thread::sleep(eof_hold);
        }
        let mut eof_buf = [0u8; 32];
        match tls.read(&mut eof_buf) {
            Ok(0) => {}
            Err(err) if err.kind() == io::ErrorKind::UnexpectedEof => {}
            other => panic!(
                "abrupt inner target FIN with eofhold must NOT produce decryption/trailing error, got {other:?}"
            ),
        }
        let _ = tls.sock.shutdown(Shutdown::Write);
    }
}

pub fn spawn_inner_tls13_target(
    server_cfg: Arc<ServerConfig>,
    polite_close: bool,
) -> (SocketAddr, thread::JoinHandle<()>) {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind inner TLS target");
    let addr = listener.local_addr().expect("inner TLS target addr");
    let handle = thread::spawn(move || {
        let (tcp, _) = listener.accept().expect("accept inner TLS target conn");
        let _ = tcp.set_nodelay(true);
        let _ = tcp.set_read_timeout(Some(IO_BOUND));
        let _ = tcp.set_write_timeout(Some(IO_BOUND));
        let conn = ServerConnection::new(server_cfg).expect("create inner ServerConnection");
        let mut tls = StreamOwned::new(conn, tcp);

        let mut warmup_req = [0u8; 64];
        tls.read_exact(&mut warmup_req)
            .expect("inner target read warmup record");
        assert_eq!(warmup_req, [0x41u8; 64]);
        tls.write_all(&[0x42u8; 64])
            .expect("inner target write warmup record");
        tls.flush().expect("inner target flush warmup");

        let mut req = vec![0u8; INNER_APP_PLAINTEXT_LEN];
        tls.read_exact(&mut req)
            .expect("inner target read 4000B app record");
        assert_eq!(req, vec![0x5Au8; INNER_APP_PLAINTEXT_LEN]);

        let resp = vec![0xA5u8; INNER_APP_PLAINTEXT_LEN];
        tls.write_all(&resp)
            .expect("inner target write 4000B app record");
        tls.flush().expect("inner target flush");

        if polite_close {
            tls.conn.send_close_notify();
            tls.flush().expect("inner target flush close_notify");
            let _ = tls.sock.shutdown(Shutdown::Write);
            let mut drain = [0u8; 64];
            while let Ok(n) = tls.read(&mut drain) {
                if n == 0 {
                    break;
                }
            }
        } else {
            // Abrupt TCP FIN without sending inner TLS close_notify.
            tls.sock
                .shutdown(Shutdown::Write)
                .expect("inner target abrupt SHUT_WR");
            let mut drain = [0u8; 64];
            let _ = tls.sock.read(&mut drain);
        }
    });
    (addr, handle)
}
