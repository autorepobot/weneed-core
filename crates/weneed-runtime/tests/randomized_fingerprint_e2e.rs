#![cfg(all(
// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

    feature = "udp-relay",
    feature = "transport-grpc",
    feature = "transport-httpupgrade",
    feature = "transport-xhttp"
))]

use std::fmt::Write as _;
use std::io::{Read, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use base64ct::{Base64, Base64UrlUnpadded, Encoding};
use rcgen::{
    BasicConstraints, CertificateParams, CertifiedIssuer, ExtendedKeyUsagePurpose, IsCa, KeyPair,
};
use rustls::client::danger::ServerCertVerifier;
use rustls::client::WebPkiServerVerifier;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
use rustls::{RootCertStore, ServerConfig, ServerConnection, StreamOwned};
use weneed_config_adapter::{
    BrowserFingerprint, RealityPlan, StreamSecurityPlan, load_core_config_json_at,
    parse_native_config_json,
};
use weneed_reality_server_flight::{CancellationToken, FlightLimits};
use weneed_reality_server::{
    ClientHelloAccumulator, ClientHelloProgress, RealityCertificateTemplate,
    RealityServerAuthenticator, RealityServerPolicy,
};
use weneed_reality_server_runtime::{
    AcceptedConnection, FlightDeadlinePolicy, RealityServerRuntime, RuntimeLimits,
};
use weneed_runtime::{
    AllowAllSocketPolicy, ConfiguredCoreInstanceBuilder, CoreHostPolicy, CoreInstance,
    CoreVlessClientConfig, EstablishedRealityClient, GrpcCorePolicy,
    GrpcResponsePolicy, PlatformNetwork, PlatformNetworkCoverage, RealityClientConnector,
    RealityClientDeadlinePolicy, SocksHandshakePolicy, SocksListenerPolicy, SocksSessionPolicy,
};
use weneed_routing_core::FirstAddress;
use weneed_transport_core::RealityClientConnectionFactory;

const ORDINARY_ROOT: &[u8] =
    include_bytes!("../../weneed-reality-wire/tests/fixtures/ordinary-root.der");
const REALITY_CERTIFICATE: &[u8] =
    include_bytes!("../../weneed-reality-wire/tests/fixtures/reality-ed25519.der");
const REALITY_PRIVATE_KEY: &[u8] =
    include_bytes!("../../weneed-reality-wire/tests/fixtures/reality-ed25519-key.pkcs8.der");

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new(name: &str) -> Self {
        let dir = std::env::temp_dir().join(format!(
            "weneed_c223_e2e_{name}_{}_{}",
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

fn json_str(s: &str) -> String {
    serde_json::to_string(s).unwrap()
}

fn encode_pem(label: &str, der: &[u8]) -> String {
    let encoded = Base64::encode_string(der);
    let mut out = format!("-----BEGIN {label}-----\n");
    for chunk in encoded.as_bytes().chunks(64) {
        out.push_str(std::str::from_utf8(chunk).unwrap());
        out.push('\n');
    }
    let _ = writeln!(out, "-----END {label}-----");
    out
}

struct TestPki {
    ca_pem: String,
    srv_cert_der: CertificateDer<'static>,
    srv_cert_pem: String,
    srv_key_der: Vec<u8>,
    srv_key_pem: String,
}

fn build_test_pki(sans: &[&str]) -> TestPki {
    let ca_key = KeyPair::generate().unwrap();
    let mut ca_params = CertificateParams::new(Vec::<String>::new()).unwrap();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let issuer = CertifiedIssuer::self_signed(ca_params, ca_key).unwrap();

    let srv_key = KeyPair::generate().unwrap();
    let mut srv_params =
        CertificateParams::new(sans.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>()).unwrap();
    srv_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    let leaf = srv_params.signed_by(&srv_key, &issuer).unwrap();
    let srv_cert_der = leaf.der().clone();
    let srv_key_der = srv_key.serialize_der();
    TestPki {
        ca_pem: encode_pem("CERTIFICATE", issuer.der().as_ref()),
        srv_cert_pem: encode_pem("CERTIFICATE", srv_cert_der.as_ref()),
        srv_cert_der,
        srv_key_pem: encode_pem("PRIVATE KEY", &srv_key_der),
        srv_key_der,
    }
}

fn generate_reality_keypair(sni: &str, short_id_hex: &str, priv_seed: u8) -> (String, String, [u8; 32], [u8; 8]) {
    let priv_bytes = [priv_seed; 32];
    let mut short_id = [0u8; 8];
    for (i, byte) in short_id.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&short_id_hex[2 * i..2 * i + 2], 16).unwrap();
    }
    let auth = RealityServerAuthenticator::new(
        &priv_bytes,
        RealityServerPolicy::new(vec![sni.to_owned()], vec![short_id]),
    )
    .unwrap();
    let pub_bytes = auth.public_key();
    (
        Base64UrlUnpadded::encode_string(&priv_bytes),
        Base64UrlUnpadded::encode_string(&pub_bytes),
        priv_bytes,
        short_id,
    )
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
    CoreHostPolicy::new(32, listener, poll, poll, Duration::from_secs(12))
        .unwrap()
        .with_grpc(GrpcCorePolicy {
            response: GrpcResponsePolicy::Strict,
            rpc_timeout: None,
            idle_retention: Duration::from_secs(15),
            max_connections: 1,
            max_streams_per_connection: 64,
        })
}

fn start_core(cfg_json: &str, dir: &Path) -> CoreInstance {
    let plan = load_core_config_json_at(cfg_json, dir).unwrap();
    let platform = PlatformNetwork::new(
        Arc::new(AllowAllSocketPolicy),
        PlatformNetworkCoverage::all(),
    );
    let client_cfg = CoreVlessClientConfig::standard(None).unwrap();
    let prepared = ConfiguredCoreInstanceBuilder::new(plan, FirstAddress, platform, test_policy())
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
    fn start(prefix: &'static [u8]) -> Self {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        listener.set_nonblocking(true).unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let hits = Arc::new(AtomicUsize::new(0));
        let stop_flag = Arc::clone(&stop);
        let hits_flag = Arc::clone(&hits);
        let join = thread::Builder::new()
            .name("c223-tcp-echo".to_owned())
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
                        Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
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

fn socks5_echo_once(
    socks_port: u16,
    host: &str,
    target_port: u16,
    payload: &[u8],
    extra_prefix_len: usize,
) -> std::io::Result<Vec<u8>> {
    let mut tcp = TcpStream::connect((Ipv4Addr::LOCALHOST, socks_port))?;
    tcp.set_read_timeout(Some(Duration::from_secs(8)))?;
    tcp.set_write_timeout(Some(Duration::from_secs(8)))?;
    tcp.write_all(&[0x05, 0x01, 0x00])?;
    let mut auth = [0u8; 2];
    tcp.read_exact(&mut auth)?;
    if auth != [0x05, 0x00] {
        return Err(std::io::Error::other(format!("unexpected SOCKS5 method {auth:?}")));
    }

    let mut req = Vec::with_capacity(7 + host.len());
    req.extend_from_slice(&[0x05, 0x01, 0x00]);
    if let Ok(ip) = host.parse::<Ipv4Addr>() {
        req.push(0x01);
        req.extend_from_slice(&ip.octets());
    } else {
        req.push(0x03);
        req.push(u8::try_from(host.len()).expect("domain fits u8"));
        req.extend_from_slice(host.as_bytes());
    }
    req.extend_from_slice(&target_port.to_be_bytes());
    tcp.write_all(&req)?;

    let mut hdr = [0u8; 4];
    tcp.read_exact(&mut hdr)?;
    if hdr[1] != 0x00 {
        return Err(std::io::Error::other(format!("SOCKS5 connect rejected: REP={}", hdr[1])));
    }
    match hdr[3] {
        0x01 => {
            let mut b = [0u8; 6];
            tcp.read_exact(&mut b)?;
        }
        0x03 => {
            let mut l = [0u8; 1];
            tcp.read_exact(&mut l)?;
            let mut b = vec![0u8; usize::from(l[0]) + 2];
            tcp.read_exact(&mut b)?;
        }
        0x04 => {
            let mut b = [0u8; 18];
            tcp.read_exact(&mut b)?;
        }
        other => return Err(std::io::Error::other(format!("bad ATYP {other}"))),
    }

    tcp.write_all(payload)?;
    tcp.flush()?;
    let mut out = vec![0u8; extra_prefix_len + payload.len()];
    tcp.read_exact(&mut out)?;
    Ok(out)
}

fn socks5_prefixed_echo_retry(
    socks_port: u16,
    host: &str,
    target_port: u16,
    payload: &[u8],
    extra_prefix_len: usize,
) -> Vec<u8> {
    let deadline = Instant::now() + Duration::from_secs(12);
    loop {
        match socks5_echo_once(socks_port, host, target_port, payload, extra_prefix_len) {
            Ok(out) => return out,
            Err(_) if Instant::now() < deadline => thread::sleep(Duration::from_millis(60)),
            Err(err) => panic!("socks5_prefixed_echo_retry({host}:{target_port}) failed: {err}"),
        }
    }
}

fn socks5_echo_retry(socks_port: u16, host: &str, target_port: u16, payload: &[u8]) -> Vec<u8> {
    socks5_prefixed_echo_retry(socks_port, host, target_port, payload, 0)
}

fn emit_reality_client_hello(factory: &RealityClientConnectionFactory, sni: &str) -> Vec<u8> {
    let lease = factory.lease().unwrap();
    let mut physical = lease
        .into_connection(ServerName::try_from(sni.to_owned()).unwrap())
        .unwrap();
    let conn = physical.connection_mut();
    let mut wire = Vec::new();
    while conn.wants_write() {
        let written = conn.write_tls(&mut wire).unwrap();
        if written == 0 {
            break;
        }
    }
    wire
}

fn ordinary_server_config_default() -> Arc<ServerConfig> {
    let key_pair = KeyPair::generate().unwrap();
    let mut params = CertificateParams::new(vec!["www.microsoft.com".to_owned()]).unwrap();
    params
        .custom_extensions
        .push(rcgen::CustomExtension::from_oid_content(
            &[1, 3, 6, 1, 4, 1, 55_555, 1],
            vec![0x42u8; 8 * 1024],
        ));
    let cert = params.self_signed(&key_pair).unwrap();
    let mut cfg = ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_protocol_versions(&[&rustls::version::TLS13])
    .unwrap()
    .with_no_client_auth()
    .with_single_cert(
        vec![CertificateDer::from(cert.der().to_vec())],
        PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key_pair.serialize_der())),
    )
    .unwrap();
    cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    Arc::new(cfg)
}

fn spawn_ordinary_tls_target(listener: TcpListener) -> thread::JoinHandle<()> {
    let srv_cfg = ordinary_server_config_default();
    thread::spawn(move || {
        while let Ok((mut tcp, _)) = listener.accept() {
            let cfg = Arc::clone(&srv_cfg);
            thread::spawn(move || {
                let _ = tcp.set_read_timeout(Some(Duration::from_secs(5)));
                let _ = tcp.set_write_timeout(Some(Duration::from_secs(5)));
                let mut conn = ServerConnection::new(cfg).unwrap();
                let mut wrote_server_flight = false;
                while conn.is_handshaking() {
                    if conn.wants_read() {
                        match conn.read_tls(&mut tcp) {
                            Ok(0) | Err(_) => break,
                            Ok(_) => {
                                if conn.process_new_packets().is_err() {
                                    break;
                                }
                            }
                        }
                    }
                    while conn.wants_write() {
                        if conn.write_tls(&mut tcp).unwrap_or(0) == 0 {
                            break;
                        }
                        wrote_server_flight = true;
                    }
                    let _ = tcp.flush();
                    if wrote_server_flight && !conn.wants_write() {
                        break;
                    }
                }
                let mut end = [0u8; 1];
                let _ = tcp.read(&mut end);
            });
        }
    })
}

fn emit_dns_a_response_127_0_0_1(query: &[u8]) -> Vec<u8> {
    assert!(query.len() >= 17, "DNS query too short");
    let mut pos = 12usize;
    while pos < query.len() {
        let len = usize::from(query[pos]);
        pos += 1;
        if len == 0 {
            break;
        }
        pos += len;
    }
    let q_end = pos + 4;
    assert!(q_end <= query.len(), "DNS question truncated");
    let mut resp = Vec::with_capacity(q_end + 16);
    resp.extend_from_slice(&query[0..2]); // ID
    let rd = query[2] & 0x01;
    resp.push(0x81 | rd); // QR=1, AA=0, RA=1
    resp.push(0x80);
    resp.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT
    resp.extend_from_slice(&1u16.to_be_bytes()); // ANCOUNT
    resp.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT
    resp.extend_from_slice(&0u16.to_be_bytes()); // ARCOUNT
    resp.extend_from_slice(&query[12..q_end]); // Question
    resp.extend_from_slice(&[0xC0, 0x0C]); // NAME pointer to offset 12
    resp.extend_from_slice(&1u16.to_be_bytes()); // TYPE A
    resp.extend_from_slice(&1u16.to_be_bytes()); // CLASS IN
    resp.extend_from_slice(&60u32.to_be_bytes()); // TTL
    resp.extend_from_slice(&4u16.to_be_bytes()); // RDLENGTH
    resp.extend_from_slice(&[127, 0, 0, 1]); // 127.0.0.1
    resp
}

#[derive(Clone, Copy)]
enum ScriptedTlsServerKind {
    RemoteRuleSet(&'static [u8]),
    DoT,
    DoH,
}

struct ScriptedTlsServer {
    port: u16,
    hits: Arc<AtomicUsize>,
    alpns: Arc<Mutex<Vec<Option<Vec<u8>>>>>,
    stop: Arc<AtomicBool>,
    join: Option<thread::JoinHandle<()>>,
}

impl ScriptedTlsServer {
    #[allow(
        clippy::too_many_lines,
        reason = "scripted TLS test server fixture serving DoT, DoH, and remote ruleSet HTTPS endpoints"
    )]
    fn start(pki: &TestPki, alpn: &[&[u8]], kind: ScriptedTlsServerKind) -> Self {
        let mut srv_cfg = ServerConfig::builder_with_provider(Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![pki.srv_cert_der.clone()],
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(pki.srv_key_der.clone())),
        )
        .unwrap();
        srv_cfg.alpn_protocols = alpn.iter().map(|a| a.to_vec()).collect();
        let srv_cfg = Arc::new(srv_cfg);

        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        listener.set_nonblocking(true).unwrap();

        let stop = Arc::new(AtomicBool::new(false));
        let hits = Arc::new(AtomicUsize::new(0));
        let alpns = Arc::new(Mutex::new(Vec::new()));
        let stop_flag = Arc::clone(&stop);
        let hits_flag = Arc::clone(&hits);
        let alpns_ref = Arc::clone(&alpns);

        let join = thread::Builder::new()
            .name("c223-tls-srv".to_owned())
            .spawn(move || {
                let mut workers = Vec::new();
                while !stop_flag.load(Ordering::Acquire) {
                    match listener.accept() {
                        Ok((tcp, _)) => {
                            if stop_flag.load(Ordering::Acquire) {
                                break;
                            }
                            let cfg = Arc::clone(&srv_cfg);
                            let hits_w = Arc::clone(&hits_flag);
                            let alpns_w = Arc::clone(&alpns_ref);
                            workers.push(thread::spawn(move || {
                                let _ = tcp.set_nonblocking(false);
                                let _ = tcp.set_read_timeout(Some(Duration::from_secs(5)));
                                let conn = ServerConnection::new(cfg).unwrap();
                                let mut stream = StreamOwned::new(conn, tcp);
                                // Drive handshake + first read cleanly.
                                let _ = stream.flush();
                                match kind {
                                    ScriptedTlsServerKind::DoT => {
                                        let mut len_buf = [0u8; 2];
                                        while stream.read_exact(&mut len_buf).is_ok() {
                                            let qlen = usize::from(u16::from_be_bytes(len_buf));
                                            let mut q = vec![0u8; qlen];
                                            if stream.read_exact(&mut q).is_err() {
                                                break;
                                            }
                                            if stream.conn.is_handshaking() {
                                                continue;
                                            }
                                            hits_w.fetch_add(1, Ordering::AcqRel);
                                            alpns_w.lock().unwrap().push(
                                                stream.conn.alpn_protocol().map(<[u8]>::to_vec),
                                            );
                                            let ans = emit_dns_a_response_127_0_0_1(&q);
                                            let rlen = u16::try_from(ans.len()).unwrap().to_be_bytes();
                                            let _ = stream.write_all(&rlen);
                                            let _ = stream.write_all(&ans);
                                            let _ = stream.flush();
                                        }
                                    }
                                    ScriptedTlsServerKind::RemoteRuleSet(body) => {
                                        let mut req = Vec::new();
                                        let mut buf = [0u8; 2048];
                                        loop {
                                            let n = stream.read(&mut buf).unwrap_or(0);
                                            if n == 0 {
                                                break;
                                            }
                                            req.extend_from_slice(&buf[..n]);
                                            if req.windows(4).any(|w| w == b"\r\n\r\n") {
                                                break;
                                            }
                                        }
                                        if req.is_empty() {
                                            return;
                                        }
                                        hits_w.fetch_add(1, Ordering::AcqRel);
                                        alpns_w.lock().unwrap().push(
                                            stream.conn.alpn_protocol().map(<[u8]>::to_vec),
                                        );
                                        let resp = format!(
                                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                                            body.len()
                                        );
                                        let _ = stream.write_all(resp.as_bytes());
                                        let _ = stream.write_all(body);
                                        let _ = stream.flush();
                                        stream.conn.send_close_notify();
                                        let _ = stream.flush();
                                    }
                                    ScriptedTlsServerKind::DoH => {
                                        let mut req = Vec::new();
                                        let mut buf = [0u8; 2048];
                                        let header_end;
                                        loop {
                                            let n = stream.read(&mut buf).unwrap_or(0);
                                            if n == 0 {
                                                return;
                                            }
                                            req.extend_from_slice(&buf[..n]);
                                            if let Some(pos) = req.windows(4).position(|w| w == b"\r\n\r\n") {
                                                header_end = pos + 4;
                                                break;
                                            }
                                        }
                                        let header_str = std::str::from_utf8(&req[..header_end]).unwrap();
                                        let content_len = header_str
                                            .lines()
                                            .find_map(|line| {
                                                let (name, val) = line.split_once(':')?;
                                                if name.trim().eq_ignore_ascii_case("content-length") {
                                                    val.trim().parse::<usize>().ok()
                                                } else {
                                                    None
                                                }
                                            })
                                            .unwrap_or(0);
                                        while req.len() < header_end + content_len {
                                            let n = stream.read(&mut buf).unwrap_or(0);
                                            if n == 0 {
                                                break;
                                            }
                                            req.extend_from_slice(&buf[..n]);
                                        }
                                        hits_w.fetch_add(1, Ordering::AcqRel);
                                        alpns_w.lock().unwrap().push(
                                            stream.conn.alpn_protocol().map(<[u8]>::to_vec),
                                        );
                                        let ans = emit_dns_a_response_127_0_0_1(
                                            &req[header_end..header_end + content_len],
                                        );
                                        let resp = format!(
                                            "HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                                            ans.len()
                                        );
                                        let _ = stream.write_all(resp.as_bytes());
                                        let _ = stream.write_all(&ans);
                                        let _ = stream.flush();
                                        stream.conn.send_close_notify();
                                        let _ = stream.flush();
                                    }
                                }
                            }));
                        }
                        Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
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
            alpns,
            stop,
            join: Some(join),
        }
    }
}

impl Drop for ScriptedTlsServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        let _ = TcpStream::connect((Ipv4Addr::LOCALHOST, self.port));
        if let Some(h) = self.join.take() {
            let _ = h.join();
        }
    }
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "sequential E2E test verifying 2600 randomized REALITY handshakes authenticate without HRR and echo over loopback"
)]
fn reality_randomized_2600_packets_authenticate_without_hrr_and_echo_loopback() {
    // Verify native randomized fingerprint parses into BrowserFingerprint::Randomized.
    let public_key_b64 = Base64UrlUnpadded::encode_string(
        &RealityServerAuthenticator::new(
            &[0x11; 32],
            RealityServerPolicy::new(vec!["www.microsoft.com".into()], vec![[0x10; 8]]),
        )
        .unwrap()
        .public_key(),
    );
    let plan = parse_native_config_json(&format!(
        r#"{{
            "general": {{"schema": {{"major": 1, "minor": 0}}}},
            "inbound": [{{"tag": "in", "protocol": "socks", "listen": {{"address": "127.0.0.1", "port": 1080}}, "settings": {{"versions": ["5"]}}}}],
            "outbound": [{{
                "tag": "proxy",
                "protocol": "vless",
                "server": {{"address": "127.0.0.1", "port": 443}},
                "settings": {{"uuid": "00112233-4455-6677-8899-aabbccddeeff"}},
                "transport": {{"type": "tcp"}},
                "security": {{
                    "type": "reality",
                    "settings": {{
                        "serverName": "www.microsoft.com",
                        "publicKey": "{public_key_b64}",
                        "shortId": "1020304050607080",
                        "fingerprint": "randomized"
                    }}
                }}
            }}],
            "route": {{"final": "proxy"}}
        }}"#
    ))
    .unwrap();
    let StreamSecurityPlan::Reality(RealityPlan::Client(cli)) =
        plan.outbounds()[0].stream().unwrap().security()
    else {
        panic!("expected REALITY client plan");
    };
    assert_eq!(cli.fingerprint(), Some(BrowserFingerprint::Randomized));

    // Authenticate 2,600 ClientHello packets (1,300 default PQ + 1,300 disablePqKeyExchange=true)
    // against RealityServerAuthenticator on initial CH1 without HRR.
    let priv_key = [0x33u8; 32];
    let short_id = [0x10, 0x20, 0x30, 0x40, 0x50, 0x60, 0x70, 0x80];
    let authenticator = Arc::new(
        RealityServerAuthenticator::new(
            &priv_key,
            RealityServerPolicy::new(vec!["www.microsoft.com".to_owned()], vec![short_id]),
        )
        .unwrap(),
    );
    let public_key = authenticator.public_key();
    let mut roots = RootCertStore::empty();
    roots.add(CertificateDer::from(ORDINARY_ROOT)).unwrap();
    let provider = Arc::new(rustls::crypto::aws_lc_rs::randomized_provider());
    let fallback_verifier: Arc<dyn ServerCertVerifier> =
        WebPkiServerVerifier::builder_with_provider(Arc::new(roots), Arc::clone(&provider))
            .build()
            .unwrap();

    for disable_pq in [false, true] {
        let factory = RealityClientConnectionFactory::new(
            [26, 6, 27],
            public_key,
            &short_id,
            Arc::clone(&provider),
            Arc::clone(&fallback_verifier),
            Some(rustls::client::ClientHelloProfile::Randomized),
        )
        .unwrap()
        .with_disable_pq_key_exchange(disable_pq);

        for idx in 0..1300 {
            let wire = emit_reality_client_hello(&factory, "www.microsoft.com");
            let mut acc = ClientHelloAccumulator::new(64 * 1024, 32 * 1024).unwrap();
            assert_eq!(
                acc.push(&wire).unwrap(),
                ClientHelloProgress::Complete,
                "incomplete ClientHello at disable_pq={disable_pq} idx={idx}"
            );
            let (parsed, _) = acc.into_parts().unwrap();
            let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
            assert!(
                authenticator.authenticate_at(&parsed, now).unwrap().is_some(),
                "REALITY CH1 auth failed under Randomized at disable_pq={disable_pq} idx={idx}"
            );
        }
    }

    // Live RealityServerRuntime <-> RealityClientConnector TCP loopback (both PQ & disablePqKeyExchange).
    let target_listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let target_addr = target_listener.local_addr().unwrap();
    let _target = spawn_ordinary_tls_target(target_listener);

    let cert_tpl = Arc::new(
        RealityCertificateTemplate::new(REALITY_CERTIFICATE.to_vec(), REALITY_PRIVATE_KEY.to_vec())
            .unwrap(),
    );
    let srv_deadlines = FlightDeadlinePolicy::new(
        Duration::from_secs(5),
        Duration::from_secs(2),
        Duration::from_secs(2),
        Duration::from_secs(2),
        Duration::from_secs(2),
        Duration::from_secs(1),
        Duration::from_millis(20),
    )
    .unwrap();
    let limits = RuntimeLimits::new(
        64 * 1024,
        32 * 1024,
        FlightLimits::new(256 * 1024, 64, 16 * 1024, 4096).unwrap(),
    )
    .unwrap();
    let runtime = Arc::new(RealityServerRuntime::new(
        target_addr,
        Arc::clone(&authenticator),
        cert_tpl,
        srv_deadlines,
        limits,
    ));

    let srv_listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let srv_addr: SocketAddr = srv_listener.local_addr().unwrap();
    let rt_handle = Arc::clone(&runtime);
    let srv_join = thread::spawn(move || {
        for _ in 0..12 {
            let (sock, _) = srv_listener.accept().unwrap();
            let AcceptedConnection::Authenticated(mut session) =
                rt_handle.accept(sock, CancellationToken::new()).unwrap()
            else {
                panic!("expected authenticated REALITY session");
            };
            let mut buf = [0u8; 12];
            session.read_exact(&mut buf).unwrap();
            assert_eq!(&buf[..4], b"ping");
            session.write_all(&buf).unwrap();
            session.flush().unwrap();
        }
    });

    let cli_deadlines = RealityClientDeadlinePolicy::new(
        Duration::from_secs(5),
        Duration::from_secs(2),
        Duration::from_secs(2),
        Duration::from_millis(20),
    )
    .unwrap();

    for disable_pq in [false, true] {
        let factory = RealityClientConnectionFactory::new(
            [26, 6, 27],
            public_key,
            &short_id,
            Arc::clone(&provider),
            Arc::clone(&fallback_verifier),
            Some(rustls::client::ClientHelloProfile::Randomized),
        )
        .unwrap()
        .with_disable_pq_key_exchange(disable_pq);
        let connector = RealityClientConnector::new(
            factory,
            ServerName::try_from("www.microsoft.com").unwrap().to_owned(),
            cli_deadlines,
        );
        for i in 0..6u8 {
            let EstablishedRealityClient::RealityAuthenticated(mut stream) =
                connector.connect(srv_addr, CancellationToken::new()).unwrap()
            else {
                panic!("expected RealityAuthenticated");
            };
            let msg = format!("ping-{}-{}", u8::from(disable_pq), i);
            let mut pad = [b'x'; 12];
            pad[..msg.len()].copy_from_slice(msg.as_bytes());
            stream.write_all(&pad).unwrap();
            stream.flush().unwrap();
            let mut got = [0u8; 12];
            stream.read_exact(&mut got).unwrap();
            assert_eq!(got, pad);
        }
    }

    srv_join.join().unwrap();
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "sequential E2E carrier matrix testing randomized TLS fingerprint across raw, ws, httpupgrade, grpc, and xhttp"
)]
fn tls_randomized_carriers_raw_ws_httpupgrade_grpc_xhttp_loopback() {
    let dir = TempDirGuard::new("carriers");
    let pki = build_test_pki(&["c223.carrier.test"]);
    std::fs::write(dir.0.join("ca.crt"), &pki.ca_pem).unwrap();
    let cert_j = json_str(&pki.srv_cert_pem);
    let key_j = json_str(&pki.srv_key_pem);
    let psk16 = Base64::encode_string(&[0x17u8; 16]);
    let echo_tcp = EchoTcpServer::start(b"");

    let run_carrier = |label: &str,
                       in_transport: &str,
                       out_transport: &str,
                       in_security: &str,
                       out_security: &str,
                       listen_port: u16| {
        let socks_port = free_v4_port();
        let srv_cfg = format!(
            r#"{{
                "general": {{"schema": {{"major": 1, "minor": 0}}}},
                "inbound": [{{
                    "tag": "in-ss",
                    "protocol": "shadowsocks",
                    "listen": {{"address": "127.0.0.1", "port": {listen_port}}},
                    {in_transport}
                    {in_security}
                    "settings": {{"method": "2022-blake3-aes-128-gcm", "password": "{psk16}"}}
                }}],
                "outbound": [{{"tag": "direct", "protocol": "direct"}}],
                "route": {{"final": "direct"}}
            }}"#
        );
        let cli_cfg = format!(
            r#"{{
                "general": {{"schema": {{"major": 1, "minor": 0}}}},
                "inbound": [{{
                    "tag": "s-in",
                    "protocol": "socks",
                    "listen": {{"address": "127.0.0.1", "port": {socks_port}}},
                    "settings": {{"versions": ["5"], "udpRelay": false}}
                }}],
                "outbound": [{{
                    "tag": "o-ss",
                    "protocol": "shadowsocks",
                    "server": {{"address": "127.0.0.1", "port": {listen_port}}},
                    {out_transport}
                    {out_security}
                    "settings": {{"method": "2022-blake3-aes-128-gcm", "password": "{psk16}"}}
                }}],
                "route": {{"final": "o-ss"}}
            }}"#
        );

        let srv = start_core(&srv_cfg, &dir.0);
        let cli = start_core(&cli_cfg, &dir.0);
        for round in 0..3 {
            let msg = format!("c223-{label}-round-{round}");
            assert_eq!(
                socks5_echo_retry(socks_port, "127.0.0.1", echo_tcp.port, msg.as_bytes()),
                msg.as_bytes(),
                "carrier echo mismatch on {label} round {round}"
            );
        }
        let _ = cli.shutdown();
        let _ = srv.shutdown();
    };

    let tls13_in = format!(
        r#""security": {{"type": "tls", "settings": {{"minVersion": "1.3", "sessionTickets": false, "certificates": [{{"cert": {cert_j}, "key": {key_j}}}]}}}},"#
    );
    let tls12_in = format!(
        r#""security": {{"type": "tls", "settings": {{"minVersion": "1.2", "maxVersion": "1.2", "sessionTickets": false, "certificates": [{{"cert": {cert_j}, "key": {key_j}}}]}}}},"#
    );

    // 1. tcp (RAW) + TLS 1.3 and TLS 1.2
    run_carrier(
        "raw-tls13",
        "",
        "",
        &tls13_in,
        r#""security": {"type": "tls", "settings": {"minVersion": "1.3", "sessionTickets": false, "fingerprint": "randomized", "serverName": "c223.carrier.test", "trust": {"caCertFiles": ["ca.crt"]}, "trustAutoReload": false}},"#,
        free_v4_port(),
    );
    run_carrier(
        "raw-tls12",
        "",
        "",
        &tls12_in,
        r#""security": {"type": "tls", "settings": {"minVersion": "1.2", "maxVersion": "1.2", "sessionTickets": false, "fingerprint": "randomized", "serverName": "c223.carrier.test", "trust": {"caCertFiles": ["ca.crt"]}, "trustAutoReload": false}},"#,
        free_v4_port(),
    );

    // 2. tcp (RAW) + REALITY (default PQ & disablePqKeyExchange=true)
    let (real_priv, real_pub, _, _) =
        generate_reality_keypair("c223.carrier.test", "0102030405060708", 0x55);
    let fb_srv = start_core(
        &format!(
            r#"{{
                "general": {{"schema": {{"major": 1, "minor": 0}}}},
                "inbound": [{{
                    "tag": "fb",
                    "protocol": "shadowsocks",
                    "listen": {{"address": "127.0.0.1", "port": {fb_port}}},
                    "security": {{"type": "tls", "settings": {{"minVersion": "1.3", "sessionTickets": false, "certificates": [{{"cert": {cert_j}, "key": {key_j}}}]}}}},
                    "settings": {{"method": "2022-blake3-aes-128-gcm", "password": "{psk16}"}}
                }}],
                "outbound": [{{"tag": "d", "protocol": "direct"}}],
                "route": {{"final": "d"}}
            }}"#,
            fb_port = free_v4_port()
        ),
        &dir.0,
    );
    let fb_port = fb_srv.listener_addrs()[0].port();
    let real_in = format!(
        r#""security": {{"type": "reality", "settings": {{"dest": "127.0.0.1:{fb_port}", "serverNames": ["c223.carrier.test"], "privateKey": "{real_priv}", "shortIds": ["0102030405060708"]}}}},"#
    );
    run_carrier(
        "raw-reality",
        "",
        "",
        &real_in,
        &format!(
            r#""security": {{"type": "reality", "settings": {{"serverName": "c223.carrier.test", "publicKey": "{real_pub}", "shortId": "0102030405060708", "fingerprint": "randomized"}}}},"#
        ),
        free_v4_port(),
    );
    run_carrier(
        "raw-reality-no-pq",
        "",
        "",
        &real_in,
        &format!(
            r#""security": {{"type": "reality", "settings": {{"serverName": "c223.carrier.test", "publicKey": "{real_pub}", "shortId": "0102030405060708", "fingerprint": "randomized", "disablePqKeyExchange": true}}}},"#
        ),
        free_v4_port(),
    );

    // 3. ws + TLS
    run_carrier(
        "ws-tls13",
        r#""transport": {"type": "ws", "settings": {"path": "/c223ws"}},"#,
        r#""transport": {"type": "ws", "settings": {"path": "/c223ws"}},"#,
        &tls13_in,
        r#""security": {"type": "tls", "settings": {"minVersion": "1.3", "sessionTickets": false, "fingerprint": "randomized", "serverName": "c223.carrier.test", "trust": {"caCertFiles": ["ca.crt"]}, "trustAutoReload": false}},"#,
        free_v4_port(),
    );

    // 4. httpupgrade + TLS
    run_carrier(
        "httpupgrade-tls13",
        r#""transport": {"type": "httpupgrade", "settings": {"path": "/c223hu"}},"#,
        r#""transport": {"type": "httpupgrade", "settings": {"path": "/c223hu"}},"#,
        &tls13_in,
        r#""security": {"type": "tls", "settings": {"minVersion": "1.3", "sessionTickets": false, "fingerprint": "randomized", "serverName": "c223.carrier.test", "trust": {"caCertFiles": ["ca.crt"]}, "trustAutoReload": false}},"#,
        free_v4_port(),
    );

    // 5. grpc + TLS (alpn h2) and grpc + REALITY
    run_carrier(
        "grpc-tls13",
        r#""transport": {"type": "grpc", "settings": {"serviceName": "C223Grpc"}},"#,
        r#""transport": {"type": "grpc", "settings": {"serviceName": "C223Grpc", "multiMode": true}},"#,
        &format!(
            r#""security": {{"type": "tls", "settings": {{"minVersion": "1.3", "sessionTickets": false, "alpn": ["h2"], "certificates": [{{"cert": {cert_j}, "key": {key_j}}}]}}}},"#
        ),
        r#""security": {"type": "tls", "settings": {"minVersion": "1.3", "sessionTickets": false, "alpn": ["h2"], "fingerprint": "randomized", "serverName": "c223.carrier.test", "trust": {"caCertFiles": ["ca.crt"]}, "trustAutoReload": false}},"#,
        free_v4_port(),
    );
    run_carrier(
        "grpc-reality",
        r#""transport": {"type": "grpc", "settings": {"serviceName": "C223RealGrpc"}},"#,
        r#""transport": {"type": "grpc", "settings": {"serviceName": "C223RealGrpc", "multiMode": false}},"#,
        &real_in,
        &format!(
            r#""security": {{"type": "reality", "settings": {{"serverName": "c223.carrier.test", "publicKey": "{real_pub}", "shortId": "0102030405060708", "fingerprint": "randomized"}}}},"#
        ),
        free_v4_port(),
    );

    // 6. xhttp H2 + TLS and xhttp H1 + TLS
    run_carrier(
        "xhttp-h2-tls13",
        r#""transport": {"type": "xhttp", "settings": {"path": "/c223xh2", "mode": "auto", "httpVersions": ["h2"]}},"#,
        r#""transport": {"type": "xhttp", "settings": {"path": "/c223xh2", "mode": "stream-one", "httpVersion": "h2"}},"#,
        &tls13_in,
        r#""security": {"type": "tls", "settings": {"minVersion": "1.3", "sessionTickets": false, "fingerprint": "randomized", "serverName": "c223.carrier.test", "trust": {"caCertFiles": ["ca.crt"]}, "trustAutoReload": false}},"#,
        free_v4_port(),
    );
    run_carrier(
        "xhttp-h1-tls13",
        r#""transport": {"type": "xhttp", "settings": {"path": "/c223xh1", "mode": "auto", "httpVersions": ["h1"]}},"#,
        r#""transport": {"type": "xhttp", "settings": {"path": "/c223xh1", "mode": "packet-up", "httpVersion": "h1"}},"#,
        &format!(
            r#""security": {{"type": "tls", "settings": {{"minVersion": "1.3", "sessionTickets": false, "alpn": ["http/1.1"], "certificates": [{{"cert": {cert_j}, "key": {key_j}}}]}}}},"#
        ),
        r#""security": {"type": "tls", "settings": {"minVersion": "1.3", "sessionTickets": false, "alpn": ["http/1.1"], "fingerprint": "randomized", "serverName": "c223.carrier.test", "trust": {"caCertFiles": ["ca.crt"]}, "trustAutoReload": false}},"#,
        free_v4_port(),
    );

    let _ = fb_srv.shutdown();
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "sequential E2E test verifying randomized TLS fingerprint for DoT, DoH, and remote HTTPS ruleSet fetches"
)]
fn tls_randomized_dot_doh_and_remote_ruleset_https_loopback() {
    let dir = TempDirGuard::new("dot_doh_rs");
    let pki = build_test_pki(&["c223.test"]);
    std::fs::write(dir.0.join("ca.crt"), &pki.ca_pem).unwrap();

    let rs_srv = ScriptedTlsServer::start(
        &pki,
        &[b"http/1.1"],
        ScriptedTlsServerKind::RemoteRuleSet(br#"{"version": 1, "rules": [{"domain": ["rs-hit.c223.test"]}]}"#),
    );
    let dns_tls_srv = ScriptedTlsServer::start(&pki, &[b"dot"], ScriptedTlsServerKind::DoT);
    let dns_https_srv = ScriptedTlsServer::start(&pki, &[b"http/1.1"], ScriptedTlsServerKind::DoH);

    let echo_a = EchoTcpServer::start(b"DOT_RS:");
    let echo_b = EchoTcpServer::start(b"DOH:");
    let socks_port = free_v4_port();

    let cfg = serde_json::json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "ruleSets": [{
            "tag": "remote-rs",
            "type": "remote",
            "settings": {
                "url": format!("https://127.0.0.1:{}/rules.json", rs_srv.port),
                "format": "weneedJson",
                "updateIntervalSecs": 0,
                "tls": {
                    "serverName": "c223.test",
                    "fingerprint": "randomized",
                    "alpn": ["http/1.1"],
                    "trust": {"caCertFiles": ["ca.crt"]},
                    "trustAutoReload": false
                }
            }
        }],
        "dns": {
            "ipStrategy": "ipv4Only",
            "cache": {"enabled": false},
            "timeoutSecs": 5,
            "resolvers": [
                {
                    "tag": "dot-res",
                    "type": "tls",
                    "server": {"address": "127.0.0.1", "port": dns_tls_srv.port},
                    "tls": {
                        "serverName": "c223.test",
                        "fingerprint": "randomized",
                        "alpn": ["dot"],
                        "trust": {"caCertFiles": ["ca.crt"]},
                        "trustAutoReload": false
                    }
                },
                {
                    "tag": "doh-res",
                    "type": "https",
                    "server": {"address": "127.0.0.1", "port": dns_https_srv.port},
                    "settings": {"path": "/dns-query", "method": "POST"},
                    "tls": {
                        "serverName": "c223.test",
                        "fingerprint": "randomized",
                        "trust": {"caCertFiles": ["ca.crt"]},
                        "trustAutoReload": false
                    }
                }
            ],
            "rules": [
                {"when": {"domain": ["rs-hit.c223.test"]}, "action": {"type": "route", "resolver": "dot-res"}}
            ],
            "final": "doh-res"
        },
        "inbound": [{
            "tag": "s-in",
            "protocol": "socks",
            "listen": {"address": "127.0.0.1", "port": socks_port},
            "settings": {"versions": ["5"], "udpRelay": false}
        }],
        "outbound": [{"tag": "direct", "protocol": "direct"}],
        "route": {
            "rules": [
                {"when": {"ruleSet": ["remote-rs"]}, "action": {"type": "route", "outbound": "direct", "overridePort": echo_a.port}},
                {"when": {"domain": ["doh-hit.c223.test"]}, "action": {"type": "route", "outbound": "direct", "overridePort": echo_b.port}}
            ],
            "final": "direct"
        }
    });

    let core = start_core(&cfg.to_string(), &dir.0);

    for i in 0..3 {
        let msg = format!("rs-dot-{i}");
        let out = socks5_prefixed_echo_retry(
            socks_port,
            "rs-hit.c223.test",
            echo_b.port,
            msg.as_bytes(),
            b"DOT_RS:".len(),
        );
        assert_eq!(&out[..b"DOT_RS:".len()], b"DOT_RS:");
        assert_eq!(&out[b"DOT_RS:".len()..], msg.as_bytes());

        let doh_msg = format!("doh-{i}");
        let out2 = socks5_prefixed_echo_retry(
            socks_port,
            "doh-hit.c223.test",
            echo_a.port,
            doh_msg.as_bytes(),
            b"DOH:".len(),
        );
        assert_eq!(&out2[..b"DOH:".len()], b"DOH:");
        assert_eq!(&out2[b"DOH:".len()..], doh_msg.as_bytes());
    }

    assert!(rs_srv.hits.load(Ordering::Acquire) >= 1, "remote HTTPS ruleSet server was never fetched");
    assert!(dns_tls_srv.hits.load(Ordering::Acquire) >= 1, "DoT server was never queried");
    assert!(dns_https_srv.hits.load(Ordering::Acquire) >= 1, "DoH server was never queried");
    assert!(echo_a.hits.load(Ordering::Acquire) >= 3);
    assert!(echo_b.hits.load(Ordering::Acquire) >= 3);

    assert!(
        rs_srv.alpns.lock().unwrap().iter().all(|a| a.as_deref() == Some(b"http/1.1")),
        "unexpected remote ruleSet ALPNs: {:?}",
        *rs_srv.alpns.lock().unwrap()
    );
    assert!(
        dns_tls_srv.alpns.lock().unwrap().iter().all(|a| a.as_deref() == Some(b"dot")),
        "unexpected DoT ALPNs: {:?}",
        *dns_tls_srv.alpns.lock().unwrap()
    );
    assert!(
        dns_https_srv.alpns.lock().unwrap().iter().all(|a| a.as_deref() == Some(b"http/1.1")),
        "unexpected DoH ALPNs: {:?}",
        *dns_https_srv.alpns.lock().unwrap()
    );

    let _ = core.shutdown();
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "E2E test verifies REALITY requirePqKeyExchange silent fallback to dest and randomizedStrongShare single-PQ handshake"
)]
fn reality_require_pq_key_exchange_silent_fallback_and_randomized_strong_share_e2e() {
    const ORDINARY_LARGE_LEAF: &[u8] =
        include_bytes!("../../weneed-reality-wire/tests/fixtures/ordinary-large-leaf.der");
    const ORDINARY_LEAF_KEY: &[u8] =
        include_bytes!("../../weneed-reality-wire/tests/fixtures/ordinary-leaf-key.pkcs8.der");
    let priv_key = [0x44u8; 32];
    let short_id = [0xaa, 0xbb, 0xcc, 0xdd, 0x11, 0x22, 0x33, 0x44];
    let pq_policy = RealityServerPolicy::new(vec!["www.microsoft.com".to_owned()], vec![short_id])
        .with_require_pq_key_exchange(true);
    let authenticator = Arc::new(
        RealityServerAuthenticator::new(&priv_key, pq_policy).expect("authenticator"),
    );
    let public_key = authenticator.public_key();
    let mut roots = RootCertStore::empty();
    roots.add(CertificateDer::from(ORDINARY_ROOT)).expect("root");
    let provider = Arc::new(rustls::crypto::aws_lc_rs::randomized_provider());
    let fallback_verifier: Arc<dyn ServerCertVerifier> =
        WebPkiServerVerifier::builder_with_provider(Arc::new(roots), Arc::clone(&provider))
            .build()
            .expect("verifier");

    // 1. Authentication unit check:
    //    - X25519-only client (disablePqKeyExchange=true) -> has_x25519_mlkem768_share == false -> Ok(None)
    //    - RandomizedStrongShare client ([X25519MLKEM768] only) -> has_x25519_mlkem768_share == true -> Ok(Some)
    let x25519_only_factory = RealityClientConnectionFactory::new(
        [26, 6, 27],
        public_key,
        &short_id,
        Arc::clone(&provider),
        Arc::clone(&fallback_verifier),
        Some(rustls::client::ClientHelloProfile::Randomized),
    )
    .expect("x25519 factory")
    .with_disable_pq_key_exchange(true);
    let strong_pq_factory = RealityClientConnectionFactory::new(
        [26, 6, 27],
        public_key,
        &short_id,
        Arc::clone(&provider),
        Arc::clone(&fallback_verifier),
        Some(rustls::client::ClientHelloProfile::RandomizedStrongShare),
    )
    .expect("strong pq factory");

    let now = SystemTime::now().duration_since(UNIX_EPOCH).expect("clock");
    let wire_x25519 = emit_reality_client_hello(&x25519_only_factory, "www.microsoft.com");
    let mut acc_x = ClientHelloAccumulator::new(64 * 1024, 32 * 1024).expect("acc");
    assert_eq!(acc_x.push(&wire_x25519).expect("push"), ClientHelloProgress::Complete);
    let (parsed_x, _) = acc_x.into_parts().expect("parts");
    assert!(!parsed_x.has_x25519_mlkem768_share());
    assert!(
        authenticator.authenticate_at(&parsed_x, now).expect("auth").is_none(),
        "requirePqKeyExchange must silently return Ok(None) on X25519-only REALITY client"
    );

    let wire_pq = emit_reality_client_hello(&strong_pq_factory, "www.microsoft.com");
    let mut acc_pq = ClientHelloAccumulator::new(64 * 1024, 32 * 1024).expect("acc");
    assert_eq!(acc_pq.push(&wire_pq).expect("push"), ClientHelloProgress::Complete);
    let (parsed_pq, _) = acc_pq.into_parts().expect("parts");
    assert!(parsed_pq.has_x25519_mlkem768_share());
    assert!(
        authenticator.authenticate_at(&parsed_pq, now).expect("auth").is_some(),
        "randomizedStrongShare single [X25519MLKEM768] share must authenticate under requirePqKeyExchange"
    );

    // 2. Live RealityServerRuntime TCP loopback:
    //    - Connection 1: X25519-only client silently falls back to dest (no Alert/HRR, receives dest TLS!).
    //    - Connection 2: randomizedStrongShare client authenticates with 0-HRR and echoes payload.
    let target_cfg = Arc::new({
        let mut cfg = ServerConfig::builder_with_provider(Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .expect("tls13")
        .with_no_client_auth()
        .with_single_cert(
            vec![CertificateDer::from(ORDINARY_LARGE_LEAF)],
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(ORDINARY_LEAF_KEY)),
        )
        .expect("ordinary leaf cert");
        cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
        cfg
    });
    let target_listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind target");
    let target_addr = target_listener.local_addr().expect("target addr");
    let _target = thread::spawn(move || {
        while let Ok((mut tcp, _)) = target_listener.accept() {
            let cfg = Arc::clone(&target_cfg);
            thread::spawn(move || {
                let _ = tcp.set_read_timeout(Some(Duration::from_secs(5)));
                let _ = tcp.set_write_timeout(Some(Duration::from_secs(5)));
                let mut conn = ServerConnection::new(cfg).expect("server conn");
                while conn.is_handshaking() {
                    if conn.wants_read() {
                        match conn.read_tls(&mut tcp) {
                            Ok(0) | Err(_) => break,
                            Ok(_) => {
                                if conn.process_new_packets().is_err() {
                                    break;
                                }
                            }
                        }
                    }
                    while conn.wants_write() {
                        if conn.write_tls(&mut tcp).unwrap_or(0) == 0 {
                            break;
                        }
                    }
                    let _ = tcp.flush();
                }
                let mut drain = [0u8; 64];
                while let Ok(n) = tcp.read(&mut drain) {
                    if n == 0 {
                        break;
                    }
                }
            });
        }
    });

    let cert_tpl = Arc::new(
        RealityCertificateTemplate::new(REALITY_CERTIFICATE.to_vec(), REALITY_PRIVATE_KEY.to_vec())
            .expect("cert tpl"),
    );
    let srv_deadlines = FlightDeadlinePolicy::new(
        Duration::from_secs(5),
        Duration::from_secs(2),
        Duration::from_secs(2),
        Duration::from_secs(2),
        Duration::from_secs(2),
        Duration::from_secs(1),
        Duration::from_millis(20),
    )
    .expect("deadlines");
    let limits = RuntimeLimits::new(
        64 * 1024,
        32 * 1024,
        FlightLimits::new(256 * 1024, 64, 16 * 1024, 4096).expect("flight limits"),
    )
    .expect("limits");
    let runtime = Arc::new(RealityServerRuntime::new(
        target_addr,
        Arc::clone(&authenticator),
        cert_tpl,
        srv_deadlines,
        limits,
    ));

    let srv_listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind srv");
    let srv_addr = srv_listener.local_addr().expect("srv addr");
    let rt_handle = Arc::clone(&runtime);
    let srv_join = thread::spawn(move || {
        // Conn 1: X25519-only -> transparent fallback to dest (never Authenticated).
        let (sock1, _) = srv_listener.accept().expect("accept 1");
        let outcome1 = rt_handle
            .accept(sock1, CancellationToken::new())
            .expect("fallback accept");
        assert!(
            matches!(outcome1, AcceptedConnection::Fallback(_)),
            "expected transparent Fallback for X25519-only client under requirePqKeyExchange"
        );
        if let AcceptedConnection::Fallback(relay) = outcome1 {
            let _ = relay.relay();
        }

        // Conn 2: randomizedStrongShare -> Authenticated + echo.
        let (sock2, _) = srv_listener.accept().expect("accept 2");
        let AcceptedConnection::Authenticated(mut session) = rt_handle
            .accept(sock2, CancellationToken::new())
            .expect("pq accept")
        else {
            panic!("expected Authenticated for randomizedStrongShare PQ client");
        };
        let mut buf = [0u8; 10];
        session.read_exact(&mut buf).expect("read");
        assert_eq!(&buf, b"strong-pq!");
        session.write_all(&buf).expect("write");
        session.flush().expect("flush");
    });

    let cli_deadlines = RealityClientDeadlinePolicy::new(
        Duration::from_secs(5),
        Duration::from_secs(2),
        Duration::from_secs(2),
        Duration::from_millis(20),
    )
    .expect("cli deadlines");

    // Client 1 (X25519-only): receives dest ordinary TLS fallback cleanly, zero Alert.
    let x_connector = RealityClientConnector::new(
        x25519_only_factory,
        ServerName::try_from("www.microsoft.com").expect("sni").to_owned(),
        cli_deadlines,
    );
    let fb_outcome = x_connector
        .connect(srv_addr, CancellationToken::new())
        .expect("fallback handshake to dest must succeed transparently");
    assert!(
        matches!(fb_outcome, EstablishedRealityClient::WebPkiFallback(_)),
        "X25519-only client under requirePqKeyExchange must see WebPkiFallback (dest TLS), got {fb_outcome:?}"
    );
    drop(fb_outcome);

    // Client 2 (randomizedStrongShare): authenticates with X25519MLKEM768 (0-HRR) and echoes.
    let pq_connector = RealityClientConnector::new(
        strong_pq_factory,
        ServerName::try_from("www.microsoft.com").expect("sni").to_owned(),
        cli_deadlines,
    );
    let EstablishedRealityClient::RealityAuthenticated(mut stream) = pq_connector
        .connect(srv_addr, CancellationToken::new())
        .expect("randomizedStrongShare handshake must succeed")
    else {
        panic!("expected RealityAuthenticated");
    };
    stream.write_all(b"strong-pq!").expect("write");
    stream.flush().expect("flush");
    let mut got = [0u8; 10];
    stream.read_exact(&mut got).expect("read");
    assert_eq!(&got, b"strong-pq!");
    drop(stream);

    srv_join.join().expect("server thread");
}
