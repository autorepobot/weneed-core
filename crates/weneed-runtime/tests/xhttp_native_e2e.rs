// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Native JSON XHTTP directional validation and integration tests.

#![forbid(unsafe_code)]
#![cfg(all(
    feature = "udp-relay",
    feature = "transport-xhttp",
    feature = "transport-xhttp-h3"
))]

use std::fmt::Write as _;
use std::io::{Read as _, Write as _};
use std::net::{Ipv4Addr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use base64ct::{Base64, Base64UrlUnpadded, Encoding};
use rcgen::{
    BasicConstraints, CertificateParams, CertifiedIssuer, ExtendedKeyUsagePurpose, IsCa, KeyPair,
    PKCS_ECDSA_P256_SHA256,
};
use serde_json::json;
use weneed_config_adapter::load_core_config_json_at;
use weneed_reality_server::{RealityServerAuthenticator, RealityServerPolicy};
use weneed_routing_core::FirstAddress;
use weneed_runtime::{
    AllowAllSocketPolicy, ConfiguredCoreInstanceBuilder, CoreHostPolicy, CoreInstance,
    GrpcCorePolicy, GrpcResponsePolicy, PlatformNetwork,
    PlatformNetworkCoverage, SocksHandshakePolicy, SocksListenerPolicy, SocksSessionPolicy,
};

const TEST_UUID: &str = "b831381d-6324-4d53-ad4f-8cda48b30811";
const TEST_SHORT_ID: &str = "0102030405060708";

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new(name: &str) -> Self {
        let dir = std::env::temp_dir().join(format!(
            "weneed_d43c_e2e_{name}_{}_{}",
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

fn pem_encode(label: &str, der: &[u8]) -> String {
    let encoded = Base64::encode_string(der);
    let mut out = format!("-----BEGIN {label}-----\n");
    for chunk in encoded.as_bytes().chunks(64) {
        out.push_str(std::str::from_utf8(chunk).unwrap());
        out.push('\n');
    }
    let _ = writeln!(out, "-----END {label}-----");
    out
}

struct LoopbackPki {
    ca_pem: String,
    ca_der: rustls::pki_types::CertificateDer<'static>,
    leaf_cert_der: rustls::pki_types::CertificateDer<'static>,
    leaf_pkcs8_der: Vec<u8>,
    srv_cert_pem: String,
    srv_key_pem: String,
}

fn self_signed_pki(sans: &[&str]) -> LoopbackPki {
    let ca_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
    let mut ca_params = CertificateParams::new(Vec::<String>::new()).unwrap();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let issuer = CertifiedIssuer::self_signed(ca_params, ca_key).unwrap();
    let ca_der = issuer.der().clone();
    let ca_pem = pem_encode("CERTIFICATE", ca_der.as_ref());

    let srv_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
    let mut srv_params =
        CertificateParams::new(sans.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>()).unwrap();
    srv_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    let leaf = srv_params.signed_by(&srv_key, &issuer).unwrap();
    let leaf_cert_der = leaf.der().clone();
    let leaf_pkcs8_der = srv_key.serialize_der();
    LoopbackPki {
        ca_pem,
        ca_der,
        srv_cert_pem: pem_encode("CERTIFICATE", leaf_cert_der.as_ref()),
        srv_key_pem: pem_encode("PRIVATE KEY", &leaf_pkcs8_der),
        leaf_cert_der,
        leaf_pkcs8_der,
    }
}

fn generate_reality_keypair(sni: &str, short_id_hex: &str) -> (String, String) {
    let priv_bytes = [0x47u8; 32];
    let mut short_id = [0u8; 8];
    for (i, byte) in short_id.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&short_id_hex[2 * i..2 * i + 2], 16).unwrap();
    }
    let auth = RealityServerAuthenticator::new(
        &priv_bytes,
        RealityServerPolicy::new(vec![sni.to_owned()], vec![short_id]),
    )
    .unwrap();
    (
        Base64UrlUnpadded::encode_string(&priv_bytes),
        Base64UrlUnpadded::encode_string(&auth.public_key()),
    )
}

fn test_policy() -> CoreHostPolicy {
    let poll = Duration::from_millis(15);
    let session = SocksSessionPolicy::new(
        SocksHandshakePolicy::new(Duration::from_secs(10), poll).unwrap(),
        Duration::from_secs(12),
        poll,
    )
    .unwrap();
    let listener = SocksListenerPolicy::new(64, 64, poll, Duration::from_secs(10), session).unwrap();
    CoreHostPolicy::new(32, listener, poll, poll, Duration::from_secs(15))
        .unwrap()
        .with_grpc(GrpcCorePolicy {
            response: GrpcResponsePolicy::Strict,
            rpc_timeout: None,
            idle_retention: Duration::from_secs(15),
            max_connections: 2,
            max_streams_per_connection: 64,
        })
}

fn start_core(cfg_json: &str, dir: &Path) -> CoreInstance {
    let plan = load_core_config_json_at(cfg_json, dir).unwrap();
    let platform = PlatformNetwork::new(
        Arc::new(AllowAllSocketPolicy),
        PlatformNetworkCoverage::all(),
    );
    ConfiguredCoreInstanceBuilder::new(plan, FirstAddress, platform, test_policy())
        .prepare()
        .unwrap()
        .start()
        .unwrap()
}

struct EchoTcpServer {
    port: u16,
    stop: Arc<AtomicBool>,
    join: Option<thread::JoinHandle<()>>,
}

impl EchoTcpServer {
    fn start() -> Self {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        listener.set_nonblocking(true).unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let stop_flag = Arc::clone(&stop);
        let join = thread::Builder::new()
            .name("d43c-echo".to_owned())
            .spawn(move || {
                let mut workers = Vec::new();
                while !stop_flag.load(Ordering::Acquire) {
                    match listener.accept() {
                        Ok((mut stream, _)) => {
                            if stop_flag.load(Ordering::Acquire) {
                                break;
                            }
                            workers.push(thread::spawn(move || {
                                let _ = stream.set_nonblocking(false);
                                let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
                                let mut buf = [0u8; 8192];
                                while let Ok(n) = stream.read(&mut buf) {
                                    if n == 0 || stream.write_all(&buf[..n]).is_err() {
                                        break;
                                    }
                                    let _ = stream.flush();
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

struct CamouflageTlsServer {
    port: u16,
    stop: Arc<AtomicBool>,
    join: Option<thread::JoinHandle<()>>,
}

impl CamouflageTlsServer {
    fn start(pki: &LoopbackPki) -> Self {
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let mut cfg = rustls::ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![pki.leaf_cert_der.clone()],
                rustls::pki_types::PrivateKeyDer::Pkcs8(
                    rustls::pki_types::PrivatePkcs8KeyDer::from(pki.leaf_pkcs8_der.clone()),
                ),
            )
            .unwrap();
        cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
        let tls_cfg = Arc::new(cfg);

        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        listener.set_nonblocking(true).unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let stop_flag = Arc::clone(&stop);
        let join = thread::Builder::new()
            .name("d43c-camo-tls".to_owned())
            .spawn(move || {
                let mut workers = Vec::new();
                while !stop_flag.load(Ordering::Acquire) {
                    match listener.accept() {
                        Ok((stream, _)) => {
                            if stop_flag.load(Ordering::Acquire) {
                                break;
                            }
                            let tls_cfg = Arc::clone(&tls_cfg);
                            workers.push(thread::spawn(move || {
                                let _ = stream.set_nonblocking(false);
                                let _ = stream.set_read_timeout(Some(Duration::from_secs(3)));
                                if let Ok(conn) = rustls::ServerConnection::new(tls_cfg) {
                                    let mut tls = rustls::StreamOwned::new(conn, stream);
                                    let _ = tls.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nOK");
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
            stop,
            join: Some(join),
        }
    }
}

impl Drop for CamouflageTlsServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        let _ = TcpStream::connect((Ipv4Addr::LOCALHOST, self.port));
        if let Some(h) = self.join.take() {
            let _ = h.join();
        }
    }
}

fn socks5_connect_echo_stream(socks_port: u16, target_port: u16) -> std::io::Result<TcpStream> {
    let deadline = Instant::now() + Duration::from_secs(5);
    let mut s = loop {
        match TcpStream::connect((Ipv4Addr::LOCALHOST, socks_port)) {
            Ok(s) => break s,
            Err(_) if Instant::now() < deadline => thread::sleep(Duration::from_millis(20)),
            Err(err) => return Err(err),
        }
    };
    s.set_read_timeout(Some(Duration::from_secs(10)))?;
    s.set_write_timeout(Some(Duration::from_secs(10)))?;
    s.write_all(&[0x05, 0x01, 0x00])?;
    let mut auth = [0u8; 2];
    s.read_exact(&mut auth)?;
    if auth != [0x05, 0x00] {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "socks5 auth mismatch",
        ));
    }
    let mut req = vec![0x05, 0x01, 0x00, 0x01];
    req.extend_from_slice(&Ipv4Addr::LOCALHOST.octets());
    req.extend_from_slice(&target_port.to_be_bytes());
    s.write_all(&req)?;
    let mut rep = [0u8; 10];
    s.read_exact(&mut rep)?;
    if rep[1] != 0x00 {
        return Err(std::io::Error::other(format!("socks reply {}", rep[1])));
    }
    Ok(s)
}

fn socks5_tcp_echo(socks_port: u16, target_port: u16, payload: &[u8]) -> std::io::Result<Vec<u8>> {
    let mut s = socks5_connect_echo_stream(socks_port, target_port)?;
    s.write_all(payload)?;
    s.flush()?;
    let mut out = vec![0u8; payload.len()];
    s.read_exact(&mut out)?;
    Ok(out)
}

struct H1HeadCaptureServer {
    port: u16,
    captured: Arc<Mutex<Vec<String>>>,
    stop: Arc<AtomicBool>,
    join: Option<thread::JoinHandle<()>>,
}

impl H1HeadCaptureServer {
    fn start() -> Self {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        listener.set_nonblocking(true).unwrap();
        let captured = Arc::new(Mutex::new(Vec::new()));
        let captured_ref = Arc::clone(&captured);
        let stop = Arc::new(AtomicBool::new(false));
        let stop_flag = Arc::clone(&stop);
        let join = thread::Builder::new()
            .name("d43c-h1-capture".to_owned())
            .spawn(move || {
                while !stop_flag.load(Ordering::Acquire) {
                    match listener.accept() {
                        Ok((mut stream, _)) => {
                            if stop_flag.load(Ordering::Acquire) {
                                break;
                            }
                            let _ = stream.set_nonblocking(false);
                            let _ = stream.set_read_timeout(Some(Duration::from_secs(4)));
                            let mut buf = Vec::new();
                            let mut chunk = [0u8; 2048];
                            while buf.len() < 32 * 1024 {
                                let Ok(n) = stream.read(&mut chunk) else { break };
                                if n == 0 {
                                    break;
                                }
                                buf.extend_from_slice(&chunk[..n]);
                                if buf.windows(4).any(|w| w == b"\r\n\r\n") {
                                    break;
                                }
                            }
                            let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") else {
                                continue;
                            };
                            let head = String::from_utf8_lossy(&buf[..pos + 2]).into_owned();
                            captured_ref.lock().unwrap().push(head);
                            let _ = stream.write_all(
                                b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                            );
                            let _ = stream.flush();
                        }
                        Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                            thread::sleep(Duration::from_millis(8));
                        }
                        Err(_) => break,
                    }
                }
            })
            .unwrap();
        Self {
            port,
            captured,
            stop,
            join: Some(join),
        }
    }
}

impl Drop for H1HeadCaptureServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        let _ = TcpStream::connect((Ipv4Addr::LOCALHOST, self.port));
        if let Some(h) = self.join.take() {
            let _ = h.join();
        }
    }
}

fn send_http1_raw(port: u16, head: &str, body: &[u8]) -> (u16, String) {
    let mut s = TcpStream::connect((Ipv4Addr::LOCALHOST, port)).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    s.write_all(head.as_bytes()).unwrap();
    s.write_all(body).unwrap();
    s.flush().unwrap();
    let mut resp = Vec::new();
    let mut chunk = [0u8; 2048];
    while let Ok(n) = s.read(&mut chunk) {
        if n == 0 {
            break;
        }
        resp.extend_from_slice(&chunk[..n]);
        if resp.windows(4).any(|w| w == b"\r\n\r\n") {
            break;
        }
    }
    assert!(resp.windows(4).any(|w| w == b"\r\n\r\n"), "incomplete HTTP response head");
    let text = String::from_utf8_lossy(&resp).into_owned();
    let status = text
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|code| code.parse::<u16>().ok())
        .expect("valid HTTP status line");
    (status, text)
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "sequential E2E test verifying default Chrome User-Agent, empty User-Agent suppression, and multi-value headers over H1"
)]
fn outbound_chrome_ua_empty_ua_and_multivalue_headers_h1_e2e() {
    let dir = TempDirGuard::new("ua_headers");

    // Case A: omitted User-Agent -> Chrome desktop UA, no Weneed-Core/ or Sec-Fetch-*
    {
        let cap = H1HeadCaptureServer::start();
        let socks_port = free_v4_port();
        let cfg = json!({
            "general": {"schema": {"major": 1, "minor": 0}},
            "inbound": [{
                "tag": "socks-in",
                "protocol": "socks",
                "listen": {"address": "127.0.0.1", "port": socks_port},
                "settings": {"versions": ["5"], "udpRelay": false}
            }],
            "outbound": [{
                "tag": "xhttp-h1",
                "protocol": "vless",
                "server": {"address": "127.0.0.1", "port": cap.port},
                "transport": {
                    "type": "xhttp",
                    "settings": {
                        "path": "/xhttp/",
                        "mode": "stream-one",
                        "httpVersion": "h1",
                        "xmux": {"keepAliveSecs": 5}
                    }
                },
                "security": {"type": "none"},
                "settings": {"uuid": TEST_UUID}
            }],
            "route": {"final": "xhttp-h1"}
        });
        let _core = start_core(&cfg.to_string(), &dir.0);
        if let Ok(mut s) = socks5_connect_echo_stream(socks_port, 9000) {
            let _ = s.write_all(b"probe");
            let mut tmp = [0u8; 64];
            let _ = s.read(&mut tmp);
        }
        let deadline = Instant::now() + Duration::from_secs(10);
        while cap.captured.lock().unwrap().is_empty() && Instant::now() < deadline {
            thread::sleep(Duration::from_millis(20));
        }
        let captured = cap.captured.lock().unwrap().clone();
        assert!(!captured.is_empty(), "expected H1 wire request head");
        let head = &captured[0];
        let lower = head.to_ascii_lowercase();
        assert!(
            lower.contains("user-agent: mozilla/5.0") && lower.contains("chrome/"),
            "expected Chrome desktop UA, got:\n{head}"
        );
        assert!(
            !lower.contains("weneed-core")
                && !lower.contains("sec-ch-ua")
                && !lower.contains("sec-fetch-"),
            "unexpected brand or fetch headers in:\n{head}"
        );
    }

    // Case B: explicit User-Agent: "" omits User-Agent; multi-value X-Tag sends both values
    {
        let cap = H1HeadCaptureServer::start();
        let socks_port = free_v4_port();
        let cfg = json!({
            "general": {"schema": {"major": 1, "minor": 0}},
            "inbound": [{
                "tag": "socks-in",
                "protocol": "socks",
                "listen": {"address": "127.0.0.1", "port": socks_port},
                "settings": {"versions": ["5"], "udpRelay": false}
            }],
            "outbound": [{
                "tag": "xhttp-h1",
                "protocol": "vless",
                "server": {"address": "127.0.0.1", "port": cap.port},
                "transport": {
                    "type": "xhttp",
                    "settings": {
                        "path": "/xhttp/",
                        "mode": "stream-one",
                        "httpVersion": "h1",
                        "headers": {
                            "User-Agent": "",
                            "X-Tag": ["alpha", "beta"]
                        }
                    }
                },
                "security": {"type": "none"},
                "settings": {"uuid": TEST_UUID}
            }],
            "route": {"final": "xhttp-h1"}
        });
        let _core = start_core(&cfg.to_string(), &dir.0);
        if let Ok(mut s) = socks5_connect_echo_stream(socks_port, 9000) {
            let _ = s.write_all(b"probe");
            let mut tmp = [0u8; 64];
            let _ = s.read(&mut tmp);
        }
        let deadline = Instant::now() + Duration::from_secs(10);
        while cap.captured.lock().unwrap().is_empty() && Instant::now() < deadline {
            thread::sleep(Duration::from_millis(20));
        }
        let captured = cap.captured.lock().unwrap().clone();
        assert!(!captured.is_empty(), "expected H1 wire request head");
        let head = &captured[0];
        let lower = head.to_ascii_lowercase();
        assert!(
            !lower.contains("user-agent:"),
            "explicit empty User-Agent must suppress header on wire, got:\n{head}"
        );
        assert!(
            lower.contains("x-tag: alpha\r\n") && lower.contains("x-tag: beta\r\n"),
            "multi-value custom header lines missing:\n{head}"
        );
    }
}

#[test]
fn host_array_ipv6_stream_up_keepalive_and_dual_header_limits_e2e() {
    let dir = TempDirGuard::new("host_limits_h1_h2");
    let echo = EchoTcpServer::start();
    let xhttp_port = free_v4_port();
    let socks_port = free_v4_port();

    // Server uses H1+H2 with host array ["alpha.example", "::1"], streamUpKeepAliveSecs: 0, maxHeaderBytes: 256
    let srv_cfg = json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "inbound": [{
            "tag": "xhttp-in",
            "protocol": "vless",
            "listen": {"address": "127.0.0.1", "port": xhttp_port},
            "transport": {
                "type": "xhttp",
                "settings": {
                    "path": "/xhttp/",
                    "httpVersions": ["h1", "h2"],
                    "host": ["alpha.example", "::1"],
                    "streamUpKeepAliveSecs": 0,
                    "padding": {"bytes": {"min": 8, "max": 32}},
                    "limits": {
                        "maxHeaderBytes": 256
                    }
                }
            },
            "security": {"type": "none"},
            "settings": {"users": [{"uuid": TEST_UUID}]}
        }],
        "outbound": [{"tag": "direct", "protocol": "direct"}],
        "route": {"final": "direct"}
    });
    let _srv = start_core(&srv_cfg.to_string(), &dir.0);

    // Wait for listener readiness using unlisted host check (404)
    let wait_deadline = Instant::now() + Duration::from_secs(4);
    loop {
        if TcpStream::connect((Ipv4Addr::LOCALHOST, xhttp_port)).is_ok() {
            break;
        }
        assert!(Instant::now() < wait_deadline, "xhttp server failed to bind");
        thread::sleep(Duration::from_millis(20));
    }

    // Unlisted Host -> 404
    let (status, _) = send_http1_raw(
        xhttp_port,
        "GET /xhttp/s1 HTTP/1.1\r\nHost: wrong.example\r\nConnection: close\r\n\r\n",
        b"",
    );
    assert_eq!(status, 404);

    // Listed IPv6 bracketed Host header matches "::1" in host[] (rejected at application level because invalid GET/unpaired session? Wait: missing session GET -> 400/405/not 404!)
    let (v6_status, _) = send_http1_raw(
        xhttp_port,
        &format!("POST /xhttp/ HTTP/1.1\r\nHost: [::1]:{xhttp_port}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"),
        b"",
    );
    assert_ne!(v6_status, 404, "IPv6 [::1]:port must pass host[] whitelist");

    // Exceeding application maxHeaderBytes (256) with valid protocol size (< 16384) -> 431
    let big_val = "A".repeat(300);
    let (hdr_status, _) = send_http1_raw(
        xhttp_port,
        &format!(
            "POST /xhttp/ HTTP/1.1\r\nHost: alpha.example\r\nX-Pad: {big_val}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
        ),
        b"",
    );
    assert_eq!(hdr_status, 431, "application maxHeaderBytes overrun must return 431");

    // Real H2 client with matching host "alpha.example", empty UA, keepAliveSecs: 2 echoes cleanly through server
    let cli_cfg = json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "inbound": [{
            "tag": "socks-in",
            "protocol": "socks",
            "listen": {"address": "127.0.0.1", "port": socks_port},
            "settings": {"versions": ["5"], "udpRelay": false}
        }],
        "outbound": [{
            "tag": "xhttp-h2-out",
            "protocol": "vless",
            "server": {"address": "127.0.0.1", "port": xhttp_port},
            "transport": {
                "type": "xhttp",
                "settings": {
                    "path": "/xhttp/",
                    "host": "alpha.example",
                    "mode": "stream-up",
                    "httpVersion": "h2",
                    "padding": {"bytes": {"min": 8, "max": 32}},
                    "headers": {"User-Agent": ""},
                    "xmux": {"maxConnections": 1, "maxStreamsPerConnection": 4, "keepAliveSecs": 1}
                }
            },
            "security": {"type": "none"},
            "settings": {"uuid": TEST_UUID}
        }],
        "route": {"final": "xhttp-h2-out"}
    });
    let _cli = start_core(&cli_cfg.to_string(), &dir.0);
    let echo_deadline = Instant::now() + Duration::from_secs(4);
    let echoed = loop {
        match socks5_tcp_echo(socks_port, echo.port, b"hello-d43c-h2-host-and-ka") {
            Ok(bytes) => break bytes,
            Err(_) if Instant::now() < echo_deadline => thread::sleep(Duration::from_millis(25)),
            Err(err) => panic!("socks5_tcp_echo timed out: {err}"),
        }
    };
    assert_eq!(echoed, b"hello-d43c-h2-host-and-ka");
}

#[test]
fn limits_503_409_and_pending_timeout_eviction_e2e() {
    let dir = TempDirGuard::new("limits_503_409");
    let xhttp_port = free_v4_port();
    let srv_cfg = json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "inbound": [{
            "tag": "xhttp-limits",
            "protocol": "vless",
            "listen": {"address": "127.0.0.1", "port": xhttp_port},
            "transport": {
                "type": "xhttp",
                "settings": {
                    "path": "/xhttp/",
                    "mode": "packet-up",
                    "httpVersions": ["h1"],
                    "limits": {
                        "maxEachPostBytes": 128,
                        "maxBufferedPosts": 8,
                        "maxPendingSessions": 1,
                        "pendingTimeoutSecs": 1,
                        "maxBufferedBytes": 256,
                        "maxSessionBufferedBytes": 128
                    }
                }
            },
            "security": {"type": "none"},
            "settings": {"users": [{"uuid": TEST_UUID}]}
        }],
        "outbound": [{"tag": "direct", "protocol": "direct"}],
        "route": {"final": "direct"}
    });
    let _srv = start_core(&srv_cfg.to_string(), &dir.0);

    let deadline = Instant::now() + Duration::from_secs(4);
    while TcpStream::connect((Ipv4Addr::LOCALHOST, xhttp_port)).is_err() {
        assert!(Instant::now() < deadline);
        thread::sleep(Duration::from_millis(20));
    }

    // 1. Out-of-order seq=1 creates 1st unpaired Pending session (consumes maxPendingSessions=1)
    let xpad = "X".repeat(120);
    let body64 = vec![b'x'; 64];
    let first_pending_req = format!(
        "POST /xhttp/sess-a/1?x_padding={xpad} HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body64.len()
    );
    let (s1, _) = send_http1_raw(xhttp_port, &first_pending_req, &body64);
    assert_eq!(s1, 200);

    // 2. Duplicate seq=1 on native packet-up returns 409 Conflict
    let (s_dup, _) = send_http1_raw(xhttp_port, &first_pending_req, &body64);
    assert_eq!(s_dup, 409, "duplicate packet sequence must return 409 in native mode");

    // 3. Second unpaired session hits maxPendingSessions=1 -> 503 Service Unavailable
    let overflow_pending_req = format!(
        "POST /xhttp/sess-b/1?x_padding={xpad} HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body64.len()
    );
    let (s_pending_cap, _) = send_http1_raw(xhttp_port, &overflow_pending_req, &body64);
    assert_eq!(s_pending_cap, 503, "pending session quota exhaustion must return 503");

    // 4. Wait past pendingTimeoutSecs=1 -> sess-a evicted, freeing both pending quota & byte buffer
    thread::sleep(Duration::from_millis(1350));

    let evicted_slot_req = format!(
        "POST /xhttp/sess-c/0?x_padding={xpad} HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body64.len()
    );
    let (s_c0, _) = send_http1_raw(xhttp_port, &evicted_slot_req, &body64);
    assert_eq!(s_c0, 200, "evicted pending slot should allow new pending session");

    // 5. Exceeding maxSessionBufferedBytes=128 (64 + 80 = 144 > 128) -> 503 Service Unavailable
    let body80 = vec![b'y'; 80];
    let buffer_cap_req = format!(
        "POST /xhttp/sess-c/1?x_padding={xpad} HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body80.len()
    );
    let (s_buf_cap, _) = send_http1_raw(xhttp_port, &buffer_cap_req, &body80);
    assert_eq!(s_buf_cap, 503, "session buffer quota overrun must return 503");
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "sequential E2E test covering VLESS H2 REALITY split upload/download, download.dial, and H3 XHTTP"
)]
fn vless_h2_reality_split_upload_download_dial_and_h3_e2e() {
    let dir = TempDirGuard::new("reality_split_and_h3");
    let echo = EchoTcpServer::start();
    let sni = "real.d43c.test";
    let pki = self_signed_pki(&[sni, "dl.d43c.test", "h3.d43c.test", "127.0.0.1"]);
    let ca_path = dir.0.join("ca.pem");
    std::fs::write(&ca_path, &pki.ca_pem).unwrap();
    let camo = CamouflageTlsServer::start(&pki);
    let (priv_k, pub_k) = generate_reality_keypair(sni, TEST_SHORT_ID);

    // 1. VLESS + XHTTP H2 REALITY upload + independent REALITY download with download.dial + placement.session
    let up_port = free_v4_port();
    let socks_port = free_v4_port();
    let srv_cfg = json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "inbound": [{
            "tag": "xhttp-real-in",
            "protocol": "vless",
            "listen": {"address": "127.0.0.1", "port": up_port},
            "transport": {
                "type": "xhttp",
                "settings": {
                    "path": "/xhttp/",
                    "mode": "packet-up",
                    "httpVersions": ["h2"],
                    "placement": {
                        "session": {
                            "in": "header",
                            "key": "X-Sess"
                        }
                    }
                }
            },
            "security": {
                "type": "reality",
                "settings": {
                    "dest": format!("127.0.0.1:{}", camo.port),
                    "serverNames": [sni],
                    "privateKey": priv_k,
                    "shortIds": [TEST_SHORT_ID]
                }
            },
            "settings": {"users": [{"uuid": TEST_UUID}]}
        }],
        "outbound": [{"tag": "direct", "protocol": "direct"}],
        "route": {"final": "direct"}
    });
    let _srv = start_core(&srv_cfg.to_string(), &dir.0);

    // Client with VLESS H2 REALITY split download pointing back at same REALITY endpoint with custom download.dial
    let cli_cfg = json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "inbound": [{
            "tag": "socks-in",
            "protocol": "socks",
            "listen": {"address": "127.0.0.1", "port": socks_port},
            "settings": {"versions": ["5"], "udpRelay": false}
        }],
        "outbound": [{
            "tag": "xhttp-real-out",
            "protocol": "vless",
            "server": {"address": "127.0.0.1", "port": up_port},
            "transport": {
                "type": "xhttp",
                "settings": {
                    "path": "/xhttp/",
                    "mode": "packet-up",
                    "httpVersion": "h2",
                    "maxHeaderBytes": 8192,
                    "placement": {
                        "session": {
                            "in": "header",
                            "key": "X-Sess",
                            "table": "Base62",
                            "length": {"min": 16, "max": 24}
                        }
                    },
                    "download": {
                        "server": {"address": "127.0.0.1", "port": up_port},
                        "httpVersion": "h2",
                        "dial": {"tcpKeepAlive": {"idleSecs": 30}},
                        "security": {
                            "type": "reality",
                            "settings": {
                                "serverName": sni,
                                "publicKey": pub_k,
                                "shortId": TEST_SHORT_ID
                            }
                        }
                    }
                }
            },
            "security": {
                "type": "reality",
                "settings": {
                    "serverName": sni,
                    "publicKey": pub_k,
                    "shortId": TEST_SHORT_ID
                }
            },
            "settings": {"uuid": TEST_UUID}
        }],
        "route": {"final": "xhttp-real-out"}
    });
    for version in ["h2", "auto"] {
        let mut client = cli_cfg.clone();
        let xhttp = &mut client["outbound"][0]["transport"]["settings"];
        xhttp["httpVersion"] = json!(version);
        xhttp["download"]["httpVersion"] = json!(version);
        let core = start_core(&client.to_string(), &dir.0);
        let echoed = socks5_tcp_echo(socks_port, echo.port, b"vless-h2-reality-native-split").unwrap();
        assert_eq!(echoed, b"vless-h2-reality-native-split");
        let report = core
            .shutdown()
            .expect("H2 REALITY client shutdown must return a report");
        assert!(
            report.is_clean(),
            "H2 REALITY client shutdown was not clean for httpVersion={version}: {report:?}"
        );
    }

    // 2. XHTTP/H3 loopback over 127.0.0.1 with trusted CA cert & multi-value custom headers
    let h3_port = free_v4_udp_port();
    let h3_socks = free_v4_port();
    let h3_srv_cfg = json!({
        "general": {
            "schema": {"major": 1, "minor": 0},
            "trust": {"caCertFiles": [ca_path.to_str().unwrap()]}
        },
        "inbound": [{
            "tag": "xhttp-h3-in",
            "protocol": "vless",
            "listen": {"address": "127.0.0.1", "port": h3_port},
            "transport": {
                "type": "xhttp",
                "settings": {
                    "path": "/h3/",
                    "host": "h3.d43c.test",
                    "httpVersions": ["h3"]
                }
            },
            "security": {
                "type": "tls",
                "settings": {"certificates": [{"cert": pki.srv_cert_pem, "key": pki.srv_key_pem}]}
            },
            "settings": {"users": [{"uuid": TEST_UUID}]}
        }],
        "outbound": [{"tag": "direct", "protocol": "direct"}],
        "route": {"final": "direct"}
    });
    let _h3_srv = start_core(&h3_srv_cfg.to_string(), &dir.0);

    let h3_cli_cfg = json!({
        "general": {
            "schema": {"major": 1, "minor": 0},
            "trust": {"caCertFiles": [ca_path.to_str().unwrap()]}
        },
        "inbound": [{
            "tag": "socks-in",
            "protocol": "socks",
            "listen": {"address": "127.0.0.1", "port": h3_socks},
            "settings": {"versions": ["5"], "udpRelay": false}
        }],
        "outbound": [{
            "tag": "xhttp-h3-out",
            "protocol": "vless",
            "server": {"address": "127.0.0.1", "port": h3_port},
            "transport": {
                "type": "xhttp",
                "settings": {
                    "path": "/h3/",
                    "host": "h3.d43c.test",
                    "httpVersion": "h3",
                    "headers": {
                        "User-Agent": "",
                        "X-H3": ["v1", "v2"]
                    }
                }
            },
            "security": {
                "type": "tls",
                "settings": {"serverName": "h3.d43c.test"}
            },
            "settings": {"uuid": TEST_UUID}
        }],
        "route": {"final": "xhttp-h3-out"}
    });
    let h3_cli = start_core(&h3_cli_cfg.to_string(), &dir.0);
    let mut stream = socks5_connect_echo_stream(h3_socks, echo.port).unwrap();
    let until = Instant::now() + Duration::from_secs(10);
    while h3_cli.control().native_raw_socks_snapshot().unwrap().raw_reads_pending == 0 {
        assert!(Instant::now() < until, "native H3 did not start its response read");
        thread::sleep(Duration::from_millis(2));
    }
    let payload = b"hello-d43c-xhttp-h3";
    stream.write_all(payload).unwrap();
    let mut reply = [0; b"hello-d43c-xhttp-h3".len()];
    stream.read_exact(&mut reply).unwrap();
    assert_eq!(&reply, payload);
    drop(stream);
    let h3_report = h3_cli
        .shutdown()
        .expect("H3 client shutdown must return a report");
    assert!(
        h3_report.is_clean(),
        "H3 client shutdown was not clean: {h3_report:?}"
    );
    let _ = pki.ca_der;
}

#[path = "support/xhttp_tun_duplex.rs"]
mod tun_duplex;
