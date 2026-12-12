// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! VLESS mKCP Vision and native encryption regression & E2E tests:
//! - VLESS native `encryption`/`decryption` on `mkcp` (plaintext & TLS, 1-RTT & 0-RTT,
//!   TCP + UDP bidirectional transfer, wrong-key fail-closed, `encryption: none` regression).
//! - VLESS `flow: "vision"` + native `encryption`/`decryption` (`VisionEncrypted`) across
//!   `mkcp` (plaintext & TLS), `quic` (TLS), legacy `http` (plaintext H1 & TLS H2), and
//!   `xhttp` (H1 `stream-up`, H1 `packet-up`, H2 `stream-one`, H2 `packet-up`, H3 `stream-up`),
//!   exercising both plain data and real inner TLS 1.3 streams (triggering Vision `0x02`
//!   direct-copy) plus wrong-key fail-closed checks.
//! - Strict preservation of negative constraints: unencrypted Vision = pure TCP + TLS 1.3/REALITY
//!   only, TCP HTTP header + Vision rejected (even with encryption), `HTTPUpgrade`
//!   `earlyData`/`fastOpen` + `encryption` rejected, and `flow: "vision"` + `multiplex` rejected.

#![forbid(unsafe_code)]
#![cfg(all(
    feature = "tun-tcp",
    feature = "experimental-vless-raw-async",
    feature = "transport-mkcp",
    feature = "transport-quic",
    feature = "transport-legacy-http",
    feature = "transport-xhttp",
    feature = "transport-xhttp-h3"
))]

use std::fmt::Write as _;
use std::io::{self, Read as _, Write as _};
use std::net::{Ipv4Addr, SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use base64ct::{Base64, Base64UrlUnpadded, Encoding};
use rcgen::{
    BasicConstraints, CertificateParams, CertifiedIssuer, ExtendedKeyUsagePurpose, IsCa, KeyPair,
    PKCS_ECDSA_P256_SHA256,
};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
use serde_json::{Value, json};
use weneed_config_adapter::{load_core_config_json_at, parse_native_config_json};
use weneed_routing_core::FirstAddress;
use weneed_runtime::{
    AllowAllSocketPolicy, ConfiguredCoreInstanceBuilder, CoreHostPolicy, CoreInstance,
    CoreVlessClientConfig, GrpcCorePolicy, GrpcResponsePolicy, PlatformNetwork,
    PlatformNetworkCoverage, RealityClientDeadlinePolicy, SocksHandshakePolicy,
    SocksListenerPolicy, SocksSessionPolicy,
};
use weneed_vless_encryption::{
    MLKEM768_SEED_LEN, X25519_KEY_LEN, mlkem768_public_key_from_seed, x25519_public_key,
};

const TEST_UUID: &str = "b831381d-6324-4d53-ad4f-8cda48b30811";

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new(name: &str) -> Self {
        let dir = std::env::temp_dir().join(format!(
            "weneed_g12_e2e_{name}_{}_{}",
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

fn free_tcp_port() -> u16 {
    static USED: std::sync::Mutex<Vec<u16>> = std::sync::Mutex::new(Vec::new());
    let mut held = Vec::new();
    for _ in 0..1024 {
        let tcp = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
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
    UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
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
    ca_path: String,
    ca_der: CertificateDer<'static>,
    leaf_cert_der: CertificateDer<'static>,
    leaf_pkcs8_der: Vec<u8>,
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
        let ca_der = issuer.der().clone();
        let ca_pem = pem_encode("CERTIFICATE", ca_der.as_ref());
        let ca_file = dir.0.join("ca.pem");
        std::fs::write(&ca_file, &ca_pem).unwrap();

        let srv_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
        let mut srv_params = CertificateParams::new(
            sans.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>(),
        )
        .unwrap();
        srv_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        let leaf = srv_params.signed_by(&srv_key, &issuer).unwrap();
        let leaf_cert_der = leaf.der().clone();
        let leaf_pkcs8_der = srv_key.serialize_der();
        Self {
            ca_path: ca_file.to_string_lossy().into_owned(),
            ca_der,
            srv_cert_pem: pem_encode("CERTIFICATE", leaf_cert_der.as_ref()),
            srv_key_pem: pem_encode("PRIVATE KEY", &leaf_pkcs8_der),
            leaf_cert_der,
            leaf_pkcs8_der,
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

    fn tls13_server_config(&self) -> Arc<rustls::ServerConfig> {
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let cfg = rustls::ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![self.leaf_cert_der.clone()],
                PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(self.leaf_pkcs8_der.clone())),
            )
            .unwrap();
        Arc::new(cfg)
    }

    fn tls13_client_config(&self) -> Arc<rustls::ClientConfig> {
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let mut roots = rustls::RootCertStore::empty();
        roots.add(self.ca_der.clone()).unwrap();
        let cfg = rustls::ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
        Arc::new(cfg)
    }
}

struct KeyMaterial {
    x25519_priv: String,
    x25519_pub: String,
    wrong_x25519_pub: String,
    mlkem_seed: String,
    mlkem_pub: String,
}

fn test_keys() -> KeyMaterial {
    let priv_bytes = [0x41_u8; X25519_KEY_LEN];
    let pub_bytes = x25519_public_key(&priv_bytes).unwrap();
    let wrong_priv = [0x59_u8; X25519_KEY_LEN];
    let wrong_pub = x25519_public_key(&wrong_priv).unwrap();
    let seed = [0x2a_u8; MLKEM768_SEED_LEN];
    let mlkem_pub = mlkem768_public_key_from_seed(&seed).unwrap();
    KeyMaterial {
        x25519_priv: Base64UrlUnpadded::encode_string(&priv_bytes),
        x25519_pub: Base64UrlUnpadded::encode_string(&pub_bytes),
        wrong_x25519_pub: Base64UrlUnpadded::encode_string(&wrong_pub),
        mlkem_seed: Base64UrlUnpadded::encode_string(&seed),
        mlkem_pub: Base64UrlUnpadded::encode_string(mlkem_pub.as_slice()),
    }
}

fn native_enc(mode: &str, rtt: &str, public_keys: &[&str]) -> Value {
    json!({
        "scheme": "mlkem768x25519plus",
        "mode": mode,
        "rtt": rtt,
        "publicKeys": public_keys
    })
}

fn native_dec(mode: &str, private_keys: &[&str]) -> Value {
    json!({
        "scheme": "mlkem768x25519plus",
        "mode": mode,
        "ticketSecs": 60,
        "privateKeys": private_keys
    })
}

struct TcpEchoServer {
    port: u16,
    stop: Arc<AtomicBool>,
    handle: Option<thread::JoinHandle<()>>,
}

impl TcpEchoServer {
    fn start() -> Self {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        listener.set_nonblocking(true).unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let stop_bg = Arc::clone(&stop);
        let handle = thread::spawn(move || {
            let mut workers = Vec::new();
            while !stop_bg.load(Ordering::Acquire) {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        let _ = stream.set_nonblocking(false);
                        let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
                        let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));
                        workers.push(thread::spawn(move || {
                            let mut buf = [0u8; 4096];
                            while let Ok(n) = stream.read(&mut buf) {
                                if n == 0 || stream.write_all(&buf[..n]).is_err() {
                                    break;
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
            for w in workers {
                let _ = w.join();
            }
        });
        Self {
            port,
            stop,
            handle: Some(handle),
        }
    }
}

impl Drop for TcpEchoServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

struct Tls13EchoServer {
    port: u16,
    stop: Arc<AtomicBool>,
    handle: Option<thread::JoinHandle<()>>,
}

impl Tls13EchoServer {
    fn start(cfg: Arc<rustls::ServerConfig>) -> Self {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        listener.set_nonblocking(true).unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let stop_bg = Arc::clone(&stop);
        let handle = thread::spawn(move || {
            let mut workers = Vec::new();
            while !stop_bg.load(Ordering::Acquire) {
                match listener.accept() {
                    Ok((stream, _)) => {
                        let cfg = Arc::clone(&cfg);
                        workers.push(thread::spawn(move || {
                            let _ = stream.set_nonblocking(false);
                            let _ = stream.set_read_timeout(Some(Duration::from_secs(8)));
                            let _ = stream.set_write_timeout(Some(Duration::from_secs(8)));
                            let Ok(conn) = rustls::ServerConnection::new(cfg) else {
                                return;
                            };
                            let mut tls = rustls::StreamOwned::new(conn, stream);
                            let mut buf = [0u8; 8192];
                            while let Ok(n) = tls.read(&mut buf) {
                                if n == 0 || tls.write_all(&buf[..n]).is_err() {
                                    break;
                                }
                                let _ = tls.flush();
                            }
                        }));
                    }
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(5));
                    }
                    Err(_) => break,
                }
            }
            for w in workers {
                let _ = w.join();
            }
        });
        Self {
            port,
            stop,
            handle: Some(handle),
        }
    }
}

impl Drop for Tls13EchoServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

struct UdpEchoServer {
    addr: SocketAddr,
    stop: Arc<AtomicBool>,
    handle: Option<thread::JoinHandle<()>>,
}

impl UdpEchoServer {
    fn start() -> Self {
        let sock = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let addr = sock.local_addr().unwrap();
        sock.set_read_timeout(Some(Duration::from_millis(50)))
            .unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let stop_bg = Arc::clone(&stop);
        let handle = thread::spawn(move || {
            let mut buf = [0u8; 4096];
            while !stop_bg.load(Ordering::Acquire) {
                if let Ok((n, from)) = sock.recv_from(&mut buf) {
                    let _ = sock.send_to(&buf[..n], from);
                }
            }
        });
        Self {
            addr,
            stop,
            handle: Some(handle),
        }
    }
}

impl Drop for UdpEchoServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

fn test_policy() -> CoreHostPolicy {
    let poll = Duration::from_millis(15);
    let session = SocksSessionPolicy::new(
        SocksHandshakePolicy::new(Duration::from_secs(6), poll).unwrap(),
        Duration::from_secs(12),
        poll,
    )
    .unwrap();
    let listener = SocksListenerPolicy::new(64, 64, poll, Duration::from_secs(4), session).unwrap();
    CoreHostPolicy::new(32, listener, poll, poll, Duration::from_secs(10))
        .unwrap()
        .with_grpc(GrpcCorePolicy {
            response: GrpcResponsePolicy::Strict,
            rpc_timeout: None,
            idle_retention: Duration::from_secs(10),
            max_connections: 2,
            max_streams_per_connection: 64,
        })
}

fn test_client_config() -> CoreVlessClientConfig {
    let poll = Duration::from_millis(15);
    let reality = RealityClientDeadlinePolicy::new(
        Duration::from_secs(10),
        Duration::from_secs(3),
        Duration::from_secs(7),
        poll,
    )
    .unwrap();
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let roots: rustls::RootCertStore = webpki_roots::TLS_SERVER_ROOTS.iter().cloned().collect();
    let verifier = rustls::client::WebPkiServerVerifier::builder_with_provider(
        Arc::new(roots),
        Arc::clone(&provider),
    )
    .build()
    .unwrap();
    CoreVlessClientConfig::new(reality, [26, 6, 27], provider, verifier)
}

fn start_native_core(cfg: &Value, dir: &Path) -> CoreInstance {
    let plan = load_core_config_json_at(&cfg.to_string(), dir).unwrap();
    let platform = PlatformNetwork::new(
        Arc::new(AllowAllSocketPolicy),
        PlatformNetworkCoverage::all(),
    );
    ConfiguredCoreInstanceBuilder::new(plan, FirstAddress, platform, test_policy())
        .with_vless_client(test_client_config())
        .prepare()
        .unwrap()
        .start()
        .unwrap()
}

fn socks5_connect(socks_port: u16, dst_port: u16) -> io::Result<TcpStream> {
    let mut s = TcpStream::connect((Ipv4Addr::LOCALHOST, socks_port))?;
    s.set_read_timeout(Some(Duration::from_secs(8)))?;
    s.set_write_timeout(Some(Duration::from_secs(8)))?;
    s.write_all(&[0x05, 0x01, 0x00])?;
    let mut meth = [0u8; 2];
    s.read_exact(&mut meth)?;
    if meth != [0x05, 0x00] {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "bad socks5 method"));
    }
    let mut req = vec![0x05, 0x01, 0x00, 0x01, 127, 0, 0, 1];
    req.extend_from_slice(&dst_port.to_be_bytes());
    s.write_all(&req)?;
    let mut rep = [0u8; 10];
    s.read_exact(&mut rep)?;
    if rep[1] != 0x00 {
        return Err(io::Error::new(
            io::ErrorKind::ConnectionRefused,
            format!("socks5 reply {}", rep[1]),
        ));
    }
    Ok(s)
}

fn assert_plain_echo_ok(socks_port: u16, echo_port: u16, label: &str) {
    let mut s = socks5_connect(socks_port, echo_port)
        .unwrap_or_else(|e| panic!("{label}: socks5_connect failed: {e}"));
    let payload = format!("g12-plain-{label}-0123456789abcdef").into_bytes();
    s.write_all(&payload)
        .unwrap_or_else(|e| panic!("{label}: write failed: {e}"));
    let mut got = vec![0u8; payload.len()];
    s.read_exact(&mut got)
        .unwrap_or_else(|e| panic!("{label}: read failed: {e}"));
    assert_eq!(got, payload, "{label}: plain echo mismatch");
}

fn assert_inner_tls13_echo_ok(
    socks_port: u16,
    tls_echo_port: u16,
    client_cfg: Arc<rustls::ClientConfig>,
    sni: &str,
    label: &str,
) {
    let tcp = socks5_connect(socks_port, tls_echo_port)
        .unwrap_or_else(|e| panic!("{label}: socks5_connect for inner TLS 1.3 failed: {e}"));
    let server_name = ServerName::try_from(sni.to_owned()).unwrap();
    let conn = rustls::ClientConnection::new(client_cfg, server_name).unwrap();
    let mut tls = rustls::StreamOwned::new(conn, tcp);
    // Send > 16 KiB across two writes to exercise Vision framing + 0x02 direct-copy transition.
    let payload_a = vec![0xA5_u8; 4096];
    let payload_b = vec![0x5A_u8; 20 * 1024];
    tls.write_all(&payload_a)
        .unwrap_or_else(|e| panic!("{label}: inner TLS write_a failed: {e}"));
    tls.flush().unwrap();
    let mut got_a = vec![0u8; payload_a.len()];
    tls.read_exact(&mut got_a)
        .unwrap_or_else(|e| panic!("{label}: inner TLS read_a failed: {e}"));
    assert_eq!(got_a, payload_a, "{label}: inner TLS echo A mismatch");

    tls.write_all(&payload_b)
        .unwrap_or_else(|e| panic!("{label}: inner TLS write_b failed: {e}"));
    tls.flush().unwrap();
    let mut got_b = vec![0u8; payload_b.len()];
    tls.read_exact(&mut got_b)
        .unwrap_or_else(|e| panic!("{label}: inner TLS read_b failed: {e}"));
    assert_eq!(got_b, payload_b, "{label}: inner TLS echo B mismatch");
}

fn assert_socks_fails_closed(socks_port: u16, echo_port: u16, label: &str) {
    let res = (|| -> io::Result<()> {
        let mut s = socks5_connect(socks_port, echo_port)?;
        s.set_read_timeout(Some(Duration::from_secs(3)))?;
        s.write_all(b"should-fail-closed")?;
        let mut got = [0u8; 18];
        s.read_exact(&mut got)?;
        if &got == b"should-fail-closed" {
            Ok(())
        } else {
            Err(io::Error::new(io::ErrorKind::InvalidData, "corrupt"))
        }
    })();
    assert!(
        res.is_err(),
        "{label}: wrong encryption key MUST fail closed, but echo succeeded"
    );
}

fn assert_socks5_udp_echo_ok(socks_port: u16, echo_addr: SocketAddr, label: &str) {
    let mut tcp = TcpStream::connect((Ipv4Addr::LOCALHOST, socks_port)).unwrap();
    tcp.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    tcp.set_write_timeout(Some(Duration::from_secs(5))).unwrap();
    tcp.write_all(&[0x05, 0x01, 0x00]).unwrap();
    let mut meth = [0u8; 2];
    tcp.read_exact(&mut meth).unwrap();
    assert_eq!(meth, [0x05, 0x00]);
    tcp.write_all(&[0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
        .unwrap();
    let mut rep = [0u8; 10];
    tcp.read_exact(&mut rep).unwrap();
    assert_eq!(rep[1], 0x00, "{label}: UDP ASSOCIATE rejected");
    let relay_port = u16::from_be_bytes([rep[8], rep[9]]);
    let relay_addr = SocketAddr::from((Ipv4Addr::LOCALHOST, relay_port));

    let udp = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    udp.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    let SocketAddr::V4(dst) = echo_addr else {
        panic!("expected v4");
    };
    let payload = format!("g12-udp-{label}").into_bytes();
    let mut pkt = vec![0x00, 0x00, 0x00, 0x01];
    pkt.extend_from_slice(&dst.ip().octets());
    pkt.extend_from_slice(&dst.port().to_be_bytes());
    pkt.extend_from_slice(&payload);
    udp.send_to(&pkt, relay_addr).unwrap();
    let mut buf = [0u8; 2048];
    let (n, _) = udp
        .recv_from(&mut buf)
        .unwrap_or_else(|e| panic!("{label}: UDP echo recv failed: {e}"));
    assert!(n >= 10);
    assert_eq!(&buf[10..n], payload.as_slice(), "{label}: UDP echo mismatch");
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "end-to-end mKCP encryption fixture covers plaintext 1-RTT/0-RTT, UDP, TLS xorpub, wrong-key, and none regression"
)]
fn g12_mkcp_native_encryption_plaintext_tls_udp_fail_closed_and_none_regression() {
    let dir = TempDirGuard::new("mkcp_enc");
    let pki = LoopbackPki::build(&dir, &["mkcp.g12.test", "127.0.0.1"]);
    let keys = test_keys();
    let tcp_echo = TcpEchoServer::start();
    let udp_echo = UdpEchoServer::start();

    let srv_plain_enc = free_udp_port();
    let srv_tls_enc = free_udp_port();
    let srv_plain_none = free_udp_port();

    let socks_plain_1rtt = free_tcp_port();
    let socks_plain_0rtt_pq = free_tcp_port();
    let socks_tls_enc = free_tcp_port();
    let socks_wrong_key = free_tcp_port();
    let socks_plain_none = free_tcp_port();

    let server_cfg = json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "inbound": [
            {
                "tag": "mkcp-plain-enc",
                "protocol": "vless",
                "listen": {"address": "127.0.0.1", "port": srv_plain_enc},
                "transport": {"type": "mkcp"},
                "security": {"type": "none"},
                "settings": {
                    "udpRelay": true,
                    "decryption": native_dec("native", &[&keys.mlkem_seed, &keys.x25519_priv]),
                    "users": [{"uuid": TEST_UUID}]
                }
            },
            {
                "tag": "mkcp-tls-enc",
                "protocol": "vless",
                "listen": {"address": "127.0.0.1", "port": srv_tls_enc},
                "transport": {"type": "mkcp"},
                "security": pki.server_security_json(),
                "settings": {
                    "udpRelay": true,
                    "decryption": native_dec("xorpub", &[&keys.x25519_priv]),
                    "users": [{"uuid": TEST_UUID}]
                }
            },
            {
                "tag": "mkcp-plain-none",
                "protocol": "vless",
                "listen": {"address": "127.0.0.1", "port": srv_plain_none},
                "transport": {"type": "mkcp"},
                "security": {"type": "none"},
                "settings": {
                    "udpRelay": true,
                    "users": [{"uuid": TEST_UUID}]
                }
            }
        ],
        "outbound": [{"tag": "direct", "protocol": "direct"}],
        "route": {"final": "direct"}
    });

    let client_cfg = json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "inbound": [
            {"tag": "s-p1", "protocol": "socks", "listen": {"address": "127.0.0.1", "port": socks_plain_1rtt}, "settings": {"udpRelay": true}},
            {"tag": "s-p0", "protocol": "socks", "listen": {"address": "127.0.0.1", "port": socks_plain_0rtt_pq}, "settings": {"udpRelay": true}},
            {"tag": "s-tls", "protocol": "socks", "listen": {"address": "127.0.0.1", "port": socks_tls_enc}, "settings": {"udpRelay": true}},
            {"tag": "s-bad", "protocol": "socks", "listen": {"address": "127.0.0.1", "port": socks_wrong_key}, "settings": {"udpRelay": false}},
            {"tag": "s-none", "protocol": "socks", "listen": {"address": "127.0.0.1", "port": socks_plain_none}, "settings": {"udpRelay": true}}
        ],
        "outbound": [
            {
                "tag": "o-p1", "protocol": "vless",
                "server": {"address": "127.0.0.1", "port": srv_plain_enc},
                "transport": {"type": "mkcp"}, "security": {"type": "none"},
                "settings": {
                    "uuid": TEST_UUID, "udpRelay": true,
                    "encryption": native_enc("native", "1rtt", &[&keys.mlkem_pub, &keys.x25519_pub])
                }
            },
            {
                "tag": "o-p0", "protocol": "vless",
                "server": {"address": "127.0.0.1", "port": srv_plain_enc},
                "transport": {"type": "mkcp"}, "security": {"type": "none"},
                "settings": {
                    "uuid": TEST_UUID, "udpRelay": true,
                    "encryption": native_enc("native", "0rtt", &[&keys.mlkem_pub, &keys.x25519_pub])
                }
            },
            {
                "tag": "o-tls", "protocol": "vless",
                "server": {"address": "127.0.0.1", "port": srv_tls_enc},
                "transport": {"type": "mkcp"},
                "security": pki.client_security_json("mkcp.g12.test"),
                "settings": {
                    "uuid": TEST_UUID, "udpRelay": true,
                    "encryption": native_enc("xorpub", "1rtt", &[&keys.x25519_pub])
                }
            },
            {
                "tag": "o-bad", "protocol": "vless",
                "server": {"address": "127.0.0.1", "port": srv_plain_enc},
                "transport": {"type": "mkcp"}, "security": {"type": "none"},
                "settings": {
                    "uuid": TEST_UUID,
                    "encryption": native_enc("native", "1rtt", &[&keys.wrong_x25519_pub])
                }
            },
            {
                "tag": "o-none", "protocol": "vless",
                "server": {"address": "127.0.0.1", "port": srv_plain_none},
                "transport": {"type": "mkcp"}, "security": {"type": "none"},
                "settings": {"uuid": TEST_UUID, "udpRelay": true}
            }
        ],
        "route": {
            "rules": [
                {"when": {"all": [{"inbound": ["s-p1"]}]}, "action": {"type": "route", "outbound": "o-p1"}},
                {"when": {"all": [{"inbound": ["s-p0"]}]}, "action": {"type": "route", "outbound": "o-p0"}},
                {"when": {"all": [{"inbound": ["s-tls"]}]}, "action": {"type": "route", "outbound": "o-tls"}},
                {"when": {"all": [{"inbound": ["s-bad"]}]}, "action": {"type": "route", "outbound": "o-bad"}},
                {"when": {"all": [{"inbound": ["s-none"]}]}, "action": {"type": "route", "outbound": "o-none"}}
            ],
            "final": "o-none"
        }
    });

    let srv = start_native_core(&server_cfg, &dir.0);
    let cli = start_native_core(&client_cfg, &dir.0);

    assert_plain_echo_ok(socks_plain_1rtt, tcp_echo.port, "mkcp-plain-1rtt");
    assert_socks5_udp_echo_ok(socks_plain_1rtt, udp_echo.addr, "mkcp-plain-1rtt-udp");
    assert_plain_echo_ok(socks_plain_0rtt_pq, tcp_echo.port, "mkcp-plain-0rtt-mlkem");
    assert_plain_echo_ok(socks_tls_enc, tcp_echo.port, "mkcp-tls-xorpub");
    assert_socks_fails_closed(socks_wrong_key, tcp_echo.port, "mkcp-wrong-key");
    assert_plain_echo_ok(socks_plain_none, tcp_echo.port, "mkcp-none-regression");

    cli.control().shutdown_and_wait().unwrap();
    srv.control().shutdown_and_wait().unwrap();
}

#[test]
#[allow(
    clippy::too_many_lines,
    clippy::similar_names,
    reason = "end-to-end VisionEncrypted matrix covers 10 mKCP/QUIC/HTTP/XHTTP carriers plus inner TLS 1.3 and fail-closed checks"
)]
fn g12_vision_encrypted_across_mkcp_quic_legacy_http_and_xhttp() {
    let dir = TempDirGuard::new("vision_enc");
    let pki = LoopbackPki::build(&dir, &["vision.g12.test", "127.0.0.1"]);
    let keys = test_keys();
    let tcp_echo = TcpEchoServer::start();
    let tls_echo = Tls13EchoServer::start(pki.tls13_server_config());
    let inner_tls_cfg = pki.tls13_client_config();

    let srv_mkcp_plain = free_udp_port();
    let srv_mkcp_tls = free_udp_port();
    let srv_quic = free_udp_port();
    let srv_http_h1 = free_tcp_port();
    let srv_http_h2_tls = free_tcp_port();
    let srv_xhttp_h1 = free_tcp_port();
    let srv_xhttp_h2 = free_tcp_port();
    let srv_xhttp_h3 = free_udp_port();

    let s_mkcp_plain = free_tcp_port();
    let s_mkcp_tls = free_tcp_port();
    let s_quic = free_tcp_port();
    let s_http_h1 = free_tcp_port();
    let s_http_h2_tls = free_tcp_port();
    let s_xhttp_h1_stream = free_tcp_port();
    let s_xhttp_h1_pkt = free_tcp_port();
    let s_xhttp_h2_s1 = free_tcp_port();
    let s_xhttp_h2_pkt = free_tcp_port();
    let s_xhttp_h3 = free_tcp_port();
    let s_bad_xhttp = free_tcp_port();
    let s_bad_quic = free_tcp_port();

    let dec_native = native_dec("native", &[&keys.x25519_priv]);
    let enc_native = native_enc("native", "1rtt", &[&keys.x25519_pub]);
    let enc_wrong = native_enc("native", "1rtt", &[&keys.wrong_x25519_pub]);

    let server_cfg = json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "inbound": [
            {
                "tag": "in-mkcp-p", "protocol": "vless",
                "listen": {"address": "127.0.0.1", "port": srv_mkcp_plain},
                "transport": {"type": "mkcp"}, "security": {"type": "none"},
                "settings": {"flow": "vision", "decryption": dec_native, "users": [{"uuid": TEST_UUID}]}
            },
            {
                "tag": "in-mkcp-t", "protocol": "vless",
                "listen": {"address": "127.0.0.1", "port": srv_mkcp_tls},
                "transport": {"type": "mkcp"}, "security": pki.server_security_json(),
                "settings": {"flow": "vision", "decryption": dec_native, "users": [{"uuid": TEST_UUID}]}
            },
            {
                "tag": "in-quic", "protocol": "vless",
                "listen": {"address": "127.0.0.1", "port": srv_quic},
                "transport": {"type": "quic"}, "security": pki.server_security_json(),
                "settings": {"flow": "vision", "decryption": dec_native, "users": [{"uuid": TEST_UUID}]}
            },
            {
                "tag": "in-http-h1", "protocol": "vless",
                "listen": {"address": "127.0.0.1", "port": srv_http_h1},
                "transport": {"type": "http", "settings": {"path": "/h1", "host": ["vision.g12.test"]}},
                "security": {"type": "none"},
                "settings": {"flow": "vision", "decryption": dec_native, "users": [{"uuid": TEST_UUID}]}
            },
            {
                "tag": "in-http-h2", "protocol": "vless",
                "listen": {"address": "127.0.0.1", "port": srv_http_h2_tls},
                "transport": {"type": "http", "settings": {"path": "/h2", "host": ["vision.g12.test"]}},
                "security": pki.server_security_json(),
                "settings": {"flow": "vision", "decryption": dec_native, "users": [{"uuid": TEST_UUID}]}
            },
            {
                "tag": "in-xhttp-h1", "protocol": "vless",
                "listen": {"address": "127.0.0.1", "port": srv_xhttp_h1},
                "transport": {"type": "xhttp", "settings": {"path": "/xh1", "httpVersions": ["h1"]}},
                "security": {"type": "none"},
                "settings": {"flow": "vision", "decryption": dec_native, "users": [{"uuid": TEST_UUID}]}
            },
            {
                "tag": "in-xhttp-h2", "protocol": "vless",
                "listen": {"address": "127.0.0.1", "port": srv_xhttp_h2},
                "transport": {"type": "xhttp", "settings": {"path": "/xh2", "httpVersions": ["h2"]}},
                "security": pki.server_security_json(),
                "settings": {"flow": "vision", "decryption": dec_native, "users": [{"uuid": TEST_UUID}]}
            },
            {
                "tag": "in-xhttp-h3", "protocol": "vless",
                "listen": {"address": "127.0.0.1", "port": srv_xhttp_h3},
                "transport": {"type": "xhttp", "settings": {"path": "/xh3", "httpVersions": ["h3"]}},
                "security": pki.server_security_json(),
                "settings": {"flow": "vision", "decryption": dec_native, "users": [{"uuid": TEST_UUID}]}
            }
        ],
        "outbound": [{"tag": "direct", "protocol": "direct"}],
        "route": {"final": "direct"}
    });

    let client_cfg = json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "inbound": [
            {"tag": "s-mkcp-p", "protocol": "socks", "listen": {"address": "127.0.0.1", "port": s_mkcp_plain}},
            {"tag": "s-mkcp-t", "protocol": "socks", "listen": {"address": "127.0.0.1", "port": s_mkcp_tls}},
            {"tag": "s-quic", "protocol": "socks", "listen": {"address": "127.0.0.1", "port": s_quic}},
            {"tag": "s-http-h1", "protocol": "socks", "listen": {"address": "127.0.0.1", "port": s_http_h1}},
            {"tag": "s-http-h2", "protocol": "socks", "listen": {"address": "127.0.0.1", "port": s_http_h2_tls}},
            {"tag": "s-xh1-s", "protocol": "socks", "listen": {"address": "127.0.0.1", "port": s_xhttp_h1_stream}},
            {"tag": "s-xh1-p", "protocol": "socks", "listen": {"address": "127.0.0.1", "port": s_xhttp_h1_pkt}},
            {"tag": "s-xh2-s", "protocol": "socks", "listen": {"address": "127.0.0.1", "port": s_xhttp_h2_s1}},
            {"tag": "s-xh2-p", "protocol": "socks", "listen": {"address": "127.0.0.1", "port": s_xhttp_h2_pkt}},
            {"tag": "s-xh3", "protocol": "socks", "listen": {"address": "127.0.0.1", "port": s_xhttp_h3}},
            {"tag": "s-bad-xh", "protocol": "socks", "listen": {"address": "127.0.0.1", "port": s_bad_xhttp}},
            {"tag": "s-bad-q", "protocol": "socks", "listen": {"address": "127.0.0.1", "port": s_bad_quic}}
        ],
        "outbound": [
            {
                "tag": "o-mkcp-p", "protocol": "vless",
                "server": {"address": "127.0.0.1", "port": srv_mkcp_plain},
                "transport": {"type": "mkcp"}, "security": {"type": "none"},
                "settings": {"uuid": TEST_UUID, "flow": "vision", "encryption": enc_native}
            },
            {
                "tag": "o-mkcp-t", "protocol": "vless",
                "server": {"address": "127.0.0.1", "port": srv_mkcp_tls},
                "transport": {"type": "mkcp"}, "security": pki.client_security_json("vision.g12.test"),
                "settings": {"uuid": TEST_UUID, "flow": "vision", "encryption": enc_native}
            },
            {
                "tag": "o-quic", "protocol": "vless",
                "server": {"address": "127.0.0.1", "port": srv_quic},
                "transport": {"type": "quic"}, "security": pki.client_security_json("vision.g12.test"),
                "settings": {"uuid": TEST_UUID, "flow": "vision", "encryption": enc_native}
            },
            {
                "tag": "o-http-h1", "protocol": "vless",
                "server": {"address": "127.0.0.1", "port": srv_http_h1},
                "transport": {"type": "http", "settings": {"path": "/h1", "host": ["vision.g12.test"]}},
                "security": {"type": "none"},
                "settings": {"uuid": TEST_UUID, "flow": "vision", "encryption": enc_native}
            },
            {
                "tag": "o-http-h2", "protocol": "vless",
                "server": {"address": "127.0.0.1", "port": srv_http_h2_tls},
                "transport": {"type": "http", "settings": {"path": "/h2", "host": ["vision.g12.test"]}},
                "security": pki.client_security_json("vision.g12.test"),
                "settings": {"uuid": TEST_UUID, "flow": "vision", "encryption": enc_native}
            },
            {
                "tag": "o-xh1-s", "protocol": "vless",
                "server": {"address": "127.0.0.1", "port": srv_xhttp_h1},
                "transport": {"type": "xhttp", "settings": {"path": "/xh1", "httpVersion": "h1", "mode": "stream-up"}},
                "security": {"type": "none"},
                "settings": {"uuid": TEST_UUID, "flow": "vision", "encryption": enc_native}
            },
            {
                "tag": "o-xh1-p", "protocol": "vless",
                "server": {"address": "127.0.0.1", "port": srv_xhttp_h1},
                "transport": {"type": "xhttp", "settings": {"path": "/xh1", "httpVersion": "h1", "mode": "packet-up"}},
                "security": {"type": "none"},
                "settings": {"uuid": TEST_UUID, "flow": "vision", "encryption": enc_native}
            },
            {
                "tag": "o-xh2-s", "protocol": "vless",
                "server": {"address": "127.0.0.1", "port": srv_xhttp_h2},
                "transport": {"type": "xhttp", "settings": {"path": "/xh2", "httpVersion": "h2", "mode": "stream-one"}},
                "security": pki.client_security_json("vision.g12.test"),
                "settings": {"uuid": TEST_UUID, "flow": "vision", "encryption": enc_native}
            },
            {
                "tag": "o-xh2-p", "protocol": "vless",
                "server": {"address": "127.0.0.1", "port": srv_xhttp_h2},
                "transport": {"type": "xhttp", "settings": {"path": "/xh2", "httpVersion": "h2", "mode": "packet-up"}},
                "security": pki.client_security_json("vision.g12.test"),
                "settings": {"uuid": TEST_UUID, "flow": "vision", "encryption": enc_native}
            },
            {
                "tag": "o-xh3", "protocol": "vless",
                "server": {"address": "127.0.0.1", "port": srv_xhttp_h3},
                "transport": {"type": "xhttp", "settings": {"path": "/xh3", "httpVersion": "h3", "mode": "stream-up"}},
                "security": pki.client_security_json("vision.g12.test"),
                "settings": {"uuid": TEST_UUID, "flow": "vision", "encryption": enc_native}
            },
            {
                "tag": "o-bad-xh", "protocol": "vless",
                "server": {"address": "127.0.0.1", "port": srv_xhttp_h1},
                "transport": {"type": "xhttp", "settings": {"path": "/xh1", "httpVersion": "h1", "mode": "stream-up"}},
                "security": {"type": "none"},
                "settings": {"uuid": TEST_UUID, "flow": "vision", "encryption": enc_wrong}
            },
            {
                "tag": "o-bad-q", "protocol": "vless",
                "server": {"address": "127.0.0.1", "port": srv_quic},
                "transport": {"type": "quic"}, "security": pki.client_security_json("vision.g12.test"),
                "settings": {"uuid": TEST_UUID, "flow": "vision", "encryption": enc_wrong}
            }
        ],
        "route": {
            "rules": [
                {"when": {"all": [{"inbound": ["s-mkcp-p"]}]}, "action": {"type": "route", "outbound": "o-mkcp-p"}},
                {"when": {"all": [{"inbound": ["s-mkcp-t"]}]}, "action": {"type": "route", "outbound": "o-mkcp-t"}},
                {"when": {"all": [{"inbound": ["s-quic"]}]}, "action": {"type": "route", "outbound": "o-quic"}},
                {"when": {"all": [{"inbound": ["s-http-h1"]}]}, "action": {"type": "route", "outbound": "o-http-h1"}},
                {"when": {"all": [{"inbound": ["s-http-h2"]}]}, "action": {"type": "route", "outbound": "o-http-h2"}},
                {"when": {"all": [{"inbound": ["s-xh1-s"]}]}, "action": {"type": "route", "outbound": "o-xh1-s"}},
                {"when": {"all": [{"inbound": ["s-xh1-p"]}]}, "action": {"type": "route", "outbound": "o-xh1-p"}},
                {"when": {"all": [{"inbound": ["s-xh2-s"]}]}, "action": {"type": "route", "outbound": "o-xh2-s"}},
                {"when": {"all": [{"inbound": ["s-xh2-p"]}]}, "action": {"type": "route", "outbound": "o-xh2-p"}},
                {"when": {"all": [{"inbound": ["s-xh3"]}]}, "action": {"type": "route", "outbound": "o-xh3"}},
                {"when": {"all": [{"inbound": ["s-bad-xh"]}]}, "action": {"type": "route", "outbound": "o-bad-xh"}},
                {"when": {"all": [{"inbound": ["s-bad-q"]}]}, "action": {"type": "route", "outbound": "o-bad-q"}}
            ],
            "final": "o-mkcp-p"
        }
    });

    let srv = start_native_core(&server_cfg, &dir.0);
    let cli = start_native_core(&client_cfg, &dir.0);

    let cases = [
        ("mkcp-plain-vision-enc", s_mkcp_plain),
        ("mkcp-tls-vision-enc", s_mkcp_tls),
        ("quic-tls-vision-enc", s_quic),
        ("http-h1-vision-enc", s_http_h1),
        ("http-h2-tls-vision-enc", s_http_h2_tls),
        ("xhttp-h1-stream-up-vision-enc", s_xhttp_h1_stream),
        ("xhttp-h1-packet-up-vision-enc", s_xhttp_h1_pkt),
        ("xhttp-h2-stream-one-vision-enc", s_xhttp_h2_s1),
        ("xhttp-h2-packet-up-vision-enc", s_xhttp_h2_pkt),
        ("xhttp-h3-stream-up-vision-enc", s_xhttp_h3),
    ];
    for (label, port) in cases {
        assert_plain_echo_ok(port, tcp_echo.port, label);
        assert_inner_tls13_echo_ok(
            port,
            tls_echo.port,
            Arc::clone(&inner_tls_cfg),
            "vision.g12.test",
            label,
        );
    }

    assert_socks_fails_closed(s_bad_xhttp, tcp_echo.port, "xhttp-vision-wrong-key");
    assert_socks_fails_closed(s_bad_quic, tcp_echo.port, "quic-vision-wrong-key");

    cli.control().shutdown_and_wait().unwrap();
    srv.control().shutdown_and_wait().unwrap();
}

#[test]
fn g12_negative_constraints_strictly_preserved() {
    let dir = TempDirGuard::new("neg");
    let pki = LoopbackPki::build(&dir, &["neg.g12.test", "127.0.0.1"]);
    let keys = test_keys();
    let enc = native_enc("native", "1rtt", &[&keys.x25519_pub]);

    let wrap_out = |outbound: Value| {
        json!({
            "general": {"schema": {"major": 1, "minor": 0}},
            "inbound": [{"tag": "s", "protocol": "socks", "listen": {"address": "127.0.0.1", "port": 29101}}],
            "outbound": [outbound],
            "route": {"final": "o"}
        })
    };
    let wrap_in = |inbound: Value| {
        json!({
            "general": {"schema": {"major": 1, "minor": 0}},
            "inbound": [inbound],
            "outbound": [{"tag": "d", "protocol": "direct"}],
            "route": {"final": "d"}
        })
    };

    let forbidden: Vec<(&str, Value)> = vec![
        // 1. Unencrypted Vision on non-TCP transports (both outbound & inbound)
        ("out-unenc-vision-mkcp", wrap_out(json!({
            "tag": "o", "protocol": "vless", "server": {"address": "127.0.0.1", "port": 443},
            "transport": {"type": "mkcp"}, "security": pki.client_security_json("neg.g12.test"),
            "settings": {"uuid": TEST_UUID, "flow": "vision"}
        }))),
        ("in-unenc-vision-mkcp", wrap_in(json!({
            "tag": "i", "protocol": "vless", "listen": {"address": "127.0.0.1", "port": 29102},
            "transport": {"type": "mkcp"}, "security": pki.server_security_json(),
            "settings": {"flow": "vision", "users": [{"uuid": TEST_UUID}]}
        }))),
        ("out-unenc-vision-quic", wrap_out(json!({
            "tag": "o", "protocol": "vless", "server": {"address": "127.0.0.1", "port": 443},
            "transport": {"type": "quic"}, "security": pki.client_security_json("neg.g12.test"),
            "settings": {"uuid": TEST_UUID, "flow": "vision"}
        }))),
        ("out-unenc-vision-http", wrap_out(json!({
            "tag": "o", "protocol": "vless", "server": {"address": "127.0.0.1", "port": 443},
            "transport": {"type": "http", "settings": {"path": "/h"}}, "security": pki.client_security_json("neg.g12.test"),
            "settings": {"uuid": TEST_UUID, "flow": "vision"}
        }))),
        ("out-unenc-vision-xhttp", wrap_out(json!({
            "tag": "o", "protocol": "vless", "server": {"address": "127.0.0.1", "port": 443},
            "transport": {"type": "xhttp", "settings": {"path": "/x"}}, "security": pki.client_security_json("neg.g12.test"),
            "settings": {"uuid": TEST_UUID, "flow": "vision"}
        }))),
        ("out-unenc-vision-ws", wrap_out(json!({
            "tag": "o", "protocol": "vless", "server": {"address": "127.0.0.1", "port": 443},
            "transport": {"type": "ws", "settings": {"path": "/w"}}, "security": pki.client_security_json("neg.g12.test"),
            "settings": {"uuid": TEST_UUID, "flow": "vision"}
        }))),
        // 2. Unencrypted Vision on pure TCP without TLS 1.3/REALITY
        ("out-unenc-vision-tcp-none", wrap_out(json!({
            "tag": "o", "protocol": "vless", "server": {"address": "127.0.0.1", "port": 443},
            "security": {"type": "none"},
            "settings": {"uuid": TEST_UUID, "flow": "vision"}
        }))),
        ("out-unenc-vision-tcp-tls12", wrap_out(json!({
            "tag": "o", "protocol": "vless", "server": {"address": "127.0.0.1", "port": 443},
            "security": {"type": "tls", "settings": {"serverName": "neg.g12.test", "maxVersion": "1.2"}},
            "settings": {"uuid": TEST_UUID, "flow": "vision"}
        }))),
        // 3. TCP HTTP header + unencrypted Vision (forbidden without native encryption/decryption)
        ("out-unenc-vision-tcp-http-header", wrap_out(json!({
            "tag": "o", "protocol": "vless", "server": {"address": "127.0.0.1", "port": 443},
            "transport": {"type": "tcp", "settings": {"header": {"type": "http"}}},
            "security": pki.client_security_json("neg.g12.test"),
            "settings": {"uuid": TEST_UUID, "flow": "vision"}
        }))),
        ("in-unenc-vision-tcp-http-header", wrap_in(json!({
            "tag": "i", "protocol": "vless", "listen": {"address": "127.0.0.1", "port": 29103},
            "transport": {"type": "tcp", "settings": {"header": {"type": "http"}}},
            "security": pki.server_security_json(),
            "settings": {"flow": "vision", "users": [{"uuid": TEST_UUID}]}
        }))),
        // 4. HTTPUpgrade fastOpen / earlyData + encryption
        ("out-hu-fastopen-enc", wrap_out(json!({
            "tag": "o", "protocol": "vless", "server": {"address": "127.0.0.1", "port": 443},
            "transport": {"type": "httpupgrade", "settings": {"path": "/u", "fastOpen": true}},
            "security": {"type": "none"},
            "settings": {"uuid": TEST_UUID, "encryption": enc}
        }))),
        ("out-hu-earlydata-enc", wrap_out(json!({
            "tag": "o", "protocol": "vless", "server": {"address": "127.0.0.1", "port": 443},
            "transport": {"type": "httpupgrade", "settings": {"path": "/u", "earlyData": {"maxBytes": 2048}}},
            "security": {"type": "none"},
            "settings": {"uuid": TEST_UUID, "encryption": enc}
        }))),
        // 5. Vision + multiplex mutual exclusion (even with encryption)
        ("out-vision-enc-multiplex", wrap_out(json!({
            "tag": "o", "protocol": "vless", "server": {"address": "127.0.0.1", "port": 443},
            "transport": {"type": "mkcp"},
            "security": {"type": "none"},
            "multiplex": {"enabled": true, "protocol": "h2mux"},
            "settings": {"uuid": TEST_UUID, "flow": "vision", "encryption": enc}
        }))),
    ];

    for (label, cfg) in forbidden {
        assert!(
            parse_native_config_json(&cfg.to_string()).is_err(),
            "negative case `{label}` MUST be rejected"
        );
    }
}

#[test]
fn g12_b08_encrypted_vision_allows_tcp_http_header() {
    let keys = test_keys();
    let enc = native_enc("native", "1rtt", &[&keys.x25519_pub]);
    let dec = native_dec("native", &[&keys.x25519_priv]);

    let out_cfg = json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "inbound": [{"tag": "s", "protocol": "socks", "listen": {"address": "127.0.0.1", "port": 29101}}],
        "outbound": [{
            "tag": "o", "protocol": "vless", "server": {"address": "127.0.0.1", "port": 443},
            "transport": {"type": "tcp", "settings": {"header": {"type": "http"}}},
            "security": {"type": "none"},
            "settings": {"uuid": TEST_UUID, "flow": "vision", "encryption": enc}
        }],
        "route": {"final": "o"}
    });
    let in_cfg = json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "inbound": [{
            "tag": "i", "protocol": "vless", "listen": {"address": "127.0.0.1", "port": 29103},
            "transport": {"type": "tcp", "settings": {"header": {"type": "http"}}},
            "security": {"type": "none"},
            "settings": {"flow": "vision", "decryption": dec, "users": [{"uuid": TEST_UUID}]}
        }],
        "outbound": [{"tag": "d", "protocol": "direct"}],
        "route": {"final": "d"}
    });

    // Per B-08 (spec L688/L1596): with native VLESS encryption/decryption enabled,
    // Vision allows any transport including TCP HTTP header over security: "none".
    assert!(
        parse_native_config_json(&out_cfg.to_string()).is_ok(),
        "B-08 encrypted Vision + TCP HTTP header outbound MUST be accepted"
    );
    assert!(
        parse_native_config_json(&in_cfg.to_string()).is_ok(),
        "B-08 encrypted Vision + TCP HTTP header inbound MUST be accepted"
    );
}
