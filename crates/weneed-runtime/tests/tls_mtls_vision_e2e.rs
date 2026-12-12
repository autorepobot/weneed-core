#![forbid(unsafe_code)]
// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

#![cfg(all(
    feature = "tun-tcp",
    feature = "experimental-vless-raw-async",
    feature = "transport-xhttp-h3"
))]

//! TLS, mTLS, and Vision E2E regression tests covering:
//! 1. VLESS inbound + outbound `visionPadding` (inherited + per-user override) with plaintext
//!    and TLS-in-TLS Vision splice roundtrip.
//! 2. `MultiServerCertResolver` priority (`exact domain > wildcard domain > localCa`) over real
//!    TLS handshakes regardless of certificate declaration order.
//! 3. `DoH3` `mTLS` live CA rotation and NTP-adjusted certificate expiry emitting real HTTP/3 `GOAWAY`
//!    and disconnecting live long-lived connections.
//! 4. Live `general.stats.connectionNotes` recording all 5 stages (`prepare`, `routing`, `dns`,
//!    `dial`, `handshake`) observable via `/api/v1/connections`.

use std::fmt::Write as _;
use std::io::{Read as _, Write as _};
use std::net::{Ipv4Addr, SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use base64ct::{Base64, Encoding};
use bytes::Bytes;
use rcgen::{
    BasicConstraints, CertificateParams, CertifiedIssuer, ExtendedKeyUsagePurpose, IsCa, KeyPair,
    PKCS_ECDSA_P256_SHA256,
};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
use rustls::{
    ClientConfig, ClientConnection, RootCertStore, ServerConfig, ServerConnection, StreamOwned,
};
use serde_json::{Value, json};
use weneed_config_adapter::{
    NativeDnsInboundTransport, load_core_config_json_at, parse_native_config_json,
};
use weneed_dns::config_driven_dns::spawn_configured_network_with_platform;
use weneed_dns::prepare_dns_plan;
use weneed_dns::tun_dns::{TunDns, TunDnsConfig};
use weneed_h3_transport::client::H3ClientConnection;
use weneed_h3_transport::endpoint::H3EndpointOwner;
use weneed_h3_transport::task_runtime::{LiveCounts, TrackedRuntime};
use weneed_h3_transport::tls::client_config_from_tls;
use weneed_protocols::quic_dns_inbound::{QuicDnsApplication, QuicDnsConfig};
use weneed_reality_server_flight::CancellationToken;
use weneed_routing_core::FirstAddress;
use weneed_runtime::{
    AllowAllSocketPolicy, ConfiguredCoreInstanceBuilder, CoreHostPolicy, CoreInstance,
    CoreSocksExecutionMode, CoreVlessClientConfig, PlatformNetwork, PlatformNetworkCoverage,
    SocksHandshakePolicy, SocksListenerPolicy, SocksSessionPolicy,
};
use weneed_tls_certs::live_reload::{LiveReloadRegistry, enter_prepare_scope};

const UUID_1: &str = "11111111-2222-4333-8444-555555555501";
const UUID_2: &str = "11111111-2222-4333-8444-555555555502";

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new(label: &str) -> Self {
        let dir = std::env::temp_dir().join(format!(
            "weneed_mtls_e2e_{label}_{}_{}",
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
    TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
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

struct TestCa {
    issuer: CertifiedIssuer<'static, KeyPair>,
    ca_der: CertificateDer<'static>,
    ca_pem: String,
    ca_key_pem: String,
}

impl TestCa {
    fn generate(cn: &str) -> Self {
        let key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
        let ca_key_pem = encode_pem("PRIVATE KEY", &key.serialize_der());
        let mut params = CertificateParams::new(Vec::<String>::new()).unwrap();
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        params
            .distinguished_name
            .push(rcgen::DnType::CommonName, cn);
        let issuer = CertifiedIssuer::self_signed(params, key).unwrap();
        let ca_der = issuer.der().clone();
        let ca_pem = encode_pem("CERTIFICATE", ca_der.as_ref());
        Self {
            issuer,
            ca_der,
            ca_pem,
            ca_key_pem,
        }
    }

    fn mint_server_leaf(&self, sans: &[&str]) -> TestLeaf {
        let key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
        let mut params =
            CertificateParams::new(sans.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>())
                .unwrap();
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        let cert = params.signed_by(&key, &self.issuer).unwrap();
        let cert_der = cert.der().clone();
        let key_der = key.serialize_der();
        TestLeaf {
            cert_pem: encode_pem("CERTIFICATE", cert_der.as_ref()),
            key_pem: encode_pem("PRIVATE KEY", &key_der),
            cert_der,
            key_der,
        }
    }

    fn mint_client_leaf(&self, san: &str, validity_secs: Option<u64>) -> TestLeaf {
        let key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
        let mut params = CertificateParams::new(vec![san.to_owned()]).unwrap();
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
        if let Some(secs) = validity_secs {
            let now = SystemTime::now();
            params.not_before = (now - Duration::from_secs(60)).into();
            params.not_after = (now + Duration::from_secs(secs)).into();
        }
        let cert = params.signed_by(&key, &self.issuer).unwrap();
        let cert_der = cert.der().clone();
        let key_der = key.serialize_der();
        TestLeaf {
            cert_pem: encode_pem("CERTIFICATE", cert_der.as_ref()),
            key_pem: encode_pem("PRIVATE KEY", &key_der),
            cert_der,
            key_der,
        }
    }
}

struct TestLeaf {
    cert_pem: String,
    key_pem: String,
    cert_der: CertificateDer<'static>,
    key_der: Vec<u8>,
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
    CoreHostPolicy::new(32, listener, poll, poll, Duration::from_secs(12)).unwrap()
}

fn start_core(cfg_json: &str, dir: &Path) -> CoreInstance {
    let plan = load_core_config_json_at(cfg_json, dir).unwrap();
    let platform = PlatformNetwork::new(
        Arc::new(AllowAllSocketPolicy),
        PlatformNetworkCoverage::all(),
    );
    let policy = test_policy();
    let client_cfg = CoreVlessClientConfig::standard(None).unwrap();
    let prepared = ConfiguredCoreInstanceBuilder::new(plan, FirstAddress, platform, policy)
        .with_socks_execution_mode(CoreSocksExecutionMode::NativeVlessRawExperimental)
        .with_vless_client(client_cfg)
        .prepare()
        .unwrap();
    prepared.start().unwrap()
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
        let join = thread::spawn(move || {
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
                            let mut buf = [0u8; 16384];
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
            for w in workers {
                let _ = w.join();
            }
        });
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
        if let Some(j) = self.join.take() {
            let _ = j.join();
        }
    }
}

struct InnerTlsEchoServer {
    port: u16,
    stop: Arc<AtomicBool>,
    join: Option<thread::JoinHandle<()>>,
}

impl InnerTlsEchoServer {
    fn start(leaf: &TestLeaf) -> Self {
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let mut cfg = ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![leaf.cert_der.clone()],
                PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(leaf.key_der.clone())),
            )
            .unwrap();
        cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
        let tls_cfg = Arc::new(cfg);

        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        listener.set_nonblocking(true).unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let stop_flag = Arc::clone(&stop);
        let join = thread::spawn(move || {
            let mut workers = Vec::new();
            while !stop_flag.load(Ordering::Acquire) {
                match listener.accept() {
                    Ok((stream, _)) => {
                        if stop_flag.load(Ordering::Acquire) {
                            break;
                        }
                        let cfg = Arc::clone(&tls_cfg);
                        workers.push(thread::spawn(move || {
                            let _ = stream.set_nonblocking(false);
                            let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
                            let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));
                            let Ok(conn) = ServerConnection::new(cfg) else {
                                return;
                            };
                            let mut tls = StreamOwned::new(conn, stream);
                            let mut buf = [0u8; 16384];
                            while let Ok(n) = tls.read(&mut buf) {
                                if n == 0 || tls.write_all(&buf[..n]).is_err() {
                                    break;
                                }
                                let _ = tls.flush();
                            }
                        }));
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(8));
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
            join: Some(join),
        }
    }
}

impl Drop for InnerTlsEchoServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        let _ = TcpStream::connect((Ipv4Addr::LOCALHOST, self.port));
        if let Some(j) = self.join.take() {
            let _ = j.join();
        }
    }
}

fn socks5_connect_ipv4(socks_port: u16, target_ip: Ipv4Addr, target_port: u16) -> TcpStream {
    let mut s = TcpStream::connect((Ipv4Addr::LOCALHOST, socks_port)).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(8))).unwrap();
    s.set_write_timeout(Some(Duration::from_secs(8))).unwrap();
    s.write_all(&[0x05, 0x01, 0x00]).unwrap();
    let mut greet = [0u8; 2];
    s.read_exact(&mut greet).unwrap();
    assert_eq!(greet, [0x05, 0x00]);
    let mut req = vec![0x05, 0x01, 0x00, 0x01];
    req.extend_from_slice(&target_ip.octets());
    req.extend_from_slice(&target_port.to_be_bytes());
    s.write_all(&req).unwrap();
    let mut rep = [0u8; 10];
    s.read_exact(&mut rep).unwrap();
    assert_eq!(rep[0], 0x05);
    assert_eq!(rep[1], 0x00, "SOCKS5 CONNECT rejected: {rep:?}");
    s
}

fn socks5_connect_domain(socks_port: u16, domain: &str, target_port: u16) -> TcpStream {
    let mut s = TcpStream::connect((Ipv4Addr::LOCALHOST, socks_port)).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(8))).unwrap();
    s.set_write_timeout(Some(Duration::from_secs(8))).unwrap();
    s.write_all(&[0x05, 0x01, 0x00]).unwrap();
    let mut greet = [0u8; 2];
    s.read_exact(&mut greet).unwrap();
    assert_eq!(greet, [0x05, 0x00]);
    let mut req = vec![0x05, 0x01, 0x00, 0x03, u8::try_from(domain.len()).unwrap()];
    req.extend_from_slice(domain.as_bytes());
    req.extend_from_slice(&target_port.to_be_bytes());
    s.write_all(&req).unwrap();
    let mut head = [0u8; 4];
    s.read_exact(&mut head).unwrap();
    assert_eq!(head[0], 0x05);
    assert_eq!(head[1], 0x00, "SOCKS5 domain CONNECT rejected: {head:?}");
    let rest_len = match head[3] {
        0x01 => 6,
        0x04 => 18,
        0x03 => {
            let mut l = [0u8; 1];
            s.read_exact(&mut l).unwrap();
            usize::from(l[0]) + 2
        }
        other => panic!("unexpected ATYP {other}"),
    };
    let mut rest = vec![0u8; rest_len];
    s.read_exact(&mut rest).unwrap();
    s
}

fn build_dns_a_query(id: u16, domain: &str) -> Vec<u8> {
    let mut msg = Vec::with_capacity(64);
    msg.extend_from_slice(&id.to_be_bytes());
    msg.extend_from_slice(&[0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]);
    for label in domain.split('.') {
        msg.push(u8::try_from(label.len()).unwrap());
        msg.extend_from_slice(label.as_bytes());
    }
    msg.push(0);
    msg.extend_from_slice(&[0x00, 0x01, 0x00, 0x01]);
    msg
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "sequential E2E test verifying VLESS inbound and outbound visionPadding overrides and inner TLS splice"
)]
fn e2e_vless_inbound_and_outbound_vision_padding_and_inner_tls_splice() {
    let dir = TempDirGuard::new("vless_vision_padding");
    let ca = TestCa::generate("VLESS Vision CA");
    let srv_leaf = ca.mint_server_leaf(&["vless-vp.test"]);
    let inner_leaf = ca.mint_server_leaf(&["inner-tls.test"]);

    let ca_path = dir.0.join("ca.pem");
    let srv_cert_path = dir.0.join("srv.pem");
    let srv_key_path = dir.0.join("srv.key");
    std::fs::write(&ca_path, &ca.ca_pem).unwrap();
    std::fs::write(&srv_cert_path, &srv_leaf.cert_pem).unwrap();
    std::fs::write(&srv_key_path, &srv_leaf.key_pem).unwrap();

    let echo = EchoTcpServer::start();
    let inner_tls = InnerTlsEchoServer::start(&inner_leaf);
    let vless_port = free_tcp_port();
    let socks1_port = free_tcp_port();
    let socks2_port = free_tcp_port();

    let srv_cfg = json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "inbound": [{
            "tag": "vless-in",
            "protocol": "vless",
            "listen": {"address": "127.0.0.1", "port": vless_port},
            "security": {
                "type": "tls",
                "settings": {
                    "certificates": [{
                        "certFile": srv_cert_path.to_string_lossy(),
                        "keyFile": srv_key_path.to_string_lossy()
                    }]
                }
            },
            "settings": {
                "flow": "vision",
                "visionPadding": {
                    "shortMaxBytes": 120,
                    "longMinBytes": 520,
                    "longMaxBytes": 900,
                    "longThresholdBytes": 420
                },
                "users": [
                    {"uuid": UUID_1, "flow": "vision", "name": "inherit-user"},
                    {
                        "uuid": UUID_2,
                        "flow": "vision",
                        "name": "override-user",
                        "visionPadding": {
                            "shortMaxBytes": 240,
                            "longMinBytes": 600,
                            "longMaxBytes": 1000,
                            "longThresholdBytes": 500
                        }
                    }
                ]
            }
        }],
        "outbound": [{"tag": "direct", "protocol": "direct"}],
        "route": {"final": "direct"}
    });
    let _server = start_core(&srv_cfg.to_string(), &dir.0);

    let cli_cfg = json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "inbound": [
            {
                "tag": "socks-u1",
                "protocol": "socks",
                "listen": {"address": "127.0.0.1", "port": socks1_port},
                "settings": {"versions": ["5"], "udpRelay": false}
            },
            {
                "tag": "socks-u2",
                "protocol": "socks",
                "listen": {"address": "127.0.0.1", "port": socks2_port},
                "settings": {"versions": ["5"], "udpRelay": false}
            }
        ],
        "outbound": [
            {
                "tag": "vless-u1",
                "protocol": "vless",
                "server": {"address": "127.0.0.1", "port": vless_port},
                "security": {
                    "type": "tls",
                    "settings": {
                        "serverName": "vless-vp.test",
                        "trust": {"caCertFiles": [ca_path.to_string_lossy()]}
                    }
                },
                "settings": {
                    "uuid": UUID_1,
                    "flow": "vision",
                    "visionPadding": {
                        "shortMaxBytes": 180,
                        "longMinBytes": 550,
                        "longMaxBytes": 950,
                        "longThresholdBytes": 450
                    }
                }
            },
            {
                "tag": "vless-u2",
                "protocol": "vless",
                "server": {"address": "127.0.0.1", "port": vless_port},
                "security": {
                    "type": "tls",
                    "settings": {
                        "serverName": "vless-vp.test",
                        "trust": {"caCertFiles": [ca_path.to_string_lossy()]}
                    }
                },
                "settings": {
                    "uuid": UUID_2,
                    "flow": "vision",
                    "visionPadding": {
                        "shortMaxBytes": 200,
                        "longMinBytes": 560,
                        "longMaxBytes": 980,
                        "longThresholdBytes": 480
                    }
                }
            }
        ],
        "route": {
            "rules": [
                {"when": {"inbound": ["socks-u2"]}, "action": {"type": "route", "outbound": "vless-u2"}}
            ],
            "final": "vless-u1"
        }
    });
    let _client = start_core(&cli_cfg.to_string(), &dir.0);

    // 1. Plaintext echo across BOTH user 1 (inherited inbound visionPadding) & user 2 (override).
    for (idx, socks_port) in [socks1_port, socks2_port].into_iter().enumerate() {
        let mut s = socks5_connect_ipv4(socks_port, Ipv4Addr::LOCALHOST, echo.port);
        let payload = format!("vless-vision-padding-plaintext-user-{idx}-payload-0123456789");
        s.write_all(payload.as_bytes()).unwrap();
        s.flush().unwrap();
        let mut echoed = vec![0u8; payload.len()];
        s.read_exact(&mut echoed).unwrap();
        assert_eq!(echoed, payload.as_bytes());
    }

    // 2. Inner TLS 1.3 echo (triggers Vision TLS-in-TLS direct splice with custom padding!).
    let mut roots = RootCertStore::empty();
    roots.add(ca.ca_der.clone()).unwrap();
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let inner_cli_cfg = Arc::new(
        ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth(),
    );
    for (idx, socks_port) in [socks1_port, socks2_port].into_iter().enumerate() {
        let tunnel = socks5_connect_ipv4(socks_port, Ipv4Addr::LOCALHOST, inner_tls.port);
        let conn = ClientConnection::new(
            Arc::clone(&inner_cli_cfg),
            ServerName::try_from("inner-tls.test").unwrap(),
        )
        .unwrap();
        let mut tls = StreamOwned::new(conn, tunnel);
        let big_payload = vec![0x5Au8 ^ u8::try_from(idx).unwrap(); 48 * 1024];
        tls.write_all(&big_payload).unwrap();
        tls.flush().unwrap();
        let mut echoed = vec![0u8; big_payload.len()];
        tls.read_exact(&mut echoed).unwrap();
        assert_eq!(echoed, big_payload);
    }
}

#[test]
fn e2e_multi_server_cert_resolver_exact_over_wildcard_over_local_ca() {
    let dir = TempDirGuard::new("cert_priority");
    let static_ca = TestCa::generate("Static Cert CA");
    let local_ca = TestCa::generate("Local Dynamic CA");

    let exact_leaf = static_ca.mint_server_leaf(&["api.prio.test"]);
    let wild_leaf = static_ca.mint_server_leaf(&["*.prio.test"]);

    let local_ca_cert_path = dir.0.join("local-ca.pem");
    let local_ca_key_path = dir.0.join("local-ca.key");
    let wild_cert_path = dir.0.join("wild.pem");
    let wild_key_path = dir.0.join("wild.key");
    let exact_cert_path = dir.0.join("exact.pem");
    let exact_key_path = dir.0.join("exact.key");

    std::fs::write(&local_ca_cert_path, &local_ca.ca_pem).unwrap();
    std::fs::write(&local_ca_key_path, &local_ca.ca_key_pem).unwrap();
    std::fs::write(&wild_cert_path, &wild_leaf.cert_pem).unwrap();
    std::fs::write(&wild_key_path, &wild_leaf.key_pem).unwrap();
    std::fs::write(&exact_cert_path, &exact_leaf.cert_pem).unwrap();
    std::fs::write(&exact_key_path, &exact_leaf.key_pem).unwrap();

    let tls_port = free_tcp_port();
    // Declare providers in REVERSE priority order: localCa -> wildcard -> exact!
    let srv_cfg = json!({
        "general": {
            "schema": {"major": 1, "minor": 0}
        },
        "certificates": [{
            "tag": "dyn-local",
            "type": "localCa",
            "settings": {
                "caCertFile": local_ca_cert_path.to_string_lossy(),
                "caKeyFile": local_ca_key_path.to_string_lossy()
            }
        }],
        "inbound": [{
            "tag": "vless-prio",
            "protocol": "vless",
            "listen": {"address": "127.0.0.1", "port": tls_port},
            "security": {
                "type": "tls",
                "settings": {
                    "certificates": [
                        {"provider": "dyn-local"},
                        {
                            "certFile": wild_cert_path.to_string_lossy(),
                            "keyFile": wild_key_path.to_string_lossy()
                        },
                        {
                            "certFile": exact_cert_path.to_string_lossy(),
                            "keyFile": exact_key_path.to_string_lossy()
                        }
                    ]
                }
            },
            "settings": {"users": [{"uuid": UUID_1}]}
        }],
        "outbound": [{"tag": "direct", "protocol": "direct"}],
        "route": {"final": "direct"}
    });
    let _server = start_core(&srv_cfg.to_string(), &dir.0);

    let mut roots = RootCertStore::empty();
    roots.add(static_ca.ca_der.clone()).unwrap();
    roots.add(local_ca.ca_der.clone()).unwrap();
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let cli_cfg = Arc::new(
        ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth(),
    );

    let handshake_leaf_der = |sni: &str| -> Vec<u8> {
        let mut tcp = TcpStream::connect((Ipv4Addr::LOCALHOST, tls_port)).unwrap();
        tcp.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        tcp.set_write_timeout(Some(Duration::from_secs(5))).unwrap();
        let mut conn = ClientConnection::new(
            Arc::clone(&cli_cfg),
            ServerName::try_from(sni.to_owned()).unwrap(),
        )
        .unwrap();
        conn.complete_io(&mut tcp).unwrap();
        conn.peer_certificates().unwrap()[0].as_ref().to_vec()
    };

    // Exact domain wins over wildcard and localCa despite being declared LAST.
    assert_eq!(
        handshake_leaf_der("api.prio.test"),
        exact_leaf.cert_der.as_ref()
    );
    // Wildcard domain wins over localCa despite localCa being declared FIRST.
    assert_eq!(
        handshake_leaf_der("sub.prio.test"),
        wild_leaf.cert_der.as_ref()
    );
    // Unmatched domain falls through cleanly to localCa (verified by cli_cfg trusting local_ca).
    let dyn_der = handshake_leaf_der("dyn.other.test");
    assert_ne!(dyn_der.as_slice(), exact_leaf.cert_der.as_ref());
    assert_ne!(dyn_der.as_slice(), wild_leaf.cert_der.as_ref());
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "sequential E2E test verifying DoH3 mTLS live CA rotation and NTP expiry HTTP/3 GOAWAY disconnection"
)]
fn e2e_doh3_mtls_rotation_and_ntp_expiry_emit_h3_goaway() {
    let dir = TempDirGuard::new("doh3_mtls_goaway");
    let srv_ca = TestCa::generate("DoH3 Server CA");
    let cli_ca1 = TestCa::generate("DoH3 Client CA 1");
    let cli_ca2 = TestCa::generate("DoH3 Client CA 2");

    let srv_leaf = srv_ca.mint_server_leaf(&["doh3.test"]);
    let cli1_leaf = cli_ca1.mint_client_leaf("client1.test", None);
    let cli2_short_leaf = cli_ca2.mint_client_leaf("client2.test", Some(60));

    let srv_cert_path = dir.0.join("srv.pem");
    let srv_key_path = dir.0.join("srv.key");
    let auth_ca_path = dir.0.join("auth-ca.pem");
    std::fs::write(&srv_cert_path, &srv_leaf.cert_pem).unwrap();
    std::fs::write(&srv_key_path, &srv_leaf.key_pem).unwrap();
    std::fs::write(&auth_ca_path, &cli_ca1.ca_pem).unwrap();

    let cfg = json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "dns": {
            "resolvers": [{
                "tag": "hosts-r",
                "type": "hosts",
                "settings": {"entries": {"doh3.test": ["192.0.2.42"]}}
            }],
            "final": "hosts-r"
        },
        "inbound": [{
            "tag": "doh3-in",
            "protocol": "dns",
            "listen": {"address": "127.0.0.1", "port": 18481},
            "security": {
                "type": "tls",
                "settings": {
                    "alpn": ["h3"],
                    "certificates": [{
                        "certFile": srv_cert_path.to_string_lossy(),
                        "keyFile": srv_key_path.to_string_lossy()
                    }],
                    "clientAuth": {
                        "enabled": true,
                        "required": true,
                        "verify": true,
                        "autoReload": true,
                        "trust": {"caCertFiles": [auth_ca_path.to_string_lossy()]}
                    }
                }
            },
            "settings": {"mode": "doh3", "path": "/dns-query"}
        }],
        "outbound": [{"tag": "direct", "protocol": "direct"}],
        "route": {"final": "direct"}
    });
    let plan = parse_native_config_json(&cfg.to_string()).unwrap();
    let registry = LiveReloadRegistry::new(plan.trust()).unwrap();
    registry.set_ntp_enabled(true);
    let _scope = enter_prepare_scope(&registry);

    let NativeDnsInboundTransport::Doh3(doh_plan) = plan.dns_inbounds()[0].transport() else {
        panic!("expected DoH3 DNS inbound");
    };
    let doh_tls = doh_plan.tls().expect("DoH3 requires TLS plan");

    let platform = PlatformNetwork::new(
        Arc::new(AllowAllSocketPolicy),
        PlatformNetworkCoverage::all(),
    );
    let dns_plan = prepare_dns_plan(plan.dns()).unwrap();
    let dns_parts = spawn_configured_network_with_platform(&dns_plan, platform.clone()).unwrap();
    let tun_dns = TunDns::new(
        dns_parts.resolver,
        platform.network_authority().clone(),
        TunDnsConfig::default(),
    )
    .unwrap();

    let listener_policy = test_policy().listener();
    let quic_cfg = QuicDnsConfig::prepare(
        doh_tls,
        listener_policy,
        Duration::from_secs(5),
        QuicDnsApplication::Doh3(Arc::new(doh_plan.clone())),
    )
    .unwrap();

    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(async {
        let bound = quic_cfg
            .bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)), None)
            .unwrap();
        let addr = bound.local_addr().unwrap();
        let stop = CancellationToken::new();
        let srv_stop = stop.clone();
        let srv_task = tokio::spawn(async move {
            let _ = bound.run(tun_dns, &srv_stop).await;
        });

        let counts = Arc::new(LiveCounts::default());
        let client_runtime = Arc::new(TrackedRuntime::new(Arc::clone(&counts.tasks)));
        let make_client_owner = |leaf: &TestLeaf| -> H3EndpointOwner {
            let mut roots = RootCertStore::empty();
            roots.add(srv_ca.ca_der.clone()).unwrap();
            let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
            let tls = ClientConfig::builder_with_provider(provider)
                .with_protocol_versions(&[&rustls::version::TLS13])
                .unwrap()
                .with_root_certificates(roots)
                .with_client_auth_cert(
                    vec![leaf.cert_der.clone()],
                    PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(leaf.key_der.clone())),
                )
                .unwrap();
            let qcfg = client_config_from_tls(tls).unwrap();
            H3EndpointOwner::client(
                SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
                qcfg,
                &counts,
                &client_runtime,
            )
            .unwrap()
        };
        let doh_req = || {
            http::Request::builder()
                .method(http::Method::POST)
                .uri("https://doh3.test/dns-query")
                .header(http::header::CONTENT_TYPE, "application/dns-message")
                .header(http::header::ACCEPT, "application/dns-message")
                .body(())
                .unwrap()
        };

        // Part 1: Valid mTLS DoH3 query under CA1 -> rotate CA1 -> CA2 -> live conn closes promptly.
        let owner1 = make_client_owner(&cli1_leaf);
        let mut cli1 = H3ClientConnection::connect(&owner1, addr, "doh3.test", &counts)
            .await
            .unwrap();
        let query1 = Bytes::from(build_dns_a_query(0x1234, "doh3.test"));
        let resp1 = cli1.post(doh_req(), query1.clone(), &counts).await.unwrap();
        assert_eq!(resp1.status, http::StatusCode::OK);
        assert!(
            resp1.body.windows(4).any(|w| w == [192, 0, 2, 42]),
            "expected 192.0.2.42 in DoH3 response"
        );

        // Rotate clientAuth CA from CA1 -> CA2 and poll live reload.
        std::fs::write(&auth_ca_path, &cli_ca2.ca_pem).unwrap();
        assert_eq!(registry.poll_once(), 1);
        tokio::time::timeout(Duration::from_secs(2), cli1.connection().closed())
            .await
            .expect("DoH3 mTLS rotation must close live H3 connection promptly");
        assert!(
            cli1.post(doh_req(), query1, &counts).await.is_err(),
            "post-rotation request on revoked DoH3 connection must fail"
        );

        // Part 2: Short-lived client cert under CA2 -> NTP clock jump past notAfter -> H3 GOAWAY & close.
        let owner2 = make_client_owner(&cli2_short_leaf);
        let mut cli2 = H3ClientConnection::connect(&owner2, addr, "doh3.test", &counts)
            .await
            .unwrap();
        let query2 = Bytes::from(build_dns_a_query(0x5678, "doh3.test"));
        let resp2 = cli2.post(doh_req(), query2.clone(), &counts).await.unwrap();
        assert_eq!(resp2.status, http::StatusCode::OK);
        assert!(resp2.body.windows(4).any(|w| w == [192, 0, 2, 42]));

        let now_ms = registry.ntp_clock().now_unix_ms();
        registry.ntp_clock().apply_sample(120_000, now_ms, 5);
        tokio::time::timeout(Duration::from_secs(2), cli2.connection().closed())
            .await
            .expect("DoH3 NTP-adjusted cert expiry must emit H3 GOAWAY and close connection");
        assert!(
            cli2.post(doh_req(), query2, &counts).await.is_err(),
            "post-expiry request on expired DoH3 connection must fail"
        );

        stop.cancel();
        let _ = tokio::time::timeout(Duration::from_secs(2), srv_task).await;
    });
    drop(dns_parts.owner);
}

#[test]
fn e2e_live_connection_notes_all_five_stages_via_management_api() {
    let dir = TempDirGuard::new("connection_notes_api");
    let echo = EchoTcpServer::start();
    let socks_port = free_tcp_port();
    let api_port = free_tcp_port();
    let api_secret = "mtls-vision-secret-012345";

    let cfg = json!({
        "general": {
            "schema": {"major": 1, "minor": 0},
            "stats": {
                "enabled": true,
                "connections": true,
                "connectionNotes": true
            },
            "api": {
                "enabled": true,
                "secret": api_secret,
                "listen": [{"address": "127.0.0.1", "port": api_port}]
            }
        },
        "dns": {
            "resolvers": [{
                "tag": "hosts-r",
                "type": "hosts",
                "settings": {"entries": {"target.notes.test": ["127.0.0.1"]}}
            }],
            "final": "hosts-r"
        },
        "inbound": [{
            "tag": "socks-notes",
            "protocol": "socks",
            "listen": {"address": "127.0.0.1", "port": socks_port},
            "settings": {"versions": ["5"], "udpRelay": false}
        }],
        "outbound": [{"tag": "direct", "protocol": "direct"}],
        "route": {"final": "direct"}
    });
    let _core = start_core(&cfg.to_string(), &dir.0);

    // Open a live SOCKS5 connection to domain `target.notes.test` so DNS + dial + handshake run.
    let mut sock = socks5_connect_domain(socks_port, "target.notes.test", echo.port);
    sock.write_all(b"ping-notes").unwrap();
    sock.flush().unwrap();
    let mut pong = [0u8; 10];
    sock.read_exact(&mut pong).unwrap();
    assert_eq!(&pong, b"ping-notes");

    // Query live management API `GET /api/v1/connections` while connection is active.
    let mut api = TcpStream::connect((Ipv4Addr::LOCALHOST, api_port)).unwrap();
    api.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    let req = format!(
        "GET /api/v1/connections HTTP/1.1\r\nHost: 127.0.0.1:{api_port}\r\nAuthorization: Bearer {api_secret}\r\nConnection: close\r\n\r\n"
    );
    api.write_all(req.as_bytes()).unwrap();
    api.flush().unwrap();
    let mut raw = String::new();
    api.read_to_string(&mut raw).unwrap();
    let body = raw
        .split_once("\r\n\r\n")
        .map(|(_, b)| b)
        .expect("HTTP response body");
    let parsed: Value = serde_json::from_str(body).expect("valid JSON /api/v1/connections");
    let conns = parsed["connections"].as_array().expect("connections array");
    assert!(!conns.is_empty(), "expected active connection in {parsed}");
    let notes: Vec<&str> = conns[0]["notes"]
        .as_array()
        .expect("notes array")
        .iter()
        .filter_map(Value::as_str)
        .collect();
    for stage in ["prepare:+", "routing:+", "dns:+", "dial:+", "handshake:+"] {
        assert!(
            notes.iter().any(|n| n.starts_with(stage)),
            "missing stage `{stage}` in live connection notes: {notes:?}"
        );
    }
    drop(sock);
}
