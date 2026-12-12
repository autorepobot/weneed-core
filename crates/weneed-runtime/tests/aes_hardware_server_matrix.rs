#![cfg(all(
// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

    feature = "tun-tcp",
    feature = "experimental-vless-raw-async"
))]

use std::fmt::Write as _;
use std::io::{Read, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use base64ct::{Base64, Encoding};
use rcgen::{
    BasicConstraints, CertificateParams, CertifiedIssuer, ExtendedKeyUsagePurpose, IsCa, KeyPair,
};
use rustls::client::danger::ServerCertVerifier;
use rustls::client::{ClientHelloProfile, Resumption, WebPkiServerVerifier};
use rustls::crypto::{aws_lc_rs, with_aes_hardware_override};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
use rustls::{
    CipherSuite, ClientConfig, ClientConnection, ProtocolVersion, RootCertStore, ServerConfig,
    ServerConnection, StreamOwned,
};
use weneed_config_adapter::load_core_config_json_at;
use weneed_reality_server_flight::{CancellationToken, FlightLimits};
use weneed_reality_server::{
    RealityCertificateTemplate, RealityServerAuthenticator, RealityServerPolicy,
};
use weneed_reality_server_runtime::{
    AcceptedConnection, FlightDeadlinePolicy, RealityServerRuntime, RuntimeLimits,
};
use weneed_routing_core::FirstAddress;
use weneed_runtime::{
    AllowAllSocketPolicy, ConfiguredCoreInstanceBuilder, CoreHostPolicy, CoreInstance,
    CoreSocksExecutionMode, CoreVlessClientConfig, EstablishedRealityClient, GrpcCorePolicy,
    GrpcResponsePolicy, PlatformNetwork, PlatformNetworkCoverage, RealityClientConnector,
    RealityClientDeadlinePolicy, SocksHandshakePolicy, SocksListenerPolicy, SocksSessionPolicy,
};
use weneed_transport_core::RealityClientConnectionFactory;

const REALITY_CERTIFICATE: &[u8] =
    include_bytes!("../../weneed-reality-wire/tests/fixtures/reality-ed25519.der");
const REALITY_PRIVATE_KEY: &[u8] =
    include_bytes!("../../weneed-reality-wire/tests/fixtures/reality-ed25519-key.pkcs8.der");

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new(name: &str) -> Self {
        let dir = std::env::temp_dir().join(format!(
            "weneed_c223_aes_matrix_{name}_{}_{}",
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
    TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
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
    ca_der: CertificateDer<'static>,
    srv_cert_pem: String,
    srv_key_pem: String,
}

fn build_test_pki(sans: &[&str]) -> TestPki {
    let ca_key = KeyPair::generate().unwrap();
    let mut ca_params = CertificateParams::new(Vec::<String>::new()).unwrap();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let issuer = CertifiedIssuer::self_signed(ca_params, ca_key).unwrap();
    let ca_der = issuer.der().clone();

    let srv_key = KeyPair::generate().unwrap();
    let mut srv_params =
        CertificateParams::new(sans.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>()).unwrap();
    srv_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    let leaf = srv_params.signed_by(&srv_key, &issuer).unwrap();
    let srv_cert_der = leaf.der().clone();
    let srv_key_der = srv_key.serialize_der();
    TestPki {
        ca_der,
        srv_cert_pem: encode_pem("CERTIFICATE", srv_cert_der.as_ref()),
        srv_key_pem: encode_pem("PRIVATE KEY", &srv_key_der),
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
        .with_socks_execution_mode(CoreSocksExecutionMode::NativeVlessRawExperimental)
        .with_vless_client(client_cfg)
        .prepare()
        .unwrap();
    prepared.start().unwrap()
}

fn connect_with_retry(addr: SocketAddr) -> TcpStream {
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        match TcpStream::connect_timeout(&addr, Duration::from_secs(2)) {
            Ok(s) => {
                s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
                s.set_write_timeout(Some(Duration::from_secs(5))).unwrap();
                return s;
            }
            Err(_) if Instant::now() < deadline => thread::sleep(Duration::from_millis(25)),
            Err(err) => panic!("failed to connect to {addr}: {err}"),
        }
    }
}

fn u16_at(bytes: &[u8], at: usize) -> u16 {
    u16::from_be_bytes([bytes[at], bytes[at + 1]])
}

fn is_grease_u16(val: u16) -> bool {
    (val & 0x0f0f) == 0x0a0a && (val >> 8) == (val & 0xff)
}

fn decode_wire_ciphers(record: &[u8]) -> Vec<u16> {
    assert_eq!(&record[..3], &[22, 3, 1]);
    let hello = &record[5..];
    assert_eq!(hello[0], 1);
    let sid_len = usize::from(hello[38]);
    let at = 39 + sid_len;
    let cs_bytes = usize::from(u16_at(hello, at));
    hello[at + 2..at + 2 + cs_bytes]
        .as_chunks::<2>()
        .0
        .iter()
        .copied()
        .map(u16::from_be_bytes)
        .collect()
}

#[derive(Clone, Copy, Debug)]
enum ClientCase {
    RustlsAes,
    RustlsChacha,
    ChromeGreaseAes,
    ChromeGreaseChacha,
}

impl ClientCase {
    fn build_tls_client(self, roots: RootCertStore) -> Arc<ClientConfig> {
        let versions = &[&rustls::version::TLS13, &rustls::version::TLS12];
        match self {
            Self::RustlsAes => with_aes_hardware_override(Some(true), || {
                Arc::new(
                    ClientConfig::builder_with_provider(Arc::new(aws_lc_rs::default_provider()))
                        .with_protocol_versions(versions)
                        .unwrap()
                        .with_root_certificates(roots)
                        .with_no_client_auth(),
                )
            }),
            Self::RustlsChacha => with_aes_hardware_override(Some(false), || {
                Arc::new(
                    ClientConfig::builder_with_provider(Arc::new(aws_lc_rs::default_provider()))
                        .with_protocol_versions(versions)
                        .unwrap()
                        .with_root_certificates(roots)
                        .with_no_client_auth(),
                )
            }),
            Self::ChromeGreaseAes => with_aes_hardware_override(Some(true), || {
                let mut cfg = ClientConfig::builder_with_provider(Arc::new(
                    aws_lc_rs::with_tls12_legacy(aws_lc_rs::default_provider()).unwrap(),
                ))
                .with_protocol_versions(versions)
                .unwrap()
                .with_root_certificates(roots)
                .with_no_client_auth()
                .with_client_hello_profile(ClientHelloProfile::Chrome133);
                cfg.resumption = Resumption::disabled();
                Arc::new(cfg)
            }),
            Self::ChromeGreaseChacha => with_aes_hardware_override(Some(false), || {
                let mut cfg = ClientConfig::builder_with_provider(Arc::new(
                    aws_lc_rs::with_tls12_legacy(aws_lc_rs::default_provider()).unwrap(),
                ))
                .with_protocol_versions(versions)
                .unwrap()
                .with_root_certificates(roots)
                .with_no_client_auth()
                .with_client_hello_profile(ClientHelloProfile::Chrome133);
                cfg.resumption = Resumption::disabled();
                Arc::new(cfg)
            }),
        }
    }

    fn expected_tls13(self, server_aes_hw: bool) -> CipherSuite {
        match (server_aes_hw, self) {
            (true, Self::RustlsAes) => CipherSuite::TLS13_AES_256_GCM_SHA384,
            (true, Self::ChromeGreaseAes) => CipherSuite::TLS13_AES_128_GCM_SHA256,
            _ => CipherSuite::TLS13_CHACHA20_POLY1305_SHA256,
        }
    }

    fn expected_tls12(self, server_aes_hw: bool) -> CipherSuite {
        match (server_aes_hw, self) {
            (true, Self::RustlsAes) => CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
            (true, Self::ChromeGreaseAes) => {
                CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256
            }
            _ => CipherSuite::TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
        }
    }

    fn assert_wire_offer(self, wire: &[u8]) {
        let suites = decode_wire_ciphers(wire);
        match self {
            Self::RustlsAes => {
                assert_eq!(suites[0], 0x1302);
            }
            Self::RustlsChacha => {
                assert_eq!(suites[0], 0x1303);
            }
            Self::ChromeGreaseAes => {
                assert!(is_grease_u16(suites[0]));
                assert_eq!(suites[1], 0x1301);
            }
            Self::ChromeGreaseChacha => {
                assert!(is_grease_u16(suites[0]));
                assert_eq!(suites[1], 0x1303);
            }
        }
    }
}

fn tls_connect_negotiated_suite(
    addr: SocketAddr,
    cli_cfg: Arc<ClientConfig>,
    server_name: &str,
    expected_wire_check: impl FnOnce(&[u8]),
) -> Result<(ProtocolVersion, CipherSuite), rustls::Error> {
    let mut tcp = connect_with_retry(addr);
    let mut conn =
        ClientConnection::new(cli_cfg, ServerName::try_from(server_name.to_owned()).unwrap())?;
    let mut first_hello = Vec::new();
    while conn.wants_write() {
        let n = conn.write_tls(&mut first_hello).unwrap();
        if n == 0 {
            break;
        }
    }
    expected_wire_check(&first_hello);
    tcp.write_all(&first_hello).unwrap();
    tcp.flush().unwrap();

    while conn.is_handshaking() {
        if conn.wants_read() {
            match conn.read_tls(&mut tcp) {
                Ok(0) => {
                    return Err(rustls::Error::General(
                        "server closed connection during TLS handshake".into(),
                    ));
                }
                Ok(_) => {
                    conn.process_new_packets()?;
                }
                Err(err) => {
                    return Err(rustls::Error::General(format!("read_tls failed: {err}")));
                }
            }
        }
        while conn.wants_write() {
            let mut buf = Vec::new();
            let n = conn.write_tls(&mut buf).unwrap();
            if n == 0 {
                break;
            }
            tcp.write_all(&buf).unwrap();
            tcp.flush().unwrap();
        }
    }

    let version = conn.protocol_version().unwrap();
    let suite = conn.negotiated_cipher_suite().unwrap().suite();
    conn.send_close_notify();
    let mut bye = Vec::new();
    while conn.wants_write() {
        let n = conn.write_tls(&mut bye).unwrap();
        if n == 0 {
            break;
        }
    }
    let _ = tcp.write_all(&bye);
    Ok((version, suite))
}

#[test]
fn ordinary_tls_inbound_server_matrix_2x4_and_legacy_rejection() {
    let dir = TempDirGuard::new("ordinary");
    let pki = build_test_pki(&["ordinary.hw.test"]);
    let mut roots = RootCertStore::empty();
    roots.add(pki.ca_der.clone()).unwrap();

    let cert_j = json_str(&pki.srv_cert_pem);
    let key_j = json_str(&pki.srv_key_pem);
    let psk16 = Base64::encode_string(&[0x24u8; 16]);
    let cases = [
        ClientCase::RustlsAes,
        ClientCase::RustlsChacha,
        ClientCase::ChromeGreaseAes,
        ClientCase::ChromeGreaseChacha,
    ];

    for server_aes_hw in [true, false] {
        for (min_v, max_v, expected_proto) in [
            ("1.3", "1.3", ProtocolVersion::TLSv1_3),
            ("1.2", "1.2", ProtocolVersion::TLSv1_2),
        ] {
            let listen_port = free_v4_port();
            let cfg = format!(
                r#"{{
                    "general": {{"schema": {{"major": 1, "minor": 0}}}},
                    "inbound": [{{
                        "tag": "in-tls",
                        "protocol": "shadowsocks",
                        "listen": {{"address": "127.0.0.1", "port": {listen_port}}},
                        "security": {{
                            "type": "tls",
                            "settings": {{
                                "minVersion": "{min_v}",
                                "maxVersion": "{max_v}",
                                "sessionTickets": false,
                                "certificates": [{{"cert": {cert_j}, "key": {key_j}}}]
                            }}
                        }},
                        "settings": {{"method": "2022-blake3-aes-128-gcm", "password": "{psk16}"}}
                    }}],
                    "outbound": [{{"tag": "direct", "protocol": "direct"}}],
                    "route": {{"final": "direct"}}
                }}"#
            );
            let core = with_aes_hardware_override(Some(server_aes_hw), || start_core(&cfg, &dir.0));
            let addr = SocketAddr::from((Ipv4Addr::LOCALHOST, listen_port));

            for case in cases {
                let cli_cfg = case.build_tls_client(roots.clone());
                let (ver, suite) = tls_connect_negotiated_suite(
                    addr,
                    cli_cfg,
                    "ordinary.hw.test",
                    |wire| case.assert_wire_offer(wire),
                )
                .unwrap_or_else(|err| {
                    panic!("server_aes_hw={server_aes_hw} proto={expected_proto:?} case={case:?} failed: {err}")
                });
                assert_eq!(ver, expected_proto);
                let expected = if expected_proto == ProtocolVersion::TLSv1_3 {
                    case.expected_tls13(server_aes_hw)
                } else {
                    case.expected_tls12(server_aes_hw)
                };
                assert_eq!(
                    suite, expected,
                    "ordinary TLS mismatch for server_aes_hw={server_aes_hw} proto={expected_proto:?} case={case:?}"
                );
            }

            if expected_proto == ProtocolVersion::TLSv1_2 {
                // Static RSA / 3DES / CBC-only legacy client must still be rejected by CoreInstance.
                let mut legacy_provider = aws_lc_rs::tls12_legacy_compatibility_provider().unwrap();
                legacy_provider.cipher_suites.retain(|cs| {
                    matches!(
                        u16::from(cs.suite()),
                        0x002f | 0x0035 | 0x000a | 0xc009 | 0xc00a | 0xc013 | 0xc014
                    )
                });
                let legacy_cli_cfg = Arc::new(
                    ClientConfig::builder_with_provider(Arc::new(legacy_provider))
                        .with_protocol_versions(&[&rustls::version::TLS12])
                        .unwrap()
                        .with_root_certificates(roots.clone())
                        .with_no_client_auth(),
                );
                let res =
                    tls_connect_negotiated_suite(addr, legacy_cli_cfg, "ordinary.hw.test", |_| {});
                assert!(
                    res.is_err(),
                    "legacy static-RSA/3DES/CBC ClientHello unexpectedly succeeded against CoreInstance (server_aes_hw={server_aes_hw})"
                );
            }

            let _ = core.shutdown();
        }
    }
}

fn spawn_padded_decoy_target(listener: TcpListener) -> (RootCertStore, thread::JoinHandle<()>) {
    let key_pair = KeyPair::generate().unwrap();
    let mut params = CertificateParams::new(vec!["www.microsoft.com".to_owned()]).unwrap();
    params
        .custom_extensions
        .push(rcgen::CustomExtension::from_oid_content(
            &[1, 3, 6, 1, 4, 1, 55_555, 1],
            vec![0x42u8; 8 * 1024],
        ));
    let cert = params.self_signed(&key_pair).unwrap();
    let mut roots = RootCertStore::empty();
    roots.add(cert.der().clone()).unwrap();

    let mut cfg = ServerConfig::builder_with_provider(Arc::new(aws_lc_rs::default_provider()))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![CertificateDer::from(cert.der().to_vec())],
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key_pair.serialize_der())),
        )
        .unwrap();
    cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    let srv_cfg = Arc::new(cfg);

    let join = thread::spawn(move || {
        while let Ok((tcp, _)) = listener.accept() {
            let cfg = Arc::clone(&srv_cfg);
            thread::spawn(move || {
                let _ = tcp.set_nonblocking(false);
                let _ = tcp.set_read_timeout(Some(Duration::from_secs(5)));
                let _ = tcp.set_write_timeout(Some(Duration::from_secs(5)));
                let conn = ServerConnection::new(cfg).unwrap();
                let mut stream = StreamOwned::new(conn, tcp);
                let mut buf = [0u8; 64];
                match stream.read(&mut buf) {
                    Ok(n) if n > 0 && &buf[..n] == b"fallback-probe" => {
                        let _ = stream.write_all(b"fallback-ack");
                        let _ = stream.flush();
                    }
                    _ => {}
                }
            });
        }
    });
    (roots, join)
}

#[derive(Clone, Copy, Debug)]
enum RealityClientCase {
    GolangAes,
    GolangChacha,
    ChromeGreaseAes,
    ChromeGreaseChacha,
    RustlsAes,
    RustlsChacha,
}

impl RealityClientCase {
    fn build_factory(
        self,
        public_key: [u8; 32],
        short_id: [u8; 8],
        fallback_verifier: Arc<dyn ServerCertVerifier>,
    ) -> (RealityClientConnectionFactory, Option<bool>) {
        let (provider, profile, aes_hw) = match self {
            Self::GolangAes => (
                Arc::new(aws_lc_rs::golang_1_26_8_provider().unwrap()),
                Some(ClientHelloProfile::Golang1_26_8),
                true,
            ),
            Self::GolangChacha => (
                Arc::new(aws_lc_rs::golang_1_26_8_provider().unwrap()),
                Some(ClientHelloProfile::Golang1_26_8),
                false,
            ),
            Self::ChromeGreaseAes => (
                Arc::new(aws_lc_rs::with_tls12_legacy(aws_lc_rs::default_provider()).unwrap()),
                Some(ClientHelloProfile::Chrome133),
                true,
            ),
            Self::ChromeGreaseChacha => (
                Arc::new(aws_lc_rs::with_tls12_legacy(aws_lc_rs::default_provider()).unwrap()),
                Some(ClientHelloProfile::Chrome133),
                false,
            ),
            Self::RustlsAes => (Arc::new(aws_lc_rs::default_provider()), None, true),
            Self::RustlsChacha => (Arc::new(aws_lc_rs::default_provider()), None, false),
        };
        let factory = RealityClientConnectionFactory::new(
            [26, 6, 27],
            public_key,
            &short_id,
            provider,
            fallback_verifier,
            profile,
        )
        .unwrap();
        (factory, Some(aes_hw))
    }

    fn expected_suite(self, server_aes_hw: bool) -> CipherSuite {
        match (server_aes_hw, self) {
            (true, Self::GolangAes | Self::ChromeGreaseAes) => {
                CipherSuite::TLS13_AES_128_GCM_SHA256
            }
            (true, Self::RustlsAes) => CipherSuite::TLS13_AES_256_GCM_SHA384,
            _ => CipherSuite::TLS13_CHACHA20_POLY1305_SHA256,
        }
    }

    fn assert_wire_offer(self, wire: &[u8]) {
        let suites = decode_wire_ciphers(wire);
        let tls13: Vec<u16> = suites
            .iter()
            .copied()
            .filter(|s| matches!(*s, 0x1301..=0x1305))
            .collect();
        match self {
            Self::GolangAes => {
                assert!(!is_grease_u16(suites[0]));
                assert_eq!(tls13[0], 0x1301);
            }
            Self::GolangChacha => {
                assert!(!is_grease_u16(suites[0]));
                assert_eq!(tls13[0], 0x1303);
            }
            Self::ChromeGreaseAes => {
                assert!(is_grease_u16(suites[0]));
                assert_eq!(tls13[0], 0x1301);
            }
            Self::ChromeGreaseChacha => {
                assert!(is_grease_u16(suites[0]));
                assert_eq!(tls13[0], 0x1303);
            }
            Self::RustlsAes => {
                assert_eq!(suites[0], 0x1302);
            }
            Self::RustlsChacha => {
                assert_eq!(suites[0], 0x1303);
            }
        }
    }
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "sequential E2E matrix verifying 2x6 REALITY AES/ChaCha cipher negotiation and transparent fallback"
)]
fn reality_server_matrix_2x4_and_unauthenticated_fallback_invariance() {
    let target_listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let target_addr = target_listener.local_addr().unwrap();
    let (decoy_roots, _decoy_join) = spawn_padded_decoy_target(target_listener);

    let priv_key = [0x44u8; 32];
    let short_id = [0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88];
    let authenticator = Arc::new(
        RealityServerAuthenticator::new(
            &priv_key,
            RealityServerPolicy::new(vec!["www.microsoft.com".to_owned()], vec![short_id]),
        )
        .unwrap(),
    );
    let public_key = authenticator.public_key();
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
    let cli_deadlines = RealityClientDeadlinePolicy::new(
        Duration::from_secs(5),
        Duration::from_secs(2),
        Duration::from_secs(2),
        Duration::from_millis(20),
    )
    .unwrap();

    let fallback_verifier: Arc<dyn ServerCertVerifier> = WebPkiServerVerifier::builder_with_provider(
        Arc::new(decoy_roots.clone()),
        Arc::new(aws_lc_rs::default_provider()),
    )
    .build()
    .unwrap();

    let cases = [
        RealityClientCase::GolangAes,
        RealityClientCase::GolangChacha,
        RealityClientCase::ChromeGreaseAes,
        RealityClientCase::ChromeGreaseChacha,
        RealityClientCase::RustlsAes,
        RealityClientCase::RustlsChacha,
    ];

    for server_aes_hw in [true, false] {
        let runtime = Arc::new(
            RealityServerRuntime::new(
                target_addr,
                Arc::clone(&authenticator),
                Arc::clone(&cert_tpl),
                srv_deadlines,
                limits,
            )
            .with_aes_hardware_override(Some(server_aes_hw)),
        );
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let srv_addr = listener.local_addr().unwrap();

        let expected_suites: Vec<CipherSuite> = cases
            .iter()
            .map(|c| c.expected_suite(server_aes_hw))
            .collect();
        let rt_clone = Arc::clone(&runtime);
        let srv_join = thread::spawn(move || {
            for expected_suite in &expected_suites {
                let (sock, _) = listener.accept().unwrap();
                let AcceptedConnection::Authenticated(session) =
                    rt_clone.accept(sock, CancellationToken::new()).unwrap()
                else {
                    panic!("expected Authenticated REALITY session");
                };
                let (srv_conn, srv_sock) = session.into_parts();
                assert_eq!(srv_conn.protocol_version(), Some(ProtocolVersion::TLSv1_3));
                assert_eq!(srv_conn.negotiated_cipher_suite().unwrap().suite(), *expected_suite);
                let mut tls_stream = StreamOwned::new(srv_conn, srv_sock);
                let mut msg = [0u8; 16];
                tls_stream.read_exact(&mut msg).unwrap();
                assert_eq!(&msg[..4], b"matx");
                tls_stream.write_all(&msg).unwrap();
                tls_stream.flush().unwrap();
            }

            // Plus 1 unauthenticated fallback connection: must splice decoy dest unchanged.
            let (sock, _) = listener.accept().unwrap();
            let AcceptedConnection::Fallback(fb) =
                rt_clone.accept(sock, CancellationToken::new()).unwrap()
            else {
                panic!("expected transparent Fallback session for unauthenticated probe");
            };
            let _ = fb.relay();
        });

        for (idx, case) in cases.iter().enumerate() {
            let (factory, aes_ov) =
                case.build_factory(public_key, short_id, Arc::clone(&fallback_verifier));
            with_aes_hardware_override(aes_ov, || {
                // Verify wire ClientHello cipher list order.
                let lease = factory.lease().unwrap();
                let mut wire_chk = lease
                    .into_connection(ServerName::try_from("www.microsoft.com").unwrap())
                    .unwrap();
                let mut wire = Vec::new();
                while wire_chk.connection_mut().wants_write() {
                    let n = wire_chk.connection_mut().write_tls(&mut wire).unwrap();
                    if n == 0 {
                        break;
                    }
                }
                case.assert_wire_offer(&wire);

                let connector = RealityClientConnector::new(
                    factory,
                    ServerName::try_from("www.microsoft.com").unwrap(),
                    cli_deadlines,
                );
                let EstablishedRealityClient::RealityAuthenticated(mut stream) =
                    connector.connect(srv_addr, CancellationToken::new()).unwrap()
                else {
                    panic!("expected RealityAuthenticated");
                };
                let payload = format!("matx-{}-{idx:02}-ok______", u8::from(server_aes_hw));
                let mut buf = [0u8; 16];
                buf.copy_from_slice(&payload.as_bytes()[..16]);
                stream.write_all(&buf).unwrap();
                stream.flush().unwrap();
                let mut echo = [0u8; 16];
                stream.read_exact(&mut echo).unwrap();
                assert_eq!(echo, buf);
            });
        }

        // Unauthenticated client probe connects through transparent FallbackSession to decoy dest.
        let unauth_cfg = Arc::new(
            ClientConfig::builder_with_provider(Arc::new(aws_lc_rs::default_provider()))
                .with_protocol_versions(&[&rustls::version::TLS13])
                .unwrap()
                .with_root_certificates(decoy_roots.clone())
                .with_no_client_auth(),
        );
        let unauth_tcp = connect_with_retry(srv_addr);
        let unauth_conn =
            ClientConnection::new(unauth_cfg, ServerName::try_from("www.microsoft.com").unwrap())
                .unwrap();
        let mut unauth_stream = StreamOwned::new(unauth_conn, unauth_tcp);
        unauth_stream.write_all(b"fallback-probe").unwrap();
        unauth_stream.flush().unwrap();
        let mut ack = [0u8; 12];
        unauth_stream.read_exact(&mut ack).unwrap();
        assert_eq!(&ack, b"fallback-ack");
        drop(unauth_stream);

        srv_join.join().unwrap();
    }
}
