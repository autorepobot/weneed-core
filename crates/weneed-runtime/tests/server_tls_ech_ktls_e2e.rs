#![forbid(unsafe_code)]
// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

#![cfg(all(feature = "tun-tcp", feature = "experimental-vless-raw-async"))]

use std::fmt::Write as _;
use std::io::{Read as _, Write as _};
use std::net::{Ipv4Addr, SocketAddr, TcpListener, TcpStream};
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
use rustls::crypto::aws_lc_rs::hpke::DH_KEM_X25519_HKDF_SHA256_AES_128;
use rustls::crypto::hpke::Hpke as _;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
use rustls::{ClientConfig, ClientConnection, RootCertStore, ServerConfig, ServerConnection, StreamOwned};
use serde_json::json;
use weneed_config_adapter::load_core_config_json_at;
use weneed_reality_server::{RealityServerAuthenticator, RealityServerPolicy};
use weneed_routing_core::FirstAddress;
use weneed_runtime::{
    AllowAllSocketPolicy, ConfiguredCoreInstanceBuilder, CoreHostPolicy, CoreInstance,
    CoreSocksExecutionMode, CoreVlessClientConfig, GrpcCorePolicy, GrpcResponsePolicy,
    PlatformNetwork, PlatformNetworkCoverage, SocksHandshakePolicy, SocksListenerPolicy,
    SocksSessionPolicy, ktls_fallback_warning_count,
};

const TEST_UUID: &str = "b831381d-6324-4d53-ad4f-8cda48b30811";

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new(name: &str) -> Self {
        let dir = std::env::temp_dir().join(format!(
            "weneed_d32a_e2e_{name}_{}_{}",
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

struct TestCaAndLeaf {
    ca_der: CertificateDer<'static>,
    ca_pem: String,
    leaf_cert_der: CertificateDer<'static>,
    leaf_cert_pem: String,
    leaf_pkcs8_der: Vec<u8>,
    leaf_sec1_pem: String,
}

fn build_sec1_pki(sans: &[&str]) -> TestCaAndLeaf {
    let ca_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
    let mut ca_params = CertificateParams::new(Vec::<String>::new()).unwrap();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let issuer = CertifiedIssuer::self_signed(ca_params, ca_key).unwrap();
    let ca_der = issuer.der().clone();

    let leaf_kp = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
    let mut leaf_params =
        CertificateParams::new(sans.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>()).unwrap();
    leaf_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    let leaf = leaf_params.signed_by(&leaf_kp, &issuer).unwrap();
    let leaf_cert_der = leaf.der().clone();
    let leaf_pkcs8_der = leaf_kp.serialize_der();

    let ecdsa = aws_lc_rs::signature::EcdsaKeyPair::from_pkcs8(
        &aws_lc_rs::signature::ECDSA_P256_SHA256_ASN1_SIGNING,
        &leaf_pkcs8_der,
    )
    .unwrap();
    let sec1_der: aws_lc_rs::encoding::EcPrivateKeyRfc5915Der<'static> =
        aws_lc_rs::encoding::AsDer::as_der(&ecdsa.private_key()).unwrap();

    TestCaAndLeaf {
        ca_pem: pem_encode("CERTIFICATE", ca_der.as_ref()),
        ca_der,
        leaf_cert_pem: pem_encode("CERTIFICATE", leaf_cert_der.as_ref()),
        leaf_cert_der,
        leaf_pkcs8_der,
        leaf_sec1_pem: pem_encode("EC PRIVATE KEY", sec1_der.as_ref()),
    }
}

fn generate_ech_keys_and_config_b64(config_id: u8, public_name: &str) -> (String, String) {
    let suite = DH_KEM_X25519_HKDF_SHA256_AES_128;
    let (pk, sk) = suite.generate_key_pair().unwrap();
    let config_list = rustls::server::ServerEchConfig::encode_v18_config_list(
        config_id,
        suite,
        pk.0.as_ref(),
        32,
        public_name,
    )
    .unwrap();
    let single_cfg = &config_list[2..];
    let sk_raw = sk.secret_bytes();
    let mut pairs = Vec::with_capacity(4 + sk_raw.len() + single_cfg.len());
    pairs.extend_from_slice(&u16::try_from(sk_raw.len()).unwrap().to_be_bytes());
    pairs.extend_from_slice(sk_raw);
    pairs.extend_from_slice(&u16::try_from(single_cfg.len()).unwrap().to_be_bytes());
    pairs.extend_from_slice(single_cfg);
    (
        pem_encode("ECH KEYS", &pairs),
        Base64::encode_string(&config_list),
    )
}

fn generate_reality_keypair(sni: &str, short_id_hex: &str) -> (String, String) {
    let priv_bytes = [0x42u8; 32];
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
    let mode = if plan.inbounds().iter().any(|i| i.vless().is_some()) {
        CoreSocksExecutionMode::NativeVlessRawServerExperimental
    } else {
        CoreSocksExecutionMode::NativeVlessRawExperimental
    };
    let platform = PlatformNetwork::new(
        Arc::new(AllowAllSocketPolicy),
        PlatformNetworkCoverage::all(),
    );
    let client_cfg = CoreVlessClientConfig::standard(None).unwrap();
    let prepared = ConfiguredCoreInstanceBuilder::new(plan, FirstAddress, platform, test_policy())
        .with_socks_execution_mode(mode)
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
        let join = thread::Builder::new()
            .name("d32a-e2e-echo".to_owned())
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
    hits: Arc<AtomicUsize>,
    stop: Arc<AtomicBool>,
    join: Option<thread::JoinHandle<()>>,
}

impl CamouflageTlsServer {
    fn start(pki: &TestCaAndLeaf) -> Self {
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let mut cfg = ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![pki.leaf_cert_der.clone()],
                PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(pki.leaf_pkcs8_der.clone())),
            )
            .unwrap();
        cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
        let tls_cfg = Arc::new(cfg);

        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        listener.set_nonblocking(true).unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let hits = Arc::new(AtomicUsize::new(0));
        let stop_flag = Arc::clone(&stop);
        let hits_flag = Arc::clone(&hits);
        let join = thread::Builder::new()
            .name("d32a-camouflage-tls".to_owned())
            .spawn(move || {
                let mut workers = Vec::new();
                while !stop_flag.load(Ordering::Acquire) {
                    match listener.accept() {
                        Ok((stream, _)) => {
                            if stop_flag.load(Ordering::Acquire) {
                                break;
                            }
                            let tls_cfg = Arc::clone(&tls_cfg);
                            let hits_flag = Arc::clone(&hits_flag);
                            workers.push(thread::spawn(move || {
                                let _ = stream.set_nonblocking(false);
                                let _ = stream.set_read_timeout(Some(Duration::from_secs(4)));
                                let Ok(conn) = ServerConnection::new(tls_cfg) else {
                                    return;
                                };
                                let mut tls = StreamOwned::new(conn, stream);
                                let mut buf = [0u8; 1024];
                                if let Ok(n) = tls.read(&mut buf)
                                    && n > 0
                                    && buf[..n].starts_with(b"GET ")
                                {
                                    hits_flag.fetch_add(1, Ordering::AcqRel);
                                    let _ = tls.write_all(
                                        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nOK",
                                    );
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

impl Drop for CamouflageTlsServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        let _ = TcpStream::connect((Ipv4Addr::LOCALHOST, self.port));
        if let Some(h) = self.join.take() {
            let _ = h.join();
        }
    }
}

fn connect_with_retry(addr: SocketAddr) -> TcpStream {
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        match TcpStream::connect_timeout(&addr, Duration::from_secs(2)) {
            Ok(s) => {
                s.set_read_timeout(Some(Duration::from_secs(6))).unwrap();
                s.set_write_timeout(Some(Duration::from_secs(6))).unwrap();
                return s;
            }
            Err(_) if Instant::now() < deadline => thread::sleep(Duration::from_millis(25)),
            Err(err) => panic!("failed to connect to {addr}: {err}"),
        }
    }
}

fn socks5_connect_retry(socks_port: u16, target_ip: Ipv4Addr, target_port: u16) -> TcpStream {
    let deadline = Instant::now() + Duration::from_secs(12);
    loop {
        let mut s = connect_with_retry(SocketAddr::from((Ipv4Addr::LOCALHOST, socks_port)));
        if s.write_all(&[0x05, 0x01, 0x00]).is_ok() {
            let mut method_rsp = [0u8; 2];
            if s.read_exact(&mut method_rsp).is_ok() && method_rsp == [0x05, 0x00] {
                let oct = target_ip.octets();
                let mut req = [
                    0x05, 0x01, 0x00, 0x01, oct[0], oct[1], oct[2], oct[3], 0, 0,
                ];
                req[8..10].copy_from_slice(&target_port.to_be_bytes());
                if s.write_all(&req).is_ok() && s.flush().is_ok() {
                    let mut reply = [0u8; 10];
                    if s.read_exact(&mut reply).is_ok() && reply[0] == 0x05 && reply[1] == 0x00 {
                        return s;
                    }
                }
            }
        }
        assert!(
            Instant::now() < deadline,
            "timed out establishing SOCKS5 TCP session on port {socks_port}"
        );
        thread::sleep(Duration::from_millis(40));
    }
}

fn socks5_tcp_echo(socks_port: u16, target_port: u16, payload: &[u8]) -> Vec<u8> {
    let mut s = socks5_connect_retry(socks_port, Ipv4Addr::LOCALHOST, target_port);
    s.write_all(payload).unwrap();
    s.flush().unwrap();
    let mut out = vec![0u8; payload.len()];
    s.read_exact(&mut out).unwrap();
    out
}

fn assert_valid_nss_keylog(content: &str) {
    let lines: Vec<&str> = content.lines().filter(|l| !l.is_empty()).collect();
    assert!(
        lines
            .iter()
            .any(|l| l.starts_with("CLIENT_TRAFFIC_SECRET_0 ")),
        "missing CLIENT_TRAFFIC_SECRET_0:\n{content}"
    );
    assert!(
        lines
            .iter()
            .any(|l| l.starts_with("SERVER_TRAFFIC_SECRET_0 ")),
        "missing SERVER_TRAFFIC_SECRET_0:\n{content}"
    );
    for line in &lines {
        let parts: Vec<&str> = line.split_whitespace().collect();
        assert_eq!(parts.len(), 3, "malformed NSS line: {line}");
        assert_eq!(parts[1].len(), 64, "client_random must be 64 hex chars: {line}");
        assert!(
            parts[1]
                .bytes()
                .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')),
            "non-hex client_random: {line}"
        );
        assert!(
            !parts[2].is_empty()
                && parts[2].len().is_multiple_of(2)
                && parts[2]
                    .bytes()
                    .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')),
            "non-hex secret: {line}"
        );
    }
}

#[test]
fn public_core_vless_tls_ech_sec1_keylog_and_ktls_e2e() {
    let dir = TempDirGuard::new("vless_tls_ech");
    let srv_keylog = dir.0.join("srv.keylog");
    let cli_keylog = dir.0.join("cli.keylog");
    let pki = build_sec1_pki(&["inner.e2e.test"]);
    let (ech_keys_pem, ech_cfg_b64) = generate_ech_keys_and_config_b64(71, "outer.e2e.test");

    let srv_port = free_v4_port();
    let socks_port = free_v4_port();
    let echo = EchoTcpServer::start();

    let srv_cfg = json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "inbound": [{
            "tag": "vless-in",
            "protocol": "vless",
            "listen": {"address": "127.0.0.1", "port": srv_port},
            "security": {
                "type": "tls",
                "settings": {
                    "rejectUnknownSni": true,
                    "certificates": [{"cert": pki.leaf_cert_pem, "key": pki.leaf_sec1_pem}],
                    "ech": {"enabled": true, "key": ech_keys_pem},
                    "ktls": {"tx": true, "rx": true},
                    "keyLogFile": srv_keylog.to_string_lossy()
                }
            },
            "settings": {"users": [{"uuid": TEST_UUID}]}
        }],
        "outbound": [{"tag": "direct", "protocol": "direct"}],
        "route": {"final": "direct"}
    });
    let srv = start_core(&srv_cfg.to_string(), &dir.0);

    let cli_cfg = json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "inbound": [{
            "tag": "socks-in",
            "protocol": "socks",
            "listen": {"address": "127.0.0.1", "port": socks_port},
            "settings": {"versions": ["5"], "udpRelay": false}
        }],
        "outbound": [{
            "tag": "vless-out",
            "protocol": "vless",
            "server": {"address": "127.0.0.1", "port": srv_port},
            "security": {
                "type": "tls",
                "settings": {
                    "serverName": "inner.e2e.test",
                    "trust": {"caCerts": [pki.ca_pem]},
                    "ech": {"enabled": true, "config": ech_cfg_b64},
                    "ktls": {"tx": true, "rx": true},
                    "keyLogFile": cli_keylog.to_string_lossy()
                }
            },
            "settings": {"uuid": TEST_UUID}
        }],
        "route": {"final": "vless-out"}
    });
    let cli = start_core(&cli_cfg.to_string(), &dir.0);

    let msg1 = b"d32a-e2e-vless-tls-ech-sec1-ktls-flight-1";
    assert_eq!(socks5_tcp_echo(socks_port, echo.port, msg1), msg1);
    let warn_after_1 = ktls_fallback_warning_count();
    assert!(warn_after_1 >= 1, "expected kTLS fallback warning after conn 1");

    let msg2 = b"d32a-e2e-vless-tls-ech-sec1-ktls-flight-2";
    assert_eq!(socks5_tcp_echo(socks_port, echo.port, msg2), msg2);
    let warn_after_2 = ktls_fallback_warning_count();
    assert_eq!(
        warn_after_2, warn_after_1,
        "repeated kTLS fallback warnings must stay deduplicated"
    );

    let _ = cli.shutdown();
    let _ = srv.shutdown();

    let srv_log = std::fs::read_to_string(&srv_keylog).unwrap();
    let cli_log = std::fs::read_to_string(&cli_keylog).unwrap();
    assert_valid_nss_keylog(&srv_log);
    assert_valid_nss_keylog(&cli_log);
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "sequential E2E test verifying REALITY fallback zero keylog leak followed by authenticated keylog capture"
)]
fn public_reality_authenticated_vs_fallback_keylog_zero_leak_e2e() {
    let dir = TempDirGuard::new("reality_keylog");
    let srv_keylog = dir.0.join("reality-srv.keylog");
    let cli_keylog = dir.0.join("reality-cli.keylog");
    let pki = build_sec1_pki(&["real.d32a.test"]);
    let camouflage = CamouflageTlsServer::start(&pki);
    let echo = EchoTcpServer::start();

    let short_id = "0102030405060708";
    let (real_priv, real_pub) = generate_reality_keypair("real.d32a.test", short_id);
    let reality_port = free_v4_port();
    let socks_port = free_v4_port();

    let srv_cfg = json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "inbound": [{
            "tag": "reality-in",
            "protocol": "vless",
            "listen": {"address": "127.0.0.1", "port": reality_port},
            "security": {
                "type": "reality",
                "settings": {
                    "dest": format!("127.0.0.1:{}", camouflage.port),
                    "serverNames": ["real.d32a.test"],
                    "privateKey": real_priv,
                    "shortIds": [short_id],
                    "ktls": {"tx": true, "rx": true},
                    "keyLogFile": srv_keylog.to_string_lossy()
                }
            },
            "settings": {"users": [{"uuid": TEST_UUID}]}
        }],
        "outbound": [{"tag": "direct", "protocol": "direct"}],
        "route": {"final": "direct"}
    });
    let srv = start_core(&srv_cfg.to_string(), &dir.0);

    // Phase A: unauthenticated plain TLS probe hits REALITY fallback -> must log 0 bytes to srv_keylog!
    let mut roots = RootCertStore::empty();
    roots.add(pki.ca_der.clone()).unwrap();
    let mut probe_cfg = ClientConfig::builder_with_provider(Arc::new(rustls::crypto::aws_lc_rs::default_provider()))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    probe_cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    let probe_cfg = Arc::new(probe_cfg);

    let mut fallback_ok = false;
    let probe_deadline = Instant::now() + Duration::from_secs(10);
    while Instant::now() < probe_deadline {
        let tcp = connect_with_retry(SocketAddr::from((Ipv4Addr::LOCALHOST, reality_port)));
        let conn = ClientConnection::new(
            Arc::clone(&probe_cfg),
            ServerName::try_from("real.d32a.test".to_owned()).unwrap(),
        )
        .unwrap();
        let mut tls = StreamOwned::new(conn, tcp);
        if tls
            .write_all(b"GET / HTTP/1.1\r\nHost: real.d32a.test\r\n\r\n")
            .is_ok()
            && tls.flush().is_ok()
        {
            let mut rsp = vec![0u8; 64];
            if let Ok(n) = tls.read(&mut rsp)
                && n > 0
                && rsp[..n].starts_with(b"HTTP/1.1 200 OK")
            {
                fallback_ok = true;
                break;
            }
        }
        thread::sleep(Duration::from_millis(50));
    }
    assert!(
        fallback_ok && camouflage.hits.load(Ordering::Acquire) >= 1,
        "unauthenticated probe must fall back to camouflage TLS server"
    );
    let fallback_bytes = std::fs::read(&srv_keylog).unwrap_or_default();
    assert!(
        fallback_bytes.is_empty(),
        "REALITY preview/fallback MUST write 0 bytes to keyLogFile, got:\n{}",
        String::from_utf8_lossy(&fallback_bytes)
    );

    // Phase B: authenticated REALITY client session writes client + server NSS keylogs without preview duplicates
    let cli_cfg = json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "inbound": [{
            "tag": "socks-in",
            "protocol": "socks",
            "listen": {"address": "127.0.0.1", "port": socks_port},
            "settings": {"versions": ["5"], "udpRelay": false}
        }],
        "outbound": [{
            "tag": "reality-out",
            "protocol": "vless",
            "server": {"address": "127.0.0.1", "port": reality_port},
            "security": {
                "type": "reality",
                "settings": {
                    "serverName": "real.d32a.test",
                    "publicKey": real_pub,
                    "shortId": short_id,
                    "fingerprint": "chrome",
                    "ktls": {"tx": true, "rx": true},
                    "keyLogFile": cli_keylog.to_string_lossy()
                }
            },
            "settings": {"uuid": TEST_UUID}
        }],
        "route": {"final": "reality-out"}
    });
    let cli = start_core(&cli_cfg.to_string(), &dir.0);

    let msg = b"d32a-e2e-authenticated-reality-keylog";
    assert_eq!(socks5_tcp_echo(socks_port, echo.port, msg), msg);

    let _ = cli.shutdown();
    let _ = srv.shutdown();

    let srv_log = std::fs::read_to_string(&srv_keylog).unwrap();
    let cli_log = std::fs::read_to_string(&cli_keylog).unwrap();
    assert_valid_nss_keylog(&srv_log);
    assert_valid_nss_keylog(&cli_log);
    let srv_hs_count = srv_log
        .lines()
        .filter(|l| l.starts_with("SERVER_HANDSHAKE_TRAFFIC_SECRET "))
        .count();
    assert_eq!(
        srv_hs_count, 1,
        "authenticated REALITY session must emit exactly 1 SERVER_HANDSHAKE_TRAFFIC_SECRET line (no preview duplicate):\n{srv_log}"
    );
}
