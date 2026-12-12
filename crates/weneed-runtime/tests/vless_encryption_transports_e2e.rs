// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Milestone D-6a: VLESS native `encryption` / `decryption` loopback bidirectional E2E tests
//! covering XHTTP (H1/H2/H3, packet-up/stream-up/stream-one/auto/xmux + native REALITY/H2),
//! legacy HTTP (H1/H2), and QUIC transport,
//! across plaintext, TLS, and REALITY, including 1-RTT, 0-RTT, padding, XOR modes,
//! wrong-key / unconfigured-decryption fail-closed rejection, and `encryption: none` regression.

#![forbid(unsafe_code)]
#![cfg(all(
    feature = "tun-tcp",
    feature = "experimental-vless-raw-async",
    feature = "transport-xhttp",
    feature = "transport-xhttp-h3",
    feature = "transport-legacy-http",
    feature = "transport-quic"
))]

use std::fmt::Write as _;
use std::io::{Read as _, Write as _};
use std::net::{Ipv4Addr, TcpListener, TcpStream, UdpSocket};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use base64ct::{Base64, Base64UrlUnpadded, Encoding};
use rcgen::{
    BasicConstraints, CertificateParams, CertifiedIssuer, ExtendedKeyUsagePurpose, IsCa, KeyPair,
    PKCS_ECDSA_P256_SHA256,
};
use serde_json::{Value, json};
use weneed_config_adapter::{load_core_config_json_at, parse_native_config_json};
use weneed_reality_server::{RealityServerAuthenticator, RealityServerPolicy};
use weneed_routing_core::FirstAddress;
use weneed_runtime::{
    AllowAllSocketPolicy, ConfiguredCoreInstanceBuilder, CoreHostPolicy, CoreInstance,
    CoreSocksExecutionMode, CoreVlessClientConfig, GrpcCorePolicy, GrpcResponsePolicy,
    PlatformNetwork, PlatformNetworkCoverage, RealityClientDeadlinePolicy, SocksHandshakePolicy,
    SocksListenerPolicy, SocksSessionPolicy,
};
use weneed_vless_encryption::{
    MLKEM768_SEED_LEN, X25519_KEY_LEN, mlkem768_public_key_from_seed, x25519_public_key,
};

const TEST_UUID: &str = "b831381d-6324-4d53-ad4f-8cda48b30811";
const TEST_SHORT_ID: &str = "0102030405060708";

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new(name: &str) -> Self {
        let dir = std::env::temp_dir().join(format!(
            "weneed_d6a_e2e_{name}_{}_{}",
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

fn free_v4_udp_port() -> u16 {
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
    ca_pem: String,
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
        srv_cert_pem: pem_encode("CERTIFICATE", leaf_cert_der.as_ref()),
        srv_key_pem: pem_encode("PRIVATE KEY", &leaf_pkcs8_der),
        leaf_cert_der,
        leaf_pkcs8_der,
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

fn native_enc(
    mode: &str,
    rtt: &str,
    public_keys: &[&str],
    with_padding: bool,
) -> Value {
    let mut obj = json!({
        "scheme": "mlkem768x25519plus",
        "mode": mode,
        "rtt": rtt,
        "publicKeys": public_keys
    });
    if with_padding {
        obj["padding"] = json!([
            {
                "probability": 100,
                "minBytes": 35,
                "maxBytes": 64,
                "delayAfter": {"probability": 100, "minMs": 1, "maxMs": 3}
            },
            {
                "probability": 75,
                "minBytes": 0,
                "maxBytes": 24,
                "delayAfter": {"probability": 50, "minMs": 0, "maxMs": 2}
            }
        ]);
    }
    obj
}

fn native_dec(mode: &str, private_keys: &[&str], with_padding: bool) -> Value {
    let mut obj = json!({
        "scheme": "mlkem768x25519plus",
        "mode": mode,
        "ticketSecs": 60,
        "privateKeys": private_keys
    });
    if with_padding {
        obj["padding"] = json!([
            {
                "probability": 100,
                "minBytes": 35,
                "maxBytes": 64,
                "delayAfter": {"probability": 100, "minMs": 1, "maxMs": 3}
            }
        ]);
    }
    obj
}

fn generate_reality_keypair(sni: &str, short_id_hex: &str) -> (String, String) {
    let priv_bytes = [0x47_u8; 32];
    let mut short_id = [0_u8; 8];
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

fn test_policy(establishment_secs: u64) -> CoreHostPolicy {
    let poll = Duration::from_millis(15);
    let handshake_secs = establishment_secs.min(3);
    let session = SocksSessionPolicy::new(
        SocksHandshakePolicy::new(Duration::from_secs(handshake_secs), poll).unwrap(),
        Duration::from_secs(establishment_secs),
        poll,
    )
    .unwrap();
    let listener = SocksListenerPolicy::new(64, 64, poll, Duration::from_secs(4), session).unwrap();
    CoreHostPolicy::new(32, listener, poll, poll, Duration::from_secs(6))
        .unwrap()
        .with_grpc(GrpcCorePolicy {
            response: GrpcResponsePolicy::Strict,
            rpc_timeout: None,
            idle_retention: Duration::from_secs(10),
            max_connections: 2,
            max_streams_per_connection: 64,
        })
}

fn test_vless_client_config() -> CoreVlessClientConfig {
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
    start_native_core_with_budget(cfg, dir, 10)
}

fn start_native_core_with_budget(cfg: &Value, dir: &Path, establishment_secs: u64) -> CoreInstance {
    let plan = load_core_config_json_at(&cfg.to_string(), dir).unwrap();
    let platform = PlatformNetwork::new(
        Arc::new(AllowAllSocketPolicy),
        PlatformNetworkCoverage::all(),
    );
    ConfiguredCoreInstanceBuilder::new(plan, FirstAddress, platform, test_policy(establishment_secs))
        .with_socks_execution_mode(CoreSocksExecutionMode::Sync)
        .prepare()
        .unwrap()
        .start()
        .unwrap()
}

fn start_mode_core(
    cfg: &Value,
    mode: CoreSocksExecutionMode,
    establishment_secs: u64,
) -> CoreInstance {
    let plan = parse_native_config_json(&cfg.to_string()).unwrap();
    let platform = PlatformNetwork::new(
        Arc::new(AllowAllSocketPolicy),
        PlatformNetworkCoverage::all(),
    );
    ConfiguredCoreInstanceBuilder::new(plan, FirstAddress, platform, test_policy(establishment_secs))
        .with_vless_client(test_vless_client_config())
        .with_socks_execution_mode(mode)
        .prepare()
        .unwrap()
        .start()
        .unwrap()
}

struct EchoTcpServer {
    port: u16,
    received_bytes: Arc<AtomicUsize>,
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
        let received_bytes = Arc::new(AtomicUsize::new(0));
        let counter = Arc::clone(&received_bytes);
        let join = thread::Builder::new()
            .name("d6a-echo".to_owned())
            .spawn(move || {
                let mut workers = Vec::new();
                while !stop_flag.load(Ordering::Acquire) {
                    match listener.accept() {
                        Ok((mut stream, _)) => {
                            if stop_flag.load(Ordering::Acquire) {
                                break;
                            }
                            let counter = Arc::clone(&counter);
                            workers.push(thread::spawn(move || {
                                let _ = stream.set_nonblocking(false);
                                let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
                                let mut buf = [0_u8; 8192];
                                while let Ok(n) = stream.read(&mut buf) {
                                    if n == 0 {
                                        break;
                                    }
                                    counter.fetch_add(n, Ordering::AcqRel);
                                    if stream.write_all(&buf[..n]).is_err() {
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
            received_bytes,
            stop,
            join: Some(join),
        }
    }

    fn bytes_seen(&self) -> usize {
        self.received_bytes.load(Ordering::Acquire)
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
            .name("d6a-camo-tls".to_owned())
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
                                    let _ = tls.write_all(
                                        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nOK",
                                    );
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

fn socks5_echo(
    socks_port: u16,
    target_port: u16,
    payload: &[u8],
    io_timeout: Duration,
) -> std::io::Result<Vec<u8>> {
    let deadline = Instant::now() + Duration::from_secs(4);
    let mut s = loop {
        match TcpStream::connect((Ipv4Addr::LOCALHOST, socks_port)) {
            Ok(s) => break s,
            Err(_) if Instant::now() < deadline => thread::sleep(Duration::from_millis(15)),
            Err(err) => return Err(err),
        }
    };
    s.set_read_timeout(Some(io_timeout))?;
    s.set_write_timeout(Some(io_timeout))?;
    s.write_all(&[0x05, 0x01, 0x00])?;
    let mut auth = [0_u8; 2];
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
    let mut rep = [0_u8; 10];
    s.read_exact(&mut rep)?;
    if rep[1] != 0x00 {
        return Err(std::io::Error::other(format!("socks reply {}", rep[1])));
    }
    s.write_all(payload)?;
    s.flush()?;
    let mut out = vec![0_u8; payload.len()];
    s.read_exact(&mut out)?;
    Ok(out)
}

fn assert_bidirectional_ok(socks_port: u16, echo: &EchoTcpServer, label: &str, repeat: usize) {
    let pattern: Vec<u8> = (0..18_000_usize)
        .map(|i| u8::try_from((i.wrapping_mul(31).wrapping_add(7)) & 0xff).unwrap())
        .collect();
    for round in 0..repeat {
        let payload = if round == 0 {
            pattern.as_slice()
        } else {
            b"d6a-0rtt-second-connection-bidirectional-check"
        };
        let echoed = socks5_echo(socks_port, echo.port, payload, Duration::from_secs(10))
            .unwrap_or_else(|e| panic!("{label} round {round} failed: {e}"));
        assert_eq!(echoed, payload, "{label} round {round} payload mismatch");
    }
}

fn assert_fail_closed(socks_port: u16, echo: &EchoTcpServer, label: &str) {
    let before = echo.bytes_seen();
    let result = socks5_echo(
        socks_port,
        echo.port,
        b"d6a-must-be-rejected",
        Duration::from_secs(3),
    );
    assert!(
        result.is_err(),
        "{label}: expected fail-closed rejection, but exchange succeeded"
    );
    assert_eq!(
        echo.bytes_seen(),
        before,
        "{label}: target echo server must not receive any bytes on rejected connection"
    );
}

fn native_server_doc(
    port: u16,
    transport: Value,
    security: Value,
    decryption: Option<Value>,
    ca_path: Option<&Path>,
) -> Value {
    let mut settings = json!({"users": [{"uuid": TEST_UUID}]});
    if let Some(dec) = decryption {
        settings["decryption"] = dec;
    }
    let mut general = json!({"schema": {"major": 1, "minor": 0}});
    if let Some(ca) = ca_path {
        general["trust"] = json!({"caCertFiles": [ca.to_str().unwrap()]});
    }
    let mut inbound = json!({
        "tag": "vless-in",
        "protocol": "vless",
        "listen": {"address": "127.0.0.1", "port": port},
        "settings": settings
    });
    inbound["transport"] = transport;
    inbound["security"] = security;
    json!({
        "general": general,
        "inbound": [inbound],
        "outbound": [{"tag": "direct", "protocol": "direct"}],
        "route": {"final": "direct"}
    })
}

fn native_client_doc(
    socks_port: u16,
    server_port: u16,
    transport: Value,
    security: Value,
    encryption: Option<Value>,
    ca_path: Option<&Path>,
) -> Value {
    let mut settings = json!({"uuid": TEST_UUID});
    if let Some(enc) = encryption {
        settings["encryption"] = enc;
    }
    let mut general = json!({"schema": {"major": 1, "minor": 0}});
    if let Some(ca) = ca_path {
        general["trust"] = json!({"caCertFiles": [ca.to_str().unwrap()]});
    }
    let mut outbound = json!({
        "tag": "vless-out",
        "protocol": "vless",
        "server": {"address": "127.0.0.1", "port": server_port},
        "settings": settings
    });
    outbound["transport"] = transport;
    outbound["security"] = security;
    json!({
        "general": general,
        "inbound": [{
            "tag": "socks-in",
            "protocol": "socks",
            "listen": {"address": "127.0.0.1", "port": socks_port},
            "settings": {"versions": ["5"], "udpRelay": false}
        }],
        "outbound": [outbound],
        "route": {"final": "vless-out"}
    })
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "end-to-end matrix verifying XHTTP/H1 packet-up, stream-up, stream-one across plaintext/TLS, 1-RTT/0-RTT/padding/XOR, fail-closed, and none regression"
)]
fn d6a_xhttp_h1_encryption_modes_and_fail_closed() {
    let dir = TempDirGuard::new("xhttp_h1");
    let echo = EchoTcpServer::start();
    let keys = test_keys();
    let pki = self_signed_pki(&["h1.d6a.test", "127.0.0.1"]);
    let ca_path = dir.0.join("ca.pem");
    std::fs::write(&ca_path, &pki.ca_pem).unwrap();

    // 1. Plaintext H1 packet-up (pipelineDepth + maxHeaderBytes) with native + 1-RTT + padding
    {
        let srv_port = free_v4_port();
        let socks_port = free_v4_port();
        let srv = start_native_core(
            &native_server_doc(
                srv_port,
                json!({"type": "xhttp", "settings": {"path": "/xh1/", "host": "h1.d6a.test", "httpVersions": ["h1"]}}),
                json!({"type": "none"}),
                Some(native_dec("native", &[&keys.x25519_priv], true)),
                None,
            ),
            &dir.0,
        );
        let cli = start_native_core(
            &native_client_doc(
                socks_port,
                srv_port,
                json!({
                    "type": "xhttp",
                    "settings": {
                        "path": "/xh1/",
                        "host": "h1.d6a.test",
                        "mode": "packet-up",
                        "httpVersion": "h1",
                        "maxHeaderBytes": 8192,
                        "packetUp": {"pipelineDepth": 4}
                    }
                }),
                json!({"type": "none"}),
                Some(native_enc("native", "1rtt", &[&keys.x25519_pub], true)),
                None,
            ),
            &dir.0,
        );
        assert_bidirectional_ok(socks_port, &echo, "xhttp-h1-packet-up-plain-1rtt", 1);

        // Wrong key fail-closed on same encrypted server
        let wrong_socks = free_v4_port();
        let wrong_cli = start_native_core_with_budget(
            &native_client_doc(
                wrong_socks,
                srv_port,
                json!({"type": "xhttp", "settings": {"path": "/xh1/", "host": "h1.d6a.test", "mode": "packet-up", "httpVersion": "h1"}}),
                json!({"type": "none"}),
                Some(native_enc("native", "1rtt", &[&keys.wrong_x25519_pub], false)),
                None,
            ),
            &dir.0,
            2,
        );
        assert_fail_closed(wrong_socks, &echo, "xhttp-h1-wrong-key");

        // Plain client -> encrypted server fail-closed
        let plain_socks = free_v4_port();
        let plain_cli = start_native_core_with_budget(
            &native_client_doc(
                plain_socks,
                srv_port,
                json!({"type": "xhttp", "settings": {"path": "/xh1/", "host": "h1.d6a.test", "mode": "packet-up", "httpVersion": "h1"}}),
                json!({"type": "none"}),
                None,
                None,
            ),
            &dir.0,
            2,
        );
        assert_fail_closed(plain_socks, &echo, "xhttp-h1-plain-to-encrypted");
        drop((plain_cli, wrong_cli, cli, srv));
    }

    // 2. TLS H1 stream-up with xorpub + 0-RTT (two sequential connections exercising ticket reuse)
    {
        let srv_port = free_v4_port();
        let socks_port = free_v4_port();
        let srv = start_native_core(
            &native_server_doc(
                srv_port,
                json!({"type": "xhttp", "settings": {"path": "/xh1-su/", "host": "h1.d6a.test", "httpVersions": ["h1"]}}),
                json!({"type": "tls", "settings": {"certificates": [{"cert": pki.srv_cert_pem, "key": pki.srv_key_pem}]}}),
                Some(native_dec("xorpub", &[&keys.x25519_priv], false)),
                Some(&ca_path),
            ),
            &dir.0,
        );
        let cli = start_native_core(
            &native_client_doc(
                socks_port,
                srv_port,
                json!({"type": "xhttp", "settings": {"path": "/xh1-su/", "host": "h1.d6a.test", "mode": "stream-up", "httpVersion": "h1"}}),
                json!({"type": "tls", "settings": {"serverName": "h1.d6a.test"}}),
                Some(native_enc("xorpub", "0rtt", &[&keys.x25519_pub], false)),
                Some(&ca_path),
            ),
            &dir.0,
        );
        assert_bidirectional_ok(socks_port, &echo, "xhttp-h1-stream-up-tls-0rtt", 2);
        drop((cli, srv));
    }

    // 3. Plaintext H1 stream-one with random + ML-KEM-768+X25519 hybrid key
    {
        let srv_port = free_v4_port();
        let socks_port = free_v4_port();
        let srv = start_native_core(
            &native_server_doc(
                srv_port,
                json!({"type": "xhttp", "settings": {"path": "/xh1-s1/", "host": "h1.d6a.test", "httpVersions": ["h1"]}}),
                json!({"type": "none"}),
                Some(native_dec(
                    "random",
                    &[&keys.mlkem_seed, &keys.x25519_priv],
                    false,
                )),
                None,
            ),
            &dir.0,
        );
        let cli = start_native_core(
            &native_client_doc(
                socks_port,
                srv_port,
                json!({"type": "xhttp", "settings": {"path": "/xh1-s1/", "host": "h1.d6a.test", "mode": "stream-one", "httpVersion": "h1"}}),
                json!({"type": "none"}),
                Some(native_enc(
                    "random",
                    "1rtt",
                    &[&keys.mlkem_pub, &keys.x25519_pub],
                    false,
                )),
                None,
            ),
            &dir.0,
        );
        assert_bidirectional_ok(socks_port, &echo, "xhttp-h1-stream-one-hybrid", 1);
        drop((cli, srv));
    }

    // 4. Unconfigured decryption fail-closed + encryption: none regression across H1 modes
    {
        let srv_port = free_v4_port();
        let srv = start_native_core(
            &native_server_doc(
                srv_port,
                json!({"type": "xhttp", "settings": {"path": "/xh1-none/", "host": "h1.d6a.test", "httpVersions": ["h1"]}}),
                json!({"type": "none"}),
                None,
                None,
            ),
            &dir.0,
        );

        let enc_socks = free_v4_port();
        let enc_cli = start_native_core_with_budget(
            &native_client_doc(
                enc_socks,
                srv_port,
                json!({"type": "xhttp", "settings": {"path": "/xh1-none/", "host": "h1.d6a.test", "mode": "stream-one", "httpVersion": "h1"}}),
                json!({"type": "none"}),
                Some(native_enc("native", "1rtt", &[&keys.x25519_pub], false)),
                None,
            ),
            &dir.0,
            2,
        );
        assert_fail_closed(enc_socks, &echo, "xhttp-h1-unconfigured-decryption");
        drop(enc_cli);

        for mode in ["packet-up", "stream-up", "stream-one"] {
            let socks_port = free_v4_port();
            let cli = start_native_core(
                &native_client_doc(
                    socks_port,
                    srv_port,
                    json!({"type": "xhttp", "settings": {"path": "/xh1-none/", "host": "h1.d6a.test", "mode": mode, "httpVersion": "h1"}}),
                    json!({"type": "none"}),
                    None,
                    None,
                ),
                &dir.0,
            );
            assert_bidirectional_ok(socks_port, &echo, &format!("xhttp-h1-none-{mode}"), 1);
            drop(cli);
        }
        drop(srv);
    }
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "end-to-end matrix verifying XHTTP/H2 packet-up, stream-up, stream-one, auto, xmux across h2c/TLS/REALITY, fail-closed, and none regression"
)]
fn d6a_xhttp_h2_encryption_modes_xmux_auto_and_fail_closed() {
    let dir = TempDirGuard::new("xhttp_h2");
    let echo = EchoTcpServer::start();
    let keys = test_keys();
    let sni = "h2.d6a.test";
    let pki = self_signed_pki(&[sni, "127.0.0.1"]);
    let ca_path = dir.0.join("ca.pem");
    std::fs::write(&ca_path, &pki.ca_pem).unwrap();
    let camo = CamouflageTlsServer::start(&pki);
    let (real_priv, real_pub) = generate_reality_keypair(sni, TEST_SHORT_ID);

    // 1. Plaintext h2c packet-up + xmux with random + 0-RTT + padding
    {
        let srv_port = free_v4_port();
        let socks_port = free_v4_port();
        let srv = start_native_core(
            &native_server_doc(
                srv_port,
                json!({"type": "xhttp", "settings": {"path": "/xh2/", "host": sni, "httpVersions": ["h2"]}}),
                json!({"type": "none"}),
                Some(native_dec("random", &[&keys.x25519_priv], true)),
                None,
            ),
            &dir.0,
        );
        let cli = start_native_core(
            &native_client_doc(
                socks_port,
                srv_port,
                json!({
                    "type": "xhttp",
                    "settings": {
                        "path": "/xh2/",
                        "host": sni,
                        "mode": "packet-up",
                        "httpVersion": "h2",
                        "xmux": {"maxConnections": 2, "maxStreamsPerConnection": 4}
                    }
                }),
                json!({"type": "none"}),
                Some(native_enc("random", "0rtt", &[&keys.x25519_pub], true)),
                None,
            ),
            &dir.0,
        );
        assert_bidirectional_ok(socks_port, &echo, "xhttp-h2-packet-up-h2c-xmux-0rtt", 2);

        let wrong_socks = free_v4_port();
        let wrong_cli = start_native_core_with_budget(
            &native_client_doc(
                wrong_socks,
                srv_port,
                json!({"type": "xhttp", "settings": {"path": "/xh2/", "host": sni, "mode": "packet-up", "httpVersion": "h2"}}),
                json!({"type": "none"}),
                Some(native_enc("random", "1rtt", &[&keys.wrong_x25519_pub], false)),
                None,
            ),
            &dir.0,
            2,
        );
        assert_fail_closed(wrong_socks, &echo, "xhttp-h2-wrong-key");
        drop((wrong_cli, cli, srv));
    }

    // 2. TLS H2 stream-up + auto mode (httpVersion: "auto", mode: "auto") with xorpub + 1-RTT
    {
        let srv_port = free_v4_port();
        let srv = start_native_core(
            &native_server_doc(
                srv_port,
                json!({"type": "xhttp", "settings": {"path": "/xh2-tls/", "host": sni, "httpVersions": ["h1", "h2"]}}),
                json!({"type": "tls", "settings": {"certificates": [{"cert": pki.srv_cert_pem, "key": pki.srv_key_pem}]}}),
                Some(native_dec("xorpub", &[&keys.x25519_priv], false)),
                Some(&ca_path),
            ),
            &dir.0,
        );
        for (label, transport) in [
            (
                "xhttp-h2-stream-up-tls-xmux",
                json!({
                    "type": "xhttp",
                    "settings": {
                        "path": "/xh2-tls/",
                        "host": sni,
                        "mode": "stream-up",
                        "httpVersion": "h2",
                        "xmux": {"maxConnections": 2, "maxStreamsPerConnection": 4}
                    }
                }),
            ),
            (
                "xhttp-h2-auto-tls",
                json!({
                    "type": "xhttp",
                    "settings": {
                        "path": "/xh2-tls/",
                        "host": sni,
                        "mode": "auto",
                        "httpVersion": "auto"
                    }
                }),
            ),
        ] {
            let socks_port = free_v4_port();
            let cli = start_native_core(
                &native_client_doc(
                    socks_port,
                    srv_port,
                    transport,
                    json!({"type": "tls", "settings": {"serverName": sni}}),
                    Some(native_enc("xorpub", "1rtt", &[&keys.x25519_pub], false)),
                    Some(&ca_path),
                ),
                &dir.0,
            );
            assert_bidirectional_ok(socks_port, &echo, label, 1);
            drop(cli);
        }
        drop(srv);
    }

    // 3. REALITY H2 stream-one + packet-up + xmux with ML-KEM-768+X25519 hybrid key + 0-RTT
    {
        let srv_port = free_v4_port();
        let srv = start_native_core(
            &native_server_doc(
                srv_port,
                json!({"type": "xhttp", "settings": {"path": "/xh2-real/", "httpVersions": ["h2"]}}),
                json!({
                    "type": "reality",
                    "settings": {
                        "dest": format!("127.0.0.1:{}", camo.port),
                        "serverNames": [sni],
                        "privateKey": real_priv,
                        "shortIds": [TEST_SHORT_ID]
                    }
                }),
                Some(native_dec(
                    "native",
                    &[&keys.mlkem_seed, &keys.x25519_priv],
                    false,
                )),
                None,
            ),
            &dir.0,
        );
        for mode in ["stream-one", "packet-up"] {
            let socks_port = free_v4_port();
            let cli = start_native_core(
                &native_client_doc(
                    socks_port,
                    srv_port,
                    json!({
                        "type": "xhttp",
                        "settings": {
                            "path": "/xh2-real/",
                            "mode": mode,
                            "httpVersion": "h2",
                            "xmux": {"maxConnections": 2, "maxStreamsPerConnection": 4}
                        }
                    }),
                    json!({
                        "type": "reality",
                        "settings": {
                            "serverName": sni,
                            "publicKey": real_pub,
                            "shortId": TEST_SHORT_ID
                        }
                    }),
                    Some(native_enc(
                        "native",
                        "0rtt",
                        &[&keys.mlkem_pub, &keys.x25519_pub],
                        false,
                    )),
                    None,
                ),
                &dir.0,
            );
            assert_bidirectional_ok(socks_port, &echo, &format!("xhttp-h2-reality-{mode}"), 2);
            drop(cli);
        }
        drop(srv);
    }

    // 4. Unconfigured decryption fail-closed + encryption: none regression across H2 modes
    {
        let srv_port = free_v4_port();
        let srv = start_native_core(
            &native_server_doc(
                srv_port,
                json!({"type": "xhttp", "settings": {"path": "/xh2-none/", "host": sni, "httpVersions": ["h2"]}}),
                json!({"type": "none"}),
                None,
                None,
            ),
            &dir.0,
        );
        let enc_socks = free_v4_port();
        let enc_cli = start_native_core_with_budget(
            &native_client_doc(
                enc_socks,
                srv_port,
                json!({"type": "xhttp", "settings": {"path": "/xh2-none/", "host": sni, "mode": "stream-one", "httpVersion": "h2"}}),
                json!({"type": "none"}),
                Some(native_enc("native", "1rtt", &[&keys.x25519_pub], false)),
                None,
            ),
            &dir.0,
            2,
        );
        assert_fail_closed(enc_socks, &echo, "xhttp-h2-unconfigured-decryption");
        drop(enc_cli);

        for mode in ["packet-up", "stream-up", "stream-one"] {
            let socks_port = free_v4_port();
            let cli = start_native_core(
                &native_client_doc(
                    socks_port,
                    srv_port,
                    json!({"type": "xhttp", "settings": {"path": "/xh2-none/", "host": sni, "mode": mode, "httpVersion": "h2"}}),
                    json!({"type": "none"}),
                    None,
                    None,
                ),
                &dir.0,
            );
            assert_bidirectional_ok(socks_port, &echo, &format!("xhttp-h2-none-{mode}"), 1);
            drop(cli);
        }
        drop(srv);
    }
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "checks encrypted REALITY/H2 modes and wrong-key rejection through the native outbound dispatcher"
)]
fn xhttp_reality_h2_native_dispatch_encryption_and_fail_closed() {
    let dir = TempDirGuard::new("xhttp_h2_async");
    let echo = EchoTcpServer::start();
    let keys = test_keys();
    let sni = "h2async.d6a.test";
    let pki = self_signed_pki(&[sni, "127.0.0.1"]);
    let camo = CamouflageTlsServer::start(&pki);
    let (real_priv, real_pub) = generate_reality_keypair(sni, TEST_SHORT_ID);

    let srv_port = free_v4_port();
    let srv = start_native_core(
        &native_server_doc(
            srv_port,
            json!({"type": "xhttp", "settings": {"path": "/xh2a/", "httpVersions": ["h2"]}}),
            json!({
                "type": "reality",
                "settings": {
                    "dest": format!("127.0.0.1:{}", camo.port),
                    "serverNames": [sni],
                    "privateKey": real_priv,
                    "shortIds": [TEST_SHORT_ID]
                }
            }),
            Some(native_dec("xorpub", &[&keys.x25519_priv], true)),
            None,
        ),
        &dir.0,
    );

    let make_h2_cli = |socks_port: u16, mode: &str, enc_val: Value| {
        let mut xhttp_settings = json!({
            "host": sni,
            "path": "/xh2a/",
            "mode": mode,
            "httpVersion": "h2",
            "padding": {"bytes": 100}
        });
        if mode == "packet-up" {
            xhttp_settings["packetUp"] = json!({"maxEachPostBytes": 4096});
        }
        native_client_doc(
            socks_port,
            srv_port,
            json!({"type": "xhttp", "settings": xhttp_settings}),
            json!({
                "type": "reality",
                "settings": {
                    "fingerprint": "chrome",
                    "serverName": sni,
                    "publicKey": real_pub,
                    "shortId": TEST_SHORT_ID
                }
            }),
            Some(enc_val),
            None,
        )
    };

    for (mode, rtt, rounds) in [
        ("packet-up", "0rtt", 2),
        ("stream-up", "1rtt", 1),
        ("stream-one", "0rtt", 2),
    ] {
        let socks_port = free_v4_port();
        let enc_val = native_enc("xorpub", rtt, &[&keys.x25519_pub], true);
        let cli = start_mode_core(
            &make_h2_cli(socks_port, mode, enc_val),
            CoreSocksExecutionMode::NativeVlessRawExperimental,
            10,
        );
        assert_bidirectional_ok(socks_port, &echo, &format!("h2-async-native-{mode}-{rtt}"), rounds);
        drop(cli);
    }

    // A wrong key on the same native H2 path fails closed.
    let wrong_socks = free_v4_port();
    let wrong_enc = native_enc("xorpub", "1rtt", &[&keys.wrong_x25519_pub], false);
    let wrong_cli = start_mode_core(
        &make_h2_cli(wrong_socks, "packet-up", wrong_enc),
        CoreSocksExecutionMode::NativeVlessRawExperimental,
        2,
    );
    assert_fail_closed(wrong_socks, &echo, "h2-async-native-wrong-key");
    drop((wrong_cli, srv));
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "end-to-end matrix verifying XHTTP/H3 packet-up, stream-up, stream-one across 1-RTT/0-RTT/padding/hybrid, fail-closed, and none regression"
)]
fn d6a_xhttp_h3_encryption_modes_and_fail_closed() {
    let dir = TempDirGuard::new("xhttp_h3");
    let echo = EchoTcpServer::start();
    let keys = test_keys();
    let sni = "h3.d6a.test";
    let pki = self_signed_pki(&[sni, "127.0.0.1"]);
    let ca_path = dir.0.join("ca.pem");
    std::fs::write(&ca_path, &pki.ca_pem).unwrap();

    // 1. Encrypted H3 server supporting packet-up, stream-up, stream-one (hybrid ML-KEM-768+X25519 + padding)
    {
        let h3_port = free_v4_udp_port();
        let srv = start_native_core(
            &native_server_doc(
                h3_port,
                json!({"type": "xhttp", "settings": {"path": "/h3/", "host": sni, "httpVersions": ["h3"]}}),
                json!({"type": "tls", "settings": {"certificates": [{"cert": pki.srv_cert_pem, "key": pki.srv_key_pem}]}}),
                Some(native_dec(
                    "random",
                    &[&keys.mlkem_seed, &keys.x25519_priv],
                    true,
                )),
                Some(&ca_path),
            ),
            &dir.0,
        );

        for (mode, rtt, rounds) in [
            ("packet-up", "1rtt", 1),
            ("stream-up", "0rtt", 2),
            ("stream-one", "0rtt", 2),
        ] {
            let socks_port = free_v4_port();
            let cli = start_native_core(
                &native_client_doc(
                    socks_port,
                    h3_port,
                    json!({"type": "xhttp", "settings": {"path": "/h3/", "host": sni, "mode": mode, "httpVersion": "h3"}}),
                    json!({"type": "tls", "settings": {"serverName": sni}}),
                    Some(native_enc(
                        "random",
                        rtt,
                        &[&keys.mlkem_pub, &keys.x25519_pub],
                        true,
                    )),
                    Some(&ca_path),
                ),
                &dir.0,
            );
            assert_bidirectional_ok(socks_port, &echo, &format!("xhttp-h3-{mode}-{rtt}"), rounds);
            drop(cli);
        }

        // Wrong key fail-closed
        let wrong_socks = free_v4_port();
        let wrong_cli = start_native_core_with_budget(
            &native_client_doc(
                wrong_socks,
                h3_port,
                json!({"type": "xhttp", "settings": {"path": "/h3/", "host": sni, "mode": "packet-up", "httpVersion": "h3"}}),
                json!({"type": "tls", "settings": {"serverName": sni}}),
                Some(native_enc("random", "1rtt", &[&keys.wrong_x25519_pub], false)),
                Some(&ca_path),
            ),
            &dir.0,
            2,
        );
        assert_fail_closed(wrong_socks, &echo, "xhttp-h3-wrong-key");

        // Plain client -> encrypted H3 server fail-closed
        let plain_socks = free_v4_port();
        let plain_cli = start_native_core_with_budget(
            &native_client_doc(
                plain_socks,
                h3_port,
                json!({"type": "xhttp", "settings": {"path": "/h3/", "host": sni, "mode": "stream-one", "httpVersion": "h3"}}),
                json!({"type": "tls", "settings": {"serverName": sni}}),
                None,
                Some(&ca_path),
            ),
            &dir.0,
            2,
        );
        assert_fail_closed(plain_socks, &echo, "xhttp-h3-plain-to-encrypted");
        drop((plain_cli, wrong_cli, srv));
    }

    // 2. Unconfigured decryption fail-closed + encryption: none regression on H3
    {
        let h3_port = free_v4_udp_port();
        let srv = start_native_core(
            &native_server_doc(
                h3_port,
                json!({"type": "xhttp", "settings": {"path": "/h3-none/", "host": sni, "httpVersions": ["h3"]}}),
                json!({"type": "tls", "settings": {"certificates": [{"cert": pki.srv_cert_pem, "key": pki.srv_key_pem}]}}),
                None,
                Some(&ca_path),
            ),
            &dir.0,
        );

        let enc_socks = free_v4_port();
        let enc_cli = start_native_core_with_budget(
            &native_client_doc(
                enc_socks,
                h3_port,
                json!({"type": "xhttp", "settings": {"path": "/h3-none/", "host": sni, "mode": "stream-up", "httpVersion": "h3"}}),
                json!({"type": "tls", "settings": {"serverName": sni}}),
                Some(native_enc("native", "1rtt", &[&keys.x25519_pub], false)),
                Some(&ca_path),
            ),
            &dir.0,
            2,
        );
        assert_fail_closed(enc_socks, &echo, "xhttp-h3-unconfigured-decryption");
        drop(enc_cli);

        for mode in ["packet-up", "stream-up", "stream-one"] {
            let socks_port = free_v4_port();
            let cli = start_native_core(
                &native_client_doc(
                    socks_port,
                    h3_port,
                    json!({"type": "xhttp", "settings": {"path": "/h3-none/", "host": sni, "mode": mode, "httpVersion": "h3"}}),
                    json!({"type": "tls", "settings": {"serverName": sni}}),
                    None,
                    Some(&ca_path),
                ),
                &dir.0,
            );
            assert_bidirectional_ok(socks_port, &echo, &format!("xhttp-h3-none-{mode}"), 1);
            drop(cli);
        }
        drop(srv);
    }
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "end-to-end matrix verifying legacy HTTP H1 and H2 (plaintext/TLS/REALITY), fail-closed, and none regression"
)]
fn d6a_legacy_http_h1_h2_encryption_and_fail_closed() {
    let dir = TempDirGuard::new("legacy_http");
    let echo = EchoTcpServer::start();
    let keys = test_keys();
    let sni = "http.d6a.test";
    let pki = self_signed_pki(&[sni, "127.0.0.1"]);
    let ca_path = dir.0.join("ca.pem");
    let cert_path = dir.0.join("srv.pem");
    let key_path = dir.0.join("srv.key");
    std::fs::write(&ca_path, &pki.ca_pem).unwrap();
    std::fs::write(&cert_path, &pki.srv_cert_pem).unwrap();
    std::fs::write(&key_path, &pki.srv_key_pem).unwrap();
    let camo = CamouflageTlsServer::start(&pki);
    let (real_priv, real_pub) = generate_reality_keypair(sni, TEST_SHORT_ID);

    // 1. Native legacy HTTP H1 plaintext (1-RTT + padding) & TLS (0-RTT)
    for (label, use_tls, mode, rtt, rounds) in [
        ("legacy-http-h1-plain-1rtt", false, "native", "1rtt", 1),
        ("legacy-http-h1-tls-0rtt", true, "xorpub", "0rtt", 2),
    ] {
        let srv_port = free_v4_port();
        let socks_port = free_v4_port();
        let srv_sec = if use_tls {
            json!({"type": "tls", "settings": {"certificates": [{"cert": pki.srv_cert_pem, "key": pki.srv_key_pem}]}})
        } else {
            json!({"type": "none"})
        };
        let cli_sec = if use_tls {
            json!({"type": "tls", "settings": {"serverName": sni}})
        } else {
            json!({"type": "none"})
        };
        let srv = start_native_core(
            &native_server_doc(
                srv_port,
                json!({"type": "http", "settings": {"path": "/h1", "host": [sni], "httpVersions": ["h1"]}}),
                srv_sec,
                Some(native_dec(mode, &[&keys.x25519_priv], true)),
                use_tls.then_some(ca_path.as_path()),
            ),
            &dir.0,
        );
        let cli = start_native_core(
            &native_client_doc(
                socks_port,
                srv_port,
                json!({"type": "http", "settings": {"path": "/h1", "host": [sni], "httpVersion": "h1"}}),
                cli_sec,
                Some(native_enc(mode, rtt, &[&keys.x25519_pub], true)),
                use_tls.then_some(ca_path.as_path()),
            ),
            &dir.0,
        );
        assert_bidirectional_ok(socks_port, &echo, label, rounds);
        drop((cli, srv));
    }

    // 2. Native legacy HTTP H2 across plaintext h2c, TLS, and REALITY (including ML-KEM-768+X25519)
    {
        let srv_port = free_v4_port();
        let socks_port = free_v4_port();
        let srv = start_native_core(
            &native_server_doc(
                srv_port,
                json!({"type": "http", "settings": {"path": "/h2-plain", "host": [sni], "httpVersions": ["h2"]}}),
                json!({"type": "none"}),
                Some(native_dec("random", &[&keys.x25519_priv], true)),
                None,
            ),
            &dir.0,
        );
        let cli = start_native_core(
            &native_client_doc(
                socks_port,
                srv_port,
                json!({"type": "http", "settings": {"path": "/h2-plain", "host": [sni], "httpVersion": "h2"}}),
                json!({"type": "none"}),
                Some(native_enc("random", "0rtt", &[&keys.x25519_pub], true)),
                None,
            ),
            &dir.0,
        );
        assert_bidirectional_ok(socks_port, &echo, "legacy-http-h2-h2c-0rtt", 2);

        let wrong_socks = free_v4_port();
        let wrong_cli = start_native_core_with_budget(
            &native_client_doc(
                wrong_socks,
                srv_port,
                json!({"type": "http", "settings": {"path": "/h2-plain", "host": [sni], "httpVersion": "h2"}}),
                json!({"type": "none"}),
                Some(native_enc("random", "1rtt", &[&keys.wrong_x25519_pub], false)),
                None,
            ),
            &dir.0,
            2,
        );
        assert_fail_closed(wrong_socks, &echo, "legacy-http-h2-wrong-key");
        drop((wrong_cli, cli, srv));
    }

    {
        let srv_port = free_v4_port();
        let socks_port = free_v4_port();
        let srv = start_native_core(
            &native_server_doc(
                srv_port,
                json!({"type": "http", "settings": {"path": "/h2-real", "host": [sni], "httpVersions": ["h2"]}}),
                json!({
                    "type": "reality",
                    "settings": {
                        "dest": format!("127.0.0.1:{}", camo.port),
                        "serverNames": [sni],
                        "privateKey": real_priv,
                        "shortIds": [TEST_SHORT_ID]
                    }
                }),
                Some(native_dec("xorpub", &[&keys.mlkem_seed, &keys.x25519_priv], false)),
                None,
            ),
            &dir.0,
        );
        let cli = start_native_core(
            &native_client_doc(
                socks_port,
                srv_port,
                json!({"type": "http", "settings": {"path": "/h2-real", "host": [sni], "httpVersion": "h2"}}),
                json!({
                    "type": "reality",
                    "settings": {
                        "serverName": sni,
                        "publicKey": real_pub,
                        "shortId": TEST_SHORT_ID
                    }
                }),
                Some(native_enc("xorpub", "1rtt", &[&keys.mlkem_pub, &keys.x25519_pub], false)),
                None,
            ),
            &dir.0,
        );
        assert_bidirectional_ok(socks_port, &echo, "legacy-http-h2-reality-hybrid", 1);
        drop((cli, srv));
    }

    // 3. Explicit raw-server/raw-client mode legacy HTTP H1 (`h1`) and H2 (`h2` TLS) — directly exercises `legacy_http_server.rs`
    for (http_ver, is_tls) in [("h1", false), ("h2", true)] {
        let srv_port = free_v4_port();
        let socks_port = free_v4_port();
        let srv_sec = if is_tls {
            json!({
                "type": "tls",
                "settings": {"certificates": [{"certFile": cert_path.to_str().unwrap(), "keyFile": key_path.to_str().unwrap()}]}
            })
        } else {
            json!({"type": "none"})
        };
        let cli_sec = if is_tls {
            json!({
                "type": "tls",
                "settings": {"serverName": sni, "trust": {"caCertFiles": [ca_path.to_str().unwrap()]}}
            })
        } else {
            json!({"type": "none"})
        };
        let srv = start_mode_core(
            &native_server_doc(
                srv_port,
                json!({"type": "http", "settings": {"host": [sni], "path": "/compat", "httpVersions": [http_ver]}}),
                srv_sec,
                Some(native_dec("native", &[&keys.x25519_priv], true)),
                None,
            ),
            CoreSocksExecutionMode::NativeVlessRawServerExperimental,
            10,
        );
        let cli = start_mode_core(
            &native_client_doc(
                socks_port,
                srv_port,
                json!({"type": "http", "settings": {"host": [sni], "path": "/compat", "httpVersion": http_ver}}),
                cli_sec.clone(),
                Some(native_enc("native", "0rtt", &[&keys.x25519_pub], true)),
                None,
            ),
            CoreSocksExecutionMode::NativeVlessRawExperimental,
            10,
        );
        assert_bidirectional_ok(socks_port, &echo, &format!("mode-legacy-{http_ver}-enc"), 2);

        // Wrong key on legacy HTTP server
        let wrong_socks = free_v4_port();
        let wrong_cli = start_mode_core(
            &native_client_doc(
                wrong_socks,
                srv_port,
                json!({"type": "http", "settings": {"host": [sni], "path": "/compat", "httpVersion": http_ver}}),
                cli_sec,
                Some(native_enc("native", "1rtt", &[&keys.wrong_x25519_pub], false)),
                None,
            ),
            CoreSocksExecutionMode::NativeVlessRawExperimental,
            2,
        );
        assert_fail_closed(wrong_socks, &echo, &format!("mode-legacy-{http_ver}-wrong-key"));
        drop((wrong_cli, cli, srv));
    }

    // 4. Unconfigured decryption fail-closed + encryption: none regression on legacy HTTP H1 & H2
    {
        let srv_port = free_v4_port();
        let srv = start_native_core(
            &native_server_doc(
                srv_port,
                json!({"type": "http", "settings": {"path": "/none", "host": [sni], "httpVersions": ["h1", "h2"]}}),
                json!({"type": "none"}),
                None,
                None,
            ),
            &dir.0,
        );
        let enc_socks = free_v4_port();
        let enc_cli = start_native_core_with_budget(
            &native_client_doc(
                enc_socks,
                srv_port,
                json!({"type": "http", "settings": {"path": "/none", "host": [sni], "httpVersion": "h2"}}),
                json!({"type": "none"}),
                Some(native_enc("native", "1rtt", &[&keys.x25519_pub], false)),
                None,
            ),
            &dir.0,
            2,
        );
        assert_fail_closed(enc_socks, &echo, "legacy-http-unconfigured-decryption");
        drop(enc_cli);

        for ver in ["h1", "h2"] {
            let socks_port = free_v4_port();
            let cli = start_native_core(
                &native_client_doc(
                    socks_port,
                    srv_port,
                    json!({"type": "http", "settings": {"path": "/none", "host": [sni], "httpVersion": ver}}),
                    json!({"type": "none"}),
                    None,
                    None,
                ),
                &dir.0,
            );
            assert_bidirectional_ok(socks_port, &echo, &format!("legacy-http-none-{ver}"), 1);
            drop(cli);
        }
        drop(srv);
    }
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "end-to-end matrix verifying QUIC transport with 1-RTT/0-RTT/padding/XOR/hybrid, fail-closed, and none regression"
)]
fn quic_transport_encryption_and_fail_closed() {
    let dir = TempDirGuard::new("quic_transport");
    let echo = EchoTcpServer::start();
    let keys = test_keys();
    let sni = "quic.d6a.test";
    let pki = self_signed_pki(&[sni, "127.0.0.1"]);
    let ca_path = dir.0.join("ca.pem");
    let cert_path = dir.0.join("srv.pem");
    let key_path = dir.0.join("srv.key");
    std::fs::write(&ca_path, &pki.ca_pem).unwrap();
    std::fs::write(&cert_path, &pki.srv_cert_pem).unwrap();
    std::fs::write(&key_path, &pki.srv_key_pem).unwrap();

    // 1. QUIC transport with packetEncryption + random + 0-RTT + padding + ML-KEM-768+X25519
    {
        let quic_port = free_v4_udp_port();
        let socks_port = free_v4_port();
        let quic_transport = json!({
            "type": "quic",
            "settings": {
                "packetEncryption": "aes-128-gcm",
                "key": "d6a-quic-secret",
                "disablePathMtuDiscovery": true
            }
        });
        let srv = start_native_core(
            &native_server_doc(
                quic_port,
                quic_transport.clone(),
                json!({"type": "tls", "settings": {"certificates": [{"cert": pki.srv_cert_pem, "key": pki.srv_key_pem}]}}),
                Some(native_dec(
                    "random",
                    &[&keys.mlkem_seed, &keys.x25519_priv],
                    true,
                )),
                Some(&ca_path),
            ),
            &dir.0,
        );
        let cli = start_native_core(
            &native_client_doc(
                socks_port,
                quic_port,
                quic_transport.clone(),
                json!({"type": "tls", "settings": {"serverName": sni}}),
                Some(native_enc(
                    "random",
                    "0rtt",
                    &[&keys.mlkem_pub, &keys.x25519_pub],
                    true,
                )),
                Some(&ca_path),
            ),
            &dir.0,
        );
        assert_bidirectional_ok(socks_port, &echo, "quic-native-hybrid-0rtt", 2);

        // Wrong key fail-closed
        let wrong_socks = free_v4_port();
        let wrong_cli = start_native_core_with_budget(
            &native_client_doc(
                wrong_socks,
                quic_port,
                quic_transport.clone(),
                json!({"type": "tls", "settings": {"serverName": sni}}),
                Some(native_enc("random", "1rtt", &[&keys.wrong_x25519_pub], false)),
                Some(&ca_path),
            ),
            &dir.0,
            2,
        );
        assert_fail_closed(wrong_socks, &echo, "quic-native-wrong-key");

        // Plain client -> encrypted QUIC server fail-closed
        let plain_socks = free_v4_port();
        let plain_cli = start_native_core_with_budget(
            &native_client_doc(
                plain_socks,
                quic_port,
                quic_transport,
                json!({"type": "tls", "settings": {"serverName": sni}}),
                None,
                Some(&ca_path),
            ),
            &dir.0,
            2,
        );
        assert_fail_closed(plain_socks, &echo, "quic-native-plain-to-encrypted");
        drop((plain_cli, wrong_cli, cli, srv));
    }

    // 2. Explicit raw-server/raw-client mode QUIC — directly exercises `vless_quic/server.rs` encrypted dispatch
    {
        let quic_port = free_v4_udp_port();
        let socks_port = free_v4_port();
        let srv = start_mode_core(
            &native_server_doc(
                quic_port,
                json!({"type": "quic", "settings": {"disablePathMtuDiscovery": true}}),
                json!({
                    "type": "tls",
                    "settings": {"certificates": [{"certFile": cert_path.to_str().unwrap(), "keyFile": key_path.to_str().unwrap()}]}
                }),
                Some(native_dec("xorpub", &[&keys.x25519_priv], true)),
                None,
            ),
            CoreSocksExecutionMode::NativeVlessRawServerExperimental,
            10,
        );
        let cli = start_mode_core(
            &native_client_doc(
                socks_port,
                quic_port,
                json!({"type": "quic", "settings": {"disablePathMtuDiscovery": true}}),
                json!({
                    "type": "tls",
                    "settings": {"serverName": sni, "trust": {"caCertFiles": [ca_path.to_str().unwrap()]}}
                }),
                Some(native_enc("xorpub", "1rtt", &[&keys.x25519_pub], true)),
                None,
            ),
            CoreSocksExecutionMode::NativeVlessRawExperimental,
            10,
        );
        assert_bidirectional_ok(socks_port, &echo, "quic-mode-xorpub-1rtt", 1);

        let wrong_socks = free_v4_port();
        let wrong_cli = start_mode_core(
            &native_client_doc(
                wrong_socks,
                quic_port,
                json!({"type": "quic", "settings": {"disablePathMtuDiscovery": true}}),
                json!({
                    "type": "tls",
                    "settings": {"serverName": sni, "trust": {"caCertFiles": [ca_path.to_str().unwrap()]}}
                }),
                Some(native_enc("xorpub", "1rtt", &[&keys.wrong_x25519_pub], false)),
                None,
            ),
            CoreSocksExecutionMode::NativeVlessRawExperimental,
            2,
        );
        assert_fail_closed(wrong_socks, &echo, "quic-mode-wrong-key");
        drop((wrong_cli, cli, srv));
    }

    // 3. Unconfigured decryption fail-closed + encryption: none regression on QUIC transport
    {
        let quic_port = free_v4_udp_port();
        let srv = start_native_core(
            &native_server_doc(
                quic_port,
                json!({"type": "quic", "settings": {"disablePathMtuDiscovery": true}}),
                json!({"type": "tls", "settings": {"certificates": [{"cert": pki.srv_cert_pem, "key": pki.srv_key_pem}]}}),
                None,
                Some(&ca_path),
            ),
            &dir.0,
        );

        let enc_socks = free_v4_port();
        let enc_cli = start_native_core_with_budget(
            &native_client_doc(
                enc_socks,
                quic_port,
                json!({"type": "quic", "settings": {"disablePathMtuDiscovery": true}}),
                json!({"type": "tls", "settings": {"serverName": sni}}),
                Some(native_enc("native", "1rtt", &[&keys.x25519_pub], false)),
                Some(&ca_path),
            ),
            &dir.0,
            2,
        );
        assert_fail_closed(enc_socks, &echo, "quic-unconfigured-decryption");
        drop(enc_cli);

        let plain_socks = free_v4_port();
        let plain_cli = start_native_core(
            &native_client_doc(
                plain_socks,
                quic_port,
                json!({"type": "quic", "settings": {"disablePathMtuDiscovery": true}}),
                json!({"type": "tls", "settings": {"serverName": sni}}),
                None,
                Some(&ca_path),
            ),
            &dir.0,
        );
        assert_bidirectional_ok(plain_socks, &echo, "quic-none-regression", 1);
        drop((plain_cli, srv));
    }
}

#[test]
fn d6a_illegal_combinations_strictly_rejected() {
    let dir = TempDirGuard::new("negatives");
    let keys = test_keys();
    let pki = self_signed_pki(&["neg.d6a.test", "127.0.0.1"]);

    // 1. Unencrypted Vision strictly rejected on XHTTP, legacy HTTP, QUIC transport, and mKCP;
    //    HTTPUpgrade fastOpen + encryption and invalid encryption keys strictly rejected.
    let bad_configs = [
        // Native XHTTP + unencrypted Vision
        json!({
            "general": {"schema": {"major": 1, "minor": 0}},
            "inbound": [{"tag": "s", "protocol": "socks", "listen": {"address": "127.0.0.1", "port": 19101}}],
            "outbound": [{
                "tag": "x", "protocol": "vless", "server": {"address": "127.0.0.1", "port": 19102},
                "transport": {"type": "xhttp", "settings": {"path": "/x"}},
                "security": {"type": "none"},
                "settings": {"uuid": TEST_UUID, "flow": "vision"}
            }],
            "route": {"final": "x"}
        }),
        // Native legacy HTTP + unencrypted Vision
        json!({
            "general": {"schema": {"major": 1, "minor": 0}},
            "inbound": [{"tag": "s", "protocol": "socks", "listen": {"address": "127.0.0.1", "port": 19101}}],
            "outbound": [{
                "tag": "h", "protocol": "vless", "server": {"address": "127.0.0.1", "port": 19102},
                "transport": {"type": "http", "settings": {"path": "/h", "host": ["neg.d6a.test"]}},
                "security": {"type": "none"},
                "settings": {"uuid": TEST_UUID, "flow": "vision"}
            }],
            "route": {"final": "h"}
        }),
        // Native QUIC + unencrypted Vision
        json!({
            "general": {"schema": {"major": 1, "minor": 0}},
            "inbound": [{"tag": "s", "protocol": "socks", "listen": {"address": "127.0.0.1", "port": 19101}}],
            "outbound": [{
                "tag": "q", "protocol": "vless", "server": {"address": "127.0.0.1", "port": 19102},
                "transport": {"type": "quic"},
                "security": {"type": "tls", "settings": {"serverName": "neg.d6a.test"}},
                "settings": {"uuid": TEST_UUID, "flow": "vision"}
            }],
            "route": {"final": "q"}
        }),
        // Native mKCP + unencrypted Vision
        json!({
            "general": {"schema": {"major": 1, "minor": 0}},
            "inbound": [{"tag": "s", "protocol": "socks", "listen": {"address": "127.0.0.1", "port": 19101}}],
            "outbound": [{
                "tag": "k", "protocol": "vless", "server": {"address": "127.0.0.1", "port": 19102},
                "transport": {"type": "mkcp"},
                "security": {"type": "none"},
                "settings": {"uuid": TEST_UUID, "flow": "vision"}
            }],
            "route": {"final": "k"}
        }),
        // Native HTTPUpgrade fastOpen + encryption
        json!({
            "general": {"schema": {"major": 1, "minor": 0}},
            "inbound": [{"tag": "s", "protocol": "socks", "listen": {"address": "127.0.0.1", "port": 19101}}],
            "outbound": [{
                "tag": "hu", "protocol": "vless", "server": {"address": "127.0.0.1", "port": 19102},
                "transport": {"type": "httpupgrade", "settings": {"path": "/up", "fastOpen": true}},
                "security": {"type": "none"},
                "settings": {"uuid": TEST_UUID, "encryption": native_enc("native", "1rtt", &[&keys.x25519_pub], false)}
            }],
            "route": {"final": "hu"}
        }),
        // Invalid encryption key
        json!({
            "general": {"schema": {"major": 1, "minor": 0}},
            "inbound": [{
                "tag": "q-in", "protocol": "vless", "listen": {"address": "127.0.0.1", "port": 19104},
                "transport": {"type": "quic"},
                "security": {"type": "tls", "settings": {"certificates": [{"cert": pki.srv_cert_pem, "key": pki.srv_key_pem}]}},
                "settings": {"users": [{"uuid": TEST_UUID}], "decryption": native_dec("native", &["not-a-valid-key"], false)}
            }],
            "outbound": [{"tag": "d", "protocol": "direct"}],
            "route": {"final": "d"}
        }),
    ];

    for (idx, cfg) in bad_configs.iter().enumerate() {
        assert!(
            load_core_config_json_at(&cfg.to_string(), &dir.0).is_err(),
            "illegal native config #{idx} must be rejected"
        );
    }
}
