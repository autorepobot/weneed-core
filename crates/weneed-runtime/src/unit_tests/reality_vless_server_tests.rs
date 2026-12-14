// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Lifecycle tests for the config-driven REALITY VLESS raw TCP
//! server inbound.
//!
//! The delivered raw Native `CoreHost` client connects through Reality to the
//! async `RealityVlessServer`. Coverage includes typed build rejections, exact
//! byte relay with ordered EOF (Plain / Vision / Encryption bodies), the
//! half-close contract with Reality `close_notify` semantics (1200ms delayed
//! pairs, upload end observed as `TlsCloseNotifyFlushed`), whole-session
//! cancellation, transparent fallback, and ML-DSA-65 proof carry-over.

use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, Shutdown, SocketAddr, TcpListener, TcpStream};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use weneed_reality_server_flight::CancellationToken;
use rustls::client::WebPkiServerVerifier;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
use rustls::{ClientConnection, RootCertStore, ServerConfig, ServerConnection, StreamOwned};
use weneed_config_adapter::{CoreConfigPlan, parse_native_config_json};
use weneed_routing_core::{DialError, Dialer, DomainName, FirstAddress, ResolveError, ResolveQuery, Resolver};

use crate::*;

const BOUND: Duration = Duration::from_secs(15);
const DELAY: Duration = Duration::from_millis(1200);
const UUID: &str = "00000000-0000-0000-0000-000000000001";
const REALITY_SERVER_PRIVATE_KEY: &str = "EDJUdpi63P4BI0VniavN7_7cuph2VDIQDx4tPEtaaXg";
const SHORT_ID: &str = "1020304050607080";
const MLDSA65_SEED: [u8; 32] = [
    0x80, 0x81, 0x82, 0x83, 0x84, 0x85, 0x86, 0x87, 0x88, 0x89, 0x8a, 0x8b, 0x8c, 0x8d, 0x8e, 0x8f,
    0x90, 0x91, 0x92, 0x93, 0x94, 0x95, 0x96, 0x97, 0x98, 0x99, 0x9a, 0x9b, 0x9c, 0x9d, 0x9e, 0x9f,
];
const ORDINARY_LEAF: &[u8] =
    include_bytes!("../../../weneed-reality-wire/tests/fixtures/ordinary-ecdsa-leaf.der");
const ORDINARY_LEAF_KEY: &[u8] =
    include_bytes!("../../../weneed-reality-wire/tests/fixtures/ordinary-ecdsa-leaf-key.pkcs8.der");
const ORDINARY_ROOT: &[u8] =
    include_bytes!("../../../weneed-reality-wire/tests/fixtures/ordinary-ecdsa-root.der");
const ENC_SECRET: [u8; 32] = [0x5A; 32];
const BASE64_TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

fn base64url(input: &[u8]) -> String {
    let mut output = String::new();
    for chunk in input.chunks(3) {
        let first = chunk[0];
        let second = chunk.get(1).copied().unwrap_or(0);
        let third = chunk.get(2).copied().unwrap_or(0);
        output.push(char::from(BASE64_TABLE[usize::from(first >> 2)]));
        output.push(char::from(
            BASE64_TABLE[usize::from((first & 3) << 4 | second >> 4)],
        ));
        if chunk.len() > 1 {
            output.push(char::from(
                BASE64_TABLE[usize::from((second & 15) << 2 | third >> 6)],
            ));
        }
        if chunk.len() > 2 {
            output.push(char::from(BASE64_TABLE[usize::from(third & 63)]));
        }
    }
    output
}

fn enc_public() -> String {
    base64url(&weneed_vless_encryption::x25519_public_key(&ENC_SECRET).unwrap())
}

fn enc_secret() -> String {
    base64url(&ENC_SECRET)
}

fn client_encryption_value() -> serde_json::Value {
    serde_json::json!({
        "scheme": "mlkem768x25519plus",
        "mode": "random",
        "rtt": "0rtt",
        "padding": [{"probability": 100, "minBytes": 35, "maxBytes": 35}],
        "publicKeys": [enc_public()]
    })
}

fn server_decryption_value() -> serde_json::Value {
    serde_json::json!({
        "scheme": "mlkem768x25519plus",
        "mode": "random",
        "ticketSecs": {"min": 60, "max": 60},
        "padding": [{"probability": 100, "minBytes": 35, "maxBytes": 35}],
        "privateKeys": [enc_secret()]
    })
}

struct NoLocalDns;

impl Resolver for NoLocalDns {
    fn lookup(&self, _: &DomainName, _: ResolveQuery) -> Result<Vec<IpAddr>, ResolveError> {
        panic!("Reality server tests must not perform DNS")
    }
}

struct FixedTcpDialer {
    endpoint: SocketAddr,
}

impl Dialer for FixedTcpDialer {
    type Connection = TcpStream;

    fn dial(&self, _: &weneed_routing_core::Destination) -> Result<Self::Connection, DialError> {
        TcpStream::connect(self.endpoint).map_err(|error| DialError::new(error.to_string()))
    }
}

fn client_policy() -> CoreHostPolicy {
    let poll = Duration::from_millis(10);
    let handshake = SocksHandshakePolicy::new(Duration::from_secs(10), poll).unwrap();
    let session = SocksSessionPolicy::new(handshake, Duration::from_secs(30), poll).unwrap();
    let listener =
        SocksListenerPolicy::new(2048, 2048, poll, Duration::from_secs(8), session).unwrap();
    CoreHostPolicy::new(1, listener, poll, poll, Duration::from_secs(15))
        .and_then(|policy| {
            policy.with_session_record_capacity(CoreHostPolicy::MAX_SESSION_RECORD_CAPACITY)
        })
        .unwrap()
}

fn server_limits() -> RealityServerExecutionLimits {
    RealityServerExecutionLimits::new(8, 4, Duration::from_millis(10)).unwrap()
}

fn bounded(socket: &TcpStream) {
    socket.set_nonblocking(false).unwrap();
    socket.set_read_timeout(Some(BOUND)).unwrap();
    socket.set_write_timeout(Some(BOUND)).unwrap();
}

fn accept(listener: &TcpListener) -> TcpStream {
    listener.set_nonblocking(true).unwrap();
    let deadline = Instant::now() + BOUND;
    loop {
        match listener.accept() {
            Ok((socket, _)) => {
                bounded(&socket);
                return socket;
            }
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                assert!(Instant::now() < deadline, "fixture accept deadline");
                thread::sleep(Duration::from_millis(5));
            }
            Err(error) => panic!("fixture accept: {error}"),
        }
    }
}

fn free_port() -> u16 {
    crate::test_ports::free_v4_tcp_port()
}

fn observation_config() -> Arc<ServerConfig> {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut config = ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![CertificateDer::from(ORDINARY_LEAF)],
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(ORDINARY_LEAF_KEY.to_vec())),
        )
        .unwrap();
    config.alpn_protocols = vec![b"h2".to_vec()];
    Arc::new(config)
}

/// Observation target certificate with a 32KB custom extension: the mldsa65
/// server flight needs a same-magnitude observed flight to fit its shaping
/// budget.
fn large_observation_config() -> Arc<ServerConfig> {
    static CONFIG: std::sync::OnceLock<Arc<ServerConfig>> = std::sync::OnceLock::new();
    Arc::clone(CONFIG.get_or_init(|| {
        let key_pair = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let mut parameters = rcgen::CertificateParams::default();
        let mut state = 0x9e37_79b9_7f4a_7c15_u64;
        let padding = (0..32 * 1024)
            .map(|_| {
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                state.to_le_bytes()[0]
            })
            .collect();
        parameters
            .custom_extensions
            .push(rcgen::CustomExtension::from_oid_content(
                &[1, 3, 6, 1, 4, 1, 55_555, 1],
                padding,
            ));
        let certificate = parameters.self_signed(&key_pair).unwrap();
        let mut config = ServerConfig::builder_with_provider(Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![CertificateDer::from(certificate.der().to_vec())],
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key_pair.serialize_der())),
        )
        .unwrap();
        config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
        Arc::new(config)
    }))
}

/// TLS observation target answering the Reality fallback dial with a server
/// flight, then draining the connection.
fn observation_peer_with(listener: TcpListener, config: Arc<ServerConfig>) -> JoinHandle<()> {
    thread::spawn(move || {
        let mut socket = accept(&listener);
        let mut server = ServerConnection::new(config).unwrap();
        while !server.wants_write() {
            assert!(
                server.read_tls(&mut socket).unwrap() != 0,
                "observation target saw EOF before server flight"
            );
            server.process_new_packets().unwrap();
        }
        while server.wants_write() {
            assert!(
                server.write_tls(&mut socket).unwrap() != 0,
                "observation target write zero"
            );
        }
        socket.flush().unwrap();
        let mut sink = Vec::new();
        let _ignored = std::io::copy(&mut socket, &mut sink);
    })
}

fn reality_settings(target: SocketAddr, mldsa65: bool) -> serde_json::Value {
    let mut settings = serde_json::json!({
        "dest": target.to_string(),
        "serverNames": ["www.microsoft.com"],
        "privateKey": REALITY_SERVER_PRIVATE_KEY,
        "minClientVer": "26.6.27",
        "maxClientVer": "26.6.27",
        "maxTimeDiffSecs": 5,
        "shortIds": [SHORT_ID]
    });
    if mldsa65 {
        settings["mldsa65Seed"] = serde_json::json!(base64url(&MLDSA65_SEED));
    }
    settings
}

fn server_json(
    port: u16,
    target: SocketAddr,
    flow: Option<&str>,
    decryption: Option<serde_json::Value>,
    mldsa65: bool,
) -> String {
    let mut user = serde_json::json!({"uuid": UUID});
    if let Some(flow) = flow {
        user["flow"] = serde_json::json!(flow);
    }
    let mut settings = serde_json::json!({"users": [user]});
    if let Some(decryption) = decryption {
        settings["decryption"] = decryption;
    }
    serde_json::json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "inbound": [{
            "tag": "server",
            "listen": {"address": "127.0.0.1", "port": port},
            "protocol": "vless",
            "settings": settings,
            "transport": {"type": "tcp"},
            "security": {
                "type": "reality",
                "settings": reality_settings(target, mldsa65)
            }
        }],
        "outbound": [{"tag": "direct", "protocol": "direct"}],
        "route": {"final": "direct"}
    })
    .to_string()
}

type TestServer = RealityVlessServer<NoLocalDns, FixedTcpDialer, FirstAddress>;

fn build_server(plan: &CoreConfigPlan, relay_target: SocketAddr) -> TestServer {
    RealityVlessServer::from_plan(
        &plan.inbounds()[0],
        plan.outbounds(),
        plan.routing(),
        NoLocalDns,
        FixedTcpDialer {
            endpoint: relay_target,
        },
        FirstAddress,
        server_limits(),
    )
    .unwrap()
}

struct RunningRealityServer {
    address: SocketAddr,
    public_key: [u8; 32],
    mldsa65_verify_key: Option<Vec<u8>>,
    cancellation: CancellationToken,
    owner: JoinHandle<Result<RealityServerRunReport, RealityServerServeError>>,
}

impl RunningRealityServer {
    fn stop(self) -> RealityServerRunReport {
        self.cancellation.cancel();
        self.owner.join().expect("server owner panicked").expect("serve failed")
    }
}

fn start_server(server: TestServer) -> RunningRealityServer {
    let address = server.local_addr().unwrap();
    let public_key = server.public_key();
    let mldsa65_verify_key = server.mldsa65_verify_key().map(<[u8]>::to_vec);
    let cancellation = CancellationToken::new();
    let owner_cancellation = cancellation.clone();
    let owner = thread::spawn(move || {
        let observer = server.observer();
        server.serve(&owner_cancellation, Duration::from_secs(5), &observer)
    });
    RunningRealityServer {
        address,
        public_key,
        mldsa65_verify_key,
        cancellation,
        owner,
    }
}

fn raw_reality_client_config() -> CoreVlessClientConfig {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut roots = RootCertStore::empty();
    roots.add(CertificateDer::from(ORDINARY_ROOT)).unwrap();
    let verifier = WebPkiServerVerifier::builder_with_provider(Arc::new(roots), Arc::clone(&provider))
        .build()
        .unwrap();
    let reality = RealityClientDeadlinePolicy::new(
        Duration::from_secs(5),
        Duration::from_secs(2),
        Duration::from_secs(2),
        Duration::from_millis(20),
    )
    .unwrap();
    CoreVlessClientConfig::new(reality, [26, 6, 27], provider, verifier)
}

fn client_config_value(
    socks: SocketAddr,
    server: SocketAddr,
    public_key: &str,
    flow: Option<&str>,
    encryption: Option<serde_json::Value>,
    mldsa65_verify: Option<&[u8]>,
) -> serde_json::Value {
    let mut settings = serde_json::json!({"uuid": UUID});
    if let Some(encryption) = encryption {
        settings["encryption"] = encryption;
    }
    if let Some(flow) = flow {
        settings["flow"] = serde_json::json!(flow);
    }
    let mut reality = serde_json::json!({
        "fingerprint": "chrome",
        "serverName": "www.microsoft.com",
        "publicKey": public_key,
        "shortId": SHORT_ID,
        "clientVer": "26.6.27"
    });
    if let Some(verify) = mldsa65_verify {
        reality["mldsa65Verify"] = serde_json::json!(base64url(verify));
    }
    serde_json::json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "inbound": [{
            "tag": "local",
            "listen": {"address": socks.ip().to_string(), "port": socks.port()},
            "protocol": "socks",
            "settings": {"versions": ["5"], "udpRelay": false}
        }],
        "outbound": [{
            "tag": "raw",
            "protocol": "vless",
            "server": {"address": server.ip().to_string(), "port": server.port()},
            "settings": settings,
            "transport": {"type": "tcp"},
            "security": {"type": "reality", "settings": reality}
        }],
        "route": {"final": "raw"}
    })
}

fn start_client(
    server: SocketAddr,
    public_key: &str,
    flow: Option<&str>,
    encryption: Option<serde_json::Value>,
    mldsa65_verify: Option<&[u8]>,
) -> CoreInstance {
    let reservation = crate::test_ports::reserve_v4_tcp().unwrap();
    let socks = reservation.local_addr().unwrap();
    let plan = parse_native_config_json(
        &client_config_value(socks, server, public_key, flow, encryption, mldsa65_verify)
            .to_string(),
    )
    .unwrap();
    let platform = PlatformNetwork::new(
        Arc::new(AllowAllSocketPolicy),
        PlatformNetworkCoverage::none().with(PlatformNetworkPurpose::RealityTcp),
    );
    let prepared = CoreInstanceBuilder::new(plan, NoLocalDns, FirstAddress, platform, client_policy())
        .with_vless_client(raw_reality_client_config())
        .prepare()
        .unwrap();
    drop(reservation);
    prepared.start().unwrap()
}

fn socks(core: &CoreInstance, target: SocketAddr, pipeline: &[u8]) -> TcpStream {
    let mut socket = TcpStream::connect_timeout(&core.listener_addrs()[0], BOUND).unwrap();
    bounded(&socket);
    socket.write_all(&[5, 1, 0]).unwrap();
    let mut method = [0; 2];
    socket.read_exact(&mut method).unwrap();
    assert_eq!(method, [5, 0]);
    let mut request = vec![5, 1, 0, 1, 127, 0, 0, 1];
    request.extend_from_slice(&target.port().to_be_bytes());
    request.extend_from_slice(pipeline);
    socket.write_all(&request).unwrap();
    let mut reply = [0; 10];
    socket.read_exact(&mut reply).unwrap();
    assert_eq!(&reply[..4], &[5, 0, 0, 1]);
    socket
}

fn close_client(core: CoreInstance, expected: usize) -> Vec<CoreNativeRawSocksSessionRecord> {
    let control = core.control();
    let deadline = Instant::now() + BOUND;
    loop {
        let snapshot = control.native_raw_socks_snapshot().unwrap();
        if snapshot.tasks_joined == expected {
            break;
        }
        assert!(Instant::now() < deadline, "frontend did not join: {snapshot:?}");
        thread::sleep(Duration::from_millis(5));
    }
    let report = core.shutdown().unwrap();
    assert!(report.cleanup_failures().is_empty(), "{report:?}");
    let raw = report.native_raw_socks().unwrap();
    assert!(raw.resource_cleanup_clean, "{raw:?}");
    control.drain_native_raw_socks_sessions()
}

struct RealityFixture {
    observation: JoinHandle<()>,
    target: JoinHandle<()>,
    running: RunningRealityServer,
    core: CoreInstance,
}

/// Starts the full chain: scripted target, TLS observation peer, the
/// config-driven Reality VLESS server, and the delivered raw `CoreHost` client.
fn reality_fixture(
    flow: Option<&str>,
    decryption: Option<serde_json::Value>,
    encryption: Option<serde_json::Value>,
    mldsa65: bool,
    target_script: impl FnOnce(TcpListener) -> JoinHandle<()>,
) -> RealityFixture {
    let observation_listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let observation_address = observation_listener.local_addr().unwrap();
    let observation_config = if mldsa65 {
        large_observation_config()
    } else {
        observation_config()
    };
    let observation = observation_peer_with(observation_listener, observation_config);
    let target_listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let target_address = target_listener.local_addr().unwrap();
    let target = target_script(target_listener);
    let port = free_port();
    let plan = parse_native_config_json(&server_json(
        port,
        observation_address,
        flow,
        decryption,
        mldsa65,
    ))
    .unwrap();
    let server = build_server(&plan, target_address);
    let running = start_server(server);
    assert_eq!(
        running.mldsa65_verify_key.is_some(),
        mldsa65,
        "mldsa65 proof key presence must match the configured seed"
    );
    let core = start_client(
        running.address,
        &base64url(&running.public_key),
        flow,
        encryption,
        running.mldsa65_verify_key.as_deref(),
    );
    RealityFixture {
        observation,
        target,
        running,
        core,
    }
}

fn exact_target(listener: TcpListener, upload: &[u8], reply: &[u8]) -> JoinHandle<()> {
    let upload = upload.to_vec();
    let reply = reply.to_vec();
    thread::spawn(move || {
        let mut socket = accept(&listener);
        let mut received = Vec::new();
        socket.read_to_end(&mut received).unwrap();
        assert_eq!(received, upload);
        socket.write_all(&reply).unwrap();
        socket.shutdown(Shutdown::Write).unwrap();
    })
}

#[test]
fn reality_server_build_typed_rejections() {
    let port = free_port();
    let target = SocketAddr::from((Ipv4Addr::LOCALHOST, 9));
    let build = |json: String| {
        let plan = parse_native_config_json(&json).unwrap();
        RealityVlessServer::from_plan(
            &plan.inbounds()[0],
            plan.outbounds(),
            plan.routing(),
            NoLocalDns,
            FixedTcpDialer { endpoint: target },
            FirstAddress,
            server_limits(),
        )
    };
    // A SOCKS inbound is not a VLESS server inbound.
    let socks = serde_json::json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "inbound": [{
            "tag": "local",
            "listen": {"address": "127.0.0.1", "port": port},
            "protocol": "socks",
            "settings": {"versions": ["5"], "udpRelay": false}
        }],
        "outbound": [{"tag": "direct", "protocol": "direct"}],
        "route": {"final": "direct"}
    })
    .to_string();
    assert!(matches!(
        build(socks).err(),
        Some(RealityVlessServerBuildError::UnsupportedInboundProtocol)
    ));
    // A VLESS inbound without explicit security uses plaintext form.
    let plain = serde_json::json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "inbound": [{
            "tag": "server",
            "listen": {"address": "127.0.0.1", "port": port},
            "protocol": "vless",
            "settings": {"users": [{"uuid": UUID}]}
        }],
        "outbound": [{"tag": "direct", "protocol": "direct"}],
        "route": {"final": "direct"}
    })
    .to_string();
    assert!(matches!(
        build(plain).err(),
        Some(RealityVlessServerBuildError::PlaintextSecurityUsesPlainServerForm)
    ));
    // Plaintext security is redirected to the plaintext form.
    let none_security = serde_json::json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "inbound": [{
            "tag": "server",
            "listen": {"address": "127.0.0.1", "port": port},
            "protocol": "vless",
            "settings": {"users": [{"uuid": UUID}]},
            "transport": {"type": "tcp"},
            "security": {"type": "none"}
        }],
        "outbound": [{"tag": "direct", "protocol": "direct"}],
        "route": {"final": "direct"}
    })
    .to_string();
    assert!(matches!(
        build(none_security).err(),
        Some(RealityVlessServerBuildError::PlaintextSecurityUsesPlainServerForm)
    ));
    // A non-TCP transport is rejected.
    let xhttp = serde_json::json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "inbound": [{
            "tag": "server",
            "listen": {"address": "127.0.0.1", "port": port},
            "protocol": "vless",
            "settings": {"users": [{"uuid": UUID}]},
            "transport": {"type": "xhttp", "settings": {"httpVersions": ["h2"]}},
            "security": {"type": "reality", "settings": reality_settings(target, false)}
        }],
        "outbound": [{"tag": "direct", "protocol": "direct"}],
        "route": {"final": "direct"}
    })
    .to_string();
    assert!(matches!(
        build(xhttp).err(),
        Some(RealityVlessServerBuildError::UnsupportedStreamNetwork)
    ));
}

#[derive(Clone)]
struct SocketCreatingResolver {
    calls: Arc<AtomicUsize>,
    probe: SocketAddr,
    fail: bool,
    cancel_on_lookup: Option<Arc<std::sync::OnceLock<crate::CoreControl>>>,
}

impl Resolver for SocketCreatingResolver {
    fn lookup(&self, domain: &DomainName, _: ResolveQuery) -> Result<Vec<IpAddr>, ResolveError> {
        assert_eq!(domain.as_str(), "mirror.preparation.test");
        self.calls.fetch_add(1, Ordering::SeqCst);
        // This deliberately has the side effect allowed by the Resolver
        // contract. Counting only platform sockets would miss this socket.
        drop(TcpStream::connect_timeout(&self.probe, BOUND).unwrap());
        if let Some(cancellation) = &self.cancel_on_lookup {
            cancellation.get().unwrap().request_shutdown();
        }
        if self.fail {
            Err(ResolveError::EmptyResponse)
        } else {
            Ok(vec![IpAddr::V4(Ipv4Addr::LOCALHOST)])
        }
    }
}

fn startup_resolver(
    probe: &TcpListener,
    fail: bool,
    cancel_on_lookup: Option<Arc<std::sync::OnceLock<crate::CoreControl>>>,
) -> (SocketCreatingResolver, Arc<AtomicUsize>) {
    probe.set_nonblocking(true).unwrap();
    let calls = Arc::new(AtomicUsize::new(0));
    (
        SocketCreatingResolver {
            calls: Arc::clone(&calls),
            probe: probe.local_addr().unwrap(),
            fail,
            cancel_on_lookup,
        },
        calls,
    )
}

fn startup_plan_value(port: u16, target: &str) -> serde_json::Value {
    let mut value: serde_json::Value = serde_json::from_str(&server_json(
        port,
        SocketAddr::from((Ipv4Addr::LOCALHOST, 443)),
        None,
        None,
        false,
    )).unwrap();
    value["inbound"][0]["security"]["settings"]["dest"] = serde_json::json!(target);
    value
}

fn assert_no_resolver_socket(probe: &TcpListener, calls: &AtomicUsize) {
    assert_eq!(calls.load(Ordering::SeqCst), 0);
    assert!(matches!(probe.accept(), Err(error) if error.kind() == std::io::ErrorKind::WouldBlock));
}

fn ordinary_tls_client_config() -> Arc<rustls::ClientConfig> {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut roots = RootCertStore::empty();
    roots
        .add(CertificateDer::from(ORDINARY_ROOT))
        .expect("add ordinary test root cert");
    Arc::new(
        rustls::ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .expect("configure TLS 1.3 client")
            .with_root_certificates(roots)
            .with_no_client_auth(),
    )
}

fn ordinary_tls_ping_pong(addr: SocketAddr) {
    let socket = TcpStream::connect_timeout(&addr, BOUND).expect("connect ordinary TLS client");
    bounded(&socket);
    let name = ServerName::try_from("www.microsoft.com")
        .expect("valid server name")
        .to_owned();
    let connection =
        ClientConnection::new(ordinary_tls_client_config(), name).expect("create TLS client");
    let mut client = StreamOwned::new(connection, socket);
    client.write_all(b"ping").expect("write TLS ping");
    client.flush().expect("flush TLS ping");
    let mut response = [0_u8; 4];
    client.read_exact(&mut response).expect("read TLS pong");
    assert_eq!(&response, b"pong");
}

fn send_ordinary_tls_client_hello_expect_closed(addr: SocketAddr) {
    let mut socket =
        TcpStream::connect_timeout(&addr, BOUND).expect("connect ordinary TLS probe client");
    bounded(&socket);
    let name = ServerName::try_from("www.microsoft.com")
        .expect("valid server name")
        .to_owned();
    let mut connection =
        ClientConnection::new(ordinary_tls_client_config(), name).expect("create TLS probe");
    while connection.wants_write() {
        let written = connection
            .write_tls(&mut socket)
            .expect("write ClientHello bytes");
        if written == 0 {
            break;
        }
    }
    let _ = socket.flush();
    let mut response = Vec::new();
    match socket.read_to_end(&mut response) {
        Ok(0) => {}
        Ok(bytes) => {
            panic!("expected fail-closed EOF on failed/cancelled REALITY lookup, got {bytes} bytes")
        }
        Err(error)
            if matches!(
                error.kind(),
                std::io::ErrorKind::ConnectionReset
                    | std::io::ErrorKind::ConnectionAborted
                    | std::io::ErrorKind::BrokenPipe
                    | std::io::ErrorKind::UnexpectedEof
            ) => {}
        Err(error) => panic!("unexpected probe read error: {error:?}"),
    }
}

#[test]
fn reality_server_core_defers_socket_creating_resolver_until_handshake_and_caches() {
    let observation_listener =
        TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind observation fallback target");
    let observation_port = observation_listener
        .local_addr()
        .expect("observation local_addr")
        .port();
    let observation = thread::spawn(move || {
        for _ in 0..2 {
            let socket = accept(&observation_listener);
            let server = ServerConnection::new(observation_config()).expect("create TLS server");
            let mut stream = StreamOwned::new(server, socket);
            let mut request = [0_u8; 4];
            stream.read_exact(&mut request).expect("read ping");
            assert_eq!(&request, b"ping");
            stream.write_all(b"pong").expect("write pong");
            stream.flush().expect("flush pong");
        }
    });

    let probe = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind resolver probe");
    let (resolver, calls) = startup_resolver(&probe, false, None);
    let port = free_port();
    let target = format!("mirror.preparation.test:{observation_port}");
    let plan = parse_native_config_json(&startup_plan_value(port, &target).to_string())
        .expect("parse REALITY domain dest plan");
    let platform = PlatformNetwork::new(
        Arc::new(AllowAllSocketPolicy),
        PlatformNetworkCoverage::all(),
    );
    let prepared =
        CoreInstanceBuilder::new(plan, resolver, FirstAddress, platform, client_policy())
            .prepare()
            .expect("prepare REALITY core");
    assert_no_resolver_socket(&probe, &calls);
    drop(TcpListener::bind((Ipv4Addr::LOCALHOST, port)).expect("port free before start"));
    let core = prepared
        .start()
        .expect("start REALITY core without startup DNS");
    assert_no_resolver_socket(&probe, &calls);
    assert_eq!(
        core.listener_addrs(),
        &[SocketAddr::from((Ipv4Addr::LOCALHOST, port))]
    );

    // First handshake dynamically resolves `dest` via the injected Resolver (never system DNS).
    ordinary_tls_ping_pong(core.listener_addrs()[0]);
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    drop(accept(&probe));

    // Second handshake within the 60s dynamic DNS TTL reuses the cached address without re-querying.
    ordinary_tls_ping_pong(core.listener_addrs()[0]);
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    assert!(
        matches!(probe.accept(), Err(error) if error.kind() == std::io::ErrorKind::WouldBlock),
        "cached REALITY dest resolution must not invoke the resolver a second time"
    );

    observation.join().expect("join observation fallback target");
    let report = core.shutdown().expect("shutdown REALITY core");
    assert!(report.cleanup_failures().is_empty(), "{report:?}");
    drop(TcpListener::bind((Ipv4Addr::LOCALHOST, port)).expect("rebind port after shutdown"));
}

#[test]
fn reality_server_resolution_failure_fails_closed_at_handshake_without_blocking_start() {
    let probe = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind resolver probe");
    let (resolver, calls) = startup_resolver(&probe, true, None);
    let port = free_port();
    let unused_dest_port = free_port();
    let target = format!("mirror.preparation.test:{unused_dest_port}");
    let plan = parse_native_config_json(&startup_plan_value(port, &target).to_string())
        .expect("parse REALITY plan");
    let prepared = CoreInstanceBuilder::new(
        plan,
        resolver,
        FirstAddress,
        PlatformNetwork::default(),
        client_policy(),
    )
    .prepare()
    .expect("prepare REALITY core");
    assert_no_resolver_socket(&probe, &calls);
    let core = prepared
        .start()
        .expect("transient REALITY dest DNS failure must not block core startup");
    assert_no_resolver_socket(&probe, &calls);

    send_ordinary_tls_client_hello_expect_closed(core.listener_addrs()[0]);
    drop(accept(&probe));
    assert_eq!(calls.load(Ordering::SeqCst), 1);

    let report = core.shutdown().expect("shutdown REALITY core");
    assert!(report.cleanup_failures().is_empty(), "{report:?}");
    drop(TcpListener::bind((Ipv4Addr::LOCALHOST, port)).expect("rebind port after shutdown"));
}

#[test]
fn reality_server_cancellation_stops_before_start_and_during_handshake_lookup() {
    for cancel_during_lookup in [false, true] {
        let probe = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind resolver probe");
        let cancellation = Arc::new(std::sync::OnceLock::new());
        let (resolver, calls) = startup_resolver(
            &probe,
            false,
            cancel_during_lookup.then(|| cancellation.clone()),
        );
        let port = free_port();
        let unused_dest_port = free_port();
        let target = format!("mirror.preparation.test:{unused_dest_port}");
        let plan = parse_native_config_json(&startup_plan_value(port, &target).to_string())
            .expect("parse REALITY plan");
        let prepared = CoreInstanceBuilder::new(
            plan,
            resolver,
            FirstAddress,
            PlatformNetwork::default(),
            client_policy(),
        )
        .prepare()
        .expect("prepare REALITY core");
        cancellation
            .set(prepared.control())
            .expect("store core control");
        assert_no_resolver_socket(&probe, &calls);
        if !cancel_during_lookup {
            cancellation
                .get()
                .expect("core control present")
                .request_shutdown();
            let error = prepared.start().unwrap_err();
            assert_eq!(error.failure(), crate::CoreStartFailure::Cancelled);
            assert_eq!(error.report().cleanup_failures(), []);
            assert_no_resolver_socket(&probe, &calls);
        } else {
            let core = prepared
                .start()
                .expect("start REALITY core before handshake lookup cancellation");
            assert_no_resolver_socket(&probe, &calls);
            send_ordinary_tls_client_hello_expect_closed(core.listener_addrs()[0]);
            drop(accept(&probe));
            assert_eq!(calls.load(Ordering::SeqCst), 1);
            let report = core
                .shutdown()
                .expect("shutdown after mid-lookup cancellation");
            assert!(report.cleanup_failures().is_empty(), "{report:?}");
        }
        drop(TcpListener::bind((Ipv4Addr::LOCALHOST, port)).expect("rebind port after cancel"));
    }
}

#[test]
fn reality_server_literal_target_never_calls_startup_resolver() {
    let probe = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let (resolver, calls) = startup_resolver(&probe, true, None);
    let port = free_port();
    let plan = parse_native_config_json(&startup_plan_value(port, "127.0.0.1:443").to_string()).unwrap();
    let prepared = RealityVlessServer::prepare_plan(
        &plan.inbounds()[0], plan.outbounds(), plan.routing(), resolver,
        FixedTcpDialer { endpoint: SocketAddr::from((Ipv4Addr::LOCALHOST, 9)) },
        FirstAddress, server_limits(),
    ).unwrap();
    assert_no_resolver_socket(&probe, &calls);
    let server = prepared.bind().unwrap();
    assert_no_resolver_socket(&probe, &calls);
    drop(server);
    drop(TcpListener::bind((Ipv4Addr::LOCALHOST, port)).unwrap());
}

#[test]
fn reality_server_invalid_static_inputs_fail_prepare_without_lookup() {
    let probe = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let (resolver, calls) = startup_resolver(&probe, false, None);
    let port = free_port();
    let bad_target_value = startup_plan_value(port, "bad target:443");
    assert!(parse_native_config_json(&bad_target_value.to_string()).is_err());
    assert_no_resolver_socket(&probe, &calls);

    let mut unsupported_outbound = startup_plan_value(port, "mirror.preparation.test:443");
    unsupported_outbound["outbound"] = serde_json::json!([{
        "tag": "unsupported",
        "protocol": "http",
        "server": {"address": "127.0.0.1", "port": 8080}
    }]);
    unsupported_outbound["route"] = serde_json::json!({"final": "unsupported"});
    let plan = parse_native_config_json(&unsupported_outbound.to_string()).unwrap();
    let error = RealityVlessServer::prepare_plan(
        &plan.inbounds()[0], plan.outbounds(), plan.routing(), resolver,
        FixedTcpDialer { endpoint: SocketAddr::from((Ipv4Addr::LOCALHOST, 9)) },
        FirstAddress, server_limits(),
    ).err().expect("invalid static input must fail before startup");
    assert!(matches!(error, RealityVlessServerBuildError::Service(_)));
    assert_no_resolver_socket(&probe, &calls);
    drop(TcpListener::bind((Ipv4Addr::LOCALHOST, port)).unwrap());
}

#[test]
fn reality_server_plain_body_exact_and_ordered_eof() {
    let fixture = reality_fixture(None, None, None, false, |listener| {
        exact_target(listener, b"reality-upload", b"reality-download")
    });
    // The scripted dialer ignores the SOCKS destination and reaches the exact
    // target; write and half-close the upload.
    let mut client = socks(&fixture.core, SocketAddr::from((Ipv4Addr::LOCALHOST, 1)), b"");
    client.write_all(b"reality-upload").unwrap();
    client.shutdown(Shutdown::Write).unwrap();
    let mut reply = Vec::new();
    client.read_to_end(&mut reply).unwrap();
    assert_eq!(reply, b"reality-download");
    drop(client);
    let records = close_client(fixture.core, 1);
    assert_eq!(
        records[0].report.result,
        Ok(AsyncRawSocksSessionTermination::DirectionsClosed)
    );
    let report = fixture.running.stop();
    assert_eq!(report.authenticated_started(), 1);
    assert_eq!(report.authenticated_completed(), 1);
    assert_eq!(report.authenticated_failed(), 0);
    assert_eq!(report.fallback_started(), 0);
    assert_eq!(report.worker_panics(), 0);
    fixture.target.join().unwrap();
    fixture.observation.join().unwrap();
}

#[test]
fn reality_server_upload_eof_delayed_reply_survives_beyond_one_second() {
    let fixture = reality_fixture(None, None, None, false, |listener| {
        thread::spawn(move || {
            let mut socket = accept(&listener);
            let mut received = Vec::new();
            socket.read_to_end(&mut received).unwrap();
            assert_eq!(received, b"tail");
            thread::sleep(DELAY);
            socket.write_all(b"delayed-reply").unwrap();
            socket.shutdown(Shutdown::Write).unwrap();
        })
    });
    let mut client = socks(&fixture.core, SocketAddr::from((Ipv4Addr::LOCALHOST, 1)), b"tail");
    let started = Instant::now();
    client.shutdown(Shutdown::Write).unwrap();
    let mut reply = Vec::new();
    client.read_to_end(&mut reply).unwrap();
    assert_eq!(reply, b"delayed-reply");
    assert!(started.elapsed() >= DELAY);
    drop(client);
    let records = close_client(fixture.core, 1);
    assert_eq!(
        records[0].report.result,
        Ok(AsyncRawSocksSessionTermination::DirectionsClosed)
    );
    // Reality close semantics: the client observed its upload EOF flushed as
    // TLS close_notify (never a hidden one-second teardown).
    assert!(matches!(
        records[0].report.upload_end,
        Some(VlessRawUploadEnd::TlsCloseNotifyFlushed { .. })
    ));
    let report = fixture.running.stop();
    assert_eq!(report.authenticated_completed(), 1);
    assert_eq!(report.authenticated_failed(), 0);
    fixture.target.join().unwrap();
    fixture.observation.join().unwrap();
}

#[test]
fn reality_server_download_eof_delayed_upload_survives_beyond_one_second() {
    let fixture = reality_fixture(None, None, None, false, |listener| {
        thread::spawn(move || {
            let mut socket = accept(&listener);
            socket.write_all(b"down").unwrap();
            socket.shutdown(Shutdown::Write).unwrap();
            let mut upload = Vec::new();
            socket.read_to_end(&mut upload).unwrap();
            assert_eq!(upload, b"late-upload");
        })
    });
    let mut client = socks(&fixture.core, SocketAddr::from((Ipv4Addr::LOCALHOST, 1)), b"");
    let started = Instant::now();
    let mut down = Vec::new();
    client.read_to_end(&mut down).unwrap();
    assert_eq!(down, b"down");
    thread::sleep(DELAY);
    client.write_all(b"late-upload").unwrap();
    client.shutdown(Shutdown::Write).unwrap();
    assert!(started.elapsed() >= DELAY);
    drop(client);
    let records = close_client(fixture.core, 1);
    assert_eq!(
        records[0].report.result,
        Ok(AsyncRawSocksSessionTermination::DirectionsClosed)
    );
    let report = fixture.running.stop();
    assert_eq!(report.authenticated_completed(), 1);
    assert_eq!(report.authenticated_failed(), 0);
    fixture.target.join().unwrap();
    fixture.observation.join().unwrap();
}

#[test]
fn reality_server_cancel_is_whole_session_cancelled() {
    let fixture = reality_fixture(None, None, None, false, |listener| {
        thread::spawn(move || {
            let mut socket = accept(&listener);
            let mut buffer = [0_u8; 1024];
            let _ = socket.read(&mut buffer);
        })
    });
    let mut client = socks(&fixture.core, SocketAddr::from((Ipv4Addr::LOCALHOST, 1)), b"parked");
    thread::sleep(Duration::from_millis(200));
    let report = fixture.running.stop();
    assert_eq!(report.authenticated_started(), 1);
    assert_eq!(report.authenticated_cancelled(), 1);
    assert_eq!(report.authenticated_completed(), 0);
    let mut buffer = [0_u8; 16];
    let outcome = client.read(&mut buffer);
    assert!(matches!(outcome, Ok(0) | Err(_)));
    drop(client);
    let records = close_client(fixture.core, 1);
    assert_eq!(records.len(), 1);
    fixture.target.join().unwrap();
    fixture.observation.join().unwrap();
}

#[test]
fn reality_server_vision_body_exact_and_ordered_eof() {
    let fixture = reality_fixture(Some("vision"), None, None, false, |listener| {
        exact_target(listener, b"vision-upload", b"vision-download")
    });
    let mut client = socks(&fixture.core, SocketAddr::from((Ipv4Addr::LOCALHOST, 1)), b"");
    client.write_all(b"vision-upload").unwrap();
    client.shutdown(Shutdown::Write).unwrap();
    let mut reply = Vec::new();
    client.read_to_end(&mut reply).unwrap();
    assert_eq!(reply, b"vision-download");
    drop(client);
    let records = close_client(fixture.core, 1);
    assert_eq!(
        records[0].report.result,
        Ok(AsyncRawSocksSessionTermination::DirectionsClosed)
    );
    let report = fixture.running.stop();
    assert_eq!(report.authenticated_completed(), 1);
    assert_eq!(report.authenticated_failed(), 0);
    fixture.target.join().unwrap();
    fixture.observation.join().unwrap();
}

#[test]
fn reality_server_encrypted_body_exact_and_ordered_eof() {
    let fixture = reality_fixture(
        None,
        Some(server_decryption_value()),
        Some(client_encryption_value()),
        false,
        |listener| exact_target(listener, b"encrypted-upload", b"encrypted-download"),
    );
    let mut client = socks(&fixture.core, SocketAddr::from((Ipv4Addr::LOCALHOST, 1)), b"");
    client.write_all(b"encrypted-upload").unwrap();
    client.shutdown(Shutdown::Write).unwrap();
    let mut reply = Vec::new();
    client.read_to_end(&mut reply).unwrap();
    assert_eq!(reply, b"encrypted-download");
    drop(client);
    let records = close_client(fixture.core, 1);
    assert_eq!(
        records[0].report.result,
        Ok(AsyncRawSocksSessionTermination::DirectionsClosed)
    );
    let report = fixture.running.stop();
    assert_eq!(report.authenticated_completed(), 1);
    assert_eq!(report.authenticated_failed(), 0);
    fixture.target.join().unwrap();
    fixture.observation.join().unwrap();
}

fn encrypted_cancel_after_upload_eof(flow: Option<&str>) {
    let (eof_seen, upload_eof) = std::sync::mpsc::channel();
    let (release_target, target_release) = std::sync::mpsc::channel();
    let fixture = reality_fixture(
        flow,
        Some(server_decryption_value()),
        Some(client_encryption_value()),
        false,
        |listener| {
            thread::spawn(move || {
                let mut socket = accept(&listener);
                let mut upload = Vec::new();
                socket.read_to_end(&mut upload).unwrap();
                assert_eq!(upload, b"tail-before-cancel");
                eof_seen.send(()).unwrap();
                target_release.recv_timeout(BOUND).unwrap();
            })
        },
    );
    let mut client = socks(&fixture.core, SocketAddr::from((Ipv4Addr::LOCALHOST, 1)), b"");
    client.write_all(b"tail-before-cancel").unwrap();
    client.shutdown(Shutdown::Write).unwrap();
    upload_eof.recv_timeout(BOUND).unwrap();
    // The real Reality close_notify has propagated to the target FIN. Keep
    // its reverse direction open until the server has handled cancellation.
    fixture.running.cancellation.cancel();
    let deadline = Instant::now() + Duration::from_secs(3);
    while !fixture.running.owner.is_finished() && Instant::now() < deadline {
        thread::sleep(Duration::from_millis(5));
    }
    let finished_before_target_close = fixture.running.owner.is_finished();
    release_target.send(()).unwrap();
    let report = fixture.running.stop();
    drop(client);
    let records = close_client(fixture.core, 1);
    fixture.target.join().unwrap();
    fixture.observation.join().unwrap();
    assert!(finished_before_target_close, "cancel waited for target EOF after upload EOF");
    assert_eq!(report.authenticated_cancelled(), 1);
    assert_eq!(report.authenticated_completed(), 0);
    assert_eq!(report.authenticated_failed(), 0);
    assert!(matches!(
        records[0].report.upload_end,
        Some(VlessRawUploadEnd::TlsCloseNotifyFlushed { .. })
    ));
}

#[test]
fn reality_server_encrypted_cancel_after_upload_eof_with_silent_target() {
    encrypted_cancel_after_upload_eof(None);
}

#[test]
fn reality_server_vision_encrypted_cancel_after_upload_eof_with_silent_target() {
    encrypted_cancel_after_upload_eof(Some("vision"));
}

#[test]
fn reality_server_mldsa65_session_carries_verify_key() {
    let fixture = reality_fixture(None, None, None, true, |listener| {
        exact_target(listener, b"mldsa65-upload", b"mldsa65-download")
    });
    assert!(fixture.running.mldsa65_verify_key.is_some());
    let mut client = socks(&fixture.core, SocketAddr::from((Ipv4Addr::LOCALHOST, 1)), b"");
    client.write_all(b"mldsa65-upload").unwrap();
    client.shutdown(Shutdown::Write).unwrap();
    let mut reply = Vec::new();
    client.read_to_end(&mut reply).unwrap();
    assert_eq!(reply, b"mldsa65-download");
    drop(client);
    let records = close_client(fixture.core, 1);
    assert_eq!(
        records[0].report.result,
        Ok(AsyncRawSocksSessionTermination::DirectionsClosed)
    );
    let report = fixture.running.stop();
    assert_eq!(report.authenticated_completed(), 1);
    assert_eq!(report.authenticated_failed(), 0);
    fixture.target.join().unwrap();
    fixture.observation.join().unwrap();
}

#[test]
fn reality_server_fallback_preserves_transparent_relay() {
    let observation_listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let observation_address = observation_listener.local_addr().unwrap();
    let observation = thread::spawn(move || {
        let socket = accept(&observation_listener);
        let server = ServerConnection::new(observation_config()).unwrap();
        let mut stream = StreamOwned::new(server, socket);
        // Transparent fallback: serve the ordinary TLS client directly.
        let mut request = [0_u8; 4];
        stream.read_exact(&mut request).unwrap();
        assert_eq!(&request, b"ping");
        stream.write_all(b"pong").unwrap();
        stream.flush().unwrap();
    });
    let port = free_port();
    let plan = parse_native_config_json(&server_json(port, observation_address, None, None, false)).unwrap();
    let server = build_server(&plan, SocketAddr::from((Ipv4Addr::LOCALHOST, 9)));
    let running = start_server(server);
    // An ordinary TLS client without a Reality proof falls back transparently.
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut roots = RootCertStore::empty();
    roots.add(CertificateDer::from(ORDINARY_ROOT)).unwrap();
    let config = Arc::new(
        rustls::ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth(),
    );
    let socket = TcpStream::connect(running.address).unwrap();
    bounded(&socket);
    let name = ServerName::try_from("www.microsoft.com").unwrap().to_owned();
    let connection = ClientConnection::new(config, name).unwrap();
    let mut client = StreamOwned::new(connection, socket);
    client.write_all(b"ping").unwrap();
    client.flush().unwrap();
    let mut response = [0_u8; 4];
    client.read_exact(&mut response).unwrap();
    assert_eq!(&response, b"pong");
    drop(client);
    observation.join().unwrap();
    let report = running.stop();
    assert_eq!(report.fallback_started(), 1);
    assert_eq!(report.fallback_completed() + report.fallback_cancelled(), 1);
    assert_eq!(report.fallback_failed(), 0);
    assert_eq!(report.authenticated_started(), 0);
    assert_eq!(report.worker_panics(), 0);
}

mod listener_preparation {
    use weneed_config_adapter::parse_native_config_json;

    use super::{NoLocalDns, client_policy};

    const UUID1: &str = "00000000-0000-0000-0000-000000000001";
    const UUID2: &str = "00000000-0000-0000-0000-000000000002";
    const VISION: &str = "vision";
    const ENC_PRIVATE_KEY: &str = "WlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlo";
    const REALITY_KEY: &str = "EDJUdpi63P4BI0VniavN7_7cuph2VDIQDx4tPEtaaXg";

    fn server_json(security: &str, encrypted: bool, flows: &[&str]) -> String {
        let users = flows
            .iter()
            .enumerate()
            .map(|(index, flow)| {
                let id = if index == 0 { UUID1 } else { UUID2 };
                if flow.is_empty() {
                    format!(r#"{{"uuid":"{id}"}}"#)
                } else {
                    format!(r#"{{"uuid":"{id}","flow":"{flow}"}}"#)
                }
            })
            .collect::<Vec<_>>()
            .join(",");
        let decryption = if encrypted {
            format!(
                r#","decryption":{{"mode":"random","ticketSecs":{{"min":60,"max":60}},"padding":[{{"probability":100,"minBytes":35,"maxBytes":35}}],"privateKeys":["{ENC_PRIVATE_KEY}"]}}"#
            )
        } else {
            String::new()
        };
        let security_field = if security == "reality" {
            format!(
                r#","security":{{"type":"reality","settings":{{"dest":"127.0.0.1:4321","serverNames":["www.microsoft.com"],"privateKey":"{REALITY_KEY}","shortIds":["1020304050607080"]}}}}"#
            )
        } else {
            String::new()
        };
        format!(
            r#"{{"general":{{"schema":{{"major":1,"minor":0}}}},"inbound":[{{"tag":"server","protocol":"vless","listen":{{"address":"127.0.0.1","port":23456}},"settings":{{"users":[{users}]{decryption}}},"transport":{{"type":"tcp"}}{security_field}}}],"outbound":[{{"tag":"direct","protocol":"direct"}}],"route":{{"final":"direct"}}}}"#
        )
    }

    #[test]
    fn plain_vision_requires_encryption_before_listener_preparation() {
        for flows in [&[VISION][..], &["", VISION][..]] {
            assert!(parse_native_config_json(&server_json("none", false, flows)).is_err());
        }
    }

    #[test]
    fn shared_listener_prepares_every_valid_account_mix() {
        for security in ["none", "reality"] {
            for encrypted in [false, true] {
                for flows in [&[""][..], &[VISION][..], &["", VISION][..]] {
                    if security == "none" && !encrypted && flows.contains(&VISION) {
                        continue;
                    }
                    let json = server_json(security, encrypted, flows);
                    let plan = parse_native_config_json(&json).unwrap();
                    let policy = client_policy();
                    crate::CoreInstanceBuilder::new(
                        plan,
                        NoLocalDns,
                        weneed_routing_core::FirstAddress,
                        crate::PlatformNetwork::default(),
                        policy,
                    ).prepare()
                    .unwrap_or_else(|error| {
                        panic!("security={security} encrypted={encrypted} flows={flows:?}: {error:?}")
                    });
                }
            }
        }
    }
}
