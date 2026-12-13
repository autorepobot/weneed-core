#![cfg(all(windows, feature = "experimental-vless-raw-async"))]
// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Resource-shape and persistence qualification for the `CoreHost` VLESS raw
//! server inbound (E batch, same family discipline as the raw client goal):
//! bounded concurrency shapes with exact echo sessions and drain-to-zero
//! accounting, plus long-lived periodic sessions.
use runtime_api::*;
use serde_json::{Value, json};
use std::fs;
use std::io::{Read, Write};
use std::net::{Ipv4Addr, Shutdown, SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread;
use std::time::{Duration, Instant};
use weneed_config_adapter::{OutboundProtocolPlan, parse_native_config_json};
use weneed_routing_core::{DomainName, FirstAddress, ResolveError, ResolveQuery, Resolver};
use weneed_runtime as runtime_api;
use weneed_transport_core::RealityClientConnectionFactory;
use weneed_vless_wire::{Address, Destination};

const IO: Duration = Duration::from_secs(30);
const UUID: &str = "00112233-4455-6677-8899-aabbccddeeff";
const REALITY_PRIVATE_KEY: [u8; 32] = [
    0x10, 0x32, 0x54, 0x76, 0x98, 0xba, 0xdc, 0xfe, 0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef,
    0xfe, 0xdc, 0xba, 0x98, 0x76, 0x54, 0x32, 0x10, 0x0f, 0x1e, 0x2d, 0x3c, 0x4b, 0x5a, 0x69, 0x78,
];
const ORDINARY_ROOT: &[u8] =
    include_bytes!("../../weneed-reality-wire/tests/fixtures/ordinary-ecdsa-root.der");

fn err(e: impl std::fmt::Display) -> String {
    e.to_string()
}

fn base64url_nopad(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut output = String::new();
    for chunk in input.chunks(3) {
        let first = chunk[0];
        let second = chunk.get(1).copied().unwrap_or(0);
        let third = chunk.get(2).copied().unwrap_or(0);
        output.push(char::from(TABLE[usize::from(first >> 2)]));
        output.push(char::from(
            TABLE[usize::from((first & 3) << 4 | second >> 4)],
        ));
        if chunk.len() > 1 {
            output.push(char::from(
                TABLE[usize::from((second & 15) << 2 | third >> 6)],
            ));
        }
        if chunk.len() > 2 {
            output.push(char::from(TABLE[usize::from(third & 63)]));
        }
    }
    output
}

struct NoLocalDns;

impl Resolver for NoLocalDns {
    fn lookup(
        &self,
        _: &DomainName,
        _: ResolveQuery,
    ) -> Result<Vec<std::net::IpAddr>, ResolveError> {
        panic!("resource runs must not perform local DNS")
    }
}

fn core_policy() -> CoreHostPolicy {
    let poll = Duration::from_millis(10);
    let handshake = SocksHandshakePolicy::new(Duration::from_secs(10), poll).unwrap();
    let session = SocksSessionPolicy::new(handshake, Duration::from_secs(30), poll).unwrap();
    let listener =
        SocksListenerPolicy::new(2048, 2048, poll, Duration::from_secs(8), session).unwrap();
    CoreHostPolicy::new(1, listener, poll, poll, Duration::from_secs(15)).unwrap()
}

fn free_port() -> Result<u16, String> {
    let reservation = weneed_protocols::test_ports::reserve_v4_tcp().map_err(err)?;
    Ok(reservation.local_addr().map_err(err)?.port())
}

fn observation_config() -> Arc<rustls::ServerConfig> {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let leaf: &[u8] = include_bytes!("../../weneed-reality-wire/tests/fixtures/ordinary-ecdsa-leaf.der");
    let leaf_key: &[u8] =
        include_bytes!("../../weneed-reality-wire/tests/fixtures/ordinary-ecdsa-leaf-key.pkcs8.der");
    let mut config = rustls::ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![rustls::pki_types::CertificateDer::from(leaf)],
            rustls::pki_types::PrivateKeyDer::Pkcs8(rustls::pki_types::PrivatePkcs8KeyDer::from(
                leaf_key.to_vec(),
            )),
        )
        .unwrap();
    config.alpn_protocols = vec![b"h2".to_vec()];
    Arc::new(config)
}

/// TLS observation peer for Reality cells: concurrent per-connection
/// handlers (a real fallback target accepts connections concurrently), with
/// counted completions and fail-fast accept deadlines.
fn observation_peer(
    listener: TcpListener,
    connections: Arc<AtomicUsize>,
    total: usize,
) -> thread::JoinHandle<()> {
    thread::spawn(move || {
        listener.set_nonblocking(true).unwrap();
        let mut handlers = Vec::with_capacity(total);
        // The deadline is per accepted connection: long-lived persistence
        // runs span minutes by design while a stalled acceptance still fails
        // fast.
        let mut deadline = Instant::now() + IO;
        while handlers.len() < total {
            match listener.accept() {
                Ok((mut socket, _)) => {
                    deadline = Instant::now() + IO;
                    socket.set_nonblocking(false).unwrap();
                    socket.set_read_timeout(Some(IO)).unwrap();
                    socket.set_write_timeout(Some(IO)).unwrap();
                    handlers.push(thread::spawn(move || {
                        let mut server =
                            rustls::ServerConnection::new(observation_config()).unwrap();
                        while !server.wants_write() {
                            if server.read_tls(&mut socket).unwrap_or(0) == 0 {
                                break;
                            }
                            if server.process_new_packets().is_err() {
                                break;
                            }
                        }
                        while server.wants_write() {
                            if server.write_tls(&mut socket).unwrap_or(0) == 0 {
                                break;
                            }
                        }
                        let _ = socket.flush();
                        let mut sink = Vec::new();
                        let _ = socket.read_to_end(&mut sink);
                    }));
                }
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                    assert!(
                        Instant::now() < deadline,
                        "observation accept deadline: {}/{total}",
                        handlers.len()
                    );
                    thread::sleep(Duration::from_millis(2));
                }
                Err(error) => panic!("observation accept: {error}"),
            }
        }
        for handler in handlers {
            handler.join().unwrap();
            connections.fetch_add(1, Ordering::SeqCst);
        }
    })
}

/// Echo target accepting `total` connections with concurrent per-connection
/// handlers; every one reads an exact-length upload prefix and replies with
/// an exact download.
fn echo_target(listener: TcpListener, total: usize) -> thread::JoinHandle<()> {
    thread::spawn(move || {
        listener.set_nonblocking(true).unwrap();
        let mut handlers = Vec::with_capacity(total);
        // The deadline is per accepted connection: long-lived persistence
        // runs span minutes by design while a stalled acceptance still fails
        // fast.
        let mut deadline = Instant::now() + IO;
        while handlers.len() < total {
            match listener.accept() {
                Ok((mut socket, _)) => {
                    deadline = Instant::now() + IO;
                    socket.set_nonblocking(false).unwrap();
                    socket.set_read_timeout(Some(IO)).unwrap();
                    socket.set_write_timeout(Some(IO)).unwrap();
                    handlers.push(thread::spawn(move || {
                        let mut upload = vec![0_u8; b"resource-upload".len()];
                        socket.read_exact(&mut upload).unwrap();
                        assert_eq!(upload, b"resource-upload");
                        socket.write_all(b"resource-download").unwrap();
                        socket.shutdown(Shutdown::Write).unwrap();
                        let mut sink = Vec::new();
                        let _ = socket.read_to_end(&mut sink);
                    }));
                }
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                    assert!(
                        Instant::now() < deadline,
                        "echo accept deadline: {}/{total}",
                        handlers.len()
                    );
                    thread::sleep(Duration::from_millis(2));
                }
                Err(error) => panic!("echo accept: {error}"),
            }
        }
        for handler in handlers {
            handler.join().unwrap();
        }
    })
}

fn rust_server_json(port: u16, observation: SocketAddr, security: &str, body: &str) -> String {
    let security_val = if security == "reality" {
        json!({
            "type": "reality",
            "settings": {
                "dest": observation.to_string(),
                "serverNames": ["www.microsoft.com"],
                "privateKey": base64url_nopad(&REALITY_PRIVATE_KEY),
                "shortIds": ["1020304050607080"]
            }
        })
    } else {
        json!({"type": "none"})
    };
    let mut user = json!({"uuid": UUID});
    if body == "vision" {
        user["flow"] = json!("vision");
    }
    json!({
        "general": {"schema": {"major": 1, "minor": 0}, "lifecycle": {"shutdownDrainSecs": 0}},
        "inbound": [{
            "tag": "server",
            "listen": {"address": "127.0.0.1", "port": port},
            "protocol": "vless",
            "settings": {"users": [user]},
            "transport": {"type": "tcp"},
            "security": security_val
        }],
        "outbound": [{"tag": "direct", "protocol": "direct"}],
        "route": {"final": "direct"}
    })
    .to_string()
}

struct ServerFixture {
    core: CoreInstance,
    public_key: [u8; 32],
    target_address: SocketAddr,
    target: thread::JoinHandle<()>,
    observation: Option<thread::JoinHandle<()>>,
}

fn start_server(security: &str, body: &str, sessions: usize) -> Result<ServerFixture, String> {
    let target_listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).map_err(err)?;
    let target_address = target_listener.local_addr().map_err(err)?;
    let target = echo_target(target_listener, sessions);
    let (observation_address, observation) = if security == "reality" {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).map_err(err)?;
        let address = listener.local_addr().map_err(err)?;
        (
            address,
            Some(observation_peer(
                listener,
                Arc::new(AtomicUsize::new(0)),
                sessions,
            )),
        )
    } else {
        (SocketAddr::from((Ipv4Addr::LOCALHOST, 1)), None)
    };
    let port = free_port()?;
    let plan = parse_native_config_json(&rust_server_json(port, observation_address, security, body))
        .map_err(err)?;
    let platform = PlatformNetwork::new(
        Arc::new(AllowAllSocketPolicy),
        PlatformNetworkCoverage::none()
            .with(PlatformNetworkPurpose::FreedomTcp)
            .with(PlatformNetworkPurpose::RealityTcp),
    );
    let core = CoreInstanceBuilder::new(plan, NoLocalDns, FirstAddress, platform, core_policy())
        .with_socks_execution_mode(CoreSocksExecutionMode::NativeVlessRawServerExperimental)
        .prepare()
        .map_err(err)?
        .start()
        .map_err(err)?;
    Ok(ServerFixture {
        core,
        public_key: weneed_vless_encryption::x25519_public_key(&REALITY_PRIVATE_KEY).map_err(err)?,
        target_address,
        target,
        observation,
    })
}

fn reality_stream(
    server: SocketAddr,
    public_key: &[u8; 32],
) -> Result<RealityClientStream, String> {
    use rustls::client::WebPkiServerVerifier;
    use rustls::pki_types::{CertificateDer, ServerName};
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut roots = rustls::RootCertStore::empty();
    roots
        .add(CertificateDer::from(ORDINARY_ROOT))
        .map_err(err)?;
    let verifier =
        WebPkiServerVerifier::builder_with_provider(Arc::new(roots), Arc::clone(&provider))
            .build()
            .map_err(err)?;
    let short_id: [u8; 8] = [0x10, 0x20, 0x30, 0x40, 0x50, 0x60, 0x70, 0x80];
    let factory = RealityClientConnectionFactory::new(
        [26, 6, 27],
        *public_key,
        &short_id,
        Arc::clone(&provider),
        verifier,
        Some(rustls::client::ClientHelloProfile::Chrome133),
    )
    .map_err(err)?;
    let deadlines = RealityClientDeadlinePolicy::new(
        Duration::from_secs(5),
        Duration::from_secs(2),
        Duration::from_secs(2),
        Duration::from_millis(20),
    )
    .map_err(err)?;
    let connector = RealityClientConnector::new(
        factory,
        ServerName::try_from("www.microsoft.com")
            .map_err(err)?
            .to_owned(),
        deadlines,
    );
    let established = connector
        .connect(server, CancellationToken::new())
        .map_err(err)?;
    let EstablishedRealityClient::RealityAuthenticated(stream) = established else {
        return Err("resource Reality client unexpectedly fell back".to_owned());
    };
    Ok(stream)
}

/// One exact scripted session through the production client codec (plaintext
/// or Reality transport, plain or Vision body). The upload side is closed
/// with the transport's own EOF semantics (plaintext FIN, TLS `close_notify`)
/// so the server observes a clean session end.
fn exact_session(
    server: SocketAddr,
    security: &str,
    body: &str,
    public_key: &[u8; 32],
    target_port: u16,
) -> Result<(), String> {
    let mut settings = json!({"uuid": UUID});
    if body == "vision" {
        settings["flow"] = json!("vision");
    }
    let security_val = if security == "reality" {
        json!({
            "type": "reality",
            "settings": {
                "fingerprint": "chrome",
                "serverName": "www.microsoft.com",
                "publicKey": base64url_nopad(public_key),
                "shortId": "1020304050607080"
            }
        })
    } else {
        json!({"type": "none"})
    };
    let core_plan = parse_native_config_json(
        &json!({
            "general": {"schema": {"major": 1, "minor": 0}},
            "inbound": [{"tag": "in", "protocol": "socks", "listen": {"address": "127.0.0.1", "port": 1080}, "settings": {"versions": ["5"]}}],
            "outbound": [{
                "tag": "proxy",
                "protocol": "vless",
                "server": {"address": server.ip().to_string(), "port": server.port()},
                "settings": settings,
                "transport": {"type": "tcp"},
                "security": security_val
            }],
            "route": {"final": "proxy"}
        })
        .to_string(),
    )
    .map_err(err)?;
    let OutboundProtocolPlan::Vless(plan) = core_plan.outbounds()[0].protocol() else {
        return Err("expected VLESS outbound plan".to_owned());
    };
    if security == "reality" {
        let stream = reality_stream(server, public_key)?;
        exact_session_reality(stream, plan, target_port, body == "vision")
    } else {
        let socket = TcpStream::connect_timeout(&server, IO).map_err(err)?;
        socket.set_read_timeout(Some(IO)).map_err(err)?;
        socket.set_write_timeout(Some(IO)).map_err(err)?;
        exact_session_plain(socket, plan, target_port)
    }
}

fn exact_session_reality(
    stream: RealityClientStream,
    plan: &weneed_config_adapter::VlessOutboundPlan,
    target_port: u16,
    vision_body: bool,
) -> Result<(), String> {
    let (body_mode, inner) = negotiate(stream, plan, target_port)?;
    match (body_mode, vision_body) {
        (VlessBodyMode::Plain, false) => {
            let mut transport = inner;
            exchange_exact(&mut transport)?;
            transport.close_write().map_err(err)?;
        }
        (VlessBodyMode::Vision { user_id }, true) => {
            let mut vision = VisionStream::client(inner, user_id);
            exchange_exact(&mut vision)?;
            vision.close_write().map_err(err)?;
        }
        (mode, _) => return Err(format!("unexpected negotiated body mode: {mode:?}")),
    }
    Ok(())
}

fn exact_session_plain(
    stream: TcpStream,
    plan: &weneed_config_adapter::VlessOutboundPlan,
    target_port: u16,
) -> Result<(), String> {
    let (body_mode, inner) = negotiate(stream, plan, target_port)?;
    let VlessBodyMode::Plain = body_mode else {
        return Err(format!("unexpected negotiated body mode: {body_mode:?}"));
    };
    let mut transport = inner;
    exchange_exact(&mut transport)?;
    transport.flush().map_err(err)?;
    transport.get_mut().shutdown(Shutdown::Write).map_err(err)?;
    Ok(())
}

fn negotiate<T: Read + Write>(
    stream: T,
    plan: &weneed_config_adapter::VlessOutboundPlan,
    target_port: u16,
) -> Result<(VlessBodyMode, VlessTransport<T>), String> {
    let outbound = VlessOutboundRuntime::from_plan(plan).map_err(err)?;
    let pending = outbound
        .send_request(
            stream,
            Destination {
                port: target_port,
                address: Address::Ipv4(Ipv4Addr::LOCALHOST),
            },
        )
        .map_err(err)?;
    let body_mode = pending.body_mode();
    let established = pending.read_response().map_err(err)?;
    Ok((body_mode, established.into_inner()))
}

fn exchange_exact<S: Read + Write>(stream: &mut S) -> Result<(), String> {
    stream.write_all(b"resource-upload").map_err(err)?;
    stream.flush().map_err(err)?;
    let mut reply = Vec::new();
    stream.read_to_end(&mut reply).map_err(err)?;
    if reply != b"resource-download" {
        return Err(format!("download mismatch: {} bytes", reply.len()));
    }
    Ok(())
}

fn case_dir() -> Result<PathBuf, String> {
    let directory =
        PathBuf::from(std::env::var_os("WENEED_RAW_CASE_DIR").ok_or("case directory required")?);
    fs::create_dir(&directory).map_err(err)?;
    Ok(directory)
}

fn save_json(path: &Path, value: &Value) -> Result<(), String> {
    fs::write(path, serde_json::to_vec_pretty(value).map_err(err)?).map_err(err)
}

fn report_counts(report: &CoreRunReport) -> (usize, usize, usize, usize, usize) {
    match report.native_vless_server() {
        Some(VlessServerCoreReport::Plain(report)) => (
            report.accepted_connections(),
            report.sessions_completed(),
            report.sessions_cancelled(),
            report.relay_failures(),
            report.worker_panics(),
        ),
        Some(VlessServerCoreReport::Reality(report)) => (
            report.accepted_connections(),
            report.authenticated_completed(),
            report.authenticated_cancelled(),
            report.authenticated_failed(),
            report.worker_panics(),
        ),
        Some(VlessServerCoreReport::Tls(_)) => {
            panic!("legacy resource fixture selected unexpected TLS engine")
        }
        Some(VlessServerCoreReport::WebSocket(_) | VlessServerCoreReport::Group(_)) => {
            panic!("legacy RAW resource fixture selected an unexpected WS server")
        }
        #[cfg(feature = "transport-grpc")]
        Some(VlessServerCoreReport::Grpc(_)) => {
            panic!("legacy RAW resource fixture selected an unexpected gRPC server")
        }
        #[cfg(feature = "transport-httpupgrade")]
        Some(VlessServerCoreReport::HttpUpgrade(_)) => {
            panic!("legacy RAW resource fixture selected an unexpected HTTPUpgrade server")
        }
        #[cfg(feature = "transport-legacy-http")]
        Some(VlessServerCoreReport::LegacyHttp(_)) => {
            panic!("legacy RAW resource fixture selected an unexpected legacy HTTP server")
        }
        #[cfg(feature = "transport-mkcp")]
        Some(VlessServerCoreReport::Mkcp(_)) => {
            panic!("legacy RAW resource fixture selected an unexpected mKCP server")
        }
        #[cfg(feature = "transport-quic")]
        Some(VlessServerCoreReport::Quic { .. }) => panic!("RAW resource fixture selected QUIC"),
        #[cfg(feature = "transport-xhttp")]
        Some(VlessServerCoreReport::Xhttp(_)) => panic!("RAW resource fixture selected XHTTP"),
        #[cfg(feature = "transport-xhttp-h3")]
        Some(VlessServerCoreReport::XhttpH3 { .. }) => panic!("RAW resource fixture selected XHTTP/H3"),
        None => (0, 0, 0, 0, 0),
    }
}

#[test]
#[ignore = "resource qualification requires an explicit case directory"]
fn registered_server_resource_shape() {
    if let Err(error) = resource_shape() {
        panic!("{error}");
    }
}

fn resource_shape() -> Result<(), String> {
    let shape: usize = std::env::var("WENEED_SERVER_SHAPE")
        .map_err(|_| "WENEED_SERVER_SHAPE required".to_owned())?
        .parse()
        .map_err(|_| "WENEED_SERVER_SHAPE must be a positive integer".to_owned())?;
    let security = std::env::var("WENEED_SERVER_SECURITY").unwrap_or_else(|_| "plain".to_owned());
    let directory = case_dir()?;
    let started = Instant::now();
    let fixture = start_server(&security, "none", shape)?;
    let server = fixture.core.listener_addrs()[0];
    let target_port = fixture.target_address.port();
    let failures = Arc::new(AtomicUsize::new(0));
    let mut workers = Vec::with_capacity(shape);
    for _ in 0..shape {
        let failures = Arc::clone(&failures);
        let public_key = fixture.public_key;
        let security = security.clone();
        workers.push(thread::spawn(move || {
            if let Err(error) = exact_session(server, &security, "none", &public_key, target_port) {
                eprintln!("resource session failed: {error}");
                failures.fetch_add(1, Ordering::SeqCst);
            }
        }));
    }
    for worker in workers {
        worker
            .join()
            .map_err(|_| "session worker panicked".to_owned())?;
    }
    let session_failures = failures.load(Ordering::SeqCst);
    fixture
        .target
        .join()
        .map_err(|_| "echo target panicked".to_owned())?;
    let report = fixture.core.shutdown().map_err(err)?;
    if let Some(observation) = fixture.observation {
        observation
            .join()
            .map_err(|_| "observation panicked".to_owned())?;
    }
    let (accepted, completed, cancelled, relay_failures, worker_panics) = report_counts(&report);
    let result = json!({
        "schema": 1,
        "kind": "resource-shape",
        "security": security,
        "shape": shape,
        "session_failures": session_failures,
        "accepted": accepted,
        "completed": completed,
        "cancelled": cancelled,
        "relay_failures": relay_failures,
        "worker_panics": worker_panics,
        "cleanup_failures": report.cleanup_failures().len(),
        "shutdown_bound_exceeded": report.shutdown_bound_exceeded(),
        "elapsed_ms": started.elapsed().as_millis(),
    });
    save_json(&directory.join("result.json"), &result)?;
    if session_failures != 0 {
        return Err(format!("{session_failures} exact sessions failed"));
    }
    if completed != shape || relay_failures != 0 || worker_panics != 0 {
        return Err(format!(
            "server accounting mismatch: completed={completed} shape={shape} relay_failures={relay_failures} panics={worker_panics}"
        ));
    }
    if !report.cleanup_failures().is_empty() || report.shutdown_bound_exceeded() {
        return Err("cleanup failures or shutdown bound exceeded".to_owned());
    }
    Ok(())
}

#[test]
#[ignore = "persistence qualification requires an explicit case directory"]
fn registered_server_persistence() {
    if let Err(error) = persistence() {
        panic!("{error}");
    }
}

fn persistence() -> Result<(), String> {
    let seconds: u64 = std::env::var("WENEED_SERVER_PERSIST_SECS")
        .map_err(|_| "WENEED_SERVER_PERSIST_SECS required".to_owned())?
        .parse()
        .map_err(|_| "WENEED_SERVER_PERSIST_SECS must be a positive integer".to_owned())?;
    let security = std::env::var("WENEED_SERVER_SECURITY").unwrap_or_else(|_| "plain".to_owned());
    let body = std::env::var("WENEED_SERVER_BODY").unwrap_or_else(|_| "none".to_owned());
    let directory = case_dir()?;
    let sessions = (seconds / 2) as usize;
    let started = Instant::now();
    let fixture = start_server(&security, &body, sessions)?;
    let server = fixture.core.listener_addrs()[0];
    let target_port = fixture.target_address.port();
    let mut failures = 0_usize;
    let deadline = Duration::from_secs(seconds);
    for _ in 0..sessions {
        if exact_session(server, &security, &body, &fixture.public_key, target_port).is_err() {
            failures += 1;
        }
        thread::sleep(Duration::from_secs(2));
    }
    assert!(started.elapsed() >= deadline.saturating_sub(Duration::from_secs(2)));
    fixture
        .target
        .join()
        .map_err(|_| "echo target panicked".to_owned())?;
    let report = fixture.core.shutdown().map_err(err)?;
    if let Some(observation) = fixture.observation {
        observation
            .join()
            .map_err(|_| "observation panicked".to_owned())?;
    }
    let (accepted, completed, cancelled, relay_failures, worker_panics) = report_counts(&report);
    let result = json!({
        "schema": 1,
        "kind": "persistence",
        "security": security,
        "body": body,
        "seconds": seconds,
        "sessions": sessions,
        "session_failures": failures,
        "accepted": accepted,
        "completed": completed,
        "cancelled": cancelled,
        "relay_failures": relay_failures,
        "worker_panics": worker_panics,
        "cleanup_failures": report.cleanup_failures().len(),
        "shutdown_bound_exceeded": report.shutdown_bound_exceeded(),
        "elapsed_ms": started.elapsed().as_millis(),
    });
    save_json(&directory.join("result.json"), &result)?;
    if failures != 0 {
        return Err(format!("{failures} periodic sessions failed"));
    }
    if completed != sessions || relay_failures != 0 || worker_panics != 0 {
        return Err(format!(
            "server accounting mismatch: completed={completed} sessions={sessions} relay_failures={relay_failures} panics={worker_panics}"
        ));
    }
    if !report.cleanup_failures().is_empty() || report.shutdown_bound_exceeded() {
        return Err("cleanup failures or shutdown bound exceeded".to_owned());
    }
    Ok(())
}
