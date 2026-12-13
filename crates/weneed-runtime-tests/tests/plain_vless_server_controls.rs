// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! B-batch acceptance tests for the config-driven plaintext VLESS raw TCP
//! server inbound (feature `experimental-vless-raw-async`).
//!
//! Coverage: typed build rejections, policy validation, exact byte relay with
//! ordered EOF for every capability-surface body (Plain / Vision / Encryption
//! / Vision-over-Encryption), the server half-close contract (upload EOF ->
//! target `shutdown(Write)`, target EOF -> client EOF with the reverse
//! direction preserved, cancellation = whole-session `Cancelled`, 1200ms
//! delayed pairs in both directions), handshake-failure classification with
//! server survival, concurrency-gate bounds with drain-to-zero, idle
//! cancellation, rebind, and Blackhole blocking.

use std::io::{self, Read, Write};
use std::net::{Ipv4Addr, Shutdown, SocketAddr, TcpListener, TcpStream};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use weneed_config_adapter::{CoreConfigPlan, OutboundProtocolPlan, parse_native_config_json};
use weneed_routing_core::{DialError, Dialer, DomainName, FirstAddress, ResolveError, ResolveQuery, Resolver};
use weneed_vless_wire::{Address, Destination};

use weneed_runtime::{
    CancellationToken, PlainVlessServer, PlainVlessServerBuildError, PlainVlessServerPolicy,
    PlainVlessServerPolicyError, PlainVlessServerRunReport, PlainVlessServerServeError,
    VisionStream, VlessBodyMode, VlessOutboundRuntime, VlessTransport,
};

const BOUND: Duration = Duration::from_secs(15);
const DELAY: Duration = Duration::from_millis(1200);
const VLESS_UUID: &str = "00112233-4455-6677-8899-aabbccddeeff";
const BAD_UUID: &str = "00112233-4455-6677-8899-aabbccddee00";
const ENC_SECRET: [u8; 32] = [0xA5; 32];
const BASE64_TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

fn base64url(input: &[u8]) -> String {
    let mut output = String::new();
    for chunk in input.chunks(3) {
        let first = u32::from(chunk[0]);
        let second = u32::from(*chunk.get(1).unwrap_or(&0));
        let third = u32::from(*chunk.get(2).unwrap_or(&0));
        output.push(char::from(BASE64_TABLE[usize::try_from(first >> 2).unwrap()]));
        output.push(char::from(
            BASE64_TABLE[usize::try_from((first & 3) << 4 | second >> 4).unwrap()],
        ));
        if chunk.len() > 1 {
            output.push(char::from(
                BASE64_TABLE[usize::try_from((second & 15) << 2 | third >> 6).unwrap()],
            ));
        }
        if chunk.len() > 2 {
            output.push(char::from(BASE64_TABLE[usize::try_from(third & 63).unwrap()]));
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
    fn lookup(&self, _: &DomainName, _: ResolveQuery) -> Result<Vec<std::net::IpAddr>, ResolveError> {
        panic!("plaintext VLESS server tests must not perform DNS")
    }
}

struct FixedTcpDialer {
    endpoint: SocketAddr,
    calls: Arc<AtomicUsize>,
}

impl Dialer for FixedTcpDialer {
    type Connection = TcpStream;

    fn dial(&self, _: &weneed_routing_core::Destination) -> Result<Self::Connection, DialError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        TcpStream::connect(self.endpoint).map_err(|error| DialError::new(error.to_string()))
    }
}

fn policy() -> PlainVlessServerPolicy {
    PlainVlessServerPolicy::new(8, 4, Duration::from_millis(10)).unwrap()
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
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                assert!(Instant::now() < deadline, "fixture accept deadline");
                thread::sleep(Duration::from_millis(5));
            }
            Err(error) => panic!("fixture accept: {error}"),
        }
    }
}

/// Returns one currently-free loopback port. The reservation is released
/// before the server binds (the established fixture pattern in this tree).
fn free_port() -> u16 {
    let reservation = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    reservation.local_addr().unwrap().port()
}

fn server_json(
    port: u16,
    flow: Option<&str>,
    decryption: Option<serde_json::Value>,
    reject: bool,
) -> String {
    let mut user = serde_json::json!({"uuid": VLESS_UUID});
    if let Some(flow) = flow {
        user["flow"] = serde_json::json!(flow);
    }
    let mut settings = serde_json::json!({"users": [user]});
    if let Some(decryption) = decryption {
        settings["decryption"] = decryption;
    }
    let route = if reject {
        serde_json::json!({"rules": [{"action": {"type": "reject"}}]})
    } else {
        serde_json::json!({"final": "direct"})
    };
    serde_json::json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "inbound": [{
            "tag": "server",
            "protocol": "vless",
            "listen": {"address": "127.0.0.1", "port": port},
            "settings": settings,
            "transport": {"type": "tcp"},
            "security": {"type": "none"}
        }],
        "outbound": [{"tag": "direct", "protocol": "direct"}],
        "route": route
    })
    .to_string()
}

fn vless_outbound_runtime(
    server: SocketAddr,
    id: &str,
    flow: Option<&str>,
    encryption: Option<serde_json::Value>,
) -> VlessOutboundRuntime {
    let mut settings = serde_json::json!({"uuid": id});
    if let Some(flow) = flow {
        settings["flow"] = serde_json::json!(flow);
    }
    if let Some(encryption) = encryption {
        settings["encryption"] = encryption;
    }
    let core = parse_native_config_json(
        &serde_json::json!({
            "general": {"schema": {"major": 1, "minor": 0}},
            "inbound": [{
                "tag": "local",
                "protocol": "socks",
                "listen": {"address": "127.0.0.1", "port": 1},
                "settings": {"versions": ["5"], "udpRelay": false}
            }],
            "outbound": [{
                "tag": "out",
                "protocol": "vless",
                "server": {"address": server.ip().to_string(), "port": server.port()},
                "settings": settings,
                "transport": {"type": "tcp"},
                "security": {"type": "none"}
            }],
            "route": {"final": "out"}
        })
        .to_string(),
    )
    .unwrap();
    let OutboundProtocolPlan::Vless(vless) = core.outbounds()[0].protocol() else {
        panic!("expected vless outbound");
    };
    VlessOutboundRuntime::from_plan(vless).unwrap()
}

type TestServer = PlainVlessServer<NoLocalDns, FixedTcpDialer, FirstAddress>;

fn build_server(
    plan: &CoreConfigPlan,
    target: SocketAddr,
    calls: Arc<AtomicUsize>,
    policy: PlainVlessServerPolicy,
) -> TestServer {
    PlainVlessServer::from_plan(
        &plan.inbounds()[0],
        plan.outbounds(),
        plan.routing(),
        NoLocalDns,
        FixedTcpDialer {
            endpoint: target,
            calls,
        },
        FirstAddress,
        policy,
    )
    .unwrap()
}

struct RunningServer {
    address: SocketAddr,
    cancellation: CancellationToken,
    owner: JoinHandle<Result<PlainVlessServerRunReport, PlainVlessServerServeError>>,
}

impl RunningServer {
    fn stop(self) -> PlainVlessServerRunReport {
        self.cancellation.cancel();
        self.owner
            .join()
            .expect("server owner thread panicked")
            .expect("server serve failed")
    }
}

fn start_server(server: TestServer) -> RunningServer {
    let address = server.local_addr().unwrap();
    let cancellation = CancellationToken::new();
    let owner_cancellation = cancellation.clone();
    let owner = thread::spawn(move || {
        let observer = server.observer();
        server.serve_async(&owner_cancellation, Duration::from_secs(5), &observer)
    });
    RunningServer {
        address,
        cancellation,
        owner,
    }
}

/// One scripted blocking VLESS client over plaintext TCP, driven through the
/// production outbound codec.
enum ScriptedBody {
    Plain(VlessTransport<TcpStream>),
    Vision(Box<VisionStream<VlessTransport<TcpStream>>>, TcpStream),
}

impl ScriptedBody {
    fn close_write(&mut self) -> io::Result<()> {
        match self {
            Self::Plain(transport) => {
                transport.flush()?;
                transport.get_mut().shutdown(Shutdown::Write)
            }
            Self::Vision(stream, shutdown_socket) => {
                stream.flush()?;
                shutdown_socket.shutdown(Shutdown::Write)
            }
        }
    }
}

impl Read for ScriptedBody {
    fn read(&mut self, output: &mut [u8]) -> io::Result<usize> {
        match self {
            Self::Plain(transport) => transport.read(output),
            Self::Vision(stream, _) => stream.read(output),
        }
    }
}

impl Write for ScriptedBody {
    fn write(&mut self, input: &[u8]) -> io::Result<usize> {
        match self {
            Self::Plain(transport) => transport.write(input),
            Self::Vision(stream, _) => stream.write(input),
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        match self {
            Self::Plain(transport) => transport.flush(),
            Self::Vision(stream, _) => stream.flush(),
        }
    }
}

fn scripted_client(
    server: SocketAddr,
    target_port: u16,
    id: &str,
    flow: Option<&str>,
    encryption: Option<serde_json::Value>,
) -> ScriptedBody {
    let outbound = vless_outbound_runtime(server, id, flow, encryption);
    let socket = TcpStream::connect(server).unwrap();
    bounded(&socket);
    let pending = outbound
        .send_request(
            socket,
            Destination {
                port: target_port,
                address: Address::Ipv4(Ipv4Addr::LOCALHOST),
            },
        )
        .unwrap();
    let body_mode = pending.body_mode();
    let established = pending.read_response().unwrap();
    let inner = established.into_inner();
    match body_mode {
        VlessBodyMode::Plain => ScriptedBody::Plain(inner),
        VlessBodyMode::Vision { user_id } => {
            // A cloned handle shares the same TCP socket, so this retains the real
            // write shutdown after flushing Vision without private wrapper access.
            let shutdown_socket = inner.get_ref().try_clone().unwrap();
            ScriptedBody::Vision(Box::new(VisionStream::client(inner, user_id)), shutdown_socket)
        }
    }
}

fn target_echo_exact(listener: &TcpListener, upload: &[u8], reply: &[u8]) {
    let mut socket = accept(listener);
    let mut received = Vec::new();
    socket.read_to_end(&mut received).unwrap();
    assert_eq!(received, upload);
    socket.write_all(reply).unwrap();
    socket.shutdown(Shutdown::Write).unwrap();
    let mut trailing = Vec::new();
    socket.read_to_end(&mut trailing).unwrap();
    assert_eq!(trailing, Vec::<u8>::new());
}

#[test]
fn plain_server_policy_validation() {
    assert_eq!(
        PlainVlessServerPolicy::new(0, 1, Duration::from_millis(10)).unwrap_err(),
        PlainVlessServerPolicyError::ZeroActiveConnections
    );
    assert_eq!(
        PlainVlessServerPolicy::new(1, 0, Duration::from_millis(10)).unwrap_err(),
        PlainVlessServerPolicyError::ZeroPendingHandshakes
    );
    assert_eq!(
        PlainVlessServerPolicy::new(1, 2, Duration::from_millis(10)).unwrap_err(),
        PlainVlessServerPolicyError::HandshakeLimitExceedsConnectionLimit {
            handshakes: 2,
            connections: 1,
        }
    );
    assert_eq!(
        PlainVlessServerPolicy::new(1, 1, Duration::ZERO).unwrap_err(),
        PlainVlessServerPolicyError::ZeroCancellationPoll
    );
    assert_eq!(policy().handshake_timeout(), None);
    assert_eq!(
        policy().with_handshake_timeout(Duration::ZERO).unwrap_err(),
        PlainVlessServerPolicyError::ZeroHandshakeTimeout,
    );
}

#[test]
fn plain_server_handshake_deadline_releases_pending_admission() {
    let target = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let target_address = target.local_addr().unwrap();
    let target_owner = thread::spawn(move || {
        let mut socket = accept(&target);
        let mut upload = Vec::new();
        socket.read_to_end(&mut upload).unwrap();
        assert_eq!(upload, b"after-timeout");
        socket.write_all(b"ok").unwrap();
        socket.shutdown(Shutdown::Write).unwrap();
    });
    let plan = parse_native_config_json(&server_json(free_port(), None, None, false)).unwrap();
    let policy = PlainVlessServerPolicy::new(2, 1, Duration::from_millis(10)).unwrap()
        .with_handshake_timeout(Duration::from_millis(300)).unwrap();
    let running = start_server(build_server(
        &plan, target_address, Arc::new(AtomicUsize::new(0)), policy,
    ));
    let mut idle = TcpStream::connect(running.address).unwrap();
    idle.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
    let mut byte = [0];
    let idle_result = idle.read(&mut byte);
    drop(idle);
    // A second valid connection proves the failed handshake returned its
    // pending reservation, rather than merely bounding total allocations.
    let mut client = scripted_client(running.address, target_address.port(), VLESS_UUID, None, None);
    // Established sessions retain the pre-existing independent half-close
    // contract after the handshake budget has expired.
    thread::sleep(Duration::from_millis(450));
    client.write_all(b"after-timeout").unwrap();
    client.close_write().unwrap();
    let mut reply = Vec::new();
    client.read_to_end(&mut reply).unwrap();
    drop(client);
    target_owner.join().unwrap();
    let report = running.stop();
    assert!(matches!(idle_result, Ok(0)), "idle handshake was not closed on its deadline: {idle_result:?}");
    assert_eq!(reply, b"ok");
    assert_eq!(report.handshake_failures(), 1);
    assert_eq!(report.handshakes_cancelled(), 0);
    assert_eq!(report.sessions_completed(), 1);
    assert_eq!(report.relay_failures(), 0);
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "tests all typed PlainVlessServer build rejection cases with full native JSON fixtures"
)]
fn plain_server_build_typed_rejections() {
    let port = free_port();
    let target = SocketAddr::from((Ipv4Addr::LOCALHOST, 9));
    let build = |json: String| {
        let plan = parse_native_config_json(&json).unwrap();
        PlainVlessServer::from_plan(
            &plan.inbounds()[0],
            plan.outbounds(),
            plan.routing(),
            NoLocalDns,
            FixedTcpDialer {
                endpoint: target,
                calls: Arc::new(AtomicUsize::new(0)),
            },
            FirstAddress,
            policy(),
        )
    };
    // A SOCKS inbound is not a VLESS server inbound.
    let socks = serde_json::json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "inbound": [{
            "tag": "local",
            "protocol": "socks",
            "listen": {"address": "127.0.0.1", "port": port},
            "settings": {"versions": ["5"], "udpRelay": false}
        }],
        "outbound": [{"tag": "direct", "protocol": "direct"}],
        "route": {"final": "direct"}
    })
    .to_string();
    assert!(matches!(
        build(socks).err(),
        Some(PlainVlessServerBuildError::UnsupportedInboundProtocol)
    ));
    // Port zero is rejected during native config validation; an internal-only
    // listener without a direct TCP port is not an explicit listener shape.
    let zero_port = server_json(0, None, None, false);
    assert!(parse_native_config_json(&zero_port).is_err());
    let no_listen = serde_json::json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "inbound": [
            {
                "tag": "server",
                "protocol": "vless",
                "settings": {"users": [{"uuid": VLESS_UUID}]}
            },
            {
                "tag": "front",
                "protocol": "socks",
                "listen": {"address": "127.0.0.1", "port": port},
                "detour": "server",
                "settings": {"versions": ["5"], "udpRelay": false}
            }
        ],
        "outbound": [{"tag": "direct", "protocol": "direct"}],
        "route": {"final": "direct"}
    })
    .to_string();
    assert!(matches!(
        build(no_listen).err(),
        Some(PlainVlessServerBuildError::UnsupportedListenShape)
    ));
    // A non-TCP stream transport is rejected.
    let xhttp = serde_json::json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "inbound": [{
            "tag": "server",
            "protocol": "vless",
            "listen": {"address": "127.0.0.1", "port": port},
            "settings": {"users": [{"uuid": VLESS_UUID}]},
            "transport": {"type": "xhttp", "settings": {"path": "/xhttp/", "mode": "auto"}},
            "security": {"type": "none"}
        }],
        "outbound": [{"tag": "direct", "protocol": "direct"}],
        "route": {"final": "direct"}
    })
    .to_string();
    assert!(matches!(
        build(xhttp).err(),
        Some(PlainVlessServerBuildError::UnsupportedStreamNetwork)
    ));
    // Reality security is redirected to the Reality server form.
    let reality = serde_json::json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "inbound": [{
            "tag": "server",
            "protocol": "vless",
            "listen": {"address": "127.0.0.1", "port": port},
            "settings": {"users": [{"uuid": VLESS_UUID}]},
            "transport": {"type": "tcp"},
            "security": {
                "type": "reality",
                "settings": {
                    "dest": "www.microsoft.com:443",
                    "serverNames": ["www.microsoft.com"],
                    "privateKey": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
                    "shortIds": ["1020304050607080"]
                }
            }
        }],
        "outbound": [{"tag": "direct", "protocol": "direct"}],
        "route": {"final": "direct"}
    })
    .to_string();
    assert!(matches!(
        build(reality).err(),
        Some(PlainVlessServerBuildError::RealitySecurityUsesRealityServerForm)
    ));
    // Missing outbounds fail through the shared service constructor.
    let valid_plan = parse_native_config_json(&server_json(port, None, None, false)).unwrap();
    let no_outbound = PlainVlessServer::from_plan(
        &valid_plan.inbounds()[0],
        &[],
        None,
        NoLocalDns,
        FixedTcpDialer {
            endpoint: target,
            calls: Arc::new(AtomicUsize::new(0)),
        },
        FirstAddress,
        policy(),
    );
    assert!(matches!(
        no_outbound.err(),
        Some(PlainVlessServerBuildError::Service(_))
    ));
}

/// Runs one full exact-byte session over the requested body shape and asserts
/// ordered EOF in both directions plus a clean report and rebind.
fn exact_session(
    flow: Option<&str>,
    decryption: Option<serde_json::Value>,
    encryption: Option<serde_json::Value>,
) {
    let target = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let target_address = target.local_addr().unwrap();
    let target_owner = thread::spawn(move || {
        target_echo_exact(&target, b"server-inbound-upload", b"server-inbound-download");
    });
    let port = free_port();
    let json = server_json(port, flow, decryption, false);
    let plan = parse_native_config_json(&json).unwrap();
    let server = build_server(&plan, target_address, Arc::new(AtomicUsize::new(0)), policy());
    let running = start_server(server);
    let mut client = scripted_client(running.address, target_address.port(), VLESS_UUID, flow, encryption);
    client.write_all(b"server-inbound-upload").unwrap();
    client.close_write().unwrap();
    let mut reply = Vec::new();
    client.read_to_end(&mut reply).unwrap();
    assert_eq!(reply, b"server-inbound-download");
    drop(client);
    target_owner.join().unwrap();
    let report = running.stop();
    assert_eq!(report.accepted_connections(), 1);
    assert_eq!(report.sessions_started(), 1);
    assert_eq!(report.sessions_completed(), 1);
    assert_eq!(report.sessions_cancelled(), 0);
    assert_eq!(report.sessions_blocked(), 0);
    assert_eq!(report.handshake_failures(), 0);
    assert_eq!(report.dispatch_failures(), 0);
    assert_eq!(report.relay_failures(), 0);
    assert_eq!(report.worker_panics(), 0);
    assert_eq!(report.peak_active_connections(), 1);
    assert!(report.peak_pending_handshakes() >= 1);
    // The listener is gone: rebinding the same port succeeds immediately.
    let rebound = TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, port))).unwrap();
    drop(rebound);
}

#[test]
fn plain_server_plain_body_exact_and_ordered_eof() {
    exact_session(None, None, None);
}

#[test]
fn plain_server_vision_without_encryption_or_tls_is_rejected_by_native_config() {
    assert!(parse_native_config_json(&server_json(free_port(), Some("vision"), None, false)).is_err());
}

#[test]
fn plain_server_encrypted_body_exact_and_ordered_eof() {
    exact_session(
        None,
        Some(server_decryption_value()),
        Some(client_encryption_value()),
    );
}

#[test]
fn plain_server_encrypted_vision_body_exact_and_ordered_eof() {
    exact_session(
        Some("vision"),
        Some(server_decryption_value()),
        Some(client_encryption_value()),
    );
}

#[test]
fn plain_server_upload_eof_delayed_reply_survives_beyond_one_second() {
    let target = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let target_address = target.local_addr().unwrap();
    let target_owner = thread::spawn(move || {
        let mut socket = accept(&target);
        let mut received = Vec::new();
        socket.read_to_end(&mut received).unwrap();
        assert_eq!(received, b"tail");
        thread::sleep(DELAY);
        socket.write_all(b"delayed-reply").unwrap();
        socket.shutdown(Shutdown::Write).unwrap();
    });
    let port = free_port();
    let plan = parse_native_config_json(&server_json(port, None, None, false)).unwrap();
    let server = build_server(&plan, target_address, Arc::new(AtomicUsize::new(0)), policy());
    let running = start_server(server);
    let mut client = scripted_client(running.address, target_address.port(), VLESS_UUID, None, None);
    client.write_all(b"tail").unwrap();
    let started = Instant::now();
    client.close_write().unwrap();
    let mut reply = Vec::new();
    client.read_to_end(&mut reply).unwrap();
    assert_eq!(reply, b"delayed-reply");
    assert!(started.elapsed() >= DELAY);
    drop(client);
    target_owner.join().unwrap();
    let report = running.stop();
    assert_eq!(report.sessions_completed(), 1);
    assert_eq!(report.relay_failures(), 0);
}

#[test]
fn plain_server_download_eof_delayed_upload_survives_beyond_one_second() {
    let target = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let target_address = target.local_addr().unwrap();
    let target_owner = thread::spawn(move || {
        let mut socket = accept(&target);
        socket.write_all(b"down").unwrap();
        socket.shutdown(Shutdown::Write).unwrap();
        let mut upload = Vec::new();
        socket.read_to_end(&mut upload).unwrap();
        assert_eq!(upload, b"late-upload");
    });
    let port = free_port();
    let plan = parse_native_config_json(&server_json(port, None, None, false)).unwrap();
    let server = build_server(&plan, target_address, Arc::new(AtomicUsize::new(0)), policy());
    let running = start_server(server);
    let mut client = scripted_client(running.address, target_address.port(), VLESS_UUID, None, None);
    let started = Instant::now();
    let mut down = Vec::new();
    client.read_to_end(&mut down).unwrap();
    assert_eq!(down, b"down");
    thread::sleep(DELAY);
    client.write_all(b"late-upload").unwrap();
    client.close_write().unwrap();
    assert!(started.elapsed() >= DELAY);
    drop(client);
    target_owner.join().unwrap();
    let report = running.stop();
    assert_eq!(report.sessions_completed(), 1);
    assert_eq!(report.relay_failures(), 0);
}

#[test]
fn plain_server_vision_upload_eof_delayed_reply_survives_beyond_one_second() {
    let target = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let target_address = target.local_addr().unwrap();
    let target_owner = thread::spawn(move || {
        let mut socket = accept(&target);
        let mut received = Vec::new();
        socket.read_to_end(&mut received).unwrap();
        assert_eq!(received, b"tail");
        thread::sleep(DELAY);
        socket.write_all(b"delayed-reply").unwrap();
        socket.shutdown(Shutdown::Write).unwrap();
    });
    let port = free_port();
    let plan = parse_native_config_json(&server_json(
        port,
        Some("vision"),
        Some(server_decryption_value()),
        false,
    ))
    .unwrap();
    let server = build_server(&plan, target_address, Arc::new(AtomicUsize::new(0)), policy());
    let running = start_server(server);
    let mut client = scripted_client(
        running.address,
        target_address.port(),
        VLESS_UUID,
        Some("vision"),
        Some(client_encryption_value()),
    );
    client.write_all(b"tail").unwrap();
    let started = Instant::now();
    client.close_write().unwrap();
    let mut reply = Vec::new();
    client.read_to_end(&mut reply).unwrap();
    assert_eq!(reply, b"delayed-reply");
    assert!(started.elapsed() >= DELAY);
    drop(client);
    target_owner.join().unwrap();
    let report = running.stop();
    assert_eq!(report.sessions_completed(), 1);
    assert_eq!(report.relay_failures(), 0);
}

#[test]
fn plain_server_vision_download_eof_delayed_upload_survives_beyond_one_second() {
    let target = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let target_address = target.local_addr().unwrap();
    let target_owner = thread::spawn(move || {
        let mut socket = accept(&target);
        socket.write_all(b"down").unwrap();
        socket.shutdown(Shutdown::Write).unwrap();
        let mut upload = Vec::new();
        socket.read_to_end(&mut upload).unwrap();
        assert_eq!(upload, b"late-upload");
    });
    let port = free_port();
    let plan = parse_native_config_json(&server_json(
        port,
        Some("vision"),
        Some(server_decryption_value()),
        false,
    ))
    .unwrap();
    let server = build_server(&plan, target_address, Arc::new(AtomicUsize::new(0)), policy());
    let running = start_server(server);
    let mut client = scripted_client(
        running.address,
        target_address.port(),
        VLESS_UUID,
        Some("vision"),
        Some(client_encryption_value()),
    );
    let started = Instant::now();
    let mut down = Vec::new();
    client.read_to_end(&mut down).unwrap();
    assert_eq!(down, b"down");
    // C2 liveness regression line: the download EOF must arrive promptly; the
    // delivered relay keeps this at one poll cycle, never seconds.
    assert!(started.elapsed() <= Duration::from_secs(10));
    thread::sleep(DELAY);
    client.write_all(b"late-upload").unwrap();
    client.close_write().unwrap();
    assert!(started.elapsed() >= DELAY);
    drop(client);
    target_owner.join().unwrap();
    let report = running.stop();
    assert_eq!(report.sessions_completed(), 1);
    assert_eq!(report.relay_failures(), 0);
}

#[test]
fn plain_server_cancel_is_whole_session_not_half_close() {
    let target = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let target_address = target.local_addr().unwrap();
    let target_owner = thread::spawn(move || {
        let mut socket = accept(&target);
        let mut buffer = [0_u8; 1024];
        // The parked session ends when the cancelled server drops the relay.
        let _ = socket.read(&mut buffer);
    });
    let port = free_port();
    let plan = parse_native_config_json(&server_json(port, None, None, false)).unwrap();
    let server = build_server(&plan, target_address, Arc::new(AtomicUsize::new(0)), policy());
    let running = start_server(server);
    let mut client = scripted_client(running.address, target_address.port(), VLESS_UUID, None, None);
    client.write_all(b"parked").unwrap();
    // Let the session establish before cancelling mid-stream.
    thread::sleep(Duration::from_millis(200));
    let report = running.stop();
    assert_eq!(report.sessions_started(), 1);
    assert_eq!(report.sessions_cancelled(), 1);
    assert_eq!(report.sessions_completed(), 0);
    assert_eq!(report.relay_failures(), 0);
    // Cancellation is a whole-session teardown: the client observes a prompt
    // close (EOF or reset), never a fabricated clean half-close.
    let mut buffer = [0_u8; 16];
    let outcome = client.read(&mut buffer);
    assert!(matches!(outcome, Ok(0) | Err(_)));
    drop(client);
    target_owner.join().unwrap();
}

fn cancel_after_upload_eof(flow: Option<&str>, encrypted: bool) {
    let target = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let target_address = target.local_addr().unwrap();
    let plan = parse_native_config_json(&server_json(
        free_port(),
        flow,
        encrypted.then(server_decryption_value),
        false,
    ))
    .unwrap();
    let server = build_server(&plan, target_address, Arc::new(AtomicUsize::new(0)), policy());
    let running = start_server(server);
    let mut client = scripted_client(
        running.address,
        target_address.port(),
        VLESS_UUID,
        flow,
        encrypted.then(client_encryption_value),
    );
    let mut target_socket = accept(&target);
    client.write_all(b"tail-before-cancel").unwrap();
    client.close_write().unwrap();
    let mut upload = Vec::new();
    target_socket.read_to_end(&mut upload).unwrap();
    assert_eq!(upload, b"tail-before-cancel");
    // The observed FIN proves uplink EOF occurred. Keep the target's other
    // direction open and silent: cancellation must not depend on another byte
    // or EOF arriving from it, or on the already-finished uplink polling.
    running.cancellation.cancel();
    let deadline = Instant::now() + Duration::from_secs(3);
    while !running.owner.is_finished() && Instant::now() < deadline {
        thread::sleep(Duration::from_millis(5));
    }
    let finished_before_target_close = running.owner.is_finished();
    // Release the fixture even on regression, so a failed assertion never
    // leaves the server owner stuck in join.
    drop(target_socket);
    drop(client);
    let report = running.stop();
    assert!(finished_before_target_close, "cancel waited for target EOF after upload EOF");
    assert_eq!(report.sessions_started(), 1);
    assert_eq!(report.sessions_cancelled(), 1);
    assert_eq!(report.sessions_completed(), 0);
    assert_eq!(report.relay_failures(), 0);
}

#[test]
fn plain_server_cancel_after_upload_eof_with_silent_target() {
    cancel_after_upload_eof(None, false);
}

#[test]
fn plain_server_encrypted_cancel_after_upload_eof_with_silent_target() {
    cancel_after_upload_eof(None, true);
}

#[test]
fn plain_server_vision_encrypted_cancel_after_upload_eof_with_silent_target() {
    cancel_after_upload_eof(Some("vision"), true);
}

#[test]
fn plain_server_bad_uuid_is_handshake_failure_and_server_survives() {
    let target = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let target_address = target.local_addr().unwrap();
    let target_owner = thread::spawn(move || {
        target_echo_exact(&target, b"up", b"down");
    });
    let port = free_port();
    let plan = parse_native_config_json(&server_json(port, None, None, false)).unwrap();
    let server = build_server(&plan, target_address, Arc::new(AtomicUsize::new(0)), policy());
    let running = start_server(server);
    // An unknown UUID is rejected at VLESS authentication.
    let socket = TcpStream::connect(running.address).unwrap();
    bounded(&socket);
    let outbound = vless_outbound_runtime(running.address, BAD_UUID, None, None);
    let pending = outbound
        .send_request(
            socket,
            Destination {
                port: target_address.port(),
                address: Address::Ipv4(Ipv4Addr::LOCALHOST),
            },
        )
        .unwrap();
    assert!(pending.read_response().is_err());
    // The same listener keeps serving: one good session completes afterwards.
    let mut client = scripted_client(running.address, target_address.port(), VLESS_UUID, None, None);
    client.write_all(b"up").unwrap();
    client.close_write().unwrap();
    let mut reply = Vec::new();
    client.read_to_end(&mut reply).unwrap();
    assert_eq!(reply, b"down");
    drop(client);
    target_owner.join().unwrap();
    let report = running.stop();
    assert_eq!(report.accepted_connections(), 2);
    assert_eq!(report.handshake_failures(), 1);
    assert!(report.first_handshake_failure().is_some());
    assert_eq!(report.sessions_completed(), 1);
    assert_eq!(report.relay_failures(), 0);
}

#[test]
fn plain_server_concurrency_gate_bounds_active_and_drains_zero() {
    let target = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let target_address = target.local_addr().unwrap();
    let target_owner = thread::spawn(move || {
        let first = accept(&target);
        let second = accept(&target);
        // Park both relay targets until the server cancels the sessions.
        let mut buffer = [0_u8; 16];
        let mut first = first;
        let mut second = second;
        let _ = first.read(&mut buffer);
        let _ = second.read(&mut buffer);
    });
    let port = free_port();
    let plan = parse_native_config_json(&server_json(port, None, None, false)).unwrap();
    let gate_policy = PlainVlessServerPolicy::new(2, 2, Duration::from_millis(10)).unwrap();
    let calls = Arc::new(AtomicUsize::new(0));
    let server = build_server(&plan, target_address, Arc::clone(&calls), gate_policy);
    let running = start_server(server);
    let mut first = scripted_client(running.address, target_address.port(), VLESS_UUID, None, None);
    let mut second = scripted_client(running.address, target_address.port(), VLESS_UUID, None, None);
    first.write_all(b"park-1").unwrap();
    second.write_all(b"park-2").unwrap();
    // Both budgets are full: a third connection waits in the kernel backlog
    // and never receives a VLESS response.
    let third = TcpStream::connect(running.address).unwrap();
    third
        .set_read_timeout(Some(Duration::from_millis(600)))
        .unwrap();
    let mut third = third;
    let outbound_third = vless_outbound_runtime(running.address, VLESS_UUID, None, None);
    let _pending = outbound_third
        .send_request(
            third.try_clone().unwrap(),
            Destination {
                port: target_address.port(),
                address: Address::Ipv4(Ipv4Addr::LOCALHOST),
            },
        )
        .unwrap();
    let mut response = [0_u8; 2];
    assert!(
        third.read(&mut response).is_err(),
        "a gated-backlog connection must not receive a VLESS response"
    );
    assert_eq!(calls.load(Ordering::SeqCst), 2);
    drop(third);
    let report = running.stop();
    assert_eq!(report.accepted_connections(), 2);
    assert_eq!(report.peak_active_connections(), 2);
    assert_eq!(report.sessions_cancelled(), 2);
    assert_eq!(report.sessions_completed(), 0);
    assert_eq!(report.worker_panics(), 0);
    drop(first);
    drop(second);
    target_owner.join().unwrap();
}

#[test]
fn plain_server_listener_cancel_with_zero_connections_and_rebind() {
    let port = free_port();
    let target = SocketAddr::from((Ipv4Addr::LOCALHOST, 9));
    let plan = parse_native_config_json(&server_json(port, None, None, false)).unwrap();
    let server = build_server(&plan, target, Arc::new(AtomicUsize::new(0)), policy());
    let running = start_server(server);
    thread::sleep(Duration::from_millis(100));
    let report = running.stop();
    assert_eq!(report.accepted_connections(), 0);
    assert_eq!(report.sessions_started(), 0);
    assert_eq!(report.worker_panics(), 0);
    let rebound = TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, port))).unwrap();
    drop(rebound);
}

#[test]
fn plain_server_blackhole_outbound_is_blocked() {
    let port = free_port();
    let plan = parse_native_config_json(&server_json(port, None, None, true)).unwrap();
    let unused_target = SocketAddr::from((Ipv4Addr::LOCALHOST, 9));
    let server = build_server(&plan, unused_target, Arc::new(AtomicUsize::new(0)), policy());
    let running = start_server(server);
    let socket = TcpStream::connect(running.address).unwrap();
    bounded(&socket);
    let outbound = vless_outbound_runtime(running.address, VLESS_UUID, None, None);
    let pending = outbound
        .send_request(
            socket,
            Destination {
                port: 443,
                address: Address::Ipv4(Ipv4Addr::LOCALHOST),
            },
        )
        .unwrap();
    // Blackhole rejects without responding: the response read ends in error.
    assert!(pending.read_response().is_err());
    let report = running.stop();
    assert_eq!(report.sessions_blocked(), 1);
    assert_eq!(report.sessions_completed(), 0);
    assert_eq!(report.relay_failures(), 0);
}
