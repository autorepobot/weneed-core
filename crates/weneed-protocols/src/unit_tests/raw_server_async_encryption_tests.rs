// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Async encrypted plaintext raw server tests.
//!
//! The plaintext raw composition drives VLESS Encryption (no
//! Vision) on the shared async engine. Coverage: exact sessions across xor
//! modes and round trips, ticket resume on one server, byte-exact replay and
//! unknown-ticket rejection with its written refusal, fragmented client
//! writes, truncated/empty handshake inputs, split-half full-duplex relay
//! after the response commit, delayed-EOF ordering, typed cancellation at
//! every phase, the shared establishment deadline, and the typed rejection
//! of decrypted accept on a non-encrypted inbound. The Reality composition
//! and the engine-selection matrix live in `core_host_raw_server_tests`.

use std::io::{self, Read, Write};
use std::net::{Ipv4Addr, Shutdown, SocketAddr, TcpListener, TcpStream};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use weneed_reality_server_flight::CancellationToken;
use tokio::io::{AsyncReadExt, AsyncWrite, AsyncWriteExt};
use weneed_config_adapter::{CoreConfigPlan, OutboundProtocolPlan, parse_native_config_json};
use weneed_routing_core::{
    DialError, Dialer, DomainName, FirstAddress, ResolveError, ResolveQuery, Resolver,
};
use weneed_vless_encryption::{
    CLIENT_ONE_RTT_SERVER_PREFIX_LEN, ClientHandshakeStart, HandshakeError, ServerHandshakePrelude,
    ServerZeroRttPending, SystemRandom,
};
use weneed_vless_session::{Account, OutboundSession, RequestMetadata};
use weneed_vless_wire::{Address, Command, Destination, HeaderAddons};

use crate::encryption_server_async_buffer::EncryptionServerBufferState;
use crate::plain_vless_server::{
    PlainVlessServer, PlainVlessServerPolicy, PlainVlessServerRunReport, PlainVlessServerServeError,
};
use crate::raw_server_async_observe::{RawServerAsyncObserver, RawServerAsyncSnapshot};
use crate::raw_server_async_session::is_raw_async_cancellation;
use weneed_stream_transport::vless_encryption_handshake::{
    ClientEncryptionRuntime, EncryptionRuntimeError, ServerEncryptionRuntime,
};
use crate::vless_encryption_server_async::{
    ENCRYPTED_READ_FILL_BYTES, EncryptedServerHalves, HEADER_READ_BOUND_BYTES,
    ServerEncryptionHandshakeError, ServerEncryptionHandshakeMode, encryption_server_handshake,
    read_encrypted_request, send_encrypted_response, split_encrypted_session,
};
use crate::{VlessBodyMode, VlessInboundRuntime, VlessOutboundRuntime};

const BOUND: Duration = Duration::from_secs(15);
const DELAY: Duration = Duration::from_millis(1200);
const VLESS_UUID: &str = "00112233-4455-6677-8899-aabbccddeeff";
const UUID_BYTES: [u8; 16] = [
    0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee,
    0xff,
];
const ENC_SECRET: [u8; 32] = [0xA5; 32];
const WRONG_SECRET: [u8; 32] = [0x5A; 32];
const BASE64_TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
const XOR_MODES: [&str; 3] = ["native", "xorpub", "random"];

#[path = "raw_server_async_encryption_capacity_tests.rs"]
mod capacity;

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

fn enc_public(secret: &[u8; 32]) -> String {
    base64url(&weneed_vless_encryption::x25519_public_key(secret).unwrap())
}

fn client_encryption_value(rtt: &str, xor: &str, secret: &[u8; 32]) -> serde_json::Value {
    serde_json::json!({
        "scheme": "mlkem768x25519plus",
        "mode": xor,
        "rtt": rtt,
        "publicKeys": [enc_public(secret)],
        "padding": [{"probability": 100, "minBytes": 35, "maxBytes": 35}]
    })
}

fn server_decryption_value(xor: &str) -> serde_json::Value {
    serde_json::json!({
        "scheme": "mlkem768x25519plus",
        "mode": xor,
        "privateKeys": [base64url(&ENC_SECRET)],
        "ticketSecs": 60,
        "padding": [{"probability": 100, "minBytes": 35, "maxBytes": 35}]
    })
}
struct NoLocalDns;

impl Resolver for NoLocalDns {
    fn lookup(&self, _: &DomainName, _: ResolveQuery) -> Result<Vec<std::net::IpAddr>, ResolveError> {
        panic!("encrypted async server tests must not perform DNS")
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
    let (socket, _) = listener.accept().unwrap();
    bounded(&socket);
    socket
}

// Only used to validate the plan. The fixture binds once and uses local_addr().
const PLAN_PORT: u16 = 1443;

fn server_json(port: u16, decryption: Option<serde_json::Value>) -> String {
    let mut settings = serde_json::json!({
        "users": [{"uuid": VLESS_UUID}]
    });
    if let Some(decryption) = decryption {
        settings["decryption"] = decryption;
    }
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
        "route": {"final": "direct"}
    })
    .to_string()
}

type TestServer = PlainVlessServer<NoLocalDns, FixedTcpDialer, FirstAddress>;

fn build_server(
    plan: &CoreConfigPlan,
    target: SocketAddr,
    calls: Arc<AtomicUsize>,
    policy: PlainVlessServerPolicy,
) -> TestServer {
    PlainVlessServer::prepare_plan(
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
    .and_then(super::plain_vless_server::PreparedPlainVlessServer::bind_ephemeral_for_test)
    .unwrap()
}

struct RunningAsyncServer {
    address: SocketAddr,
    cancellation: CancellationToken,
    observer: RawServerAsyncObserver,
    owner: JoinHandle<Result<PlainVlessServerRunReport, PlainVlessServerServeError>>,
}

impl RunningAsyncServer {
    fn stop(self) -> RawServerAsyncSnapshot {
        self.cancellation.cancel();
        self.owner
            .join()
            .expect("async server owner thread panicked")
            .expect("async server serve failed");
        self.observer.snapshot()
    }
}

fn start_server(server: TestServer) -> RunningAsyncServer {
    let address = server.local_addr().unwrap();
    let cancellation = CancellationToken::new();
    let observer = RawServerAsyncObserver::new(8, 4);
    let owner_cancellation = cancellation.clone();
    let owner_observer = observer.clone();
    let owner = thread::spawn(move || {
        server.serve_async(&owner_cancellation, Duration::from_secs(5), &owner_observer)
    });
    RunningAsyncServer {
        address,
        cancellation,
        observer,
        owner,
    }
}

/// Runs one encrypted server until `drive` finishes, then stops it and
/// returns the final observer snapshot.
fn run_with_server(
    xor: &str,
    server_policy: PlainVlessServerPolicy,
    target: SocketAddr,
    drive: impl FnOnce(SocketAddr),
) -> (RawServerAsyncSnapshot, Arc<AtomicUsize>) {
    let plan = parse_native_config_json(&server_json(PLAN_PORT, Some(server_decryption_value(xor)))).unwrap();
    let calls = Arc::new(AtomicUsize::new(0));
    let server = build_server(&plan, target, Arc::clone(&calls), server_policy);
    let running = start_server(server);
    drive(running.address);
    (running.stop(), calls)
}

/// Post-stop invariants every test in this file relies on: the shared
/// runtime drained every task, permit and gauge pair exactly.
fn assert_drained(snapshot: &RawServerAsyncSnapshot) {
    assert_eq!((snapshot.active, snapshot.handshakes), (0, 0));
    assert_encryption_buffers_recycled(snapshot);
    assert_eq!((snapshot.reserved_active, snapshot.reserved_handshakes), (0, 0));
    assert_eq!(snapshot.tasks_started, snapshot.tasks_finished);
    assert_eq!(snapshot.tasks_started, snapshot.tasks_joined);
    assert_eq!(snapshot.task_panics, 0);
    assert_eq!(snapshot.owner_panics, 0);
    assert_eq!(snapshot.accept_failures, 0);
    assert_eq!(snapshot.dispatch_failures, 0);
    assert_eq!(snapshot.relay_failures, 0);
}
/// Every Encryption buffer registration returns to zero once the
/// session owners drop — cancel, error and clean-stop paths alike.
fn assert_encryption_buffers_recycled(snapshot: &RawServerAsyncSnapshot) {
    let buffers = &snapshot.encryption_buffers;
    assert_eq!(
        (
            buffers.handshake_capacity,
            buffers.header_capacity,
            buffers.fill_capacity,
            buffers.facade_bytes,
            buffers.facade_capacity,
            buffers.codec_capacity
        ),
        (0, 0, 0, 0, 0, 0),
        "encryption buffer registrations must converge to zero: {buffers:?}"
    );
    assert!(buffers.ticket_cache_service_owned);
}

fn destination(port: u16) -> Destination {
    Destination {
        port,
        address: Address::Ipv4(Ipv4Addr::LOCALHOST),
    }
}

fn client_vless_config(
    server: SocketAddr,
    rtt: &str,
    xor: &str,
    secret: &[u8; 32],
) -> CoreConfigPlan {
    parse_native_config_json(
        &serde_json::json!({
            "general": {"schema": {"major": 1, "minor": 0}},
            "inbound": [{
                "tag": "socks-in",
                "protocol": "socks",
                "listen": {"address": "127.0.0.1", "port": 1080}
            }],
            "outbound": [{
                "tag": "vless-out",
                "protocol": "vless",
                "server": {"address": server.ip().to_string(), "port": server.port()},
                "settings": {
                    "uuid": VLESS_UUID,
                    "encryption": client_encryption_value(rtt, xor, secret)
                },
                "transport": {"type": "tcp"},
                "security": {"type": "none"}
            }],
            "route": {"final": "vless-out"}
        })
        .to_string(),
    )
    .unwrap()
}

/// One configured encrypted client outbound; cloning the runtime shares the
/// ticket cache, which is exactly the production resume path.
fn client_outbound(server: SocketAddr, rtt: &str, xor: &str, secret: &[u8; 32]) -> VlessOutboundRuntime {
    let config = client_vless_config(server, rtt, xor, secret);
    let OutboundProtocolPlan::Vless(plan) = config.outbounds()[0].protocol() else {
        panic!("VLESS outbound plan required")
    };
    VlessOutboundRuntime::from_plan(plan).unwrap()
}

fn client_encryption(server: SocketAddr, rtt: &str, xor: &str) -> ClientEncryptionRuntime {
    let config = client_vless_config(server, rtt, xor, &ENC_SECRET);
    let OutboundProtocolPlan::Vless(plan) = config.outbounds()[0].protocol() else {
        panic!("VLESS outbound plan required")
    };
    ClientEncryptionRuntime::from_plan(plan.user().encryption())
        .unwrap()
        .unwrap()
}

fn server_encryption(xor: &str) -> ServerEncryptionRuntime {
    let plan = parse_native_config_json(&server_json(
        PLAN_PORT,
        Some(server_decryption_value(xor)),
    ))
    .unwrap();
    ServerEncryptionRuntime::from_plan(plan.inbounds()[0].vless().unwrap().decryption())
        .unwrap()
        .unwrap()
}

/// Server runtime with an explicit ticket-lifetime window (`3-3` gives a
/// deterministic three-second grant), used by the clock-sample boundary tests.
fn server_encryption_with_window(xor: &str, min_secs: u64, max_secs: u64) -> ServerEncryptionRuntime {
    let decryption = serde_json::json!({
        "scheme": "mlkem768x25519plus",
        "mode": xor,
        "privateKeys": [base64url(&ENC_SECRET)],
        "ticketSecs": {"min": min_secs, "max": max_secs},
        "padding": [{"probability": 100, "minBytes": 35, "maxBytes": 35}]
    });
    let plan = parse_native_config_json(&server_json(1, Some(decryption))).unwrap();
    ServerEncryptionRuntime::from_plan(plan.inbounds()[0].vless().unwrap().decryption())
        .unwrap()
        .unwrap()
}

/// Encrypted handshake length ciphertext width (sync constant, wire shape
/// assertion for the in-memory commit-step driver).
const ENCRYPTED_LENGTH_LEN: usize = 18;

/// Drives an in-memory one-RTT issue with an explicit server-side clock
/// sample, caches the client ticket, then parses the follow-up zero-RTT
/// resumption flight into its server-side pending and ticket ciphertext.
fn issue_and_prepare_zero_rtt(
    server: &ServerEncryptionRuntime,
    client: &ClientEncryptionRuntime,
    insert_now: u64,
    random: &mut SystemRandom,
) -> (ServerZeroRttPending, Vec<u8>) {
    let ClientHandshakeStart::OneRtt { flight, pending } = client.start().unwrap() else {
        panic!("a fresh client must start one-RTT")
    };
    let bytes = flight.bytes();
    let relay_len = server.iv_and_relays_len().unwrap();
    let (iv_and_relays, rest) = bytes.split_at(relay_len);
    let (encrypted_length, rest) = rest.split_at(ENCRYPTED_LENGTH_LEN);
    let prelude = server
        .open_prelude(iv_and_relays, encrypted_length)
        .unwrap();
    let next_len = prelude.next_ciphertext_len();
    let ServerHandshakePrelude::OneRtt(server_pending) = prelude else {
        panic!("a fresh flight must open a one-RTT prelude")
    };
    let (next, _padding) = rest.split_at(next_len);
    let result = server
        .finish_one_rtt(server_pending, next, insert_now, random)
        .unwrap();
    let prefix: [u8; CLIENT_ONE_RTT_SERVER_PREFIX_LEN] = result.flight().bytes()
        [..CLIENT_ONE_RTT_SERVER_PREFIX_LEN]
        .try_into()
        .unwrap();
    client.finish_one_rtt(pending, &prefix).unwrap();
    assert!(client.has_cached_ticket());
    let ClientHandshakeStart::ZeroRtt { flight, .. } = client.start().unwrap() else {
        panic!("a cached ticket must select the zero-RTT flight")
    };
    let bytes = flight.bytes();
    let (iv_and_relays, rest) = bytes.split_at(relay_len);
    let (encrypted_length, rest) = rest.split_at(ENCRYPTED_LENGTH_LEN);
    let prelude = server
        .open_prelude(iv_and_relays, encrypted_length)
        .unwrap();
    let next_len = prelude.next_ciphertext_len();
    let ServerHandshakePrelude::ZeroRtt(zero_pending) = prelude else {
        panic!("a resumption flight must open a zero-RTT prelude")
    };
    let zero_next = rest[..next_len].to_vec();
    (zero_pending, zero_next)
}

/// Scripted transport: the first write poll parks (backpressure), every
/// later write poll fails hard; the read side is immediate EOF. Used by the
/// pending-then-hard-error terminality control.
#[derive(Default)]
struct FailAfterFirstPending {
    parked: bool,
}

impl tokio::io::AsyncRead for FailAfterFirstPending {
    fn poll_read(
        self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
        _output: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        std::task::Poll::Ready(Ok(()))
    }
}

impl tokio::io::AsyncWrite for FailAfterFirstPending {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
        _input: &[u8],
    ) -> std::task::Poll<io::Result<usize>> {
        if self.parked {
            std::task::Poll::Ready(Err(io::Error::from(io::ErrorKind::ConnectionAborted)))
        } else {
            self.parked = true;
            std::task::Poll::Pending
        }
    }

    fn poll_flush(
        self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        std::task::Poll::Ready(Ok(()))
    }

    fn poll_shutdown(
        self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        std::task::Poll::Ready(Ok(()))
    }
}

fn inbound_runtime(xor: &str) -> VlessInboundRuntime {
    let plan = parse_native_config_json(&server_json(
        PLAN_PORT,
        Some(server_decryption_value(xor)),
    ))
    .unwrap();
    VlessInboundRuntime::from_plan(plan.inbounds()[0].vless().unwrap()).unwrap()
}

/// Encodes one VLESS TCP request header in memory (no transport, no
/// encryption handshake), for the direct driver tests.
fn encode_request_header(port: u16) -> Vec<u8> {
    let account = Arc::new(Account::new(UUID_BYTES, String::new(), 0, String::new()));
    let request = RequestMetadata::new(Command::Tcp, Some(destination(port)), HeaderAddons::default());
    let mut buffer = io::Cursor::new(Vec::new());
    OutboundSession::new(account, request)
        .send_request(&mut buffer)
        .unwrap();
    buffer.into_inner()
}

/// Full encrypted client session through the production sync outbound codec:
/// handshake, header, upload, ordered write EOF, reply drained to EOF.
fn encrypted_client_session(
    outbound: &VlessOutboundRuntime,
    server: SocketAddr,
    target_port: u16,
    upload: &[u8],
) -> Vec<u8> {
    let socket = TcpStream::connect(server).unwrap();
    bounded(&socket);
    let pending = outbound.send_request(socket, destination(target_port)).unwrap();
    let mut body = pending.read_response().unwrap();
    body.write_all(upload).unwrap();
    let mut transport = body.into_inner();
    transport.flush().unwrap();
    close_transport_write(&mut transport).unwrap();
    let mut reply = Vec::new();
    transport.read_to_end(&mut reply).unwrap();
    reply
}


/// Ordered write-side close shared by the client transport shapes below:
/// flush the record codec, then half-close the carrier socket (the encrypted
/// record layer reads a record-boundary TCP EOF as its clean end).
trait ShutdownWrite {
    fn shutdown_write(&self) -> io::Result<()>;
}

impl ShutdownWrite for TcpStream {
    fn shutdown_write(&self) -> io::Result<()> {
        self.shutdown(Shutdown::Write)
    }
}

fn close_transport_write<S: ShutdownWrite + Write>(transport: &mut crate::VlessTransport<S>) -> io::Result<()> {
    transport.flush()?;
    transport.get_mut().shutdown_write()
}
fn target_echo_exact(listener: &TcpListener, upload: &[u8], reply: &[u8]) {
    let mut socket = accept(listener);
    let mut received = Vec::new();
    socket.read_to_end(&mut received).unwrap();
    assert_eq!(received, upload);
    socket.write_all(reply).unwrap();
    socket.shutdown(Shutdown::Write).unwrap();
}

fn poll_until(bound: Duration, mut condition: impl FnMut() -> bool) -> bool {
    let deadline = Instant::now() + bound;
    loop {
        if condition() {
            return true;
        }
        if Instant::now() >= deadline {
            return false;
        }
        thread::sleep(Duration::from_millis(5));
    }
}

fn xorshift_payload(seed: u64, len: usize) -> Vec<u8> {
    let mut state = seed;
    let mut output = Vec::with_capacity(len);
    while output.len() < len {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        output.extend_from_slice(&state.to_le_bytes());
    }
    output.truncate(len);
    output
}

fn tokio_end(stream: TcpStream) -> tokio::net::TcpStream {
    stream.set_nonblocking(true).unwrap();
    tokio::net::TcpStream::from_std(stream).unwrap()
}

fn test_runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
}

/// Client socket wrapper capturing every written byte (replay fixture).
struct Recording {
    inner: TcpStream,
    captured: Arc<std::sync::Mutex<Vec<u8>>>,
}

impl ShutdownWrite for Recording {
    fn shutdown_write(&self) -> io::Result<()> {
        self.inner.shutdown(Shutdown::Write)
    }
}

impl Read for Recording {
    fn read(&mut self, output: &mut [u8]) -> io::Result<usize> {
        self.inner.read(output)
    }
}

impl Write for Recording {
    fn write(&mut self, input: &[u8]) -> io::Result<usize> {
        let written = self.inner.write(input)?;
        self.captured
            .lock()
            .unwrap()
            .extend_from_slice(&input[..written]);
        Ok(written)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

/// Client socket wrapper shipping at most one byte per write call, the
/// worst-case fragmentation the async read pump must reassemble.
struct Fragmenting {
    inner: TcpStream,
}

impl ShutdownWrite for Fragmenting {
    fn shutdown_write(&self) -> io::Result<()> {
        self.inner.shutdown(Shutdown::Write)
    }
}

impl Read for Fragmenting {
    fn read(&mut self, output: &mut [u8]) -> io::Result<usize> {
        self.inner.read(output)
    }
}

impl Write for Fragmenting {
    fn write(&mut self, input: &[u8]) -> io::Result<usize> {
        if input.is_empty() {
            return Ok(0);
        }
        self.inner.write(&input[..1])
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}
#[test]
fn encrypted_async_one_rtt_exact_session_each_xor_mode() {
    for xor in XOR_MODES {
        let target = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let target_address = target.local_addr().unwrap();
        let target_owner = thread::spawn(move || {
            target_echo_exact(&target, b"encrypted-async-upload", b"encrypted-async-download");
        });
        let (snapshot, calls) = run_with_server(xor, policy(), target_address, |server| {
            let outbound = client_outbound(server, "1rtt", xor, &ENC_SECRET);
            let reply = encrypted_client_session(
                &outbound,
                server,
                target_address.port(),
                b"encrypted-async-upload",
            );
            assert_eq!(reply, b"encrypted-async-download");
        });
        target_owner.join().unwrap();
        assert_drained(&snapshot);
        assert_eq!(snapshot.accepted, 1, "{xor}");
        assert_eq!(snapshot.sessions_started, 1, "{xor}");
        assert_eq!(snapshot.sessions_completed, 1, "{xor}");
        assert_eq!(snapshot.sessions_cancelled, 0, "{xor}");
        assert_eq!(snapshot.handshake_failures, 0, "{xor}");
        assert_eq!(snapshot.handshakes_cancelled, 0, "{xor}");
        assert_eq!(calls.load(Ordering::SeqCst), 1, "{xor}");
    }
}

#[test]
fn encrypted_async_zero_rtt_ticket_resume_same_server() {
    let target = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let target_address = target.local_addr().unwrap();
    let target_owner = thread::spawn(move || {
        for round in 0..2_u8 {
            let upload = format!("resume-upload-{round}");
            let reply = format!("resume-download-{round}");
            target_echo_exact(&target, upload.as_bytes(), reply.as_bytes());
        }
    });
    let (snapshot, calls) = run_with_server("random", policy(), target_address, |server| {
        let outbound = client_outbound(server, "0rtt", "random", &ENC_SECRET);
        for round in 0..2_u8 {
            let upload = format!("resume-upload-{round}");
            let reply = encrypted_client_session(
                &outbound,
                server,
                target_address.port(),
                upload.as_bytes(),
            );
            assert_eq!(reply, format!("resume-download-{round}").as_bytes());
        }
        assert!(
            outbound.encryption().unwrap().has_cached_ticket(),
            "the first session must have cached the server-issued ticket"
        );
    });
    target_owner.join().unwrap();
    assert_drained(&snapshot);
    assert_eq!(snapshot.accepted, 2);
    assert_eq!(snapshot.sessions_started, 2);
    assert_eq!(snapshot.sessions_completed, 2);
    assert_eq!(snapshot.sessions_cancelled, 0);
    assert_eq!(snapshot.handshake_failures, 0);
    assert_eq!(calls.load(Ordering::SeqCst), 2);
}
/// Direct driver test: one server runtime, one client runtime, two
/// connections. The first commits one-RTT and caches the ticket; the second
/// proves the zero-RTT branch is selected and that the split halves carry
/// the pipelined body and the response in order.
#[test]
fn encrypted_async_handshake_modes_observed_and_split_roundtrip() {
    let server_encryption = server_encryption("random");
    let inbound = inbound_runtime("random");
    let client = client_encryption(SocketAddr::from((Ipv4Addr::LOCALHOST, 1)), "0rtt", "random");
    for expected in [
        ServerEncryptionHandshakeMode::OneRtt,
        ServerEncryptionHandshakeMode::ZeroRtt,
    ] {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let address = listener.local_addr().unwrap();
        let client_runtime = client.clone();
        let client_thread = thread::spawn(move || {
            let socket = TcpStream::connect(address).unwrap();
            bounded(&socket);
            let mut stream = client_runtime.handshake(socket).unwrap();
            let mut payload = encode_request_header(443);
            payload.extend_from_slice(b"pipelined-body");
            stream.write_all(&payload).unwrap();
            stream.flush().unwrap();
            let mut response = [0_u8; 2];
            stream.read_exact(&mut response).unwrap();
            assert_eq!(response, [0, 0]);
            let mut pong = [0_u8; 4];
            stream.read_exact(&mut pong).unwrap();
            assert_eq!(&pong, b"pong");
        });
        let (server_socket, _) = listener.accept().unwrap();
        bounded(&server_socket);
        let cancel = CancellationToken::new();
        let server_runtime = &server_encryption;
        let inbound_ref = &inbound;
        test_runtime().block_on(async move {
            let buffers = EncryptionServerBufferState::new();
            let mut io = tokio_end(server_socket);
            let (established, mode) =
                encryption_server_handshake(&mut io, server_runtime, None, &cancel, &buffers)
                    .await
                    .unwrap();
            assert_eq!(mode, expected);
            let EncryptedServerHalves {
                mut reader,
                mut writer,
            } = split_encrypted_session(io, established, &buffers).unwrap();
            let parsed = read_encrypted_request(&mut reader, inbound_ref, None, &cancel, &buffers)
                .await
                .unwrap();
            assert_eq!(parsed.uplink_prefix, b"pipelined-body");
            assert_eq!(parsed.request.body_mode(), VlessBodyMode::Plain);
            let destination = parsed.request.request().destination().unwrap();
            assert_eq!(destination.port, 443);
            send_encrypted_response(&mut writer, parsed.request, None, &cancel)
                .await
                .unwrap();
            writer.write_all(b"pong").await.unwrap();
            writer.flush().await.unwrap();
        });
        client_thread.join().unwrap();
    }
    assert!(client.has_cached_ticket());
}

#[test]
fn encrypted_async_fragmented_one_byte_client_writes() {
    let target = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let target_address = target.local_addr().unwrap();
    let upload = xorshift_payload(0x5EED_0001, 8 * 1024);
    let reply = xorshift_payload(0x5EED_0002, 4 * 1024);
    let expected_upload = upload.clone();
    let target_reply = reply.clone();
    let target_owner = thread::spawn(move || {
        target_echo_exact(&target, &expected_upload, &target_reply);
    });
    let (snapshot, calls) = run_with_server("random", policy(), target_address, |server| {
        let outbound = client_outbound(server, "1rtt", "random", &ENC_SECRET);
        let socket = TcpStream::connect(server).unwrap();
        bounded(&socket);
        socket.set_nodelay(true).unwrap();
        let pending = outbound
            .send_request(Fragmenting { inner: socket }, destination(target_address.port()))
            .unwrap();
        let mut body = pending.read_response().unwrap();
        body.write_all(&upload).unwrap();
        let mut transport = body.into_inner();
        transport.flush().unwrap();
        close_transport_write(&mut transport).unwrap();
        let mut received = Vec::new();
        transport.read_to_end(&mut received).unwrap();
        assert_eq!(received, reply);
    });
    target_owner.join().unwrap();
    assert_drained(&snapshot);
    assert_eq!(snapshot.accepted, 1);
    assert_eq!(snapshot.sessions_completed, 1);
    assert_eq!(snapshot.handshake_failures, 0);
    assert_eq!(calls.load(Ordering::SeqCst), 1);
}
#[test]
fn encrypted_async_rejects_wrong_key_client_and_survives() {
    let target = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let target_address = target.local_addr().unwrap();
    let target_owner = thread::spawn(move || {
        target_echo_exact(&target, b"after-rejection", b"healthy-download");
    });
    let (snapshot, calls) = run_with_server("random", policy(), target_address, |server| {
        let wrong = client_outbound(server, "1rtt", "random", &WRONG_SECRET);
        let socket = TcpStream::connect(server).unwrap();
        bounded(&socket);
        let result = wrong.send_request(socket, destination(target_address.port()));
        assert!(
            result.is_err(),
            "a client keyed to a different secret must fail the handshake"
        );
        let healthy = client_outbound(server, "1rtt", "random", &ENC_SECRET);
        let reply =
            encrypted_client_session(&healthy, server, target_address.port(), b"after-rejection");
        assert_eq!(reply, b"healthy-download");
    });
    target_owner.join().unwrap();
    assert_drained(&snapshot);
    assert_eq!(snapshot.accepted, 2);
    assert_eq!(snapshot.handshake_failures, 1);
    assert_eq!(snapshot.sessions_completed, 1);
    assert_eq!(calls.load(Ordering::SeqCst), 1);
}

fn shutdown_write_ignoring_peer_close(socket: &TcpStream) {
    // On macOS/BSD, shutdown(SHUT_WR) returns ENOTCONN (or ECONNRESET /
    // EPIPE) if the server already rejected the invalid/replayed first flight
    // and closed or reset the socket before this syscall executes.
    match socket.shutdown(Shutdown::Write) {
        Ok(()) => {}
        Err(error)
            if matches!(
                error.kind(),
                io::ErrorKind::NotConnected
                    | io::ErrorKind::ConnectionReset
                    | io::ErrorKind::BrokenPipe
            ) => {}
        Err(error) => panic!("unexpected shutdown error on rejected socket: {error}"),
    }
}

#[test]
fn encrypted_async_byte_replayed_first_flight_rejected() {
    let target = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let target_address = target.local_addr().unwrap();
    let target_owner = thread::spawn(move || {
        target_echo_exact(&target, b"first", b"reply-first");
        target_echo_exact(&target, b"second", b"reply-second");
        target_echo_exact(&target, b"third", b"reply-third");
    });
    let (snapshot, calls) = run_with_server("random", policy(), target_address, |server| {
        let outbound = client_outbound(server, "0rtt", "random", &ENC_SECRET);
        let reply = encrypted_client_session(&outbound, server, target_address.port(), b"first");
        assert_eq!(reply, b"reply-first");
        let captured = Arc::new(std::sync::Mutex::new(Vec::new()));
        let socket = TcpStream::connect(server).unwrap();
        bounded(&socket);
        let recording = Recording {
            inner: socket,
            captured: Arc::clone(&captured),
        };
        let pending = outbound
            .send_request(recording, destination(target_address.port()))
            .unwrap();
        let mut body = pending.read_response().unwrap();
        body.write_all(b"second").unwrap();
        let mut transport = body.into_inner();
        transport.flush().unwrap();
        close_transport_write(&mut transport).unwrap();
        let mut received = Vec::new();
        transport.read_to_end(&mut received).unwrap();
        assert_eq!(received, b"reply-second");
        drop(transport);
        let replay_bytes = captured.lock().unwrap().clone();
        assert_ne!(replay_bytes, b"");
        let mut replay_socket = TcpStream::connect(server).unwrap();
        bounded(&replay_socket);
        replay_socket.write_all(&replay_bytes).unwrap();
        shutdown_write_ignoring_peer_close(&replay_socket);
        let mut refused = Vec::new();
        // The server rejects without writing; the unread replayed tail makes
        // the kernel finish the connection with RST instead of a clean FIN,
        // and both outcomes prove no response byte was ever sent.
        match replay_socket.read_to_end(&mut refused) {
            Ok(_) => {}
            Err(error) => assert_eq!(
                error.kind(),
                io::ErrorKind::ConnectionReset,
                "replay refusal must not surface as another error: {error}"
            ),
        }
        assert!(
            refused.is_empty(),
            "a byte-identical replay must be refused without any response"
        );
        let reply = encrypted_client_session(&outbound, server, target_address.port(), b"third");
        assert_eq!(reply, b"reply-third");
    });
    target_owner.join().unwrap();
    assert_drained(&snapshot);
    assert_eq!(snapshot.accepted, 4);
    assert_eq!(snapshot.handshake_failures, 1);
    assert_eq!(snapshot.sessions_started, 3);
    assert_eq!(snapshot.sessions_completed, 3);
    assert_eq!(calls.load(Ordering::SeqCst), 3);
}

/// The expired/unknown ticket path must write and flush the refusal before
/// the typed error: two server runtimes share the secret keys but keep
/// independent ticket stores, so a ticket A issued is unknown to B.
#[test]
fn encrypted_async_unknown_ticket_writes_rejection_before_close() {
    let server_a = server_encryption("random");
    let server_b = server_encryption("random");
    let client = client_encryption(SocketAddr::from((Ipv4Addr::LOCALHOST, 1)), "0rtt", "random");
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let address = listener.local_addr().unwrap();
    let client_a = client.clone();
    let client_thread = thread::spawn(move || {
        let socket = TcpStream::connect(address).unwrap();
        bounded(&socket);
        let _stream = client_a.handshake(socket).unwrap();
    });
    let (socket, _) = listener.accept().unwrap();
    bounded(&socket);
    let cancel = CancellationToken::new();
    let mode = test_runtime().block_on(async {
        let mut io = tokio_end(socket);
        let buffers = EncryptionServerBufferState::new();
        let (_established, mode) =
            encryption_server_handshake(&mut io, &server_a, None, &cancel, &buffers)
                .await
                .unwrap();
        mode
    });
    assert_eq!(mode, ServerEncryptionHandshakeMode::OneRtt);
    client_thread.join().unwrap();
    assert!(client.has_cached_ticket());

    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let address = listener.local_addr().unwrap();
    let client_b = client.clone();
    let client_thread = thread::spawn(move || {
        let mut socket = TcpStream::connect(address).unwrap();
        bounded(&socket);
        let start = client_b.start().unwrap();
        let ClientHandshakeStart::ZeroRtt { flight, .. } = start else {
            panic!("a cached ticket must select the zero-RTT flight")
        };
        socket.write_all(flight.bytes()).unwrap();
        socket.flush().unwrap();
        let mut refusal = Vec::new();
        socket.read_to_end(&mut refusal).unwrap();
        assert!(
            !refusal.is_empty(),
            "an unknown ticket must be answered with refusal bytes before close"
        );
    });
    let (socket, _) = listener.accept().unwrap();
    bounded(&socket);
    let cancel = CancellationToken::new();
    let result = test_runtime().block_on(async {
        let mut io = tokio_end(socket);
        let buffers = EncryptionServerBufferState::new();
        encryption_server_handshake(&mut io, &server_b, None, &cancel, &buffers).await
    });
    assert!(matches!(
        result,
        Err(ServerEncryptionHandshakeError::Handshake(
            EncryptionRuntimeError::Handshake(HandshakeError::ExpiredTicket)
        ))
    ));
    client_thread.join().unwrap();
}
#[test]
fn encrypted_async_truncated_and_empty_handshake_inputs() {
    let target = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let target_address = target.local_addr().unwrap();
    let target_owner = thread::spawn(move || {
        target_echo_exact(&target, b"healthy-up", b"healthy-down");
    });
    let (snapshot, calls) = run_with_server("native", policy(), target_address, |server| {
        let mut empty = TcpStream::connect(server).unwrap();
        bounded(&empty);
        empty.shutdown(Shutdown::Write).unwrap();
        let mut sink = Vec::new();
        empty.read_to_end(&mut sink).unwrap();
        assert!(sink.is_empty(), "an empty handshake earns no response");
        let mut truncated = TcpStream::connect(server).unwrap();
        bounded(&truncated);
        truncated
            .write_all(&[0xDE, 0xAD, 0xBE, 0xEF, 0xCA, 0xFE, 0xBA, 0xBE])
            .unwrap();
        shutdown_write_ignoring_peer_close(&truncated);
        let mut sink = Vec::new();
        truncated.read_to_end(&mut sink).unwrap();
        assert!(sink.is_empty(), "a truncated handshake earns no response");
        let outbound = client_outbound(server, "1rtt", "native", &ENC_SECRET);
        let reply = encrypted_client_session(&outbound, server, target_address.port(), b"healthy-up");
        assert_eq!(reply, b"healthy-down");
    });
    target_owner.join().unwrap();
    assert_drained(&snapshot);
    assert_eq!(snapshot.accepted, 3);
    assert_eq!(snapshot.handshake_failures, 2);
    assert_eq!(snapshot.sessions_completed, 1);
    assert_eq!(calls.load(Ordering::SeqCst), 1);
}

/// Both record-codec halves over a 64-byte duplex: the pending resume after
/// the response commit must not re-seal, and 256 KiB both ways must arrive
/// byte-exact under continuous backpressure.
#[test]
fn encrypted_async_pending_resume_never_double_seals_and_relays_exact() {
    let server_encryption = server_encryption("xorpub");
    let inbound = inbound_runtime("xorpub");
    let client = client_encryption(SocketAddr::from((Ipv4Addr::LOCALHOST, 1)), "1rtt", "xorpub");
    let upload = xorshift_payload(0xD00D_0001, 256 * 1024);
    let download = xorshift_payload(0xD00D_0002, 256 * 1024);
    let header = encode_request_header(443);
    let cancel = CancellationToken::new();
    test_runtime().block_on(async {
        let (mut server_io, mut client_io) = tokio::io::duplex(64);
        let buffers = EncryptionServerBufferState::new();
        let server_handshake =
            encryption_server_handshake(&mut server_io, &server_encryption, None, &cancel, &buffers);
        let client_handshake = async {
            let start = client.start().unwrap();
            let ClientHandshakeStart::OneRtt { flight, pending } = start else {
                panic!("a fresh client must start one-RTT")
            };
            client_io.write_all(flight.bytes()).await.unwrap();
            client_io.flush().await.unwrap();
            let mut prefix = [0_u8; CLIENT_ONE_RTT_SERVER_PREFIX_LEN];
            client_io.read_exact(&mut prefix).await.unwrap();
            client.finish_one_rtt(pending, &prefix).unwrap()
        };
        let (server_result, client_established) = tokio::join!(server_handshake, client_handshake);
        let (server_established, mode) = server_result.unwrap();
        assert_eq!(mode, ServerEncryptionHandshakeMode::OneRtt);
        let EncryptedServerHalves {
            reader: mut server_read,
            writer: server_write,
        } = split_encrypted_session(server_io, server_established, &buffers).unwrap();
        let EncryptedServerHalves {
            reader: mut client_read,
            writer: mut client_write,
        } = split_encrypted_session(client_io, client_established, &buffers).unwrap();

        let client_header = async {
            client_write.write_all(&header).await.unwrap();
            client_write.flush().await.unwrap();
            client_write
        };
        let server_header = async {
            let parsed =
                read_encrypted_request(&mut server_read, &inbound, None, &cancel, &buffers)
                    .await
                    .unwrap();
            assert_eq!(parsed.uplink_prefix, b"");
            assert_eq!(parsed.request.body_mode(), VlessBodyMode::Plain);
            (parsed, server_read)
        };
        let (mut client_write, (parsed, mut server_read)) =
            tokio::join!(client_header, server_header);

        let upload_for_client = upload.clone();
        let client_upload = async move {
            for chunk in upload_for_client.chunks(397) {
                client_write.write_all(chunk).await.unwrap();
            }
            client_write.flush().await.unwrap();
        };
        let download_for_assert = download.clone();
        let client_download = async move {
            let mut response = [0_u8; 2];
            client_read.read_exact(&mut response).await.unwrap();
            assert_eq!(response, [0, 0]);
            let mut received = vec![0_u8; download_for_assert.len()];
            client_read.read_exact(&mut received).await.unwrap();
            assert_eq!(received, download_for_assert);
        };
        let upload_for_server = upload.clone();
        let server_download = async move {
            let mut received = vec![0_u8; upload_for_server.len()];
            server_read.read_exact(&mut received).await.unwrap();
            assert_eq!(received, upload_for_server);
        };
        let mut server_write = server_write;
        let server_upload = async move {
            send_encrypted_response(&mut server_write, parsed.request, None, &cancel)
                .await
                .unwrap();
            for chunk in download.chunks(293) {
                server_write.write_all(chunk).await.unwrap();
            }
            server_write.flush().await.unwrap();
        };
        tokio::join!(client_upload, client_download, server_download, server_upload);
    });
}
#[test]
fn encrypted_async_upload_eof_delayed_reply_survives() {
    let target = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let target_address = target.local_addr().unwrap();
    let target_owner = thread::spawn(move || {
        let mut socket = accept(&target);
        let mut received = Vec::new();
        socket.read_to_end(&mut received).unwrap();
        assert_eq!(received, b"upload-then-eof");
        thread::sleep(DELAY);
        socket.write_all(b"delayed-reply").unwrap();
        socket.shutdown(Shutdown::Write).unwrap();
    });
    let (snapshot, _) = run_with_server("random", policy(), target_address, |server| {
        let outbound = client_outbound(server, "1rtt", "random", &ENC_SECRET);
        let started = Instant::now();
        let reply =
            encrypted_client_session(&outbound, server, target_address.port(), b"upload-then-eof");
        assert_eq!(reply, b"delayed-reply");
        assert!(
            started.elapsed() >= DELAY,
            "the reply must survive past the upload EOF delay"
        );
    });
    target_owner.join().unwrap();
    assert_drained(&snapshot);
    assert_eq!(snapshot.sessions_completed, 1);
}

#[test]
fn encrypted_async_download_eof_delayed_upload_survives() {
    let target = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let target_address = target.local_addr().unwrap();
    let received_at_target = Arc::new(std::sync::Mutex::new(Vec::<u8>::new()));
    let received_sink = Arc::clone(&received_at_target);
    let target_owner = thread::spawn(move || {
        let mut socket = accept(&target);
        socket.write_all(b"down").unwrap();
        socket.shutdown(Shutdown::Write).unwrap();
        let mut received = Vec::new();
        socket.read_to_end(&mut received).unwrap();
        *received_sink.lock().unwrap() = received;
    });
    let plan = parse_native_config_json(&server_json(PLAN_PORT, Some(server_decryption_value("random"))))
        .unwrap();
    let calls = Arc::new(AtomicUsize::new(0));
    let server = build_server(&plan, target_address, Arc::clone(&calls), policy());
    let running = start_server(server);
    let outbound = client_outbound(running.address, "1rtt", "random", &ENC_SECRET);
    let socket = TcpStream::connect(running.address).unwrap();
    bounded(&socket);
    let pending = outbound
        .send_request(socket, destination(target_address.port()))
        .unwrap();
    let mut transport = pending.read_response().unwrap().into_inner();
    let started = Instant::now();
    let mut download = Vec::new();
    transport.read_to_end(&mut download).unwrap();
    assert_eq!(download, b"down");
    thread::sleep(DELAY);
    transport.write_all(b"late-upload").unwrap();
    transport.flush().unwrap();
    close_transport_write(&mut transport).unwrap();
    assert!(
        started.elapsed() >= DELAY,
        "the upload must survive past the download EOF delay"
    );
    // The delayed upload is only proven once the relay has delivered it and
    // the session has finished. Stopping the server before that point lets
    // cancellation win against an in-flight delivery on a loaded machine:
    // the biased relay select polls the cancellation arm first, so a session
    // task woken late would end as Cancelled without ever polling the uplink.
    assert!(
        poll_until(BOUND, || {
            running.observer.snapshot().sessions_completed == 1
        }),
        "the delayed upload session did not complete within the drain budget"
    );
    let snapshot = running.stop();
    target_owner.join().unwrap();
    let got = received_at_target.lock().unwrap().clone();
    assert_eq!(
        got,
        b"late-upload",
        "target upload lost; bytes_read={} accepted={} started={} completed={} cancelled={} relay_failure={:?} handshake_cancelled={}",
        snapshot.application_bytes_read,
        snapshot.application_bytes_accepted,
        snapshot.sessions_started,
        snapshot.sessions_completed,
        snapshot.sessions_cancelled,
        snapshot.first_relay_failure,
        snapshot.handshakes_cancelled,
    );
    assert_drained(&snapshot);
    assert_eq!(snapshot.sessions_completed, 1);
}

#[test]
fn encrypted_async_cancel_before_handshake_bytes_is_typed() {
    let target = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let target_address = target.local_addr().unwrap();
    let plan = parse_native_config_json(&server_json(PLAN_PORT, Some(server_decryption_value("random"))))
        .unwrap();
    let calls = Arc::new(AtomicUsize::new(0));
    let server = build_server(&plan, target_address, Arc::clone(&calls), policy());
    let running = start_server(server);
    let client = TcpStream::connect(running.address).unwrap();
    bounded(&client);
    assert!(poll_until(BOUND, || {
        running.observer.snapshot().accepted == 1
    }));
    running.cancellation.cancel();
    let snapshot = running.stop();
    assert_drained(&snapshot);
    assert_eq!(snapshot.handshakes_cancelled, 1);
    assert_eq!(snapshot.handshake_failures, 0);
    assert_eq!(snapshot.sessions_started, 0);
    assert_eq!(calls.load(Ordering::SeqCst), 0);
    drop(client);
}

#[test]
fn encrypted_async_cancel_during_header_read_is_typed() {
    let target = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let target_address = target.local_addr().unwrap();
    let plan = parse_native_config_json(&server_json(PLAN_PORT, Some(server_decryption_value("random"))))
        .unwrap();
    let calls = Arc::new(AtomicUsize::new(0));
    let server = build_server(&plan, target_address, Arc::clone(&calls), policy());
    let running = start_server(server);
    let client_enc = client_encryption(running.address, "1rtt", "random");

    let socket = TcpStream::connect(running.address).unwrap();
    bounded(&socket);
    // The encryption handshake completes; no VLESS header is ever sent.
    let _stream = client_enc.handshake(socket).unwrap();
    assert!(poll_until(BOUND, || {
        let snapshot = running.observer.snapshot();
        snapshot.accepted == 1 && snapshot.handshakes == 1 && snapshot.raw_reads_pending > 0
    }));
    running.cancellation.cancel();
    let snapshot = running.stop();
    assert_drained(&snapshot);
    assert_eq!(snapshot.handshakes_cancelled, 1);
    assert_eq!(snapshot.handshake_failures, 0);
    assert_eq!(snapshot.sessions_started, 0);
    assert_eq!(calls.load(Ordering::SeqCst), 0);
}
#[test]
fn encrypted_async_cancel_during_relay_is_whole_session() {
    let target = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let target_address = target.local_addr().unwrap();
    let target_owner = thread::spawn(move || {
        let mut socket = accept(&target);
        let mut buffer = [0_u8; 64];
        let _ = socket.read(&mut buffer);
    });
    let plan = parse_native_config_json(&server_json(PLAN_PORT, Some(server_decryption_value("random"))))
        .unwrap();
    let calls = Arc::new(AtomicUsize::new(0));
    let server = build_server(&plan, target_address, Arc::clone(&calls), policy());
    let running = start_server(server);
    let outbound = client_outbound(running.address, "1rtt", "random", &ENC_SECRET);
    let socket = TcpStream::connect(running.address).unwrap();
    bounded(&socket);
    let pending = outbound
        .send_request(socket, destination(target_address.port()))
        .unwrap();
    let mut body = pending.read_response().unwrap();
    body.write_all(b"parked").unwrap();
    body.flush().unwrap();
    assert!(poll_until(BOUND, || {
        running.observer.snapshot().sessions_started == 1
    }));
    running.cancellation.cancel();
    let snapshot = running.stop();
    assert_drained(&snapshot);
    assert_eq!(snapshot.sessions_started, 1);
    assert_eq!(snapshot.sessions_cancelled, 1);
    assert_eq!(snapshot.sessions_completed, 0);
    drop(body);
    target_owner.join().unwrap();
}

/// The accept-anchored establishment budget covers the encryption handshake
/// and the decrypted header read as one span: a client that finishes the
/// handshake and then stalls is failed by the deadline, its permits are
/// released, and a healthy client is served afterwards.
#[test]
fn encrypted_async_establishment_deadline_covers_handshake_and_header() {
    let target = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let target_address = target.local_addr().unwrap();
    let target_owner = thread::spawn(move || {
        target_echo_exact(&target, b"second-up", b"second-down");
    });
    let plan = parse_native_config_json(&server_json(PLAN_PORT, Some(server_decryption_value("random"))))
        .unwrap();
    let calls = Arc::new(AtomicUsize::new(0));
    let server_policy = policy()
        .with_handshake_timeout(Duration::from_secs(2))
        .unwrap();
    let server = build_server(&plan, target_address, Arc::clone(&calls), server_policy);
    let running = start_server(server);
    let client_enc = client_encryption(running.address, "1rtt", "random");
    let socket = TcpStream::connect(running.address).unwrap();
    bounded(&socket);
    let established = client_enc.handshake(socket).unwrap();
    assert!(poll_until(BOUND, || {
        running
            .observer
            .snapshot()
            .first_handshake_failure
            .is_some()
    }));
    let failure = running
        .observer
        .snapshot()
        .first_handshake_failure
        .unwrap()
        .to_string();
    assert!(failure.contains("establishment"), "{failure}");
    assert!(failure.contains("deadline"), "{failure}");
    drop(established);
    let outbound = client_outbound(running.address, "1rtt", "random", &ENC_SECRET);
    let reply = encrypted_client_session(&outbound, running.address, target_address.port(), b"second-up");
    assert_eq!(reply, b"second-down");
    let snapshot = running.stop();
    assert_drained(&snapshot);
    assert_eq!(snapshot.accepted, 2);
    assert_eq!(snapshot.handshake_failures, 1);
    assert_eq!(snapshot.sessions_completed, 1);
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    target_owner.join().unwrap();
}

/// `accept_decrypted` on an inbound without encryption configuration is a
/// typed hard error, not a parser fallback (engine selection normally keeps
/// plaintext inbounds away from this driver).
#[test]
fn accept_decrypted_requires_encryption_configured_inbound() {
    let plan = parse_native_config_json(&server_json(PLAN_PORT, None)).unwrap();
    let inbound = VlessInboundRuntime::from_plan(plan.inbounds()[0].vless().unwrap()).unwrap();
    let mut cursor: &[u8] = b"";
    let Err(error) = inbound.accept_decrypted(&mut cursor) else {
        panic!("decrypted accept on a plaintext inbound must fail")
    };
    let message = error.to_string();
    assert!(
        message.contains("encryption-configured inbound"),
        "{message}"
    );
    let mut source: Option<&(dyn std::error::Error + 'static)> =
        std::error::Error::source(&error);
    let mut found_invalid_input = false;
    while let Some(cause) = source {
        if let Some(io_error) = cause.downcast_ref::<io::Error>() {
            found_invalid_input |= io_error.kind() == io::ErrorKind::InvalidInput;
        }
        source = cause.source();
    }
    assert!(found_invalid_input, "the typed InvalidInput must be preserved: {message}");
}

/// Ticket expiry uses the clock sample
/// taken where the `next` ciphertext finishes reading (pre-lock). Holding
/// the ticket lock across the three-second expiry must not turn a
/// resumption that was valid at input time into an `ExpiredTicket` rejection.
/// Sync driver over a real loopback pair.
#[test]
fn encrypted_sync_ticket_expiry_uses_pre_lock_sample() {
    let server = server_encryption_with_window("native", 3, 3);
    // ZeroRtt-reuse client: issued tickets are cached only for this mode.
    let client = client_encryption(SocketAddr::from((Ipv4Addr::LOCALHOST, 1)), "0rtt", "native");
    // Issue a ticket through one full sync handshake.
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let address = listener.local_addr().unwrap();
    let issuing_server = server.clone();
    let server_thread = thread::spawn(move || {
        let (socket, _) = listener.accept().unwrap();
        bounded(&socket);
        issuing_server.handshake(socket).unwrap()
    });
    let client_stream = client
        .handshake(TcpStream::connect(address).unwrap())
        .unwrap();
    let _server_stream = server_thread.join().unwrap();
    drop(client_stream);
    assert!(client.has_cached_ticket());
    // Resume while the ticket lock is held across the expiry moment.
    let guard = server.lock_tickets_for_test();
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let address = listener.local_addr().unwrap();
    let resuming_server = server.clone();
    let server_thread = thread::spawn(move || {
        let (socket, _) = listener.accept().unwrap();
        bounded(&socket);
        resuming_server.handshake(socket)
    });
    let resuming_client = client.clone();
    let client_thread = thread::spawn(move || {
        resuming_client
            .handshake(TcpStream::connect(address).unwrap())
            .unwrap()
    });
    // Let the server park at the ticket lock, then hold it across the
    // deterministic three-second expiry.
    thread::sleep(Duration::from_secs(1));
    thread::sleep(Duration::from_millis(3500));
    drop(guard);
    // The pre-lock sample keeps the valid-at-input resumption accepted.
    server_thread
        .join()
        .unwrap()
        .unwrap_or_else(|error| panic!("lock wait crossing expiry must not reject: {error}"));
    client_thread.join().unwrap();
}

/// Exercise the same expiry boundary through the async driver on the
/// shared runtime — the sample is taken after the supervised `next` read,
/// before the ticket-store lock.
#[test]
fn encrypted_async_ticket_expiry_uses_pre_lock_sample() {
    let server = server_encryption_with_window("native", 3, 3);
    // ZeroRtt-reuse client: issued tickets are cached only for this mode.
    let client = client_encryption(SocketAddr::from((Ipv4Addr::LOCALHOST, 1)), "0rtt", "native");
    let buffers = EncryptionServerBufferState::new();
    let cancel = CancellationToken::new();
    // Issue a ticket through the async driver.
    test_runtime().block_on(async {
        let (mut server_io, mut client_io) = tokio::io::duplex(65_536);
        let server_side =
            encryption_server_handshake(&mut server_io, &server, None, &cancel, &buffers);
        let client_side = async {
            let ClientHandshakeStart::OneRtt { flight, pending } = client.start().unwrap() else {
                panic!("a fresh client must start one-RTT")
            };
            client_io.write_all(flight.bytes()).await.unwrap();
            client_io.flush().await.unwrap();
            let mut prefix = [0_u8; CLIENT_ONE_RTT_SERVER_PREFIX_LEN];
            client_io.read_exact(&mut prefix).await.unwrap();
            client.finish_one_rtt(pending, &prefix).unwrap();
        };
        let (server_result, ()) = tokio::join!(server_side, client_side);
        let (_established, mode) = server_result.unwrap();
        assert_eq!(mode, ServerEncryptionHandshakeMode::OneRtt);
    });
    assert!(client.has_cached_ticket());
    // Resume with the ticket lock held across the expiry moment. The
    // guard lives on the holder thread (MutexGuard is !Send); the
    // current-thread runtime parks on the lock until the holder releases.
    let (locked_tx, locked_rx) = std::sync::mpsc::channel();
    let holder_server = server.clone();
    let holder = thread::spawn(move || {
        let _guard = holder_server.lock_tickets_for_test();
        locked_tx.send(()).unwrap();
        thread::sleep(Duration::from_secs(1));
        thread::sleep(Duration::from_millis(3500));
    });
    locked_rx.recv_timeout(BOUND).unwrap();
    test_runtime().block_on(async {
        let (mut server_io, mut client_io) = tokio::io::duplex(65_536);
        let server_side =
            encryption_server_handshake(&mut server_io, &server, None, &cancel, &buffers);
        let client_side = async {
            let ClientHandshakeStart::ZeroRtt { flight, .. } = client.start().unwrap() else {
                panic!("a cached ticket must select the zero-RTT flight")
            };
            client_io.write_all(flight.bytes()).await.unwrap();
            client_io.flush().await.unwrap();
        };
        let (server_result, ()) = tokio::join!(server_side, client_side);
        let (_established, mode) = server_result
            .unwrap_or_else(|error| panic!("lock wait crossing expiry must not reject: {error:?}"));
        assert_eq!(mode, ServerEncryptionHandshakeMode::ZeroRtt);
    });
    holder.join().unwrap();
}

/// Deterministic expiry check without wall-clock dependence: the shared
/// commit steps judge expiry and start the granted lifetime from the
/// caller-supplied sample. Window `3-3` ⇒ `expires_at = insert_now + 3`.
#[test]
fn encrypted_ticket_commit_steps_use_the_passed_clock_sample() {
    let server = server_encryption_with_window("native", 3, 3);
    let mut random = SystemRandom::new();
    // ZeroRtt-reuse clients: issued tickets are cached only for this mode.
    let client = client_encryption(SocketAddr::from((Ipv4Addr::LOCALHOST, 1)), "0rtt", "native");
    let (zero_pending, zero_next) =
        issue_and_prepare_zero_rtt(&server, &client, 1_000, &mut random);
    // Inserted at 1_000 ⇒ expires at 1_003; the pre-lock sample 1_002 is valid.
    server
        .finish_zero_rtt(&zero_pending, &zero_next, 1_002, &mut random)
        .unwrap();
    // A second ticket inserted at the same sample is rejected at 1_003 — the
    // expiry provably starts from the passed sample, not a later lock-time
    // read (a post-lock read would still accept here).
    let client_b = client_encryption(SocketAddr::from((Ipv4Addr::LOCALHOST, 1)), "0rtt", "native");
    let (zero_pending_b, zero_next_b) =
        issue_and_prepare_zero_rtt(&server, &client_b, 1_000, &mut random);
    let result = server.finish_zero_rtt(&zero_pending_b, &zero_next_b, 1_003, &mut random);
    assert!(
        matches!(
            result,
            Err(EncryptionRuntimeError::Handshake(
                HandshakeError::ExpiredTicket
            ))
        ),
        "expiry must be judged on the passed sample: {result:?}"
    );
}

/// Every driver-owned allocation is registered at
/// actual capacity with its owner lifetime — non-zero while its owner lives,
/// zero exactly at drop, peaks retained for the boundedness audit.
#[test]
fn encrypted_async_buffer_registration_activity_and_reclaim() {
    let server_encryption = server_encryption("native");
    let inbound = inbound_runtime("native");
    let client = client_encryption(SocketAddr::from((Ipv4Addr::LOCALHOST, 1)), "1rtt", "native");
    let header = encode_request_header(443);
    let cancel = CancellationToken::new();
    let buffers = EncryptionServerBufferState::new();
    test_runtime().block_on(async {
        let (mut server_io, mut client_io) = tokio::io::duplex(65_536);
        let server_handshake = encryption_server_handshake(
            &mut server_io,
            &server_encryption,
            None,
            &cancel,
            &buffers,
        );
        let client_handshake = async {
            let ClientHandshakeStart::OneRtt { flight, pending } = client.start().unwrap() else {
                panic!("a fresh client must start one-RTT")
            };
            client_io.write_all(flight.bytes()).await.unwrap();
            client_io.flush().await.unwrap();
            let mut prefix = [0_u8; CLIENT_ONE_RTT_SERVER_PREFIX_LEN];
            client_io.read_exact(&mut prefix).await.unwrap();
            client.finish_one_rtt(pending, &prefix).unwrap()
        };
        let (server_result, client_established) = tokio::join!(server_handshake, client_handshake);
        let (server_established, _mode) = server_result.unwrap();
        // Handshake temporaries are reclaimed with the driver future.
        let after_handshake = buffers.snapshot();
        assert_eq!(after_handshake.handshake_capacity, 0);
        assert!(after_handshake.handshake_capacity_peak > 0);
        assert_eq!(after_handshake.fill_capacity, 0);
        let EncryptedServerHalves {
            reader: mut server_read,
            writer: mut server_write,
        } = split_encrypted_session(server_io, server_established, &buffers).unwrap();
        // The client half registers into its own state, never the server's.
        let client_buffers = EncryptionServerBufferState::new();
        let EncryptedServerHalves {
            reader: _client_read,
            writer: mut client_write,
        } = split_encrypted_session(client_io, client_established, &client_buffers).unwrap();
        let established_view = buffers.snapshot();
        assert_eq!(established_view.fill_capacity, ENCRYPTED_READ_FILL_BYTES);
        let client_side = async {
            client_write.write_all(&header).await.unwrap();
            client_write.flush().await.unwrap();
        };
        let server_side = async {
            read_encrypted_request(&mut server_read, &inbound, None, &cancel, &buffers)
                .await
                .unwrap()
        };
        let ((), parsed) = tokio::join!(client_side, server_side);
        // The header/uplink allocation stays registered with the accept owner.
        let during = buffers.snapshot();
        assert!(during.header_capacity > 0);
        assert!(during.header_capacity <= HEADER_READ_BOUND_BYTES);
        // The first inbound record allocated real codec state.
        assert!(during.codec_capacity > 0);
        // A relay write drives the facade/codec queues with real bytes.
        server_write.write_all(b"registered-payload").await.unwrap();
        let active = buffers.snapshot();
        assert!(active.facade_bytes_peak > 0);
        assert!(active.codec_capacity > 0);
        drop(server_write);
        drop(server_read);
        drop(parsed);
        // Every owner dropped: all current registrations converge to zero.
        let drained = buffers.snapshot();
        assert_eq!(drained.fill_capacity, 0);
        assert_eq!(drained.header_capacity, 0);
        assert_eq!(drained.facade_bytes, 0);
        assert_eq!(drained.facade_capacity, 0);
        assert_eq!(drained.codec_capacity, 0);
        assert!(drained.fill_capacity_peak >= ENCRYPTED_READ_FILL_BYTES);
        assert!(drained.codec_capacity_peak > 0);
        assert!(drained.ticket_cache_service_owned);
    });
}
/// With an explicit non-zero padding gap the first
/// session's flight wait is a cancellable per-fragment sleep — a second full
/// handshake on the same current-thread scheduler still completes, and
/// cancelling the first session during its flight write is typed. Closes the
/// matrix's former zero-gap mis-mapping; the review diagnostic
/// `review_nonzero_gap_allows_healthy_handshake_and_typed_cancel` stays the
/// named cross-check.
#[test]
fn encrypted_async_nonzero_gap_second_handshake_progresses_and_cancel_typed() {
    let decryption = serde_json::json!({
        "scheme": "mlkem768x25519plus",
        "mode": "native",
        "privateKeys": [base64url(&ENC_SECRET)],
        "ticketSecs": 60,
        "padding": [{
            "probability": 100,
            "minBytes": 35,
            "maxBytes": 35,
            "delayAfter": {"probability": 100, "minMs": 5000, "maxMs": 5000}
        }]
    });
    let plan = parse_native_config_json(&server_json(1, Some(decryption))).unwrap();
    let server =
        ServerEncryptionRuntime::from_plan(plan.inbounds()[0].vless().unwrap().decryption())
            .unwrap()
            .unwrap();
    let client = client_encryption(SocketAddr::from((Ipv4Addr::LOCALHOST, 1)), "1rtt", "native");
    let cancel = CancellationToken::new();
    let started = Instant::now();
    test_runtime().block_on(async {
        let buffers = EncryptionServerBufferState::new();
        let (mut server_io, mut client_io) = tokio::io::duplex(65_536);
        let (prefix_tx, prefix_rx) = tokio::sync::oneshot::channel();
        let client_side = async {
            let ClientHandshakeStart::OneRtt { flight, pending } = client.start().unwrap() else {
                panic!("one RTT expected")
            };
            client_io.write_all(flight.bytes()).await.unwrap();
            let mut prefix = [0_u8; CLIENT_ONE_RTT_SERVER_PREFIX_LEN];
            client_io.read_exact(&mut prefix).await.unwrap();
            client.finish_one_rtt(pending, &prefix).unwrap();
            prefix_tx.send(()).unwrap();
        };
        let healthy_and_cancel = async {
            prefix_rx.await.unwrap();
            // The response is still owned during the five-second gap, even
            // though its first fragment has already been accepted by the IO.
            assert!(buffers.snapshot().handshake_capacity > 2 * CLIENT_ONE_RTT_SERVER_PREFIX_LEN);
            // A second full handshake on this SAME current-thread scheduler
            // while the first session sits in its five-second gap.
            let second_server = server_encryption("native");
            let second_client =
                client_encryption(SocketAddr::from((Ipv4Addr::LOCALHOST, 1)), "1rtt", "native");
            let second_buffers = EncryptionServerBufferState::new();
            let second_cancel = CancellationToken::new();
            tokio::time::timeout(Duration::from_secs(2), async {
                let (mut second_io, mut second_client_io) = tokio::io::duplex(65_536);
                let second_server_side = encryption_server_handshake(
                    &mut second_io,
                    &second_server,
                    None,
                    &second_cancel,
                    &second_buffers,
                );
                let second_client_side = async {
                    let ClientHandshakeStart::OneRtt { flight, pending } =
                        second_client.start().unwrap()
                    else {
                        panic!("one RTT expected")
                    };
                    second_client_io.write_all(flight.bytes()).await.unwrap();
                    let mut prefix = [0_u8; CLIENT_ONE_RTT_SERVER_PREFIX_LEN];
                    second_client_io.read_exact(&mut prefix).await.unwrap();
                    second_client.finish_one_rtt(pending, &prefix).unwrap();
                };
                let (result, ()) = tokio::join!(second_server_side, second_client_side);
                result.unwrap();
            })
            .await
            .expect("healthy handshake stalled behind the padding gap");
            cancel.cancel();
        };
        let server_side =
            encryption_server_handshake(&mut server_io, &server, None, &cancel, &buffers);
        let (server_result, (), ()) = tokio::join!(server_side, client_side, healthy_and_cancel);
        let error = server_result.unwrap_err();
        assert!(
            matches!(error, ServerEncryptionHandshakeError::Io(ref inner)
                if is_raw_async_cancellation(inner)),
            "the flight-gap wait must end as a typed cancellation: {error:?}"
        );
        assert_eq!(buffers.snapshot().handshake_capacity, 0);
    });
    assert!(
        started.elapsed() < Duration::from_secs(5),
        "the second handshake and the cancel landed well inside the five-second gap"
    );
}

/// After the upload direction is half-closed and
/// the target has observed the exact bytes plus EOF, cancelling still ends
/// the whole session — the relay-parked cancel evidence is extended past
/// the half-close boundary. Permanent twin of the review diagnostic
/// `review_cancel_after_proven_upload_eof_drains_plain_server`.
#[test]
fn encrypted_async_upload_eof_then_cancel_drains_whole_session() {
    let target = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let target_address = target.local_addr().unwrap();
    let (eof_tx, eof_rx) = std::sync::mpsc::channel();
    let (release_tx, release_rx) = std::sync::mpsc::channel();
    let target_owner = thread::spawn(move || {
        let mut socket = accept(&target);
        let mut upload = Vec::new();
        socket.read_to_end(&mut upload).unwrap();
        assert_eq!(upload, b"before-half-close");
        eof_tx.send(()).unwrap();
        release_rx.recv_timeout(BOUND).unwrap();
    });
    let plan = parse_native_config_json(&server_json(
        PLAN_PORT,
        Some(server_decryption_value("random")),
    ))
    .unwrap();
    let calls = Arc::new(AtomicUsize::new(0));
    let running = start_server(build_server(
        &plan,
        target_address,
        Arc::clone(&calls),
        policy(),
    ));
    let outbound = client_outbound(running.address, "1rtt", "random", &ENC_SECRET);
    let socket = TcpStream::connect(running.address).unwrap();
    bounded(&socket);
    let pending = outbound
        .send_request(socket, destination(target_address.port()))
        .unwrap();
    let mut transport = pending.read_response().unwrap().into_inner();
    transport.write_all(b"before-half-close").unwrap();
    close_transport_write(&mut transport).unwrap();
    eof_rx
        .recv_timeout(BOUND)
        .expect("target never observed upload EOF");
    // The download direction is still open: nothing completed yet.
    assert_eq!(running.observer.snapshot().sessions_completed, 0);
    let snapshot = running.stop();
    assert_drained(&snapshot);
    assert_eq!(snapshot.sessions_cancelled, 1);
    assert_eq!(snapshot.sessions_completed, 0);
    release_tx.send(()).unwrap();
    target_owner.join().unwrap();
    drop(transport);
}

/// A corrupted padding body fails authentication at
/// the Encryption layer (typed Handshake error, never routed), and the same
/// server runtime then serves a healthy handshake.
#[test]
fn encrypted_async_padding_authentication_failure_is_typed_and_recovers() {
    let server = server_encryption("native");
    let client = client_encryption(SocketAddr::from((Ipv4Addr::LOCALHOST, 1)), "1rtt", "native");
    let cancel = CancellationToken::new();
    test_runtime().block_on(async {
        let buffers = EncryptionServerBufferState::new();
        let (mut server_io, mut client_io) = tokio::io::duplex(65_536);
        let server_side =
            encryption_server_handshake(&mut server_io, &server, None, &cancel, &buffers);
        let client_side = async {
            let ClientHandshakeStart::OneRtt { flight, .. } = client.start().unwrap() else {
                panic!("one RTT expected")
            };
            // The flight tail is the padding body (lengths `100-35-35` make
            // it exactly 35 bytes); flipping it breaks authentication.
            let mut bytes = flight.bytes().to_vec();
            *bytes.last_mut().unwrap() ^= 1;
            client_io.write_all(&bytes).await.unwrap();
            client_io.flush().await.unwrap();
        };
        let (server_result, ()) = tokio::join!(server_side, client_side);
        assert!(
            matches!(
                server_result,
                Err(ServerEncryptionHandshakeError::Handshake(_))
            ),
            "padding corruption must be typed at the encryption layer: {server_result:?}"
        );
        // The same server runtime recovers with a healthy handshake.
        let healthy_client =
            client_encryption(SocketAddr::from((Ipv4Addr::LOCALHOST, 1)), "1rtt", "native");
        let (mut server_io, mut client_io) = tokio::io::duplex(65_536);
        let server_side =
            encryption_server_handshake(&mut server_io, &server, None, &cancel, &buffers);
        let client_side = async {
            let ClientHandshakeStart::OneRtt { flight, pending } = healthy_client.start().unwrap()
            else {
                panic!("one RTT expected")
            };
            client_io.write_all(flight.bytes()).await.unwrap();
            let mut prefix = [0_u8; CLIENT_ONE_RTT_SERVER_PREFIX_LEN];
            client_io.read_exact(&mut prefix).await.unwrap();
            healthy_client.finish_one_rtt(pending, &prefix).unwrap();
        };
        let (server_result, ()) = tokio::join!(server_side, client_side);
        let (_established, mode) = server_result.unwrap();
        assert_eq!(mode, ServerEncryptionHandshakeMode::OneRtt);
    });
}

/// After the write side accepted plaintext into a
/// pending ciphertext drain, a hard transport error is terminal — the same
/// plaintext is never re-sealed and the nonce never re-advances; the
/// registered facade bytes stay exactly the first seal's ciphertext.
#[test]
fn encrypted_async_write_pending_then_hard_error_is_terminal() {
    let server = server_encryption("native");
    let client = client_encryption(SocketAddr::from((Ipv4Addr::LOCALHOST, 1)), "1rtt", "native");
    let cancel = CancellationToken::new();
    let buffers = EncryptionServerBufferState::new();
    test_runtime().block_on(async {
        let (mut server_io, mut client_io) = tokio::io::duplex(65_536);
        let server_side =
            encryption_server_handshake(&mut server_io, &server, None, &cancel, &buffers);
        let client_side = async {
            let ClientHandshakeStart::OneRtt { flight, pending } = client.start().unwrap() else {
                panic!("one RTT expected")
            };
            client_io.write_all(flight.bytes()).await.unwrap();
            let mut prefix = [0_u8; CLIENT_ONE_RTT_SERVER_PREFIX_LEN];
            client_io.read_exact(&mut prefix).await.unwrap();
            client.finish_one_rtt(pending, &prefix).unwrap();
        };
        let (server_result, ()) = tokio::join!(server_side, client_side);
        let (server_established, _mode) = server_result.unwrap();
        let EncryptedServerHalves {
            reader: _reader,
            mut writer,
        } = split_encrypted_session(
            FailAfterFirstPending::default(),
            server_established,
            &buffers,
        )
        .unwrap();
        let waker = std::task::Waker::noop();
        let mut cx = std::task::Context::from_waker(waker);
        let payload = b"pending-then-hard-error";
        let first = std::pin::Pin::new(&mut writer).poll_write(&mut cx, payload);
        assert!(matches!(first, std::task::Poll::Ready(Ok(n)) if n == payload.len()));
        let sealed = buffers.snapshot().facade_bytes;
        assert!(
            sealed > 0,
            "the first poll sealed the record into the facade"
        );
        // The facade owns the plaintext. The carrier blocked during the
        // first poll, and its subsequent hard error must reach flush.
        let flushed = std::pin::Pin::new(&mut writer).poll_flush(&mut cx);
        assert!(matches!(
            flushed, std::task::Poll::Ready(Err(error))
                if error.kind() == io::ErrorKind::ConnectionAborted
        ));
        assert_eq!(buffers.snapshot().facade_bytes, sealed);
        for attempt in 1..=2 {
            let step = std::pin::Pin::new(&mut writer).poll_write(&mut cx, payload);
            match step {
                std::task::Poll::Ready(Err(error)) => {
                    assert_eq!(
                        error.kind(),
                        io::ErrorKind::ConnectionAborted,
                        "attempt {attempt}"
                    );
                }
                other => panic!("a hard error must be terminal and re-reported: {other:?}"),
            }
            assert_eq!(
                buffers.snapshot().facade_bytes,
                sealed,
                "no re-seal and no nonce re-advance: facade bytes unchanged"
            );
        }
    });
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "End-to-end encrypted Vision and gRPC custom visionPadding propagation test"
)]
fn encrypted_async_vision_and_grpc_relays_propagate_custom_vision_padding() {
    use weneed_stream_transport::encryption_direct::EncryptionDirectControl;
    use weneed_platform_net::platform_network::OutboundSocket;
    use crate::server_network::ServerTargetLease;
    use crate::vless_encryption_server_async_vision::relay_encrypted_vision;
    use weneed_config_adapter::{VisionPaddingPlan, parse_native_config_json};

    const SERVER_RESPONSE_PAYLOAD: [u8; 10] = *b"srv-hello!";

    // Valid TLS 1.3 ClientHello record so VisionUplink commits
    // `ClientHelloState::Observed` before the target sends its first response,
    // guaranteeing VisionDownlink applies `PaddingKind::Long` deterministically.
    fn tls13_client_hello() -> Vec<u8> {
        let mut body = vec![0x03, 0x03];
        body.extend_from_slice(&[0x11; 32]);
        body.push(0);
        body.extend_from_slice(&2_u16.to_be_bytes());
        body.extend_from_slice(&0x1301_u16.to_be_bytes());
        body.push(1);
        body.push(0);
        let versions = [0, 43, 0, 5, 4, 3, 4, 3, 3];
        body.extend_from_slice(&u16::try_from(versions.len()).unwrap().to_be_bytes());
        body.extend_from_slice(&versions);
        let mut handshake = vec![0x01];
        let body_len = u32::try_from(body.len()).unwrap().to_be_bytes();
        handshake.extend_from_slice(&body_len[1..]);
        handshake.extend_from_slice(&body);
        let mut record = vec![0x16, 0x03, 0x01];
        record.extend_from_slice(&u16::try_from(handshake.len()).unwrap().to_be_bytes());
        record.extend_from_slice(&handshake);
        record
    }

    #[allow(
        clippy::too_many_lines,
        reason = "Test harness driving encrypted handshake, VLESS request, and Vision/gRPC relay"
    )]
    async fn run_case(
        server_encryption: &ServerEncryptionRuntime,
        inbound: &VlessInboundRuntime,
        expected_plan: VisionPaddingPlan,
        override_padding: Option<weneed_vision_core::PaddingParameters>,
        use_grpc: bool,
    ) -> usize {
        let client_hello = tls13_client_hello();
        let client_enc = client_encryption(SocketAddr::from((Ipv4Addr::LOCALHOST, 1)), "1rtt", "native");
        let cancel = CancellationToken::new();
        let observer = RawServerAsyncObserver::new(8, 4);
        let (mut server_io, mut client_io) = tokio::io::duplex(65_536);

        let server_hs = encryption_server_handshake(
            &mut server_io,
            server_encryption,
            None,
            &cancel,
            observer.encryption_buffers(),
        );
        let client_hs = async {
            let ClientHandshakeStart::OneRtt { flight, pending } = client_enc.start().unwrap()
            else {
                panic!("one RTT expected");
            };
            client_io.write_all(flight.bytes()).await.unwrap();
            client_io.flush().await.unwrap();
            let mut prefix = [0_u8; CLIENT_ONE_RTT_SERVER_PREFIX_LEN];
            client_io.read_exact(&mut prefix).await.unwrap();
            client_enc.finish_one_rtt(pending, &prefix).unwrap()
        };
        let (server_res, client_established) = tokio::join!(server_hs, client_hs);
        let (server_established, _mode) = server_res.unwrap();

        let EncryptedServerHalves {
            reader: mut server_read,
            writer: mut server_write,
        } = split_encrypted_session(server_io, server_established, observer.encryption_buffers())
            .unwrap();
        let client_buffers = EncryptionServerBufferState::new();
        let EncryptedServerHalves {
            reader: mut client_read,
            writer: mut client_write,
        } = split_encrypted_session(client_io, client_established, &client_buffers).unwrap();

        let account = Arc::new(Account::new(
            UUID_BYTES,
            String::new(),
            0,
            "xtls-rprx-vision".to_owned(),
        ));
        let request = RequestMetadata::new(
            Command::Tcp,
            Some(destination(443)),
            HeaderAddons {
                flow: "xtls-rprx-vision".to_owned(),
                seed: Vec::new(),
            },
        );
        let mut req_buf = io::Cursor::new(Vec::new());
        OutboundSession::new(account, request)
            .send_request(&mut req_buf)
            .unwrap();
        let request_header = req_buf.into_inner();

        let write_req = async {
            client_write.write_all(&request_header).await.unwrap();
            client_write.flush().await.unwrap();
        };
        let read_req = read_encrypted_request(
            &mut server_read,
            inbound,
            None,
            &cancel,
            observer.encryption_buffers(),
        );
        let ((), parsed_res) = tokio::join!(write_req, read_req);
        let parsed = parsed_res.unwrap();
        assert_eq!(parsed.request.vision_padding(), expected_plan);
        let VlessBodyMode::Vision { user_id } = parsed.request.body_mode() else {
            panic!("expected VlessBodyMode::Vision");
        };
        let padding = override_padding
            .unwrap_or_else(|| weneed_stream_transport::vless::vision_padding_params(parsed.request.vision_padding()));

        let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        let target_addr = listener.local_addr().unwrap();
        let expected_ch = client_hello.clone();
        let target_task = tokio::spawn(async move {
            let (mut accepted, _) = listener.accept().await.unwrap();
            let mut got_ch = vec![0u8; expected_ch.len()];
            accepted.read_exact(&mut got_ch).await.unwrap();
            assert_eq!(got_ch, expected_ch);
            accepted.write_all(&SERVER_RESPONSE_PAYLOAD).await.unwrap();
            accepted.flush().await.unwrap();
            accepted.shutdown().await.unwrap();
        });
        let target_stream = tokio::net::TcpStream::connect(target_addr).await.unwrap();
        let target = OutboundSocket::new(
            target_stream,
            ServerTargetLease::new(None, None, None, None, None),
        );

        let control = EncryptionDirectControl::default();
        server_read.install_direct_control(control.clone());
        server_write.install_direct_control(control.clone());

        let server_relay = async {
            send_encrypted_response(&mut server_write, parsed.request, None, &cancel)
                .await
                .unwrap();
            #[cfg_attr(
                not(feature = "transport-grpc"),
                allow(
                    clippy::redundant_else,
                    reason = "else branch is reachable when transport-grpc is enabled"
                )
            )]
            if use_grpc {
                #[cfg(feature = "transport-grpc")]
                {
                    Box::pin(crate::grpc_vision_relay::relay_encrypted_vision_grpc(
                        &mut server_read,
                        &mut server_write,
                        target,
                        parsed.uplink_prefix,
                        user_id,
                        padding,
                        control,
                        &cancel,
                        &observer,
                        Duration::from_secs(5),
                        crate::grpc_transport::GrpcDeadlineHandle::default(),
                    ))
                    .await
                    .unwrap()
                }
                #[cfg(not(feature = "transport-grpc"))]
                {
                    let _ = (user_id, padding, control, target);
                    unreachable!()
                }
            } else {
                Box::pin(relay_encrypted_vision(
                    &mut server_read,
                    &mut server_write,
                    target,
                    parsed.uplink_prefix,
                    user_id,
                    padding,
                    control,
                    &cancel,
                    &observer,
                ))
                .await
                .unwrap()
            }
        };

        let client_side = async {
            // Send first Vision uplink frame carrying TLS 1.3 ClientHello
            // (16B UUID + cmd=Continue(0) + content_len + padding_len=0 + content).
            let mut uplink_frame = Vec::with_capacity(21 + client_hello.len());
            uplink_frame.extend_from_slice(&UUID_BYTES);
            uplink_frame.push(0);
            uplink_frame
                .extend_from_slice(&u16::try_from(client_hello.len()).unwrap().to_be_bytes());
            uplink_frame.extend_from_slice(&0u16.to_be_bytes());
            uplink_frame.extend_from_slice(&client_hello);
            client_write.write_all(&uplink_frame).await.unwrap();
            client_write.flush().await.unwrap();

            // Read 2-byte VLESS response header [version=0, addons_len=0].
            let mut resp_hdr = [0u8; 2];
            client_read.read_exact(&mut resp_hdr).await.unwrap();
            assert_eq!(resp_hdr, [0u8, 0u8]);

            // Read first Vision downlink frame header: 16B UUID + 1B cmd + 2B content_len + 2B padding_len.
            let mut frame_hdr = [0u8; 21];
            client_read.read_exact(&mut frame_hdr).await.unwrap();
            assert_eq!(&frame_hdr[..16], &UUID_BYTES);
            let content_len = usize::from(u16::from_be_bytes([frame_hdr[17], frame_hdr[18]]));
            let padding_len = usize::from(u16::from_be_bytes([frame_hdr[19], frame_hdr[20]]));
            assert_eq!(content_len, SERVER_RESPONSE_PAYLOAD.len());
            let mut body = vec![0u8; content_len + padding_len];
            client_read.read_exact(&mut body).await.unwrap();
            assert_eq!(&body[..content_len], &SERVER_RESPONSE_PAYLOAD);

            // End uplink cleanly so server relay terminates without error.
            client_write.shutdown().await.unwrap();
            padding_len
        };

        let (_term, padding_len) = tokio::join!(server_relay, client_side);
        target_task.await.unwrap();
        padding_len
    }

    let decryption = format!(
        "mlkem768x25519plus.native.600s.{}",
        base64url(&ENC_SECRET)
    );
    let native_json = format!(
        r#"{{
          "general": {{ "schema": {{ "major": 1, "minor": 0 }} }},
          "inbound": [{{
            "tag": "vless-enc-vision",
            "protocol": "vless",
            "listen": {{ "address": "127.0.0.1", "port": 1443 }},
            "settings": {{
              "decryption": "{decryption}",
              "flow": "vision",
              "visionPadding": {{
                "longThresholdBytes": 2600,
                "longMinBytes": 2600,
                "longMaxBytes": 2600,
                "shortMaxBytes": 1
              }},
              "users": [{{ "uuid": "{VLESS_UUID}", "flow": "vision" }}]
            }}
          }}],
          "outbound": [{{ "tag": "direct", "protocol": "direct" }}],
          "route": {{ "final": "direct" }}
        }}"#
    );
    let plan = parse_native_config_json(&native_json).unwrap();
    let vless_plan = plan.inbounds()[0].vless().unwrap();
    let expected_plan = VisionPaddingPlan {
        long_threshold_bytes: 2600,
        long_min_bytes: 2600,
        long_max_bytes: 2600,
        short_max_bytes: 1,
    };
    let inbound = VlessInboundRuntime::from_plan(vless_plan).unwrap();
    let server_encryption = ServerEncryptionRuntime::from_plan(vless_plan.decryption())
        .unwrap()
        .unwrap();

    test_runtime().block_on(async {
        let custom_len = Box::pin(run_case(
            &server_encryption,
            &inbound,
            expected_plan,
            None,
            false,
        ))
        .await;
        assert_eq!(
            custom_len,
            2600 - SERVER_RESPONSE_PAYLOAD.len(),
            "relay_encrypted_vision must apply configured custom visionPadding"
        );

        let default_len = Box::pin(run_case(
            &server_encryption,
            &inbound,
            expected_plan,
            Some(weneed_vision_core::PaddingParameters::default()),
            false,
        ))
        .await;
        assert!(
            default_len <= 1399 - SERVER_RESPONSE_PAYLOAD.len(),
            "default PaddingParameters must stay within default bounds (got {default_len})"
        );

        #[cfg(feature = "transport-grpc")]
        {
            let grpc_custom_len = Box::pin(run_case(
                &server_encryption,
                &inbound,
                expected_plan,
                None,
                true,
            ))
            .await;
            assert_eq!(
                grpc_custom_len,
                2600 - SERVER_RESPONSE_PAYLOAD.len(),
                "relay_encrypted_vision_grpc must apply configured custom visionPadding"
            );
        }
    });
}
