// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Core failure cases for post-response draining and absolute establishment deadlines.
//! The peer withholds request credit. No total RPC timer, extra credit or HTTP/2
//! reset drives completion. Check sibling RPC progress on the same connection.
use std::io::{Cursor, Read, Write};
use std::net::{IpAddr, Ipv4Addr, Shutdown, SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use bytes::Bytes;
use weneed_reality_server_flight::CancellationToken;
use serde_json::json;
use tokio::sync::oneshot;
use tokio::task::JoinSet;
use weneed_config_adapter::parse_native_config_json;
use weneed_routing_core::{DomainName, FirstAddress, ResolveError, ResolveQuery, Resolver};

use crate::grpc_wire::{
    DecodeStep, DecodedMessage, GrpcMode, MessageDecoder, WireLimits, encode_chunk,
};
use crate::*;

#[path = "grpc_close_tests/admission_deadlines.rs"]
mod admission_deadlines;

const IO: Duration = Duration::from_secs(3);
// The product's response drain budget is five seconds. Six seconds includes
// scheduling/retirement observation and intentionally detects its old absence.
const OBSERVE_DRAIN: Duration = Duration::from_secs(6);
const REQUEST_WINDOW: u32 = 256;
const DOMAIN: &str = "close-budget.invalid";
const BAD_PORT: u16 = 40_001;
const HEALTHY_PORT: u16 = 40_002;
const RECOVERY_PORT: u16 = 40_003;
const SILENT_HEADERS_PORT: u16 = 40_004;
const SILENT_VLESS_PORT: u16 = 40_005;
const DELAYED_POSITIVE_PORT: u16 = 40_006;

fn need(value: bool, message: impl Into<String>) -> Result<(), String> {
    if value { Ok(()) } else { Err(message.into()) }
}

fn fail(error: impl std::fmt::Display) -> String {
    error.to_string()
}

fn payload(length: usize, salt: u8) -> Vec<u8> {
    (0..length)
        .map(|index| u8::try_from(index % 251).unwrap().wrapping_add(salt))
        .collect()
}

fn sha256(data: &[u8]) -> String {
    use std::fmt::Write as _;
    let digest = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, data);
    let mut output = String::with_capacity(64);
    for byte in digest.as_ref() {
        write!(output, "{byte:02x}").unwrap();
    }
    output
}

struct NoDns;
impl Resolver for NoDns {
    fn lookup(&self, name: &DomainName, _: ResolveQuery) -> Result<Vec<IpAddr>, ResolveError> {
        panic!("controlled gRPC target unexpectedly resolved locally: {name:?}")
    }
}

fn start_core(peer: SocketAddr) -> CoreInstance {
    start_core_with_budget(peer, Duration::from_secs(30))
}

fn start_core_with_budget(peer: SocketAddr, establishment: Duration) -> CoreInstance {
    let reservation = crate::test_ports::reserve_v4_tcp().unwrap();
    let address = reservation.local_addr().unwrap();
    let value = json!({
        "general":{
            "schema":{"major":1,"minor":0},
            "lifecycle":{"shutdownDrainSecs":0},
            "connectionPolicy":{"handshakeTimeoutSecs":1}
        },
        "inbound":[{"tag":"close-socks","protocol":"socks","listen":{"address":"127.0.0.1","port":address.port()},"settings":{"versions":["5"],"udpRelay":false}}],
        "outbound":[{"tag":"grpc-peer","protocol":"vless","server":{"address":"127.0.0.1","port":peer.port()},
            "settings":{"uuid":"00000000-0000-0000-0000-000000000001"},
            "transport":{"type":"grpc","settings":{"serviceName":"CloseControl"}}}],
        "route":{"final":"grpc-peer"}
    });
    let poll = Duration::from_millis(10);
    let handshake =
        SocksHandshakePolicy::new(establishment.min(Duration::from_secs(8)), poll).unwrap();
    let session = SocksSessionPolicy::new(handshake, establishment, poll).unwrap();
    let listener = SocksListenerPolicy::new(8, 8, poll, Duration::from_secs(15), session).unwrap();
    let policy = CoreHostPolicy::new(1, listener, poll, poll, Duration::from_secs(15))
        .and_then(|policy| {
            policy.with_session_record_capacity(CoreHostPolicy::MAX_SESSION_RECORD_CAPACITY)
        })
        .unwrap()
        .with_grpc(GrpcCorePolicy {
            rpc_timeout: None,
            idle_retention: Duration::from_secs(30),
            max_connections: 1,
            max_streams_per_connection: 8,
            ..GrpcCorePolicy::strict()
        });
    let platform = PlatformNetwork::new(
        Arc::new(AllowAllSocketPolicy),
        PlatformNetworkCoverage::none().with(PlatformNetworkPurpose::VlessRawTcp),
    );
    let plan = parse_native_config_json(&value.to_string()).unwrap();
    let prepared = CoreInstanceBuilder::new(plan, NoDns, FirstAddress, platform, policy)
        .prepare()
        .unwrap();
    drop(reservation);
    prepared.start().unwrap()
}

#[derive(Clone, Debug)]
struct HeaderReceipt {
    parent: usize,
    stream: u32,
    port: u16,
    header_len: usize,
    header_sha256: String,
    http_headers_sent: bool,
}
#[derive(Debug)]
struct WindowReceipt {
    available: isize,
    used: usize,
    first_message_credit_held: usize,
}
#[derive(Debug)]
struct HealthyReceipt {
    header: HeaderReceipt,
    upload_len: usize,
    upload_sha256: String,
    response_sha256: String,
}
#[derive(Default)]
struct PeerCounters {
    parents: AtomicUsize,
    requests: AtomicUsize,
    errors: Mutex<Vec<String>>,
}

struct Peer {
    address: SocketAddr,
    header: mpsc::Receiver<HeaderReceipt>,
    window: mpsc::Receiver<WindowReceipt>,
    response_sent: mpsc::Receiver<Instant>,
    healthy: mpsc::Receiver<HealthyReceipt>,
    release_response: Option<oneshot::Sender<()>>,
    stop: CancellationToken,
    counters: Arc<PeerCounters>,
    owner: Option<JoinHandle<()>>,
}

impl Peer {
    fn start() -> Self {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let address = listener.local_addr().unwrap();
        listener.set_nonblocking(true).unwrap();
        let (header_tx, header) = mpsc::channel();
        let (window_tx, window) = mpsc::channel();
        let (response_tx, response_sent) = mpsc::channel();
        let (healthy_tx, healthy) = mpsc::channel();
        let (release_response, released) = oneshot::channel();
        let gate = Arc::new(Mutex::new(Some(released)));
        let counters = Arc::new(PeerCounters::default());
        let thread_counters = Arc::clone(&counters);
        let stop = CancellationToken::new();
        let thread_stop = stop.clone();
        let owner = thread::spawn(move || {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            runtime.block_on(async move {
                let listener = tokio::net::TcpListener::from_std(listener).unwrap();
                let mut parents = JoinSet::new();
                loop {
                    tokio::select! { biased;
                        () = thread_stop.cancelled() => break,
                        Some(joined) = parents.join_next(), if !parents.is_empty() => {
                            if let Err(error) = joined { thread_counters.errors.lock().unwrap().push(error.to_string()); }
                        },
                        accepted = listener.accept() => {
                            let (socket, _) = accepted.unwrap();
                            let parent = thread_counters.parents.fetch_add(1, Ordering::AcqRel) + 1;
                            let stop = thread_stop.clone();
                            let counters = Arc::clone(&thread_counters);
                            let gate = Arc::clone(&gate);
                            let header_tx = header_tx.clone();
                            let window_tx = window_tx.clone();
                            let response_tx = response_tx.clone();
                            let healthy_tx = healthy_tx.clone();
                            parents.spawn(async move {
                                let mut builder = h2::server::Builder::new();
                                builder.initial_window_size(REQUEST_WINDOW).initial_connection_window_size(1024 * 1024).max_concurrent_streams(8);
                                let handshake = builder.handshake::<_, Bytes>(socket);
                                let mut connection = tokio::select! { biased;
                                    () = stop.cancelled() => return,
                                    connection = handshake => match connection { Ok(connection) => connection, Err(error) => { counters.errors.lock().unwrap().push(error.to_string()); return; } },
                                };
                                let mut streams = JoinSet::new();
                                loop {
                                    tokio::select! { biased;
                                        () = stop.cancelled() => break,
                                        Some(joined) = streams.join_next(), if !streams.is_empty() => {
                                            if let Err(error) = joined { counters.errors.lock().unwrap().push(error.to_string()); }
                                        },
                                        accepted = connection.accept() => {
                                            let Some(Ok((request, respond))) = accepted else { break };
                                            counters.requests.fetch_add(1, Ordering::AcqRel);
                                            let worker_stop = stop.clone();
                                            let counters = Arc::clone(&counters);
                                            let gate = Arc::clone(&gate);
                                            let header_tx = header_tx.clone();
                                            let window_tx = window_tx.clone();
                                            let response_tx = response_tx.clone();
                                            let healthy_tx = healthy_tx.clone();
                                            streams.spawn(async move {
                                                let worker = serve_rpc(parent, request, respond, gate, header_tx, window_tx, response_tx, healthy_tx, worker_stop.clone());
                                                tokio::select! { biased;
                                                    () = worker_stop.cancelled() => {},
                                                    result = worker => if let Err(error) = result { counters.errors.lock().unwrap().push(error); },
                                                }
                                            });
                                        }
                                    }
                                }
                                while let Some(joined) = streams.join_next().await {
                                    if let Err(error) = joined { counters.errors.lock().unwrap().push(error.to_string()); }
                                }
                            });
                        }
                    }
                }
                drop(listener);
                while let Some(joined) = parents.join_next().await {
                    if let Err(error) = joined { thread_counters.errors.lock().unwrap().push(error.to_string()); }
                }
            });
        });
        Self {
            address,
            header,
            window,
            response_sent,
            healthy,
            release_response: Some(release_response),
            stop,
            counters,
            owner: Some(owner),
        }
    }

    fn close(mut self) -> Result<(), String> {
        self.stop.cancel();
        self.owner
            .take()
            .unwrap()
            .join()
            .map_err(|_| "controlled H2 peer owner panicked".to_owned())?;
        let errors = self.counters.errors.lock().unwrap().clone();
        need(
            errors.is_empty(),
            format!("controlled H2 peer errors: {errors:?}"),
        )?;
        need(
            TcpListener::bind(self.address).is_ok(),
            "controlled peer listener was retained",
        )
    }
}

impl Drop for Peer {
    fn drop(&mut self) {
        self.stop.cancel();
        if let Some(owner) = self.owner.take() {
            let _ = owner.join();
        }
    }
}

async fn next_message(
    decoder: &mut MessageDecoder,
    input: &mut Bytes,
    recv: &mut h2::RecvStream,
    mut held_credit: Option<&mut usize>,
) -> Result<Option<DecodedMessage>, String> {
    loop {
        let before = input.len();
        let step = decoder.decode(input).map_err(fail)?;
        let consumed = before - input.len();
        if consumed != 0 {
            if let Some(held) = held_credit.as_deref_mut() {
                *held += consumed;
            } else {
                recv.flow_control()
                    .release_capacity(consumed)
                    .map_err(fail)?;
            }
        }
        match step {
            DecodeStep::Message(message) => return Ok(Some(message)),
            DecodeStep::Yield => tokio::task::yield_now().await,
            DecodeStep::NeedInput => {
                if let Some(data) = recv.data().await {
                    *input = data.map_err(fail)?;
                } else {
                    decoder.finish().map_err(fail)?;
                    return Ok(None);
                }
            }
        }
    }
}

async fn send_response(
    respond: &mut h2::server::SendResponse<Bytes>,
    payload: &[u8],
) -> Result<h2::SendStream<Bytes>, String> {
    let response = http::Response::builder()
        .status(200)
        .header("content-type", "application/grpc")
        .body(())
        .map_err(fail)?;
    let mut send = respond.send_response(response, false).map_err(fail)?;
    let mut application = vec![0, 0];
    application.extend_from_slice(payload);
    let message = encode_chunk(&application, WireLimits::default()).map_err(fail)?;
    send.reserve_capacity(message.len());
    if send.capacity() < message.len() {
        let capacity = std::future::poll_fn(|cx| send.poll_capacity(cx))
            .await
            .ok_or("response send closed")?
            .map_err(fail)?;
        need(
            capacity >= message.len(),
            "controlled response did not receive enough H2 capacity",
        )?;
    }
    send.send_data(message, false).map_err(fail)?;
    let mut trailers = http::HeaderMap::new();
    trailers.insert("grpc-status", http::HeaderValue::from_static("0"));
    send.send_trailers(trailers).map_err(fail)?;
    Ok(send)
}

#[allow(
    clippy::too_many_arguments,
    clippy::too_many_lines,
    reason = "One controlled peer keeps request credit, response trailers and cancellation barriers in their real I/O order"
)]
async fn serve_rpc(
    parent: usize,
    request: http::Request<h2::RecvStream>,
    mut respond: h2::server::SendResponse<Bytes>,
    gate: Arc<Mutex<Option<oneshot::Receiver<()>>>>,
    header_tx: mpsc::Sender<HeaderReceipt>,
    window_tx: mpsc::Sender<WindowReceipt>,
    response_tx: mpsc::Sender<Instant>,
    healthy_tx: mpsc::Sender<HealthyReceipt>,
    stop: CancellationToken,
) -> Result<(), String> {
    need(
        request.uri().path() == "/CloseControl/Tun",
        "unexpected formal gRPC method",
    )?;
    need(
        !request.headers().contains_key("grpc-timeout"),
        "case must not use a whole-RPC deadline",
    )?;
    let stream = request.body().stream_id().as_u32();
    let mut recv = request.into_body();
    let mut input = Bytes::new();
    let mut decoder = MessageDecoder::new(GrpcMode::Tun, WireLimits::default()).map_err(fail)?;
    // The first message fits in the advertised 256-byte stream window. Hold
    // its credit until the real VLESS destination determines the test branch.
    // Releasing a small header before that point can increase local available
    // capacity without sending WINDOW_UPDATE, obscuring a remotely empty window.
    let mut first_message_credit_held = 0;
    let first = next_message(
        &mut decoder,
        &mut input,
        &mut recv,
        Some(&mut first_message_credit_held),
    )
    .await?
    .ok_or("request ended before VLESS header")?;
    let first = first.data.concat();
    let mut cursor = Cursor::new(&first);
    let header = weneed_vless_wire::decode_request(&mut cursor).map_err(fail)?;
    let header_len = usize::try_from(cursor.position()).map_err(fail)?;
    let expected_user = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
    need(
        header.user_id == expected_user && header.command == weneed_vless_wire::Command::Tcp,
        "VLESS identity or command changed",
    )?;
    let destination = header.destination.ok_or("VLESS destination missing")?;
    need(
        destination.address == weneed_vless_wire::Address::Domain(DOMAIN.to_owned()),
        "business domain was rewritten",
    )?;
    let mut receipt = HeaderReceipt {
        parent,
        stream,
        port: destination.port,
        header_len,
        header_sha256: sha256(&first[..header_len]),
        http_headers_sent: false,
    };
    if destination.port == BAD_PORT {
        header_tx.send(receipt).map_err(fail)?;
        // Keep both the raw RecvStream and any already-owned input alive. No
        // new DATA is read or credited after this first complete VLESS header.
        let window_deadline = Instant::now() + IO;
        loop {
            let available = recv.flow_control().available_capacity();
            if available <= 0 {
                window_tx
                    .send(WindowReceipt {
                        available,
                        used: recv.flow_control().used_capacity(),
                        first_message_credit_held,
                    })
                    .map_err(fail)?;
                break;
            }
            need(
                Instant::now() < window_deadline,
                format!(
                    "phase=REQUEST_WINDOW_EXHAUSTION peer available={available} used={} first_message_credit_held={first_message_credit_held}",
                    recv.flow_control().used_capacity()
                ),
            )?;
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
        let released = gate
            .lock()
            .unwrap()
            .take()
            .ok_or("response gate reused in the expected failure case")?;
        released.await.map_err(fail)?;
        let response = payload(913, 43);
        let send = send_response(&mut respond, &response).await?;
        response_tx.send(Instant::now()).map_err(fail)?;
        stop.cancelled().await;
        drop((recv, input, decoder, send));
        return Ok(());
    }
    // Unaffected RPCs and establishment controls consume the first message
    // normally. They must not inherit the abnormal RPC's withheld flow credit.
    recv.flow_control()
        .release_capacity(first_message_credit_held)
        .map_err(fail)?;
    if matches!(destination.port, SILENT_HEADERS_PORT | SILENT_VLESS_PORT) {
        let send = if destination.port == SILENT_VLESS_PORT {
            let response = http::Response::builder()
                .status(200)
                .header("content-type", "application/grpc")
                .body(())
                .map_err(fail)?;
            let send = respond.send_response(response, false).map_err(fail)?;
            receipt.http_headers_sent = true;
            Some(send)
        } else {
            None
        };
        header_tx.send(receipt).map_err(fail)?;
        // Both silent stages retain the exact original request/response owners.
        // No DATA, grpc-status, END_STREAM or RST is fabricated while waiting.
        stop.cancelled().await;
        drop((send, respond, recv, decoder, input));
        return Ok(());
    }
    need(
        matches!(
            destination.port,
            HEALTHY_PORT | RECOVERY_PORT | DELAYED_POSITIVE_PORT
        ),
        "sibling RPC used an unexpected application port",
    )?;
    let mut upload = first[header_len..].to_vec();
    while let Some(message) = next_message(&mut decoder, &mut input, &mut recv, None).await? {
        for data in message.data {
            upload.extend_from_slice(&data);
        }
    }
    let salt = if destination.port == HEALTHY_PORT {
        71
    } else {
        97
    };
    let expected = payload(311, salt);
    need(upload == expected, "sibling RPC upload length or digest differed")?;
    let response = payload(419, salt + 1);
    if destination.port == DELAYED_POSITIVE_PORT {
        // Complete request DATA is accepted before response HEADERS exist.
        // This remains comfortably inside the fixed 250ms Core budget.
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let _send = send_response(&mut respond, &response).await?;
    receipt.http_headers_sent = true;
    healthy_tx
        .send(HealthyReceipt {
            header: receipt,
            upload_len: upload.len(),
            upload_sha256: sha256(&upload),
            response_sha256: sha256(&response),
        })
        .map_err(fail)
}

fn socks_connect(address: SocketAddr, port: u16) -> Result<TcpStream, String> {
    let mut socket = TcpStream::connect_timeout(&address, IO).map_err(fail)?;
    socket.set_read_timeout(Some(IO)).map_err(fail)?;
    socket.set_write_timeout(Some(IO)).map_err(fail)?;
    socket.write_all(&[5, 1, 0]).map_err(fail)?;
    let mut method = [0; 2];
    socket.read_exact(&mut method).map_err(fail)?;
    need(method == [5, 0], "SOCKS method changed")?;
    let mut request = vec![5, 1, 0, 3, u8::try_from(DOMAIN.len()).map_err(fail)?];
    request.extend_from_slice(DOMAIN.as_bytes());
    request.extend_from_slice(&port.to_be_bytes());
    socket.write_all(&request).map_err(fail)?;
    let mut reply = [0; 4];
    socket.read_exact(&mut reply).map_err(fail)?;
    need(
        reply[..3] == [5, 0, 0],
        format!("SOCKS connect failed: {reply:?}"),
    )?;
    let tail = match reply[3] {
        1 => 6,
        4 => 18,
        _ => return Err("unexpected SOCKS reply address".into()),
    };
    socket.read_exact(&mut vec![0; tail]).map_err(fail)?;
    Ok(socket)
}

fn healthy_exchange(address: SocketAddr, port: u16, peer: &Peer) -> Result<HealthyReceipt, String> {
    healthy_exchange_with_identity(address, port, peer).map(|(receipt, _)| receipt)
}

fn healthy_exchange_with_identity(
    address: SocketAddr,
    port: u16,
    peer: &Peer,
) -> Result<(HealthyReceipt, SocketAddr), String> {
    let salt = if port == HEALTHY_PORT { 71 } else { 97 };
    let mut socket = socks_connect(address, port)?;
    let identity = socket.local_addr().map_err(fail)?;
    socket.write_all(&payload(311, salt)).map_err(fail)?;
    socket.shutdown(Shutdown::Write).map_err(fail)?;
    let mut actual = Vec::new();
    socket.read_to_end(&mut actual).map_err(fail)?;
    need(
        actual == payload(419, salt + 1),
        "sibling RPC response length or digest differed",
    )?;
    let receipt = peer.healthy.recv_timeout(IO).map_err(fail)?;
    need(
        receipt.header.port == port && receipt.response_sha256 == sha256(&actual),
        "sibling RPC receipt identity differed",
    )?;
    eprintln!(
        "GRPC_CLOSE_HEALTHY parent={} stream={} port={} header_len={} header_sha256={} upload_len={} upload_sha256={} response_len={} response_sha256={}",
        receipt.header.parent,
        receipt.header.stream,
        port,
        receipt.header.header_len,
        receipt.header.header_sha256,
        receipt.upload_len,
        receipt.upload_sha256,
        actual.len(),
        sha256(&actual)
    );
    Ok((receipt, identity))
}

#[derive(Debug)]
struct Observation {
    settled: bool,
    elapsed: Duration,
    bad: Option<CoreNativeRawSocksSessionRecord>,
    state: CoreNativeRawSocksSnapshot,
}

#[allow(
    clippy::too_many_lines,
    reason = "Keep observed request-window exhaustion, response EOF, sibling progress and cleanup receipts in one causal sequence"
)]
fn observe(
    core: &CoreInstance,
    peer: &mut Peer,
    retained_frontend: &mut Option<TcpStream>,
) -> Result<Observation, String> {
    let address = core.listener_addrs()[0];
    let mut frontend = socks_connect(address, BAD_PORT)?;
    let frontend_identity = frontend.local_addr().map_err(fail)?;
    let upload = payload(64 * 1024, 19);
    frontend.write_all(&upload).map_err(fail)?;
    *retained_frontend = Some(frontend);
    let control = core.control();
    let header = peer
        .header
        .recv_timeout(IO)
        .map_err(|error| format!("phase=VLESS_HEADER_RECEIPT channel=header: {error}"))?;
    eprintln!(
        "GRPC_CLOSE_HEADER phase=VLESS_HEADER_RECEIPT parent={} stream={} port={} header_len={} header_sha256={}",
        header.parent, header.stream, header.port, header.header_len, header.header_sha256
    );
    let window = peer.window.recv_timeout(IO).map_err(|error| {
        format!(
            "phase=REQUEST_WINDOW_EXHAUSTION channel=window: {error}; core={:?}; peer_errors={:?}",
            control.native_raw_socks_snapshot(),
            peer.counters.errors.lock().unwrap()
        )
    })?;
    need(
        window.available <= 0
            && window.used >= usize::try_from(REQUEST_WINDOW).unwrap()
            && window.first_message_credit_held > 0,
        format!("request window was not actually exhausted: {window:?}"),
    )?;
    let pending_deadline = Instant::now() + IO;
    loop {
        let state = control
            .native_raw_socks_snapshot()
            .ok_or("native Core snapshot missing")?;
        if state.raw_writes_pending != 0 {
            break;
        }
        need(
            Instant::now() < pending_deadline,
            format!("Core upload did not reach actual Pending: {state:?}"),
        )?;
        thread::sleep(Duration::from_millis(2));
    }
    eprintln!(
        "GRPC_CLOSE_BLOCKED parent={} stream={} header_len={} header_sha256={} window_available={} window_used={} initial_credit_held={} actual_core_write_pending=true frontend_upload_open=true frontend_accepted_len={} frontend_accepted_sha256={}",
        header.parent,
        header.stream,
        header.header_len,
        header.header_sha256,
        window.available,
        window.used,
        window.first_message_credit_held,
        upload.len(),
        sha256(&upload)
    );
    peer.release_response
        .take()
        .ok_or("response gate missing")?
        .send(())
        .map_err(|()| "response gate receiver gone")?;
    let _sent = peer
        .response_sent
        .recv_timeout(IO)
        .map_err(|error| format!("phase=RESPONSE_TRAILERS_SENT channel=response_sent: {error}"))?;
    let mut actual = Vec::new();
    retained_frontend
        .as_mut()
        .unwrap()
        .read_to_end(&mut actual)
        .map_err(|error| format!("phase=FRONTEND_RESPONSE_EOF: {error}"))?;
    need(
        actual == payload(913, 43),
        "blocked stream response payload changed",
    )?;
    let began = Instant::now();
    let healthy = healthy_exchange(address, HEALTHY_PORT, peer)
        .map_err(|error| format!("phase=CONCURRENT_RPC: {error}"))?;
    need(
        healthy.header.parent == header.parent && healthy.header.stream != header.stream,
        "unaffected sibling RPC did not reuse the failing RPC's physical HTTP/2 connection",
    )?;
    let mut records = Vec::new();
    let mut bad = None;
    loop {
        records.extend(control.drain_native_raw_socks_sessions());
        if let Some(record) = records
            .iter()
            .find(|record| record.peer_addr == frontend_identity)
        {
            bad = Some(record.clone());
            break;
        }
        if began.elapsed() >= OBSERVE_DRAIN {
            break;
        }
        thread::sleep(Duration::from_millis(5));
    }
    let elapsed = began.elapsed();
    let recovery = healthy_exchange(address, RECOVERY_PORT, peer)
        .map_err(|error| format!("phase=PARENT_RECOVERY_RPC: {error}"))?;
    need(
        recovery.header.parent == header.parent && recovery.header.stream != healthy.header.stream,
        "cancelling one RPC retired the shared HTTP/2 connection",
    )?;
    let state = control
        .native_raw_socks_snapshot()
        .ok_or("Core snapshot missing")?;
    let grpc = state.grpc.ok_or("gRPC pool snapshot missing")?;
    need(
        grpc.h2_connections_created == 1 && grpc.physical_connections == 1,
        format!("one failing RPC closed or recreated the shared HTTP/2 connection, {grpc:?}"),
    )?;
    eprintln!(
        "GRPC_CLOSE_OBSERVATION response_len={} response_sha256={} request_recv_held=true peer_no_rst=true whole_rpc_timeout=false settled={} observed_ms={} state={state:?} bad={bad:?}",
        actual.len(),
        sha256(&actual),
        bad.is_some(),
        elapsed.as_millis()
    );
    Ok(Observation {
        settled: bad.is_some(),
        elapsed,
        bad,
        state,
    })
}

/// After the failing RPC gets a successful response, drain the accepted upload
/// by the fixed deadline while a sibling RPC completes on the same connection.
#[test]
fn grpc_core_successful_response_bounds_blocked_owned_upload_without_killing_parent() {
    let mut peer = Peer::start();
    let peer_address = peer.address;
    let counters = Arc::clone(&peer.counters);
    let core = start_core(peer_address);
    let address = core.listener_addrs()[0];
    let control = core.control();
    let mut retained_frontend = None;
    let observed = observe(&core, &mut peer, &mut retained_frontend);
    // Always clean up the real Core, original frontend, peer TCP/H2 drivers
    // and thread BEFORE checking whether the expected response drain occurred.
    let stopped = core.shutdown();
    if let Some(frontend) = retained_frontend.take() {
        let _ = frontend.shutdown(Shutdown::Both);
        drop(frontend);
    }
    let peer_stopped = peer.close();
    let records_after_stop = control.drain_native_raw_socks_sessions();
    eprintln!(
        "GRPC_CLOSE_CLEANUP core={stopped:?} peer={peer_stopped:?} observation={observed:?} records_after_stop={records_after_stop:?}"
    );
    // All cleanup already ran. Present the original mechanism/fixture cause
    // before derived request-count or cleanup assertions can obscure it.
    let observed = observed.unwrap_or_else(|error| panic!("observation failed after cleanup, {error}, Core cleanup={stopped:?}, peer cleanup={peer_stopped:?}"));
    assert!(
        TcpListener::bind(address).is_ok(),
        "Core listener retained after cleanup"
    );
    assert!(
        TcpListener::bind(peer_address).is_ok(),
        "peer listener retained after cleanup"
    );
    let stopped = stopped.expect("Core cleanup failed");
    assert!(stopped.cleanup_failures().is_empty(), "{stopped:?}");
    assert!(!stopped.shutdown_bound_exceeded(), "{stopped:?}");
    let raw = stopped.native_raw_socks().unwrap();
    assert!(raw.resource_cleanup_clean, "{raw:?}");
    let grpc = raw.snapshot.grpc.unwrap();
    assert_eq!(
        (
            grpc.physical_connections,
            grpc.active_streams,
            grpc.pending_admission
        ),
        (0, 0, 0)
    );
    assert_eq!(grpc.parent_tasks_started, grpc.parent_tasks_finished);
    assert_eq!(grpc.parent_tasks_started, grpc.parent_tasks_joined);
    peer_stopped.expect("controlled peer cleanup failed");
    assert_eq!(counters.parents.load(Ordering::Acquire), 1);
    assert_eq!(counters.requests.load(Ordering::Acquire), 3);
    assert!(
        observed.settled,
        "complete grpc-status=0 response left already-owned Core upload pending beyond five-second drain budget: {observed:?}"
    );
    assert!(observed.elapsed <= OBSERVE_DRAIN);
    let bad = observed.bad.unwrap();
    let typed_timeout = matches!(
        bad.report.result,
        Err(RawSessionFailure::Transport(VlessRawFailure {
            phase: crate::VlessRawPhase::Write,
            kind: VlessRawFailureKind::Grpc(GrpcFailureKind::ResponseDrainDeadline),
            ..
        }))
    );
    assert!(
        typed_timeout,
        "blocked owned upload must end as a typed drain timeout: {bad:?}"
    );
    assert_eq!(
        bad.report.io.grpc_response_completion,
        Some(GrpcResponseCompletion::GrpcStatusOk)
    );
    assert_eq!(observed.state.raw_writes_pending, 0);
}

#[derive(Debug)]
struct EstablishObservation {
    header: HeaderReceipt,
    actual_read_pending: bool,
    elapsed: Duration,
    record: Option<CoreNativeRawSocksSessionRecord>,
}

fn observe_establishment_stage(
    core: &CoreInstance,
    peer: &Peer,
    port: u16,
    held: &mut Vec<TcpStream>,
    records: &mut Vec<CoreNativeRawSocksSessionRecord>,
) -> Result<EstablishObservation, String> {
    const OBSERVE: Duration = Duration::from_millis(1800);
    let began = Instant::now();
    let mut socket = socks_connect(core.listener_addrs()[0], port)?;
    let identity = socket.local_addr().map_err(fail)?;
    socket.write_all(b"first-request-business").map_err(fail)?;
    held.push(socket); // Neither frontend upload is closed to manufacture EOF.
    let header = peer.header.recv_timeout(IO).map_err(fail)?;
    need(
        header.port == port,
        format!("establishment stage receipt changed: {header:?}"),
    )?;
    need(
        header.http_headers_sent == (port == SILENT_VLESS_PORT),
        "silent stage did not match its actual HTTP HEADERS action",
    )?;
    let control = core.control();
    let actual_read_pending = loop {
        let state = control
            .native_raw_socks_snapshot()
            .ok_or("native read-wait snapshot missing")?;
        if state.raw_reads_pending != 0 {
            break true;
        }
        if began.elapsed() >= Duration::from_millis(200) {
            break false;
        }
        thread::sleep(Duration::from_millis(1));
    };
    need(
        actual_read_pending,
        "Core response establishment did not reach actual read Pending before its 250ms budget",
    )?;
    // While the silent RPC awaits HEADERS or a VLESS response, a sibling must
    // complete without opening another physical connection.
    let healthy_port = if port == SILENT_HEADERS_PORT {
        HEALTHY_PORT
    } else {
        RECOVERY_PORT
    };
    let healthy = healthy_exchange(core.listener_addrs()[0], healthy_port, peer)?;
    need(
        healthy.header.parent == header.parent && healthy.header.stream != header.stream,
        "the silent RPC blocked a sibling on the same connection",
    )?;
    let record = loop {
        records.extend(control.drain_native_raw_socks_sessions());
        if let Some(record) = records.iter().find(|record| record.peer_addr == identity) {
            break Some(record.clone());
        }
        if began.elapsed() >= OBSERVE {
            break None;
        }
        thread::sleep(Duration::from_millis(2));
    };
    let elapsed = began.elapsed();
    eprintln!(
        "GRPC_ESTABLISH_STAGE port={port} parent={} stream={} http_headers_sent={} first_vless_header_len={} first_vless_header_sha256={} actual_read_pending=true establishment_budget_ms=250 whole_rpc_timeout=false observed_ms={} settled={} record={record:?}",
        header.parent,
        header.stream,
        header.http_headers_sent,
        header.header_len,
        header.header_sha256,
        elapsed.as_millis(),
        record.is_some()
    );
    Ok(EstablishObservation {
        header,
        actual_read_pending,
        elapsed,
        record,
    })
}

/// Both failure phases retain the absolute establishment deadline. A sibling
/// and an ordinary response delayed by 100 ms must still complete.
#[test]
fn grpc_core_absolute_establishment_budget_covers_headers_and_vless_response_without_deadlock() {
    let peer = Peer::start();
    let peer_address = peer.address;
    let counters = Arc::clone(&peer.counters);
    let core = start_core_with_budget(peer_address, Duration::from_secs(1));
    let address = core.listener_addrs()[0];
    let control = core.control();
    let mut held = Vec::new();
    let mut records = Vec::new();
    // Preserve each original stage result. A missing deadline in the first
    // branch must not panic before the second branch and cleanup are observed.
    let stages = [SILENT_HEADERS_PORT, SILENT_VLESS_PORT]
        .map(|port| observe_establishment_stage(&core, &peer, port, &mut held, &mut records));
    let positive_began = Instant::now();
    let positive = healthy_exchange_with_identity(address, DELAYED_POSITIVE_PORT, &peer);
    let positive_elapsed = positive_began.elapsed();
    let during = control.native_raw_socks_snapshot();
    eprintln!(
        "GRPC_ESTABLISH_PRE_CLEANUP stages={stages:?} delayed_positive={positive:?} delayed_positive_ms={} state={during:?}",
        positive_elapsed.as_millis()
    );

    // Original sockets, all Core tasks and every controlled H2 parent/stream
    // are explicitly gone before either stage is asserted.
    let stopped = core.shutdown();
    for socket in held {
        let _ = socket.shutdown(Shutdown::Both);
        drop(socket);
    }
    let peer_stopped = peer.close();
    records.extend(control.drain_native_raw_socks_sessions());
    eprintln!("GRPC_ESTABLISH_CLEANUP core={stopped:?} peer={peer_stopped:?} records={records:?}");
    assert!(TcpListener::bind(address).is_ok());
    assert!(TcpListener::bind(peer_address).is_ok());
    let stopped = stopped.expect("Core establishment control did not clean up");
    assert!(stopped.cleanup_failures().is_empty(), "{stopped:?}");
    assert!(!stopped.shutdown_bound_exceeded(), "{stopped:?}");
    let raw = stopped.native_raw_socks().unwrap();
    assert!(raw.resource_cleanup_clean, "{raw:?}");
    let grpc = raw.snapshot.grpc.unwrap();
    assert_eq!(
        (
            grpc.physical_connections,
            grpc.active_streams,
            grpc.pending_admission
        ),
        (0, 0, 0)
    );
    assert_eq!(grpc.parent_tasks_started, grpc.parent_tasks_finished);
    assert_eq!(grpc.parent_tasks_started, grpc.parent_tasks_joined);
    peer_stopped.expect("controlled H2 establishment peer did not clean up");
    assert_eq!(counters.parents.load(Ordering::Acquire), 1);
    assert_eq!(counters.requests.load(Ordering::Acquire), 5);
    let (positive, positive_identity) =
        positive.expect("100ms lazy response deadlocked request upload");
    assert_eq!(positive.header.port, DELAYED_POSITIVE_PORT);
    assert!(positive.header.http_headers_sent);
    assert!(positive_elapsed >= Duration::from_millis(100));
    assert!(
        positive_elapsed < Duration::from_secs(1),
        "legal lazy response exceeded the unchanged absolute budget"
    );
    let positive_record = records
        .iter()
        .find(|record| record.peer_addr == positive_identity)
        .expect("delayed positive session report missing");
    assert!(positive_record.report.result.is_ok(), "{positive_record:?}");
    assert!(positive_record.report.io.response_validated_at.is_some());
    assert_eq!(
        positive_record.report.io.grpc_response_completion,
        Some(GrpcResponseCompletion::GrpcStatusOk)
    );
    for stage in stages {
        let stage = stage.expect("establishment stage did not reach its real pending barrier");
        assert!(stage.actual_read_pending);
        assert_eq!(stage.header.parent, positive.header.parent);
        let record = stage.record.unwrap_or_else(|| panic!("absolute 1s Core establishment budget was lost after pool.open for port {} / HEADERS={} (1800ms observed; owners already cleaned)", stage.header.port, stage.header.http_headers_sent));
        assert!(
            record.report.result.is_err(),
            "silent peer was reported established: {record:?}"
        );
        assert!(record.report.io.response_validated_at.is_none());
        assert!(stage.elapsed < Duration::from_millis(1800));
    }
}
