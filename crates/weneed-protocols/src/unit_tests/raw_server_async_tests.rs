// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Phase-0 controls for the raw async server engine (design §9, unique test
//! names 1-14). All sockets are IPv4 loopback; every fixture read/write is
//! bounded. Controls pin: dual capacity/backlog, absolute establishment
//! deadline, typed cancellation without relabelling, bridge queue/deadline/
//! cancel/panic accounting, directional half-close, d83 counted-write
//! geometry, terminal timeout with source fidelity, large duplex, drain
//! identity, injected session panic, and listener rebind.

use std::io::{self, Read, Write};
use std::net::{Ipv4Addr, Shutdown, SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use weneed_reality_server_flight::CancellationToken;
use tokio::io::AsyncWriteExt;
use weneed_config_adapter::{CoreConfigPlan, OutboundProtocolPlan, parse_native_config_json};
use weneed_routing_core::{
    DialError, Dialer, DomainName, FirstAddress, ResolveError, ResolveQuery, Resolver,
};
use weneed_vless_wire::{Address, Destination};

use crate::plain_vless_server::{
    PlainVlessServer, PlainVlessServerPolicy, PlainVlessServerRunReport, PlainVlessServerServeError,
};
use crate::plain_vless_tcp::EstablishTarget;
use crate::raw_server_async_bridge::{
    EstablishJob, RawAsyncEstablishError, RawServerEstablishBridge, RawServerEstablishState,
};
use crate::raw_server_async_observe::{ObservedAsyncIo, RawServerAsyncObserver};
use crate::raw_server_async_relay::{relay_directions, relay_plain_async, relay_uplink};
use crate::{VlessOutboundRuntime, VlessTransport};

#[path = "reality_server_async_bridge_tests.rs"]
mod reality_bridge;

const BOUND: Duration = Duration::from_secs(15);
const VLESS_UUID: &str = "00112233-4455-6677-8899-aabbccddeeff";
const BAD_UUID: &str = "00112233-4455-6677-8899-aabbccddee00";
const D83_SEED: u64 = 39_270_928_000_000_001;

struct NoLocalDns;

impl Resolver for NoLocalDns {
    fn lookup(&self, _: &DomainName, _: ResolveQuery) -> Result<Vec<std::net::IpAddr>, ResolveError> {
        panic!("raw async server controls must not perform DNS")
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

// Only used to validate the plan. The fixture binds once and uses local_addr().
const PLAN_PORT: u16 = 1443;

fn server_json(port: u16) -> String {
    format!(
        r#"{{
            "general":{{"schema":{{"major":1,"minor":0}}}},
            "inbound":[{{
                "tag":"server",
                "protocol":"vless",
                "listen":{{"address":"127.0.0.1","port":{port}}},
                "settings":{{"users":[{{"uuid":"{VLESS_UUID}"}}]}},
                "transport":{{"type":"tcp"}},
                "security":{{"type":"none"}}
            }}],
            "outbound":[{{"tag":"direct","protocol":"direct"}}],
            "route":{{"final":"direct"}}
        }}"#
    )
}

fn vless_outbound_runtime(server: SocketAddr, id: &str) -> VlessOutboundRuntime {
    let config = parse_native_config_json(&format!(
        r#"{{
            "general":{{"schema":{{"major":1,"minor":0}}}},
            "inbound":[{{"tag":"socks-in","protocol":"socks","listen":{{"address":"127.0.0.1","port":1080}}}}],
            "outbound":[{{
                "tag":"vless-out",
                "protocol":"vless",
                "server":{{"address":"{}","port":{}}},
                "settings":{{"uuid":"{id}"}},
                "transport":{{"type":"tcp"}},
                "security":{{"type":"none"}}
            }}],
            "route":{{"final":"vless-out"}}
        }}"#,
        server.ip(),
        server.port(),
    ))
    .unwrap();
    let OutboundProtocolPlan::Vless(plan) = config.outbounds()[0].protocol() else {
        panic!("VLESS outbound plan required")
    };
    VlessOutboundRuntime::from_plan(plan).unwrap()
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
    .and_then(|prepared| prepared.bind_ephemeral_for_test())
    .unwrap()
}

struct RunningAsyncServer {
    address: SocketAddr,
    cancellation: CancellationToken,
    observer: RawServerAsyncObserver,
    owner: JoinHandle<Result<PlainVlessServerRunReport, PlainVlessServerServeError>>,
}

impl RunningAsyncServer {
    fn stop(self) -> RawServerAsyncObserver {
        self.cancellation.cancel();
        self.owner
            .join()
            .expect("async server owner thread panicked")
            .expect("async server serve failed");
        self.observer
    }
}

fn start_server(
    server: TestServer,
    drain: Duration,
    observer: RawServerAsyncObserver,
) -> RunningAsyncServer {
    let address = server.local_addr().unwrap();
    let cancellation = CancellationToken::new();
    let owner_cancellation = cancellation.clone();
    let owner_observer = observer.clone();
    let owner = thread::spawn(move || {
        server.serve_async(&owner_cancellation, drain, &owner_observer)
    });
    RunningAsyncServer {
        address,
        cancellation,
        observer,
        owner,
    }
}

fn scripted_client(server: SocketAddr, target_port: u16, id: &str) -> VlessTransport<TcpStream> {
    let outbound = vless_outbound_runtime(server, id);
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
    let established = pending.read_response().unwrap();
    established.into_inner()
}

fn silent_client(server: SocketAddr) -> TcpStream {
    let socket = TcpStream::connect(server).unwrap();
    bounded(&socket);
    socket
}

fn target_echo_tolerant(listener: &TcpListener) {
    let mut socket = accept(listener);
    let mut received = Vec::new();
    let _ = socket.read_to_end(&mut received);
    let _ = socket.write_all(&received);
    let _ = socket.shutdown(Shutdown::Write);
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

/// Busy-wait variant for use inside a runtime: yields to the executor
/// instead of blocking its thread (std `poll_until` freezes a
/// `current_thread` runtime and starves spawned tasks).
async fn poll_until_async(bound: Duration, mut condition: impl FnMut() -> bool) -> bool {
    let deadline = Instant::now() + bound;
    loop {
        if condition() {
            return true;
        }
        if Instant::now() >= deadline {
            return false;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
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
#[test]
fn async_dual_capacity_blocks_accept_until_permit_release() {
    let target_listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let target = target_listener.local_addr().unwrap();
    let target_thread = thread::spawn(move || {
        target_echo_tolerant(&target_listener);
        target_echo_tolerant(&target_listener);
    });
    let plan = parse_native_config_json(&server_json(PLAN_PORT)).unwrap();
    let policy = PlainVlessServerPolicy::new(2, 2, Duration::from_millis(5)).unwrap();
    let observer = RawServerAsyncObserver::new(2, 2);
    let server = build_server(&plan, target, Arc::new(AtomicUsize::new(0)), policy);
    let running = start_server(server, Duration::from_secs(5), observer);
    let mut first = scripted_client(running.address, target.port(), VLESS_UUID);
    let mut second = scripted_client(running.address, target.port(), VLESS_UUID);
    assert!(poll_until(Duration::from_secs(2), || {
        running.observer.snapshot().active == 2
    }));
    first.write_all(b"one").unwrap();
    second.write_all(b"two").unwrap();
    let third = silent_client(running.address);
    thread::sleep(Duration::from_millis(300));
    assert_eq!(running.observer.snapshot().accepted, 2);
    drop(first);
    assert!(poll_until(Duration::from_secs(2), || {
        running.observer.snapshot().accepted == 3
    }));
    drop(second);
    drop(third);
    let observer = running.stop();
    target_thread.join().unwrap();
    let snapshot = observer.snapshot();
    assert_eq!(snapshot.active_peak, 2);
    assert_eq!(snapshot.active, 0);
    assert_eq!(snapshot.tasks_started, snapshot.tasks_joined);
    assert_eq!(snapshot.handshakes, 0);
    assert_eq!(snapshot.reserved_active, 0);
}

#[test]
fn async_accept_stops_when_handshake_budget_full() {
    let target_listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let target = target_listener.local_addr().unwrap();
    let plan = parse_native_config_json(&server_json(PLAN_PORT)).unwrap();
    let policy = PlainVlessServerPolicy::new(4, 2, Duration::from_millis(5))
        .unwrap()
        .with_handshake_timeout(Duration::from_secs(1))
        .unwrap();
    let observer = RawServerAsyncObserver::new(4, 2);
    let server = build_server(&plan, target, Arc::new(AtomicUsize::new(0)), policy);
    let running = start_server(server, Duration::from_secs(5), observer);
    let first = silent_client(running.address);
    let second = silent_client(running.address);
    assert!(poll_until(Duration::from_secs(2), || {
        running.observer.snapshot().handshakes == 2
    }));
    let third = silent_client(running.address);
    // Geometry note (c16): the "still blocked" window must sit far inside the
    // handshake deadline, including poll/scheduler jitter. 250ms inside a
    // 1000ms deadline leaves 750ms of slack; the earlier 120ms-inside-250ms
    // shape raced the deadline firing and misread a correct admission as a
    // counter bug.
    thread::sleep(Duration::from_millis(250));
    assert_eq!(running.observer.snapshot().accepted, 2);
    assert!(poll_until(Duration::from_secs(3), || {
        running.observer.snapshot().accepted == 3
    }));
    drop(first);
    drop(second);
    drop(third);
    // The third client is also silent: its dropped socket becomes a typed
    // header EOF failure. Wait for it BEFORE stopping so the outcome cannot
    // race with the stop cancellation (c19: the test previously expected two
    // failures and read three; the production count was correct).
    assert!(poll_until(Duration::from_secs(2), || {
        running.observer.snapshot().handshake_failures == 3
    }));
    let observer = running.stop();
    drop(target_listener);
    let snapshot = observer.snapshot();
    assert_eq!(snapshot.handshake_peak, 2);
    assert_eq!(snapshot.handshake_failures, 3);
    assert!(snapshot
        .first_handshake_failure
        .as_deref()
        .is_some_and(|failure| failure.contains("deadline")));
}

#[test]
fn async_establishment_deadline_is_absolute_across_header_bridge_response() {
    let target_listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let target = target_listener.local_addr().unwrap();
    let plan = parse_native_config_json(&server_json(PLAN_PORT)).unwrap();
    let policy = PlainVlessServerPolicy::new(4, 4, Duration::from_millis(5))
        .unwrap()
        .with_handshake_timeout(Duration::from_millis(250))
        .unwrap();
    let observer = RawServerAsyncObserver::new(4, 4);
    let server = build_server(&plan, target, Arc::new(AtomicUsize::new(0)), policy);
    let running = start_server(server, Duration::from_secs(5), observer);
    // Progress never refreshes the absolute deadline: staged header chunks,
    // each within the budget, must still expire at ~250ms from accept.
    let mut staged = silent_client(running.address);
    staged.write_all(&[0x00; 8]).unwrap();
    thread::sleep(Duration::from_millis(150));
    staged.write_all(&[0x11; 8]).unwrap();
    thread::sleep(Duration::from_millis(150));
    assert!(poll_until(Duration::from_secs(2), || {
        running.observer.snapshot().handshake_failures == 1
    }));
    drop(staged);
    let observer = running.stop();
    drop(target_listener);
    let snapshot = observer.snapshot();
    let failure = snapshot.first_handshake_failure.as_deref().unwrap_or("");
    assert!(
        failure.contains("establishment") && failure.contains("deadline"),
        "{failure}"
    );
}

#[test]
fn async_cancellation_during_header_read_is_typed_not_relabeled() {
    // Scenario A: cancellation mid-header is classified as cancelled.
    let target_listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let target = target_listener.local_addr().unwrap();
    let plan = parse_native_config_json(&server_json(PLAN_PORT)).unwrap();
    let policy = PlainVlessServerPolicy::new(4, 4, Duration::from_millis(5))
        .unwrap()
        .with_handshake_timeout(Duration::from_secs(30))
        .unwrap();
    let observer = RawServerAsyncObserver::new(4, 4);
    let server = build_server(&plan, target, Arc::new(AtomicUsize::new(0)), policy);
    let running = start_server(server, Duration::from_secs(5), observer);
    let mut partial = silent_client(running.address);
    partial.write_all(&[0x00; 4]).unwrap();
    assert!(poll_until(Duration::from_secs(2), || {
        running.observer.snapshot().handshakes == 1
    }));
    running.cancellation.cancel();
    running
        .owner
        .join()
        .expect("owner joins")
        .expect("serve must succeed after cancellation");
    let snapshot = running.observer.snapshot();
    assert_eq!(snapshot.handshakes_cancelled, 1);
    assert_eq!(snapshot.handshake_failures, 0);
    drop(partial);
    drop(target_listener);

    // Scenario B: a completed failure is never relabelled by a later cancel.
    let target_listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let target = target_listener.local_addr().unwrap();
    let plan = parse_native_config_json(&server_json(PLAN_PORT)).unwrap();
    let policy = PlainVlessServerPolicy::new(4, 4, Duration::from_millis(5)).unwrap();
    let observer = RawServerAsyncObserver::new(4, 4);
    let server = build_server(&plan, target, Arc::new(AtomicUsize::new(0)), policy);
    let running = start_server(server, Duration::from_secs(5), observer);
    let outbound = vless_outbound_runtime(running.address, BAD_UUID);
    let socket = TcpStream::connect(running.address).unwrap();
    bounded(&socket);
    // send_request only writes the header; the unknown-account rejection is
    // observed when the server closes without a response, at read_response.
    let pending = outbound
        .send_request(
            socket,
            Destination {
                port: target.port(),
                address: Address::Ipv4(Ipv4Addr::LOCALHOST),
            },
        )
        .unwrap();
    assert!(pending.read_response().is_err());
    assert!(poll_until(Duration::from_secs(2), || {
        running.observer.snapshot().handshake_failures == 1
    }));
    // Scenario C (folded header shapes, design §5.6 note): garbage is a typed
    // wire failure, and EOF before any byte is a typed incomplete header.
    let mut garbage = silent_client(running.address);
    garbage.write_all(&[0x07, 0x07, 0x07, 0x07]).unwrap();
    assert!(poll_until(Duration::from_secs(2), || {
        running.observer.snapshot().handshake_failures == 2
    }));
    drop(garbage);
    let eof = silent_client(running.address);
    drop(eof);
    assert!(poll_until(Duration::from_secs(2), || {
        running.observer.snapshot().handshake_failures == 3
    }));
    let observer = running.stop();
    let snapshot = observer.snapshot();
    assert_eq!(snapshot.handshakes_cancelled, 0);
    assert_eq!(snapshot.handshake_failures, 3);
    drop(target_listener);
}

fn assert_bridge_queue_snapshot(state: &RawServerEstablishState) {
    let (
        _queued,
        queue_peak,
        _active,
        active_peak,
        submitted,
        finished,
        skipped,
        dropped_replies,
        panics,
        worker_alive,
    ) = state.snapshot_values();
    assert_eq!(queue_peak, 3);
    assert_eq!(active_peak, 2);
    assert_eq!(submitted, 5);
    assert_eq!(finished, 5);
    assert_eq!(skipped, 3);
    assert_eq!(dropped_replies, 0);
    assert_eq!(panics, 0);
    assert_eq!(worker_alive, 2);
}

#[test]
fn async_bridge_queue_honors_deadline_and_cancel_order() {
    // The bridge owner is created and shut down OUTSIDE the runtime: tokio
    // forbids `blocking_send` (used by shutdown) on a thread driving a
    // runtime, and dropping the bridge re-enters shutdown.
    let runtime = test_runtime();
    let mut bridge = RawServerEstablishBridge::start(4).unwrap();
    let state = bridge.state();
    let handle = bridge.handle();
    runtime.block_on(async {
        let token = CancellationToken::new();
        // Release gate for the blocker jobs: the test releases two tokens on
        // the success path; on ANY unwind the sender drops and the jobs
        // proceed with a disconnected recv, so a failing assertion can never
        // leave a worker parked and hang bridge shutdown (c16 lesson).
        let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
        let release_rx = std::sync::Arc::new(std::sync::Mutex::new(release_rx));
        let blocker = |gate: &std::sync::Arc<std::sync::Mutex<std::sync::mpsc::Receiver<()>>>| -> EstablishJob {
            let gate = std::sync::Arc::clone(gate);
            Box::new(move || {
                let _released = gate
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .recv();
                Ok(EstablishTarget::Blocked)
            })
        };
        let spawn_establish = |job: EstablishJob,
                               deadline: Option<Instant>,
                               token: CancellationToken| {
            let handle = handle.clone();
            tokio::spawn(async move { handle.establish(job, deadline, &token).await })
        };
        let first = spawn_establish(blocker(&release_rx), None, token.clone());
        let second = spawn_establish(blocker(&release_rx), None, token.clone());
        assert!(poll_until_async(Duration::from_secs(2), || {
            state.snapshot_values().2 == 2
        })
        .await);
        // Queued behind two occupied workers: the absolute deadline wins.
        let deadline = Instant::now() + Duration::from_millis(150);
        let error = tokio::time::timeout(
            Duration::from_secs(2),
            handle.establish(Box::new(|| Ok(EstablishTarget::Blocked)), Some(deadline), &token),
        )
        .await
        .expect("the deadline job must answer within 2s")
        .unwrap_err();
        assert!(matches!(error, RawAsyncEstablishError::Deadline));
        // Queued the same way: cancellation keeps its typed identity.
        let cancel_four = CancellationToken::new();
        let fourth = spawn_establish(
            Box::new(|| Ok(EstablishTarget::Blocked)),
            None,
            cancel_four.clone(),
        );
        assert!(poll_until_async(Duration::from_secs(2), || {
            state.snapshot_values().4 == 4
        })
        .await);
        cancel_four.cancel();
        let error = tokio::time::timeout(Duration::from_secs(2), fourth)
            .await
            .expect("the cancelled job must join within 2s")
            .unwrap()
            .unwrap_err();
        assert!(matches!(error, RawAsyncEstablishError::Cancelled));
        // A dropped waiter leaves the job in bounded worker ownership.
        let fifth = spawn_establish(
            Box::new(|| Ok(EstablishTarget::Blocked)),
            None,
            token.clone(),
        );
        assert!(poll_until_async(Duration::from_secs(2), || {
            state.snapshot_values().4 == 5
        })
        .await);
        fifth.abort();
        assert!(fifth.await.unwrap_err().is_cancelled());
        for _ in 0..2 {
            release_tx.send(()).unwrap();
        }
        tokio::time::timeout(Duration::from_secs(2), first)
            .await
            .expect("first blocked job joins")
            .unwrap()
            .unwrap();
        tokio::time::timeout(Duration::from_secs(2), second)
            .await
            .expect("second blocked job joins")
            .unwrap()
            .unwrap();
        assert!(poll_until_async(Duration::from_secs(2), || {
            state.snapshot_values().5 == 5
        })
        .await);
        assert_bridge_queue_snapshot(&state);
    });
    let report = bridge.shutdown();
    assert!(!report.join_panicked);
    assert!(poll_until(Duration::from_secs(2), || {
        state.snapshot_values().9 == 0
    }));
}

#[test]
fn async_bridge_panic_is_counted_and_classified() {
    // Same runtime-boundary discipline as the queue control: the bridge
    // owner lives outside the runtime; only async submissions happen inside.
    let runtime = test_runtime();
    let mut bridge = RawServerEstablishBridge::start(2).unwrap();
    let state = bridge.state();
    let handle = bridge.handle();
    runtime.block_on(async {
        let token = CancellationToken::new();
        let panicking: EstablishJob = Box::new(|| panic!("injected establish bridge job panic"));
        let error = tokio::time::timeout(
            Duration::from_secs(2),
            handle.establish(panicking, None, &token),
        )
        .await
        .expect("a panicked job must answer within 2s")
        .unwrap_err();
        assert!(matches!(error, RawAsyncEstablishError::Panicked));
        let quick: EstablishJob = Box::new(|| Ok(EstablishTarget::Blocked));
        let target = tokio::time::timeout(
            Duration::from_secs(2),
            handle.establish(quick, None, &token),
        )
        .await
        .expect("the post-panic job must answer within 2s")
        .unwrap();
        assert!(matches!(target, EstablishTarget::Blocked));
        assert_eq!(state.snapshot_values().8, 1);
        assert_eq!(state.snapshot_values().9, 2);
    });
    let report = bridge.shutdown();
    assert!(!report.join_panicked);
}

#[test]
fn async_relay_plain_directional_eof_independence() {
    let client_listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let target_listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let client_addr = client_listener.local_addr().unwrap();
    let target_addr = target_listener.local_addr().unwrap();
    let observer = RawServerAsyncObserver::new(4, 4);
    let cancellation = CancellationToken::new();
    let relay_observer = observer.clone();
    let relay_cancellation = cancellation.clone();
    let relay = thread::spawn(move || {
        let runtime = test_runtime();
        runtime.block_on(async move {
            let (client, _) = client_listener.accept().unwrap();
            let target = TcpStream::connect(target_addr).unwrap();
            let client = ObservedAsyncIo::client(tokio_end(client), &relay_observer);
            let target = tokio_end(target);
            Box::pin(tokio::time::timeout(
                Duration::from_secs(5),
                relay_plain_async(client, target, Vec::new(), &relay_cancellation, &relay_observer),
            ))
            .await
            .expect("relay observation budget")
            .unwrap()
        })
    });
    let mut client = TcpStream::connect(client_addr).unwrap();
    bounded(&client);
    let target_thread = thread::spawn(move || {
        let mut socket = accept(&target_listener);
        let mut received = Vec::new();
        socket.read_to_end(&mut received).unwrap();
        assert_eq!(received, xorshift_payload(0xA55A, 16 * 1024));
        // The reverse direction stays open after the upload EOF: the fixture's
        // 1200ms delayed reverse data must still arrive (design §5.1).
        thread::sleep(Duration::from_millis(1200));
        socket.write_all(b"reverse").unwrap();
        socket.shutdown(Shutdown::Write).unwrap();
    });
    client.write_all(&xorshift_payload(0xA55A, 16 * 1024)).unwrap();
    client.shutdown(Shutdown::Write).unwrap();
    let mut reverse = Vec::new();
    client.read_to_end(&mut reverse).unwrap();
    assert_eq!(reverse, b"reverse");
    target_thread.join().unwrap();
    let termination = relay.join().unwrap();
    assert!(matches!(
        termination,
        weneed_reality_server_runtime::AuthenticatedRelayTermination::EndOfStream
    ));
    let snapshot = observer.snapshot();
    assert_eq!(snapshot.application_bytes_read, 16 * 1024);
    assert_eq!(snapshot.application_bytes_accepted, 7);
    assert_eq!(snapshot.raw_io, 0);
}

#[test]
fn async_counted_target_write_waits_and_exact_bytes() {
    use socket2::{Domain, Protocol, Socket, Type};

    let client_listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let target_listener = Socket::new(Domain::IPV4, Type::STREAM, Some(Protocol::TCP)).unwrap();
    target_listener.set_recv_buffer_size(256 * 1024).unwrap();
    target_listener
        .bind(&SocketAddr::from((Ipv4Addr::LOCALHOST, 0)).into())
        .unwrap();
    target_listener.listen(1).unwrap();
    let target_listener: TcpListener = target_listener.into();
    let client_addr = client_listener.local_addr().unwrap();
    let target_addr = target_listener.local_addr().unwrap();
    let payload = xorshift_payload(D83_SEED, 2 * 1024 * 1024);
    let observer = RawServerAsyncObserver::new(4, 4);
    let cancellation = CancellationToken::new();
    let relay_observer = observer.clone();
    let relay_cancellation = cancellation.clone();
    let relay = thread::spawn(move || {
        let runtime = test_runtime();
        runtime.block_on(async move {
            let (client, _) = client_listener.accept().unwrap();
            let target = Socket::new(Domain::IPV4, Type::STREAM, Some(Protocol::TCP)).unwrap();
            target.set_send_buffer_size(1024).unwrap();
            target.set_tcp_nodelay(true).unwrap();
            target.connect(&target_addr.into()).unwrap();
            let target: TcpStream = target.into();
            let send_buffer = socket2::SockRef::from(&target).send_buffer_size().unwrap();
            let nodelay = target.nodelay().unwrap();
            eprintln!("D83 setup send_buffer_bytes={send_buffer} nodelay={nodelay}");
            let client = ObservedAsyncIo::client(tokio_end(client), &relay_observer);
            let target = tokio_end(target);
            Box::pin(tokio::time::timeout(
                Duration::from_secs(5),
                relay_plain_async(client, target, Vec::new(), &relay_cancellation, &relay_observer),
            ))
            .await
            .expect("d83 total observation budget")
            .unwrap()
        })
    });
    let mut client = TcpStream::connect(client_addr).unwrap();
    bounded(&client);
    let target_payload = payload.clone();
    let target_observer = observer.clone();
    let target_thread = thread::spawn(move || {
        let mut socket = accept(&target_listener);
        let receive_buffer = socket2::SockRef::from(&socket).recv_buffer_size().unwrap();
        eprintln!("D83 setup peer_receive_buffer_bytes={receive_buffer}");
        // Hold peer reads until the original target write actually waits.
        assert!(
            poll_until(Duration::from_secs(2), || {
                target_observer.snapshot().target_writes_pending_peak >= 1
            }),
            "a real target write wait must appear before releasing d83 backpressure"
        );
        let pending_peak = target_observer.snapshot().target_writes_pending_peak;
        eprintln!("D83 phase=pressure_released pending_peak={pending_peak}");
        let mut received = Vec::new();
        let mut chunk = [0_u8; 16 * 1024];
        loop {
            match socket.read(&mut chunk) {
                Ok(0) => break,
                Ok(read) => received.extend_from_slice(&chunk[..read]),
                Err(error) => panic!("d83 target read: {error}"),
            }
        }
        eprintln!("D83 phase=upload_eof bytes={}", received.len());
        assert_eq!(received, target_payload, "d83 exact delivered bytes");
        thread::sleep(Duration::from_millis(1200));
        socket.write_all(b"d83-done").unwrap();
        eprintln!("D83 phase=delayed_reply_sent");
        socket.shutdown(Shutdown::Write).unwrap();
    });
    for slice in payload.chunks(16 * 1024) {
        client.write_all(slice).unwrap();
    }
    client.shutdown(Shutdown::Write).unwrap();
    assert!(
        poll_until(Duration::from_secs(2), || {
            observer.snapshot().target_writes_pending_peak >= 1
        }),
        "a real target write wait must appear under d83 backpressure"
    );
    let mut reverse = Vec::new();
    client.read_to_end(&mut reverse).unwrap();
    eprintln!("D83 phase=reverse_eof bytes={}", reverse.len());
    assert_eq!(reverse, b"d83-done");
    target_thread.join().unwrap();
    let termination = relay.join().unwrap();
    assert!(matches!(
        termination,
        weneed_reality_server_runtime::AuthenticatedRelayTermination::EndOfStream
    ));
    let snapshot = observer.snapshot();
    assert_eq!(snapshot.application_bytes_read, 2 * 1024 * 1024);
    assert_eq!(snapshot.raw_io, 0);
}

#[test]
fn async_held_target_pending_write_wait_and_cancel_join() {
    let client_listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let target_listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let client_addr = client_listener.local_addr().unwrap();
    let target_addr = target_listener.local_addr().unwrap();
    let payload = xorshift_payload(D83_SEED, 2 * 1024 * 1024);
    let observer = RawServerAsyncObserver::new(4, 4);
    let cancellation = CancellationToken::new();
    let relay_observer = observer.clone();
    let relay_cancellation = cancellation.clone();
    let relay = thread::spawn(move || {
        let runtime = test_runtime();
        runtime.block_on(async move {
            let (client, _) = client_listener.accept().unwrap();
            let target = TcpStream::connect(target_addr).unwrap();
            socket2::SockRef::from(&target)
                .set_send_buffer_size(1024)
                .unwrap();
            let client = ObservedAsyncIo::client(tokio_end(client), &relay_observer);
            let target = tokio_end(target);
            Box::pin(relay_plain_async(client, target, Vec::new(), &relay_cancellation, &relay_observer)).await
        })
    });
    let mut client = TcpStream::connect(client_addr).unwrap();
    bounded(&client);
    // The target never reads: the server's target write must park.
    // The test owns the unread socket until the cancelled relay has joined.
    let held_target = accept(&target_listener);
    let writer = thread::spawn(move || {
        for slice in payload.chunks(16 * 1024) {
            if client.write_all(slice).is_err() {
                break;
            }
        }
        client
    });
    assert!(
        poll_until(Duration::from_secs(2), || {
            observer.snapshot().target_writes_pending_peak >= 1
        }),
        "the held target must produce a real write wait within 2s"
    );
    cancellation.cancel();
    let started = Instant::now();
    let termination = relay.join().unwrap().unwrap();
    assert!(
        started.elapsed() <= Duration::from_secs(1),
        "cancelled relay must converge within 1s"
    );
    assert!(matches!(
        termination,
        weneed_reality_server_runtime::AuthenticatedRelayTermination::Cancelled
    ));
    drop(held_target);
    drop(writer.join().unwrap());
}

#[derive(Debug)]
struct InjectedTimeout;
impl std::fmt::Display for InjectedTimeout {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("injected WSAETIMEDOUT 10060")
    }
}
impl std::error::Error for InjectedTimeout {}

struct FailingWriter {
    budget: usize,
    write_calls: usize,
}

impl tokio::io::AsyncWrite for FailingWriter {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        _: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<io::Result<usize>> {
        if self.write_calls >= self.budget {
            return std::task::Poll::Ready(Err(io::Error::new(
                io::ErrorKind::TimedOut,
                InjectedTimeout,
            )));
        }
        self.write_calls += 1;
        std::task::Poll::Ready(Ok(buf.len()))
    }
    fn poll_flush(
        self: std::pin::Pin<&mut Self>,
        _: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        std::task::Poll::Ready(Ok(()))
    }
    fn poll_shutdown(
        self: std::pin::Pin<&mut Self>,
        _: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        std::task::Poll::Ready(Ok(()))
    }
}

/// Walks the error chain with the same convention as the production
/// cancellation classifiers (`is::<T>` at every level, `get_ref()` for
/// `io::Error` payloads) instead of relying on `source()` alone.
fn has_injected_timeout(mut error: &(dyn std::error::Error + 'static)) -> bool {
    loop {
        if error.is::<InjectedTimeout>() {
            return true;
        }
        if let Some(io) = error.downcast_ref::<io::Error>()
            && io
                .get_ref()
                .is_some_and(<dyn std::error::Error + Send + Sync>::is::<InjectedTimeout>)
        {
            return true;
        }
        let Some(source) = error.source() else {
            return false;
        };
        error = source;
    }
}

#[test]
fn async_target_write_timeout_is_terminal_preserving_source() {
    let runtime = test_runtime();
    runtime.block_on(async {
        let observer = RawServerAsyncObserver::new(4, 4);
        // Unit level: the failing writer is hit exactly once (no retry), the
        // error stays terminal with its original source chain.
        let (mut producer, mut reader) = tokio::io::duplex(64 * 1024);
        let staging = vec![0xAB; 32 * 1024];
        producer.write_all(&staging).await.unwrap();
        drop(producer);
        let mut writer = FailingWriter {
            budget: 1,
            write_calls: 0,
        };
        let error = Box::pin(relay_uplink(&mut reader, &mut writer, &[], None, &observer))
            .await
            .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
        assert!(
            has_injected_timeout(&error),
            "the terminal timeout must preserve its original source: {error:?}"
        );
        assert_eq!(writer.write_calls, 1, "a terminal timeout is never retried");

        // Full directions: the first real failure survives a late cancel.
        let (mut up_producer, mut client_reader) = tokio::io::duplex(64 * 1024);
        let up_staging = vec![0xCD; 48 * 1024];
        up_producer.write_all(&up_staging).await.unwrap();
        let _held_producer = up_producer;
        let (_down_producer, mut target_reader) = tokio::io::duplex(64 * 1024);
        let mut client_writer = tokio::io::sink();
        let mut target_writer = FailingWriter {
            budget: 1,
            write_calls: 0,
        };
        let cancellation = CancellationToken::new();
        let late = cancellation.clone();
        let delayed = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(300)).await;
            late.cancel();
        });
        let error = Box::pin(relay_directions(
            &mut client_reader,
            &mut client_writer,
            &mut target_reader,
            &mut target_writer,
            &[],
            None,
            None,
            &cancellation,
            &observer,
        ))
        .await
        .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
        assert!(
            has_injected_timeout(&error),
            "the terminal timeout must preserve its original source: {error:?}"
        );
        delayed.abort();
    });
}

#[test]
fn async_large_duplex_both_directions_complete() {
    let client_listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let target_listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let client_addr = client_listener.local_addr().unwrap();
    let target_addr = target_listener.local_addr().unwrap();
    let upload = xorshift_payload(0xB16B, 2 * 1024 * 1024);
    let download = xorshift_payload(0xCAFE, 2 * 1024 * 1024);
    let observer = RawServerAsyncObserver::new(4, 4);
    let cancellation = CancellationToken::new();
    let relay_observer = observer.clone();
    let relay_cancellation = cancellation.clone();
    let relay = thread::spawn(move || {
        let runtime = test_runtime();
        runtime.block_on(async move {
            let (client, _) = client_listener.accept().unwrap();
            let target = TcpStream::connect(target_addr).unwrap();
            let client = ObservedAsyncIo::client(tokio_end(client), &relay_observer);
            let target = tokio_end(target);
            Box::pin(tokio::time::timeout(
                Duration::from_secs(10),
                relay_plain_async(client, target, Vec::new(), &relay_cancellation, &relay_observer),
            ))
            .await
            .expect("large duplex budget")
            .unwrap()
        })
    });
    let mut client = TcpStream::connect(client_addr).unwrap();
    bounded(&client);
    let target_download = download.clone();
    let target_upload = upload.clone();
    let target_thread = thread::spawn(move || {
        let mut socket = accept(&target_listener);
        let clone = socket.try_clone().unwrap();
        let writer = thread::spawn(move || {
            let mut clone = clone;
            let _ = clone.write_all(&target_download);
            let _ = clone.shutdown(Shutdown::Write);
        });
        let mut received = Vec::new();
        let mut chunk = vec![0_u8; 64 * 1024];
        loop {
            match socket.read(&mut chunk) {
                Ok(0) | Err(_) => break,
                Ok(read) => received.extend_from_slice(&chunk[..read]),
            }
        }
        writer.join().unwrap();
        assert_eq!(received, target_upload);
    });
    let upload_client = upload.clone();
    let clone = client.try_clone().unwrap();
    let writer = thread::spawn(move || {
        let mut clone = clone;
        clone.write_all(&upload_client).unwrap();
        clone.shutdown(Shutdown::Write).unwrap();
    });
    let mut received = Vec::new();
    client.read_to_end(&mut received).unwrap();
    assert_eq!(received, download);
    writer.join().unwrap();
    target_thread.join().unwrap();
    let termination = relay.join().unwrap();
    assert!(matches!(
        termination,
        weneed_reality_server_runtime::AuthenticatedRelayTermination::EndOfStream
    ));
    let snapshot = observer.snapshot();
    assert_eq!(snapshot.application_bytes_read, 2 * 1024 * 1024);
    assert_eq!(snapshot.application_bytes_accepted, 2 * 1024 * 1024);
}

#[test]
fn async_tasks_started_equals_joined_and_permits_zero_after_drain() {
    let target_listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let target = target_listener.local_addr().unwrap();
    let target_thread = thread::spawn(move || target_echo_tolerant(&target_listener));
    let plan = parse_native_config_json(&server_json(PLAN_PORT)).unwrap();
    let policy = PlainVlessServerPolicy::new(4, 4, Duration::from_millis(5))
        .unwrap()
        .with_handshake_timeout(Duration::from_secs(30))
        .unwrap();
    let observer = RawServerAsyncObserver::new(4, 4);
    let server = build_server(&plan, target, Arc::new(AtomicUsize::new(0)), policy);
    let running = start_server(server, Duration::from_secs(5), observer);
    // One successful session.
    let mut good = scripted_client(running.address, target.port(), VLESS_UUID);
    good.write_all(b"ping").unwrap();
    good.get_mut().shutdown(Shutdown::Write).unwrap();
    let mut reply = Vec::new();
    good.read_to_end(&mut reply).unwrap();
    assert_eq!(reply, b"ping");
    // One failed handshake (unknown account).
    let outbound = vless_outbound_runtime(running.address, BAD_UUID);
    let socket = TcpStream::connect(running.address).unwrap();
    bounded(&socket);
    let _ = outbound.send_request(
        socket,
        Destination {
            port: target.port(),
            address: Address::Ipv4(Ipv4Addr::LOCALHOST),
        },
    );
    assert!(poll_until(Duration::from_secs(2), || {
        running.observer.snapshot().handshake_failures == 1
    }));
    // One still-pending handshake cancelled by the server stop. The client
    // must stay connected through the stop: dropping it first would end the
    // session as a typed header-EOF failure instead (c19: that made
    // handshake_failures 2, not the expected 1).
    let pending = silent_client(running.address);
    assert!(poll_until(Duration::from_secs(2), || {
        running.observer.snapshot().handshakes == 1
    }));
    let observer = running.stop();
    drop(pending);
    target_thread.join().unwrap();
    let snapshot = observer.snapshot();
    assert_eq!(snapshot.accepted, 3);
    assert_eq!(snapshot.tasks_started, 3);
    assert_eq!(snapshot.tasks_started, snapshot.tasks_joined);
    assert_eq!(snapshot.tasks_started, snapshot.tasks_finished);
    assert_eq!(snapshot.active, 0);
    assert_eq!(snapshot.handshakes, 0);
    assert_eq!(snapshot.reserved_active, 0);
    assert_eq!(snapshot.reserved_handshakes, 0);
    assert_eq!(snapshot.session_tasks, 0);
    assert_eq!(snapshot.raw_io, 0);
    assert_eq!(snapshot.bridge_queued, 0);
    assert_eq!(snapshot.bridge_active, 0);
    assert_eq!(snapshot.worker_panics, 0);
    assert_eq!(snapshot.sessions_completed, 1);
    assert_eq!(snapshot.handshake_failures, 1);
    assert_eq!(snapshot.handshakes_cancelled, 1);
}

#[test]
fn async_session_panic_leaves_permits_released_and_counted() {
    let target_listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let target = target_listener.local_addr().unwrap();
    let target_thread = thread::spawn(move || target_echo_tolerant(&target_listener));
    let plan = parse_native_config_json(&server_json(PLAN_PORT)).unwrap();
    let policy = PlainVlessServerPolicy::new(2, 2, Duration::from_millis(5)).unwrap();
    let observer = RawServerAsyncObserver::new(2, 2);
    let server = build_server(&plan, target, Arc::new(AtomicUsize::new(0)), policy);
    let address = server.local_addr().unwrap();
    let cancellation = CancellationToken::new();
    let owner_cancellation = cancellation.clone();
    let owner_observer = observer.clone();
    let owner = thread::spawn(move || {
        server.serve_async_for_test(
            &owner_cancellation,
            Duration::from_secs(5),
            &owner_observer,
            Some(1),
        )
    });
    // Connection 1 is admitted and then panics inside its session task.
    let first = silent_client(address);
    assert!(poll_until(Duration::from_secs(2), || {
        observer.snapshot().task_panics == 1
    }));
    drop(first);
    // The listener keeps serving: connection 2 completes end to end.
    let mut second = scripted_client(address, target.port(), VLESS_UUID);
    second.write_all(b"ok").unwrap();
    second.get_mut().shutdown(Shutdown::Write).unwrap();
    let mut reply = Vec::new();
    second.read_to_end(&mut reply).unwrap();
    assert_eq!(reply, b"ok");
    cancellation.cancel();
    owner.join().unwrap().unwrap();
    target_thread.join().unwrap();
    let snapshot = observer.snapshot();
    assert_eq!(snapshot.worker_panics, 1);
    assert_eq!(snapshot.accepted, 2);
    assert_eq!(snapshot.sessions_completed, 1);
    assert_eq!(snapshot.active, 0);
    assert_eq!(snapshot.handshakes, 0);
    assert_eq!(snapshot.tasks_started, snapshot.tasks_joined);
}

#[test]
fn async_listener_rebinds_after_clean_stop() {
    let target_listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let target = target_listener.local_addr().unwrap();
    let plan = parse_native_config_json(&server_json(PLAN_PORT)).unwrap();
    let policy = PlainVlessServerPolicy::new(2, 2, Duration::from_millis(5)).unwrap();
    let observer = RawServerAsyncObserver::new(2, 2);
    let server = build_server(&plan, target, Arc::new(AtomicUsize::new(0)), policy);
    let running = start_server(server, Duration::from_secs(5), observer);
    let address = running.address;
    let observer = running.stop();
    assert!(!observer.snapshot().listener_alive);
    assert!(!observer.snapshot().owner_alive);
    assert_eq!(observer.snapshot().worker_threads, 0);
    drop(target_listener);
    let rebound = TcpListener::bind(address).unwrap();
    drop(rebound);
}
