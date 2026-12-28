// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Real connector, TCP/H2 and admission controls for the production pool.
//! Gates belong to the test connector/server, never to a replacement pool.
mod network_evolution;
mod route_scope;
mod upload_receipts;
#[cfg(windows)]
mod tfo;
#[cfg(feature = "experimental-vless-raw-async")]
mod same_instance;
use std::net::{Ipv4Addr, SocketAddr};
use std::task::Poll;

use http::{Request, Response};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, oneshot};
use tokio::task::JoinSet;

use super::*;
use crate::grpc_transport::GrpcIoError;
use weneed_stream_transport::grpc_wire::{ResponseCompletion, decode_timeout};
use crate::vless_raw_state::RawSessionFacts;

const BOUND: Duration = Duration::from_secs(5);

async fn bounded<F: Future>(future: F) -> F::Output {
    tokio::time::timeout(BOUND, future)
        .await
        .expect("production gRPC pool control exceeded bound")
}

async fn wait_until(mut predicate: impl FnMut() -> bool) {
    while !predicate() {
        tokio::time::sleep(Duration::from_millis(1)).await;
    }
}

async fn observed_pending<F: Future>(future: F, pending: oneshot::Sender<()>) -> F::Output {
    tokio::pin!(future);
    let mut pending = Some(pending);
    poll_fn(|cx| match future.as_mut().poll(cx) {
        Poll::Pending => {
            if let Some(pending) = pending.take() {
                let _ = pending.send(());
            }
            Poll::Pending
        }
        Poll::Ready(value) => Poll::Ready(value),
    })
    .await
}

fn make_pool(connector: GrpcConnector, policy: GrpcCorePolicy) -> GrpcClientPool {
    let config = weneed_config_adapter::parse_native_config_json(
        r#"{
            "general":{"schema":{"major":1,"minor":0}},
            "inbound":[{"tag":"socks-in","protocol":"socks","listen":{"address":"127.0.0.1","port":1080}}],
            "outbound":[{
                "tag":"grpc-out",
                "protocol":"vless",
                "server":{"address":"logical-authority.test","port":80},
                "settings":{"uuid":"00000000-0000-0000-0000-000000000001"},
                "transport":{
                    "type":"grpc",
                    "settings":{"serviceName":"pool-control","initialWindowBytes":65535}
                }
            }],
            "route":{"final":"grpc-out"}
        }"#,
    )
    .unwrap();
    let plan = config.outbounds()[0].stream().unwrap().grpc().unwrap();
    let options = GrpcClientOptions::from_plan(plan, "logical-authority.test", false);
    GrpcClientPool::new(options, policy, connector)
}

fn facts() -> Arc<RawSessionFacts> {
    let facts = Arc::new(RawSessionFacts::new());
    facts.update(|state| {
        state.tcp_connected_at = Some(Instant::now());
        state.tcp_or_tls_ready_at = state.tcp_connected_at;
    });
    facts
}

fn connector(address: SocketAddr) -> GrpcConnector {
    Arc::new(move |deadline, cancellation| {
        Box::pin(async move {
            let socket = tokio::select! { biased;
                () = cancellation.cancelled() => return Err(io::ErrorKind::ConnectionAborted.into()),
                () = tokio::time::sleep_until(deadline.into()) => return Err(io::ErrorKind::TimedOut.into()),
                socket = TcpStream::connect(address) => socket?,
            };
            Ok((RawIo::Plain(socket), facts()))
        })
    })
}

struct ConnectEvent {
    ordinal: usize,
    release: oneshot::Sender<()>,
    cancellation: CancellationToken,
}

struct GatedConnector {
    connector: GrpcConnector,
    events: mpsc::UnboundedReceiver<ConnectEvent>,
    starts: Arc<AtomicUsize>,
    exits: Arc<AtomicUsize>,
}

impl GatedConnector {
    fn new(address: SocketAddr) -> Self {
        let (events_tx, events) = mpsc::unbounded_channel();
        let starts = Arc::new(AtomicUsize::new(0));
        let exits = Arc::new(AtomicUsize::new(0));
        let started = Arc::clone(&starts);
        let exited = Arc::clone(&exits);
        let connector: GrpcConnector = Arc::new(move |deadline, cancellation| {
            let events = events_tx.clone();
            let started = Arc::clone(&started);
            let exited = Arc::clone(&exited);
            Box::pin(async move {
                struct Exit(Arc<AtomicUsize>);
                impl Drop for Exit {
                    fn drop(&mut self) {
                        self.0.fetch_add(1, Ordering::AcqRel);
                    }
                }
                let _exit = Exit(exited);
                let ordinal = started.fetch_add(1, Ordering::AcqRel) + 1;
                let (release, released) = oneshot::channel();
                events
                    .send(ConnectEvent {
                        ordinal,
                        release,
                        cancellation: cancellation.clone(),
                    })
                    .map_err(|_| io::Error::from(io::ErrorKind::BrokenPipe))?;
                tokio::select! { biased;
                    () = cancellation.cancelled() => return Err(io::ErrorKind::ConnectionAborted.into()),
                    () = tokio::time::sleep_until(deadline.into()) => return Err(io::ErrorKind::TimedOut.into()),
                    released = released => released.map_err(|_| io::Error::from(io::ErrorKind::BrokenPipe))?,
                }
                let socket = TcpStream::connect(address).await?;
                Ok((RawIo::Plain(socket), facts()))
            })
        });
        Self {
            connector,
            events,
            starts,
            exits,
        }
    }
}

#[derive(Debug)]
enum ServerCommand {
    GoAway(oneshot::Sender<()>),
    ResetTcp(oneshot::Sender<TcpReset>),
}

#[derive(Debug)]
struct TcpReset {
    parent: usize,
    local: SocketAddr,
    peer: SocketAddr,
}

#[derive(Debug)]
struct ParentNotice {
    id: usize,
    local: SocketAddr,
    peer: SocketAddr,
    command: mpsc::UnboundedSender<ServerCommand>,
}

impl ParentNotice {
    async fn go_away(&self) {
        let (sent, received) = oneshot::channel();
        self.command.send(ServerCommand::GoAway(sent)).unwrap();
        received.await.unwrap();
    }

    async fn reset_tcp(&self) -> TcpReset {
        let (sent, received) = oneshot::channel();
        self.command.send(ServerCommand::ResetTcp(sent)).unwrap();
        let reset = received.await.unwrap();
        assert_eq!(reset.parent, self.id);
        assert_eq!(reset.local, self.local);
        assert_eq!(reset.peer, self.peer);
        reset
    }
}

struct Rpc {
    parent: usize,
    stream: h2::StreamId,
    request: Request<h2::RecvStream>,
    respond: h2::server::SendResponse<Bytes>,
}

impl Rpc {
    fn stream(mut self) -> GrpcStream {
        assert_eq!(
            self.request.uri().authority().unwrap().as_str(),
            "logical-authority.test"
        );
        let response = Response::builder()
            .status(200)
            .header("content-type", "application/grpc")
            .body(())
            .unwrap();
        let send = self.respond.send_response(response, false).unwrap();
        GrpcStream::server(self.request.into_body(), send, GrpcMode::Tun, None)
    }
}

#[derive(Default)]
struct ServerCounters {
    accepted: AtomicUsize,
    active: AtomicUsize,
    finished: AtomicUsize,
    requests: AtomicUsize,
    tcp_resets: AtomicUsize,
}

struct Server {
    address: SocketAddr,
    parents: mpsc::UnboundedReceiver<ParentNotice>,
    requests: mpsc::Receiver<Rpc>,
    counters: Arc<ServerCounters>,
    stop: CancellationToken,
    task: Option<JoinHandle<()>>,
}

impl Server {
    async fn new() -> Self {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let address = listener.local_addr().unwrap();
        let (parent_tx, parents) = mpsc::unbounded_channel();
        let (request_tx, requests) = mpsc::channel(16);
        let counters = Arc::new(ServerCounters::default());
        let stop = CancellationToken::new();
        let task_stop = stop.clone();
        let task_counters = Arc::clone(&counters);
        let task = tokio::spawn(async move {
            let mut children = JoinSet::new();
            loop {
                tokio::select! { biased;
                    () = task_stop.cancelled() => break,
                    Some(result) = children.join_next(), if !children.is_empty() => { result.unwrap(); },
                    accepted = listener.accept() => {
                        let (socket, _) = accepted.unwrap();
                        let local = socket.local_addr().unwrap();
                        let peer = socket.peer_addr().unwrap();
                        // Both owned handles refer to this exact accepted
                        // connection. No raw handle is retained or reconstructed.
                        let standard = socket.into_std().unwrap();
                        let reset_socket = standard.try_clone().unwrap();
                        let socket = TcpStream::from_std(standard).unwrap();
                        let id = task_counters.accepted.fetch_add(1, Ordering::AcqRel) + 1;
                        task_counters.active.fetch_add(1, Ordering::AcqRel);
                        let child_counters = Arc::clone(&task_counters);
                        let child_stop = task_stop.clone();
                        let requests = request_tx.clone();
                        let (command, mut commands) = mpsc::unbounded_channel();
                        parent_tx.send(ParentNotice { id, local, peer, command }).unwrap();
                        children.spawn(async move {
                            struct Finished(Arc<ServerCounters>);
                            impl Drop for Finished {
                                fn drop(&mut self) {
                                    self.0.active.fetch_sub(1, Ordering::AcqRel);
                                    self.0.finished.fetch_add(1, Ordering::AcqRel);
                                }
                            }
                            let _finished = Finished(Arc::clone(&child_counters));
                            let mut builder = h2::server::Builder::new();
                            builder.initial_window_size(65_535).max_concurrent_streams(128);
                            let handshake = builder.handshake::<_, Bytes>(socket);
                            let mut connection = tokio::select! { biased;
                                () = child_stop.cancelled() => return,
                                connection = handshake => match connection { Ok(connection) => connection, Err(_) => return },
                            };
                            let mut reset_ack = None;
                            loop {
                                tokio::select! { biased;
                                    () = child_stop.cancelled() => break,
                                    Some(command) = commands.recv() => match command {
                                        ServerCommand::GoAway(ack) => { connection.graceful_shutdown(); let _ = ack.send(()); },
                                        ServerCommand::ResetTcp(ack) => {
                                            assert_eq!(reset_socket.local_addr().unwrap(), local);
                                            assert_eq!(reset_socket.peer_addr().unwrap(), peer);
                                            socket2::SockRef::from(&reset_socket)
                                                .set_linger(Some(Duration::ZERO)).unwrap();
                                            assert_eq!(socket2::SockRef::from(&reset_socket).linger().unwrap(), Some(Duration::ZERO));
                                            reset_ack = Some(ack);
                                            break;
                                        },
                                    },
                                    accepted = connection.accept() => {
                                        let Some(Ok((request, respond))) = accepted else { break };
                                        child_counters.requests.fetch_add(1, Ordering::AcqRel);
                                        let stream = request.body().stream_id();
                                        if requests.send(Rpc { parent: id, stream, request, respond }).await.is_err() { break; }
                                    }
                                }
                            }
                            // Close the original H2 socket owner and the exact
                            // duplicate before acknowledging the abortive close.
                            // Keeping either handle alive would not inject RST.
                            drop(connection);
                            drop(reset_socket);
                            if let Some(ack) = reset_ack {
                                child_counters.tcp_resets.fetch_add(1, Ordering::AcqRel);
                                let _ = ack.send(TcpReset { parent: id, local, peer });
                            }
                        });
                    }
                }
            }
            drop(listener);
            while let Some(result) = children.join_next().await {
                result.unwrap();
            }
        });
        Self {
            address,
            parents,
            requests,
            counters,
            stop,
            task: Some(task),
        }
    }

    async fn request(&mut self) -> Rpc {
        self.requests.recv().await.unwrap()
    }
    async fn parent(&mut self) -> ParentNotice {
        self.parents.recv().await.unwrap()
    }

    async fn close(mut self) {
        self.stop.cancel();
        bounded(self.task.take().unwrap()).await.unwrap();
        assert_eq!(self.counters.active.load(Ordering::Acquire), 0);
        assert_eq!(
            self.counters.accepted.load(Ordering::Acquire),
            self.counters.finished.load(Ordering::Acquire)
        );
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        self.stop.cancel();
    }
}

fn generation(stream: &mut GrpcStream) -> usize {
    let facts = facts();
    stream.observe_session(Arc::clone(&facts));
    facts.snapshot().grpc_parent_generation.unwrap()
}

async fn exchange(mut client: GrpcStream, rpc: Rpc, payload: &[u8]) {
    let expected = payload.to_vec();
    let mut server = rpc.stream();
    let responding = tokio::spawn(async move {
        let mut actual = Vec::new();
        server.read_to_end(&mut actual).await.unwrap();
        assert_eq!(actual, expected);
        server.write_all(b"pool-response").await.unwrap();
        server.shutdown().await.unwrap();
    });
    client.write_all(payload).await.unwrap();
    client.shutdown().await.unwrap();
    let mut response = Vec::new();
    client.read_to_end(&mut response).await.unwrap();
    assert_eq!(response, b"pool-response");
    assert_eq!(client.completion(), Some(ResponseCompletion::GrpcOk));
    responding.await.unwrap();
}

fn assert_joined(snapshot: GrpcClientSnapshot) {
    assert_eq!(snapshot.physical_connections, 0, "{snapshot:?}");
    assert_eq!(snapshot.active_streams, 0, "{snapshot:?}");
    assert_eq!(snapshot.pending_admission, 0, "{snapshot:?}");
    assert_eq!(
        snapshot.parent_tasks_started, snapshot.parent_tasks_finished,
        "{snapshot:?}"
    );
    assert_eq!(
        snapshot.parent_tasks_started, snapshot.parent_tasks_joined,
        "{snapshot:?}"
    );
}

fn typed_error(error: &io::Error) -> &GrpcIoError {
    let source = error.get_ref().expect("typed gRPC source");
    if let Some(error) = source.downcast_ref::<GrpcIoError>() {
        return error;
    }
    source
        .downcast_ref::<Arc<GrpcIoError>>()
        .expect("gRPC Arc source")
        .as_ref()
}

#[tokio::test]
async fn first_parent_waiter_cancel_keeps_the_healthy_waiter_and_one_connector() {
    bounded(async {
        let mut server = Server::new().await;
        let mut gated = GatedConnector::new(server.address);
        let pool = make_pool(Arc::clone(&gated.connector), GrpcCorePolicy::strict());
        let first_cancel = CancellationToken::new();
        let task_cancel = first_cancel.clone();
        let first_pool = pool.clone();
        let (first_pending, first_observed) = oneshot::channel();
        let first = tokio::spawn(async move {
            observed_pending(
                first_pool.open(Instant::now() + BOUND, &task_cancel),
                first_pending,
            )
            .await
        });
        first_observed.await.unwrap();
        let event = gated.events.recv().await.unwrap();
        assert_eq!(event.ordinal, 1);
        let healthy_pool = pool.clone();
        let (healthy_pending, healthy_observed) = oneshot::channel();
        let healthy = tokio::spawn(async move {
            observed_pending(
                healthy_pool.open(Instant::now() + BOUND, &CancellationToken::new()),
                healthy_pending,
            )
            .await
        });
        healthy_observed.await.unwrap();
        assert_eq!(
            pool.0
                .state
                .lock()
                .unwrap()
                .connecting
                .as_ref()
                .unwrap()
                .waiters
                .load(Ordering::Acquire),
            2
        );
        first_cancel.cancel();
        assert_eq!(
            first
                .await
                .unwrap()
                .err()
                .expect("cancelled waiter opened an RPC")
                .kind(),
            io::ErrorKind::ConnectionAborted
        );
        assert!(!event.cancellation.is_cancelled());
        assert_eq!(gated.exits.load(Ordering::Acquire), 0);
        event.release.send(()).unwrap();
        let mut client = healthy.await.unwrap().unwrap();
        assert_eq!(generation(&mut client), 1);
        let rpc = server.request().await;
        exchange(client, rpc, b"healthy-after-first-waiter-cancel").await;
        assert_eq!(gated.starts.load(Ordering::Acquire), 1);
        assert_eq!(server.counters.accepted.load(Ordering::Acquire), 1);
        assert_joined(pool.shutdown().await);
        server.close().await;
    })
    .await;
}

#[tokio::test]
async fn last_parent_waiter_cancel_reclaims_setup_and_allows_a_fresh_attempt() {
    bounded(async {
        let mut server = Server::new().await;
        let mut gated = GatedConnector::new(server.address);
        let pool = make_pool(Arc::clone(&gated.connector), GrpcCorePolicy::strict());
        let cancellation = CancellationToken::new();
        let task_cancel = cancellation.clone();
        let task_pool = pool.clone();
        let (pending, observed) = oneshot::channel();
        let first = tokio::spawn(async move {
            observed_pending(
                task_pool.open(Instant::now() + BOUND, &task_cancel),
                pending,
            )
            .await
        });
        observed.await.unwrap();
        let cancelled = gated.events.recv().await.unwrap();
        cancellation.cancel();
        assert_eq!(
            first
                .await
                .unwrap()
                .err()
                .expect("last cancelled waiter opened")
                .kind(),
            io::ErrorKind::ConnectionAborted
        );
        wait_until(|| {
            gated.exits.load(Ordering::Acquire) == 1 && pool.snapshot().parent_tasks_finished == 1
        })
        .await;
        assert!(cancelled.cancellation.is_cancelled());
        assert_eq!(server.counters.accepted.load(Ordering::Acquire), 0);
        let recovery_pool = pool.clone();
        let recovery = tokio::spawn(async move {
            recovery_pool
                .open(Instant::now() + BOUND, &CancellationToken::new())
                .await
        });
        let next = gated.events.recv().await.unwrap();
        assert_eq!(next.ordinal, 2);
        next.release.send(()).unwrap();
        let client = recovery.await.unwrap().unwrap();
        let rpc = server.request().await;
        exchange(client, rpc, b"fresh-attempt").await;
        assert_eq!(gated.starts.load(Ordering::Acquire), 2);
        assert_eq!(server.counters.accepted.load(Ordering::Acquire), 1);
        let snapshot = pool.shutdown().await;
        assert_eq!(snapshot.parent_tasks_started, 2);
        assert_joined(snapshot);
        server.close().await;
    })
    .await;
}

#[tokio::test]
async fn admission_cancel_and_establishment_deadline_preserve_current_and_next_stream() {
    bounded(async {
        let mut server = Server::new().await;
        let policy = GrpcCorePolicy {
            max_connections: 1,
            max_streams_per_connection: 1,
            ..GrpcCorePolicy::strict()
        };
        let pool = make_pool(connector(server.address), policy);
        let mut first = pool
            .open(Instant::now() + BOUND, &CancellationToken::new())
            .await
            .unwrap();
        let first_generation = generation(&mut first);
        let first_rpc = server.request().await;
        let first_stream = first_rpc.stream;
        let cancellation = CancellationToken::new();
        let task_cancel = cancellation.clone();
        let task_pool = pool.clone();
        let (pending, observed) = oneshot::channel();
        let cancelled = tokio::spawn(async move {
            observed_pending(
                task_pool.open(Instant::now() + BOUND, &task_cancel),
                pending,
            )
            .await
        });
        observed.await.unwrap();
        assert_eq!(pool.snapshot().pending_admission, 1);
        cancellation.cancel();
        assert_eq!(
            cancelled
                .await
                .unwrap()
                .err()
                .expect("cancelled admission opened")
                .kind(),
            io::ErrorKind::ConnectionAborted
        );
        let task_pool = pool.clone();
        let (pending, observed) = oneshot::channel();
        let expired = tokio::spawn(async move {
            observed_pending(
                task_pool.open(
                    Instant::now() + Duration::from_millis(100),
                    &CancellationToken::new(),
                ),
                pending,
            )
            .await
        });
        observed.await.unwrap();
        assert_eq!(
            expired
                .await
                .unwrap()
                .err()
                .expect("expired admission opened")
                .kind(),
            io::ErrorKind::TimedOut
        );
        assert_eq!(pool.snapshot().active_streams, 1);
        assert_eq!(pool.snapshot().streams_opened, 1);
        exchange(first, first_rpc, b"current-stream-remains-healthy").await;
        let mut next = pool
            .open(Instant::now() + BOUND, &CancellationToken::new())
            .await
            .unwrap();
        assert_eq!(generation(&mut next), first_generation);
        let next_rpc = server.request().await;
        assert_ne!(next_rpc.stream, first_stream);
        exchange(next, next_rpc, b"next-stream").await;
        let snapshot = pool.shutdown().await;
        assert_eq!(snapshot.streams_opened, 2);
        assert_eq!(snapshot.h2_connections_created, 1);
        assert_eq!(snapshot.physical_connections_peak, 1);
        assert_eq!(snapshot.active_streams_peak, 1);
        assert_joined(snapshot);
        server.close().await;
    })
    .await;
}

#[tokio::test]
async fn rpc_total_budget_includes_admission_and_grpc_timeout_carries_only_remainder() {
    bounded(async {
        const RPC: Duration = Duration::from_millis(700);
        const HOLD: Duration = Duration::from_millis(225);
        let mut server = Server::new().await;
        let policy = GrpcCorePolicy { rpc_timeout: Some(RPC), max_streams_per_connection: 1, ..GrpcCorePolicy::strict() };
        let pool = make_pool(connector(server.address), policy);
        let first = pool.open(Instant::now() + BOUND, &CancellationToken::new()).await.unwrap();
        let first_rpc = server.request().await;
        let task_pool = pool.clone();
        let (pending, observed) = oneshot::channel();
        let began = Instant::now();
        let opening = tokio::spawn(async move {
            observed_pending(task_pool.open(Instant::now() + BOUND, &CancellationToken::new()), pending).await
        });
        observed.await.unwrap();
        let latest_deadline = Instant::now() + RPC;
        assert_eq!(pool.snapshot().pending_admission, 1);
        tokio::time::sleep(HOLD).await;
        drop((first, first_rpc));
        let mut client = opening.await.unwrap().unwrap();
        let rpc = server.request().await;
        let remaining = decode_timeout(rpc.request.headers().get("grpc-timeout").unwrap().as_bytes()).unwrap();
        assert!(remaining <= RPC.checked_sub(HOLD).expect("admission hold is shorter than the RPC budget") + Duration::from_millis(20), "admission refreshed grpc-timeout: {remaining:?}");
        let server_stream = rpc.stream();
        let deadline = client.rpc_deadline_for_test().expect("total RPC deadline");
        assert!((began + RPC..=latest_deadline).contains(&deadline), "RPC restarted after admission");
        client.deadline_handle().set_read_deadline(None);
        let result = {
            let mut reading = std::pin::pin!(client.read_u8());
            assert!(poll_fn(|cx| Poll::Ready(reading.as_mut().poll(cx))).await.is_pending());
            tokio::time::timeout_at((deadline + Duration::from_millis(100)).into(), reading)
                .await
                .expect("RPC restarted after admission")
        };
        assert!(matches!(typed_error(&result.unwrap_err()), GrpcIoError::RpcDeadline));
        assert!(Instant::now() >= deadline);
        client.deadline_handle().set_read_deadline(None);
        assert!(matches!(typed_error(&client.read_u8().await.unwrap_err()), GrpcIoError::RpcDeadline));
        eprintln!("GRPC_POOL_RPC_BUDGET held_ms={} header_remaining_ms={} total_elapsed_ms={} refreshed=false", HOLD.as_millis(), remaining.as_millis(), began.elapsed().as_millis());
        drop((client, server_stream));
        assert_joined(pool.shutdown().await);
        server.close().await;
    }).await;
}

#[tokio::test]
async fn goaway_keeps_accepted_generation_and_new_parent_error_does_not_replay_payload() {
    bounded(async {
        let mut server = Server::new().await;
        let pool = make_pool(connector(server.address), GrpcCorePolicy::strict());
        let mut old = pool
            .open(Instant::now() + BOUND, &CancellationToken::new())
            .await
            .unwrap();
        let old_generation = generation(&mut old);
        let old_rpc = server.request().await;
        let old_parent = server.parent().await;
        assert_eq!(old_parent.id, old_rpc.parent);
        let mut old_server = old_rpc.stream();
        old.write_all(b"committed-once").await.unwrap();
        old.flush().await.unwrap();
        let mut committed = [0; 14];
        old_server.read_exact(&mut committed).await.unwrap();
        assert_eq!(committed, *b"committed-once");
        old.shutdown().await.unwrap();
        assert_eq!(old_server.read(&mut [0; 1]).await.unwrap(), 0);
        old_parent.go_away().await;
        let mut old_sender = pool
            .0
            .state
            .lock()
            .unwrap()
            .parents
            .first()
            .unwrap()
            .sender
            .clone();
        loop {
            match poll_fn(|cx| old_sender.poll_ready(cx)).await {
                Err(error) => {
                    assert!(error.is_go_away());
                    break;
                }
                Ok(()) => tokio::task::yield_now().await,
            }
        }
        // A rejected open has never accepted business bytes. One explicit
        // fresh open is permitted here; the delivered old payload is not retried.
        let mut new = match pool
            .open(Instant::now() + BOUND, &CancellationToken::new())
            .await
        {
            Ok(stream) => stream,
            Err(error) => {
                assert_eq!(error.kind(), io::ErrorKind::ConnectionReset);
                assert_eq!(pool.snapshot().streams_opened, 1);
                pool.open(Instant::now() + BOUND, &CancellationToken::new())
                    .await
                    .unwrap()
            }
        };
        assert_ne!(generation(&mut new), old_generation);
        let new_rpc = server.request().await;
        let new_parent = server.parent().await;
        assert_ne!(old_parent.id, new_parent.id);
        assert_eq!(new_parent.id, new_rpc.parent);
        let mut new_server = new_rpc.stream();
        new.write_all(b"new-once").await.unwrap();
        new.flush().await.unwrap();
        let mut new_payload = [0; 8];
        new_server.read_exact(&mut new_payload).await.unwrap();
        assert_eq!(new_payload, *b"new-once");
        let reset = new_parent.reset_tcp().await;
        let error = new.read_u8().await.unwrap_err();
        let GrpcIoError::H2(h2_error) = typed_error(&error) else { panic!("TCP RST lost its H2 source: {error}") };
        assert!(h2_error.is_io(), "RST became a stream-only failure: {h2_error:?}");
        let io_error = h2_error.get_io().expect("H2 must retain the real socket I/O failure");
        assert_eq!(io_error.kind(), io::ErrorKind::ConnectionReset);
        eprintln!("GRPC_POOL_TCP_RST parent={} local={} peer={} linger_zero=true original_and_duplicate_closed=true h2_is_io=true io_kind={:?} io_raw_os={:?}", reset.parent, reset.local, reset.peer, io_error.kind(), io_error.raw_os_error());
        drop((new, new_server));
        old_server
            .write_all(b"old-generation-still-healthy")
            .await
            .unwrap();
        old_server.shutdown().await.unwrap();
        let mut old_response = Vec::new();
        old.read_to_end(&mut old_response).await.unwrap();
        assert_eq!(old_response, b"old-generation-still-healthy");
        assert_eq!(old.completion(), Some(ResponseCompletion::GrpcOk));
        drop((old, old_server, old_sender));
        wait_until(|| pool.snapshot().physical_connections == 0).await;
        let recovery = pool
            .open(Instant::now() + BOUND, &CancellationToken::new())
            .await
            .unwrap();
        let recovery_rpc = server.request().await;
        exchange(recovery, recovery_rpc, b"explicit-recovery").await;
        assert_eq!(server.counters.requests.load(Ordering::Acquire), 3);
        assert_eq!(server.counters.tcp_resets.load(Ordering::Acquire), 1);
        assert!(server.requests.try_recv().is_err());
        let snapshot = pool.shutdown().await;
        assert_eq!(snapshot.streams_opened, 3);
        assert_eq!(snapshot.h2_connections_created, 3);
        assert!(snapshot.physical_connections_peak <= 2);
        assert!(snapshot.connection_errors >= 1);
        assert_joined(snapshot);
        server.close().await;
    })
    .await;
}

#[tokio::test]
async fn idle_cap_stop_join_and_last_pool_reference_have_distinct_exit_evidence() {
    bounded(async {
        let mut server = Server::new().await;
        let policy = GrpcCorePolicy { idle_retention: Duration::from_millis(80), max_connections: 1, max_streams_per_connection: 1, ..GrpcCorePolicy::strict() };
        let pool = make_pool(connector(server.address), policy);
        let first = pool.open(Instant::now() + BOUND, &CancellationToken::new()).await.unwrap();
        let rpc = server.request().await;
        exchange(first, rpc, b"idle-generation-one").await;
        wait_until(|| pool.snapshot().physical_connections == 0 && pool.snapshot().parent_tasks_finished == 1).await;
        let mut current = pool.open(Instant::now() + BOUND, &CancellationToken::new()).await.unwrap();
        assert_eq!(generation(&mut current), 2);
        let current_rpc = server.request().await;
        let task_pool = pool.clone();
        let (pending, observed) = oneshot::channel();
        let waiting = tokio::spawn(async move {
            observed_pending(task_pool.open(Instant::now() + BOUND, &CancellationToken::new()), pending).await
        });
        observed.await.unwrap();
        assert_eq!(pool.snapshot().pending_admission, 1);
        let stopped = pool.shutdown().await;
        assert_eq!(stopped.parent_tasks_started, stopped.parent_tasks_finished);
        assert_eq!(stopped.parent_tasks_started, stopped.parent_tasks_joined);
        assert_eq!(stopped.physical_connections, 0);
        assert_eq!(waiting.await.unwrap().err().expect("stop admitted a queued stream").kind(), io::ErrorKind::ConnectionAborted);
        let error = current.read_u8().await.unwrap_err();
        assert!(matches!(typed_error(&error), GrpcIoError::H2(_)));
        drop((current, current_rpc));
        let snapshot = pool.shutdown().await;
        assert_eq!(snapshot.physical_connections_peak, 1);
        assert_joined(snapshot);
        drop(pool);

        let drop_pool = make_pool(connector(server.address), GrpcCorePolicy::strict());
        let client = drop_pool.open(Instant::now() + BOUND, &CancellationToken::new()).await.unwrap();
        let rpc = server.request().await;
        exchange(client, rpc, b"last-reference").await;
        let weak = Arc::downgrade(&drop_pool.0);
        let counters = Arc::clone(&drop_pool.0.counters);
        drop(drop_pool);
        assert!(weak.upgrade().is_none());
        wait_until(|| {
            let snapshot = counters.snapshot();
            snapshot.physical_connections == 0 && snapshot.parent_tasks_started == snapshot.parent_tasks_finished
        }).await;
        let dropped = counters.snapshot();
        // Last-reference Drop proves cancellation and actual driver exit.
        // Only explicit async shutdown/reap can claim a JoinHandle was joined.
        eprintln!("GRPC_POOL_DROP parent_started={} parent_finished={} parent_joined={} physical=0 explicit_stop_joined=true", dropped.parent_tasks_started, dropped.parent_tasks_finished, dropped.parent_tasks_joined);
        server.close().await;
    }).await;
}

#[tokio::test]
async fn grpc_pool_evicts_parent_on_tls_auth_gen_and_not_after_expiry() {
    use std::sync::atomic::AtomicU64;

    bounded(async {
        let mut server = Server::new().await;
        let tls_auth_gen = Arc::new(AtomicU64::new(1));
        let ntp = Arc::new(weneed_platform_net::NtpClock::new(true));
        let target_2030_ms: i64 = 1_893_456_000_000;
        let offset_2030 = target_2030_ms - weneed_platform_net::ntp_clock::system_now_unix_ms();
        ntp.apply_sample(offset_2030, target_2030_ms, 5);
        let not_after_2035: i64 = 2_051_222_400; // 2035-01-01

        let addr = server.address;
        let gen_ref = Arc::clone(&tls_auth_gen);
        let ntp_ref = Arc::clone(&ntp);
        let guarded_connector: GrpcConnector = Arc::new(move |deadline, cancellation| {
            let gen_ref = Arc::clone(&gen_ref);
            let ntp_ref = Arc::clone(&ntp_ref);
            Box::pin(async move {
                let socket = tokio::select! { biased;
                    () = cancellation.cancelled() => return Err(io::ErrorKind::ConnectionAborted.into()),
                    () = tokio::time::sleep_until(deadline.into()) => return Err(io::ErrorKind::TimedOut.into()),
                    socket = TcpStream::connect(addr) => socket?,
                };
                let f = facts();
                f.set_tls_session_guard(weneed_tls_certs::raw_tls_config::ClientTlsSessionGuard {
                    tls_auth_gen: Some((Arc::clone(&gen_ref), gen_ref.load(Ordering::Acquire))),
                    client_cert_gen: None,
                    cert_not_after_unix_secs: Some(not_after_2035),
                    ntp_clock: Some(ntp_ref),
                });
                Ok((RawIo::Plain(socket), f))
            })
        });

        let pool = make_pool(guarded_connector, GrpcCorePolicy::strict());

        // Positive: 1st & 2nd gRPC streams reuse parent generation 1 while fresh.
        let mut s1 = pool.open(Instant::now() + BOUND, &CancellationToken::new()).await.unwrap();
        assert_eq!(generation(&mut s1), 1);
        let r1 = server.request().await;
        exchange(s1, r1, b"g09-gen1-a").await;

        let mut s2 = pool.open(Instant::now() + BOUND, &CancellationToken::new()).await.unwrap();
        assert_eq!(generation(&mut s2), 1, "fresh parent must be reused");
        let r2 = server.request().await;
        exchange(s2, r2, b"g09-gen1-b").await;

        // Negative 1: bump tls_auth_gen -> pool immediately evicts parent 1 and opens parent 2!
        tls_auth_gen.fetch_add(1, Ordering::AcqRel);
        let mut s3 = pool.open(Instant::now() + BOUND, &CancellationToken::new()).await.unwrap();
        assert_eq!(
            generation(&mut s3),
            2,
            "stale tls_auth_gen must evict gRPC parent 1 and dial fresh parent 2"
        );
        let r3 = server.request().await;
        exchange(s3, r3, b"g09-gen2").await;

        // Negative 2: shift NTP clock past 2035 notAfter -> evicts parent 2 and opens parent 3!
        let target_2036_ms: i64 = (not_after_2035 + 3600) * 1000;
        let offset_2036 = target_2036_ms - weneed_platform_net::ntp_clock::system_now_unix_ms();
        ntp.apply_sample(offset_2036, target_2036_ms, 5);
        // Reset NTP back to 2030 right after we expect eviction? No: parent 2 is already expired
        // when admit_parent runs; when dialing parent 3, connector captures 2035 which would also
        // be expired unless we allow a later cert on redial -> verify gen 2 fails admission and
        // redials! Instead set cert_not_after only on gen <= 2 or shift NTP to 2036 -> parent 2
        // rejected in state.parents.retain, new parent 3 is dialed; since parent 3 also gets
        // not_after_2035, admit_parent(&parent) after wait_attempt returns Err(ConnectionAborted)!
        // Let's assert BOTH: parent 2 was evicted AND parent 3 fails admission while cert expired!
        let err = pool
            .open(Instant::now() + BOUND, &CancellationToken::new())
            .await
            .err()
            .expect("expected expired cert parent rejection");
        assert_eq!(err.kind(), io::ErrorKind::ConnectionAborted);
        assert!(pool.snapshot().h2_connections_created >= 3);

        let snap = pool.shutdown().await;
        assert_joined(snap);
        server.close().await;
    })
    .await;
}
mod admission_deadlines;
