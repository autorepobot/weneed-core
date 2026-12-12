// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::collections::VecDeque;
use std::io::{self, Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::{Arc, Mutex, mpsc};
use std::thread;
use std::time::{Duration, Instant};

use weneed_reality_server_runtime::AcceptedConnection;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use weneed_config_adapter::RealityServerPlan;
use weneed_routing_core::{DomainName, FirstAddress, ResolveError, ResolveQuery, Resolver};

use crate::reality_client::native_tests::{
    ORDINARY_ROOT, Peer, connector, deadlines, listener, observation_peer, reality_plan,
};
use crate::reality_client::{NativeRealityEstablished, RealityClientConnector};
use crate::server_resolution::{LegacyWorkerTestHandle, legacy_worker_handles_for_test};
use crate::ws_resolution::ScopedServerResolver;
use crate::xhttp_request_cancellation::XhttpRequestCancellation;
use crate::{
    CancellationToken, NetworkAdmissionError, NetworkAuthority, NetworkPath, NetworkSourceSnapshot,
    PathId, PlatformNetwork, PlatformNetworkError, RealityServer, TcpDispatchError,
};

fn snapshot(sequence: u64, resolver_view: u64) -> NetworkSourceSnapshot {
    NetworkSourceSnapshot {
        source_epoch: 1,
        accepted_sequence: sequence,
        default_ipv4: Some(PathId(1)),
        paths: vec![NetworkPath::new(PathId(1), None)],
        resolver_view,
    }
}

struct Answers {
    answers: Mutex<VecDeque<IpAddr>>,
    calls: AtomicUsize,
}

use std::sync::atomic::{AtomicUsize, Ordering};

impl Resolver for Answers {
    fn lookup(
        &self,
        _domain: &DomainName,
        _query: ResolveQuery,
    ) -> Result<Vec<IpAddr>, ResolveError> {
        self.calls.fetch_add(1, Ordering::AcqRel);
        Ok(vec![
            self.answers
                .lock()
                .unwrap()
                .pop_front()
                .expect("one answer per scoped connection"),
        ])
    }
}

fn scoped(
    authority: &NetworkAuthority,
    answers: Vec<IpAddr>,
    port: u16,
) -> (ScopedServerResolver, Arc<Answers>) {
    let resolver = Arc::new(Answers {
        answers: Mutex::new(answers.into()),
        calls: AtomicUsize::new(0),
    });
    let backend = crate::server_resolution::ServerResolutionBackend::legacy(resolver.clone());
    (
        ScopedServerResolver::new(
            DomainName::new("node.example").unwrap(),
            port,
            backend,
            Arc::new(FirstAddress),
            authority.clone(),
        ),
        resolver,
    )
}

struct Blocked {
    entered: mpsc::SyncSender<()>,
    release: Mutex<mpsc::Receiver<()>>,
}

impl Resolver for Blocked {
    fn lookup(
        &self,
        _domain: &DomainName,
        _query: ResolveQuery,
    ) -> Result<Vec<IpAddr>, ResolveError> {
        self.entered.send(()).unwrap();
        self.release.lock().unwrap().recv().unwrap();
        Ok(vec![IpAddr::V4(Ipv4Addr::LOCALHOST)])
    }
}

#[test]
fn late_scoped_answers_and_stop_cannot_publish() {
    for stop in [false, true] {
        let (mut monitor, updates, authority) =
            crate::network_notification_test_source::Updates::start(snapshot(1, 1));
        let (entered_tx, entered) = mpsc::sync_channel(1);
        let (release, release_rx) = mpsc::sync_channel(1);
        let resolver = Arc::new(Blocked {
            entered: entered_tx,
            release: Mutex::new(release_rx),
        });
        let backend = crate::server_resolution::ServerResolutionBackend::legacy(resolver);
        let scoped = ScopedServerResolver::new(
            DomainName::new("late.example").unwrap(),
            443,
            backend,
            Arc::new(FirstAddress),
            authority.clone(),
        );
        let (result_tx, result) = mpsc::sync_channel(1);
        let worker = thread::spawn(move || {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            result_tx
                .send(runtime.block_on(scoped.resolve_async(
                    Instant::now() + Duration::from_secs(5),
                    &CancellationToken::new(),
                )))
                .unwrap();
        });
        entered.recv_timeout(Duration::from_secs(3)).unwrap();
        if stop {
            monitor.stop();
        } else {
            updates.publish(snapshot(2, 2), &authority);
        }
        release.send(()).unwrap();
        let expected = if stop {
            NetworkAdmissionError::Stopped
        } else {
            NetworkAdmissionError::StaleResolverScope
        };
        assert!(matches!(
            result.recv_timeout(Duration::from_secs(3)).unwrap(),
            Err(TcpDispatchError::Platform(PlatformNetworkError::NetworkAdmission(
                error
            ))) if error == expected
        ));
        worker.join().unwrap();
    }
}

fn reality_peer(
    plan: &RealityServerPlan,
    target: SocketAddr,
    bind: SocketAddr,
) -> io::Result<(RealityServer, SocketAddr)> {
    let server = RealityServer::bind(plan, target, bind).map_err(io::Error::other)?;
    let address = server.local_addr()?;
    Ok((server, address))
}

fn spawn_reality_exchange(mut server: RealityServer) -> Peer<io::Result<()>> {
    Peer::spawn(move |cancellation| -> io::Result<()> {
        let accepted = server.accept(cancellation).map_err(io::Error::other)?;
        let AcceptedConnection::Authenticated(mut session) =
            accepted.handshake().map_err(io::Error::other)?
        else {
            return Err(io::Error::other("unexpected REALITY fallback"));
        };
        let mut ping = [0; 4];
        session.read_exact(&mut ping)?;
        if &ping != b"ping" {
            return Err(io::Error::other("REALITY payload changed"));
        }
        session.write_all(b"pong")?;
        session.flush()
    })
}

async fn exchange(
    connector: &RealityClientConnector,
    scoped: &ScopedServerResolver,
) -> PathLeaseForTest {
    let resolved = scoped
        .resolve_async(
            Instant::now() + Duration::from_secs(5),
            &CancellationToken::new(),
        )
        .await
        .unwrap();
    let (established, lease) = connector
        .connect_native_with_lease_scoped(
            resolved.address(),
            None,
            Some(Instant::now() + Duration::from_secs(5)),
            resolved.scope(),
            XhttpRequestCancellation::single(CancellationToken::new()),
            |_| {},
        )
        .await
        .unwrap();
    let NativeRealityEstablished::RealityAuthenticated(mut stream) = established else {
        panic!("valid REALITY connection fell back");
    };
    stream.write_all(b"ping").await.unwrap();
    stream.flush().await.unwrap();
    let mut pong = [0; 4];
    stream.read_exact(&mut pong).await.unwrap();
    assert_eq!(&pong, b"pong");
    PathLeaseForTest(lease)
}

struct PathLeaseForTest(crate::PathLease);

#[tokio::test(flavor = "current_thread")]
async fn selected_reality_re_resolves_each_view_and_keeps_original_authentication_name() {
    let authority = NetworkAuthority::from_snapshot(snapshot(1, 1)).unwrap();
    let platform = PlatformNetwork::default().with_network_authority(authority.clone());
    let (target_one_listener, target_one) = listener();
    let target_one_peer = observation_peer(target_one_listener, false);
    let (server_one, address_one) = reality_peer(
        &reality_plan(target_one, false),
        target_one,
        SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
    )
    .unwrap();
    let key = server_one.public_key();
    let port = address_one.port();
    let (target_two_listener, target_two) = listener();
    let target_two_peer = observation_peer(target_two_listener, false);
    let (server_two, address_two) = reality_peer(
        &reality_plan(target_two, false),
        target_two,
        SocketAddr::from((Ipv4Addr::new(127, 0, 0, 2), port)),
    )
    .unwrap();
    assert_eq!(address_two.ip(), IpAddr::V4(Ipv4Addr::new(127, 0, 0, 2)));
    assert_eq!(server_two.public_key(), key);
    let peer_one = spawn_reality_exchange(server_one);
    let peer_two = spawn_reality_exchange(server_two);
    let (scoped, answers) = scoped(&authority, vec![address_one.ip(), address_two.ip()], port);
    let connector = connector(key, None, deadlines(), platform, ORDINARY_ROOT);
    assert_eq!(
        connector.authentication_name().to_str(),
        "www.microsoft.com"
    );

    let first = exchange(&connector, &scoped).await;
    authority.apply_snapshot(snapshot(2, 2)).unwrap();
    let second = exchange(&connector, &scoped).await;
    assert_ne!(first.0.scope(), second.0.scope());
    assert_eq!(answers.calls.load(Ordering::Acquire), 2);
    assert_eq!(
        connector.authentication_name().to_str(),
        "www.microsoft.com"
    );
    drop((first, second));
    peer_one.join().unwrap();
    peer_two.join().unwrap();
    target_one_peer.join().unwrap();
    target_two_peer.join().unwrap();
}

struct AsyncBlocked {
    entered: tokio::sync::mpsc::UnboundedSender<()>,
    release: Mutex<mpsc::Receiver<()>>,
    started: Arc<AtomicUsize>,
    completed: Arc<AtomicUsize>,
}

impl Resolver for AsyncBlocked {
    fn lookup(&self, _: &DomainName, _: ResolveQuery) -> Result<Vec<IpAddr>, ResolveError> {
        self.started.fetch_add(1, Ordering::AcqRel);
        let _ = self.entered.send(());
        let released = self
            .release
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .recv();
        if released.is_err() {
            return Err(ResolveError::failed("test resolver release channel closed"));
        }
        self.completed.fetch_add(1, Ordering::AcqRel);
        Ok(vec![IpAddr::V4(Ipv4Addr::LOCALHOST)])
    }
}

async fn wait_bridge_waiting(scoped: &ScopedServerResolver, expected: usize) {
    tokio::time::timeout(Duration::from_secs(1), async {
        while scoped.bridge_waiting_for_test() != expected {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
}

async fn wait_bridge_available(scoped: &ScopedServerResolver, expected: usize) {
    tokio::time::timeout(Duration::from_secs(1), async {
        while scoped.bridge_available_permits_for_test() != expected {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
}
async fn wait_worker_joins(workers: &[LegacyWorkerTestHandle]) {
    assert!(
        !workers.is_empty(),
        "capture the original workers before releasing them"
    );
    let deadline = Instant::now() + Duration::from_secs(2);
    while !workers.iter().all(LegacyWorkerTestHandle::is_joined) {
        let _ = crate::legacy_resolution_snapshot();
        assert!(
            Instant::now() < deadline,
            "owned legacy workers did not join"
        );
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
}

#[allow(
    clippy::too_many_lines,
    reason = "one ordered external-controlled bridge/legacy quota scenario"
)]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn two_slow_scoped_lookups_do_not_freeze_the_two_worker_runtime() {
    let (entered_tx, mut entered) = tokio::sync::mpsc::unbounded_channel();
    let (release_tx, release_rx) = mpsc::sync_channel(3);
    let started = Arc::new(AtomicUsize::new(0));
    let completed = Arc::new(AtomicUsize::new(0));
    let resolver: Arc<dyn Resolver> = Arc::new(AsyncBlocked {
        entered: entered_tx,
        release: Mutex::new(release_rx),
        started: Arc::clone(&started),
        completed: Arc::clone(&completed),
    });
    let authority = NetworkAuthority::from_snapshot(snapshot(1, 1)).unwrap();
    let scoped = ScopedServerResolver::new(
        DomainName::new("slow.example").unwrap(),
        443,
        crate::server_resolution::ServerResolutionBackend::legacy(Arc::clone(&resolver)),
        Arc::new(FirstAddress),
        authority,
    );
    let legacy_before = crate::legacy_resolution_snapshot();
    let (control_tx, control_rx) = mpsc::channel::<usize>();
    let watchdog_fired = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let watchdog = Arc::clone(&watchdog_fired);
    let controller = thread::spawn(move || {
        loop {
            match control_rx.recv_timeout(Duration::from_secs(5)) {
                Ok(0) => break,
                Ok(count) => {
                    for _ in 0..count {
                        let _ = release_tx.send(());
                    }
                }
                Err(mpsc::RecvTimeoutError::Disconnected) => {
                    for _ in 0..3 {
                        let _ = release_tx.send(());
                    }
                    break;
                }
                Err(mpsc::RecvTimeoutError::Timeout) => {
                    watchdog.store(true, Ordering::Release);
                    for _ in 0..3 {
                        let _ = release_tx.send(());
                    }
                    break;
                }
            }
        }
    });

    let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .unwrap();
    let address = listener.local_addr().unwrap();
    let echo = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        let mut payload = [0_u8; 4];
        socket.read_exact(&mut payload).await.unwrap();
        socket.write_all(&payload).await.unwrap();
    });
    let mut established = tokio::net::TcpStream::connect(address).await.unwrap();
    let first_cancel = CancellationToken::new();
    let second_cancel = CancellationToken::new();
    let first_resolver = scoped.clone();
    let first_token = first_cancel.clone();
    let first = tokio::spawn(async move {
        first_resolver
            .resolve_async(Instant::now() + Duration::from_secs(10), &first_token)
            .await
    });
    let second_resolver = scoped.clone();
    let second_token = second_cancel.clone();
    let second = tokio::spawn(async move {
        second_resolver
            .resolve_async(Instant::now() + Duration::from_secs(10), &second_token)
            .await
    });
    tokio::time::timeout(Duration::from_secs(2), entered.recv())
        .await
        .unwrap();
    tokio::time::timeout(Duration::from_secs(2), entered.recv())
        .await
        .unwrap();
    assert_eq!(scoped.bridge_available_permits_for_test(), 0);
    let initial_workers = legacy_worker_handles_for_test(&resolver);
    assert_eq!(initial_workers.len(), 2);

    established.write_all(b"ping").await.unwrap();
    let mut echo_reply = [0_u8; 4];
    tokio::time::timeout(
        Duration::from_secs(1),
        established.read_exact(&mut echo_reply),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(&echo_reply, b"ping");
    tokio::time::timeout(Duration::from_secs(1), tokio::spawn(async { 42 }))
        .await
        .unwrap()
        .unwrap();
    echo.await.unwrap();

    let third_cancel = CancellationToken::new();
    let third_resolver = scoped.clone();
    let third_token = third_cancel.clone();
    let third = tokio::spawn(async move {
        third_resolver
            .resolve_async(Instant::now() + Duration::from_secs(10), &third_token)
            .await
    });
    wait_bridge_waiting(&scoped, 1).await;
    assert!(entered.try_recv().is_err());
    assert_eq!(
        started.load(Ordering::Acquire),
        2,
        "third waiter must not spawn legacy work before a bridge permit"
    );
    third_cancel.cancel();
    let third_result = tokio::time::timeout(Duration::from_secs(1), third)
        .await
        .unwrap()
        .unwrap();
    assert!(matches!(third_result, Err(TcpDispatchError::Cancelled)));
    wait_bridge_waiting(&scoped, 0).await;
    assert_eq!(scoped.bridge_available_permits_for_test(), 0);
    assert_eq!(started.load(Ordering::Acquire), 2);

    first_cancel.cancel();
    let first_result = tokio::time::timeout(Duration::from_secs(1), first)
        .await
        .unwrap()
        .unwrap();
    assert!(matches!(first_result, Err(TcpDispatchError::Cancelled)));
    wait_bridge_available(&scoped, 1).await;
    let deadline = Instant::now() + Duration::from_secs(2);
    while !initial_workers
        .iter()
        .any(LegacyWorkerTestHandle::is_abandoned)
    {
        assert!(
            Instant::now() < deadline,
            "cancelled legacy caller did not abandon its worker"
        );
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    let abandoned_worker = initial_workers
        .iter()
        .find(|worker| worker.is_abandoned())
        .unwrap()
        .clone();
    assert_eq!(
        started.load(Ordering::Acquire) - completed.load(Ordering::Acquire),
        2,
        "bridge return cannot release this instance's real legacy work"
    );
    let retained = crate::legacy_resolution_snapshot();
    assert!(
        retained.active >= 2,
        "process capacity must still include this instance's blocked workers: {retained:?}"
    );
    assert!(retained.peak_active <= retained.worker_limit);

    let fourth_cancel = CancellationToken::new();
    let fourth_resolver = scoped.clone();
    let fourth_token = fourth_cancel.clone();
    let fourth = tokio::spawn(async move {
        fourth_resolver
            .resolve_async(Instant::now() + Duration::from_secs(10), &fourth_token)
            .await
    });
    drop(fourth);
    tokio::time::timeout(Duration::from_secs(1), entered.recv())
        .await
        .expect("dropping the awaiter detaches rather than cancelling actual work")
        .unwrap();
    assert_eq!(started.load(Ordering::Acquire), 3);
    assert_eq!(scoped.bridge_available_permits_for_test(), 0);
    assert_eq!(
        started.load(Ordering::Acquire) - completed.load(Ordering::Acquire),
        3
    );
    let active = crate::legacy_resolution_snapshot();
    assert!(active.active >= 3);
    assert!(active.active <= active.worker_limit);
    let owned_workers = legacy_worker_handles_for_test(&resolver);
    assert_eq!(owned_workers.len(), 3);
    let held_index = owned_workers
        .iter()
        .position(|worker| !worker.is_abandoned())
        .unwrap();
    let (exit_pause_entered, exit_release) = owned_workers[held_index].pause_before_exit();

    // This external thread, not the tested runtime, releases all real work.
    control_tx.send(3).unwrap();
    let second_result = tokio::time::timeout(Duration::from_secs(2), second)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(
        second_result.address().ip(),
        IpAddr::V4(Ipv4Addr::LOCALHOST)
    );
    let deadline = Instant::now() + Duration::from_secs(2);
    while completed.load(Ordering::Acquire) != 3 || !exit_pause_entered.load(Ordering::Acquire) {
        assert!(
            Instant::now() < deadline,
            "owned worker did not reach its exit hold"
        );
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    wait_bridge_available(&scoped, 2).await;
    control_tx.send(0).unwrap();
    controller.join().unwrap();
    assert!(!watchdog_fired.load(Ordering::Acquire));
    let other_owned_workers: Vec<_> = owned_workers
        .iter()
        .enumerate()
        .filter(|(index, _)| *index != held_index)
        .map(|(_, worker)| worker.clone())
        .collect();
    wait_worker_joins(&other_owned_workers).await;

    let (foreign_entered_tx, mut foreign_entered) = tokio::sync::mpsc::unbounded_channel();
    let (foreign_release, foreign_release_rx) = mpsc::sync_channel(1);
    let foreign_started = Arc::new(AtomicUsize::new(0));
    let foreign_completed = Arc::new(AtomicUsize::new(0));
    let foreign_resolver: Arc<dyn Resolver> = Arc::new(AsyncBlocked {
        entered: foreign_entered_tx,
        release: Mutex::new(foreign_release_rx),
        started: Arc::clone(&foreign_started),
        completed: Arc::clone(&foreign_completed),
    });
    let foreign_scope = ScopedServerResolver::new(
        DomainName::new("foreign.example").unwrap(),
        443,
        crate::server_resolution::ServerResolutionBackend::legacy(Arc::clone(&foreign_resolver)),
        Arc::new(FirstAddress),
        NetworkAuthority::from_snapshot(snapshot(1, 1)).unwrap(),
    );
    let mut foreign_joined = 0;
    for _ in 0..3 {
        let foreign_scope = foreign_scope.clone();
        let task = tokio::spawn(async move {
            foreign_scope
                .resolve_async(
                    Instant::now() + Duration::from_secs(5),
                    &CancellationToken::new(),
                )
                .await
        });
        tokio::time::timeout(Duration::from_secs(2), foreign_entered.recv())
            .await
            .unwrap()
            .unwrap();
        let workers = legacy_worker_handles_for_test(&foreign_resolver);
        assert_eq!(workers.len(), 1);
        foreign_release.send(()).unwrap();
        let result = tokio::time::timeout(Duration::from_secs(2), task)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert_eq!(result.address().ip(), IpAddr::V4(Ipv4Addr::LOCALHOST));
        wait_worker_joins(&workers).await;
        foreign_joined += workers.len();
    }
    let interleaved = crate::legacy_resolution_snapshot();
    let owned_joined = owned_workers
        .iter()
        .filter(|worker| worker.is_joined())
        .count();
    assert_eq!(owned_joined, 2);
    assert!(!owned_workers[held_index].is_joined());
    assert_eq!(foreign_joined, 3);
    assert_eq!(foreign_started.load(Ordering::Acquire), 3);
    assert_eq!(foreign_completed.load(Ordering::Acquire), 3);
    assert!(interleaved.workers_joined - legacy_before.workers_joined >= 5);
    eprintln!(
        "DNS_OWNED_JOIN_GUARD owned_joined={owned_joined} owned_total=3 foreign_joined={foreign_joined} held_worker_joined={} bridge_available={} process={interleaved:?}",
        owned_workers[held_index].is_joined(),
        scoped.bridge_available_permits_for_test()
    );
    drop(exit_release);
    wait_worker_joins(&owned_workers).await;
    let complete = crate::legacy_resolution_snapshot();
    assert_eq!(started.load(Ordering::Acquire), 3);
    assert_eq!(completed.load(Ordering::Acquire), 3);
    assert!(owned_workers.iter().all(LegacyWorkerTestHandle::is_joined));
    assert!(abandoned_worker.worker_discarded_late_result());
    assert_eq!(
        owned_workers
            .iter()
            .filter(|worker| worker.worker_discarded_late_result())
            .count(),
        1
    );
    assert!(complete.workers_completed - legacy_before.workers_completed >= 3);
    assert!(complete.workers_joined - legacy_before.workers_joined >= 3);
    assert!(complete.late_results_discarded > legacy_before.late_results_discarded);
    assert!(complete.peak_active <= complete.worker_limit);
    assert!(complete.active <= complete.worker_limit);
    assert!(complete.workers_joined <= complete.workers_completed);
    assert!(complete.workers_completed <= complete.workers_started);
    assert_eq!(
        complete.workers_started - complete.workers_joined,
        complete.active
    );
    assert_eq!(scoped.bridge_available_permits_for_test(), 2);
    assert_eq!(scoped.bridge_waiting_for_test(), 0);
    eprintln!(
        "DNS_BRIDGE_TERMINAL started={} completed={} owned_joined={} owned_late_discarded={} before={legacy_before:?} retained={retained:?} active={active:?} complete={complete:?} bridge_available={} bridge_waiting={}",
        started.load(Ordering::Acquire),
        completed.load(Ordering::Acquire),
        owned_workers
            .iter()
            .filter(|worker| worker.is_joined())
            .count(),
        usize::from(abandoned_worker.worker_discarded_late_result()),
        scoped.bridge_available_permits_for_test(),
        scoped.bridge_waiting_for_test(),
    );
}

#[tokio::test(flavor = "current_thread")]
async fn silent_reality_handshake_is_woken_by_path_removal_and_stop() {
    for stop in [false, true] {
        let authority = NetworkAuthority::from_snapshot(snapshot(1, 1)).unwrap();
        let platform = PlatformNetwork::default().with_network_authority(authority.clone());
        let (target_listener, target) = listener();
        let (server, address) = reality_peer(
            &reality_plan(target, false),
            target,
            SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
        )
        .unwrap();
        let key = server.public_key();
        let connector = connector(key, None, deadlines(), platform, ORDINARY_ROOT);
        let scope = authority.resolver_scope();
        let cancellation = CancellationToken::new();
        let (connected_tx, connected_rx) = tokio::sync::oneshot::channel();
        let connected_tx = Mutex::new(Some(connected_tx));
        let task = tokio::spawn(async move {
            connector
                .connect_native_with_lease_scoped(
                    address,
                    None,
                    Some(Instant::now() + Duration::from_secs(10)),
                    scope,
                    XhttpRequestCancellation::single(cancellation),
                    move |_| {
                        if let Some(sender) = connected_tx.lock().unwrap().take() {
                            sender.send(()).unwrap();
                        }
                    },
                )
                .await
        });
        tokio::time::timeout(Duration::from_secs(2), connected_rx)
            .await
            .unwrap()
            .unwrap();
        if stop {
            authority.stop();
        } else {
            authority
                .apply_snapshot(NetworkSourceSnapshot {
                    source_epoch: 1,
                    accepted_sequence: 2,
                    default_ipv4: None,
                    paths: Vec::new(),
                    resolver_view: 1,
                })
                .unwrap();
        }
        let result = tokio::time::timeout(Duration::from_secs(1), task)
            .await
            .expect("lease cancellation must wake the silent REALITY handshake")
            .unwrap();
        assert!(matches!(
            result,
            Err(crate::RealityClientRuntimeError::Deadline(
                crate::RealityClientDeadlineError::Cancelled {
                    phase: crate::RealityClientPhase::TlsHandshake
                }
            ))
        ));
        assert_eq!(authority.snapshot().active_leases, 0);
        drop((server, target_listener));
    }
}
