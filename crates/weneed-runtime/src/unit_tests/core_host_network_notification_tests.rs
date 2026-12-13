// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::io::{Read, Write};
use std::net::{IpAddr, Shutdown, SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, Weak, mpsc};
use std::thread;
use std::time::{Duration, Instant};

use weneed_config_adapter::parse_native_config_json;
use weneed_routing_core::{DomainName, FirstAddress, ResolveError, ResolveQuery, Resolver};

use crate::{
    NetworkAdmissionError, NetworkChangeNotifier, NetworkChangeSource, NetworkPath, NetworkSource,
    NetworkSourceError, NetworkSourceSnapshot, PathId, PlatformNetwork,
};

use super::{CoreInstanceBuilder, CoreStartFailure};

const BOUND: Duration = Duration::from_secs(3);

struct NoDns;
impl Resolver for NoDns {
    fn lookup(&self, _: &DomainName, _: ResolveQuery) -> Result<Vec<IpAddr>, ResolveError> {
        panic!("notification lifecycle fixture has no domain lookup")
    }
}

type QueryGate = (mpsc::SyncSender<()>, mpsc::Receiver<()>);

struct Source {
    snapshot: Mutex<Result<NetworkSourceSnapshot, NetworkSourceError>>,
    callback: Mutex<Option<NetworkChangeNotifier>>,
    gate: Mutex<Option<QueryGate>>,
    registrations: AtomicUsize,
    reads: AtomicUsize,
    stops: AtomicUsize,
    panic_query: AtomicBool,
    pending: AtomicUsize,
    before_dns_start: Mutex<Option<Weak<super::CoreShared>>>,
    initial_order_checked: AtomicBool,
    registration_failure: bool,
}

fn snapshot(sequence: u64) -> NetworkSourceSnapshot {
    NetworkSourceSnapshot {
        source_epoch: 1,
        accepted_sequence: sequence,
        default_ipv4: Some(PathId(7)),
        paths: vec![NetworkPath::new(PathId(7), None)],
        resolver_view: 1,
    }
}

impl Source {
    fn new(registration_failure: bool) -> Arc<Self> {
        Arc::new(Self {
            snapshot: Mutex::new(Ok(snapshot(1))),
            callback: Mutex::new(None),
            gate: Mutex::new(None),
            registrations: AtomicUsize::new(0),
            reads: AtomicUsize::new(0),
            stops: AtomicUsize::new(0),
            panic_query: AtomicBool::new(false),
            pending: AtomicUsize::new(0),
            before_dns_start: Mutex::new(None),
            initial_order_checked: AtomicBool::new(false),
            registration_failure,
        })
    }

    fn notify(&self) {
        self.callback.lock().unwrap().as_ref().unwrap().notify();
    }
}

impl NetworkSource for Source {
    fn snapshot(&self) -> Result<NetworkSourceSnapshot, NetworkSourceError> {
        self.reads.fetch_add(1, Ordering::AcqRel);
        if let Some(shared) = self.before_dns_start.lock().unwrap().take() {
            let shared = shared.upgrade().unwrap();
            assert!(
                super::lock_recover(&shared.state)
                    .network_cancellation
                    .is_none()
            );
            self.initial_order_checked.store(true, Ordering::Release);
        }
        let observed = self.snapshot.lock().unwrap().clone();
        assert!(
            !self.panic_query.load(Ordering::Acquire),
            "scripted collection panic"
        );
        let gate = self.gate.lock().unwrap().take();
        if let Some((entered, release)) = gate {
            entered.send(()).unwrap();
            release.recv_timeout(BOUND).unwrap();
        }
        observed
    }

    fn stop(&self) {
        self.stops.fetch_add(1, Ordering::AcqRel);
    }
}

impl NetworkChangeSource for Source {
    fn pending_registrations(&self) -> usize {
        self.pending.load(Ordering::Acquire)
    }

    fn register(&self, notifier: NetworkChangeNotifier) -> Result<(), NetworkSourceError> {
        self.registrations.fetch_add(1, Ordering::AcqRel);
        *self.callback.lock().unwrap() = Some(notifier);
        if self.registration_failure {
            Err(NetworkSourceError::Unknown)
        } else {
            Ok(())
        }
    }
}

fn builder(address: SocketAddr) -> CoreInstanceBuilder<NoDns, FirstAddress> {
    let config = parse_native_config_json(&format!(
        r#"{{"general":{{"schema":{{"major":1,"minor":0}}}},"inbound":[{{"tag":"local","protocol":"socks","listen":{{"address":"127.0.0.1","port":{}}},"settings":{{"versions":["5"],"udpRelay":false}}}}],"outbound":[{{"tag":"direct","protocol":"direct"}}],"route":{{"final":"direct"}}}}"#,
        address.port()
    ))
    .unwrap();
    CoreInstanceBuilder::new(
        config,
        NoDns,
        FirstAddress,
        PlatformNetwork::default(),
        host_policy(),
    )
}

fn host_policy() -> super::CoreHostPolicy {
    let poll = Duration::from_millis(10);
    let handshake = crate::SocksHandshakePolicy::new(Duration::from_millis(500), poll).unwrap();
    let session =
        crate::SocksSessionPolicy::new(handshake, Duration::from_millis(750), poll).unwrap();
    let listener =
        crate::SocksListenerPolicy::new(8, 16, poll, Duration::from_secs(1), session).unwrap();
    super::CoreHostPolicy::new(8, listener, poll, poll, Duration::from_secs(2)).unwrap()
}

fn reservation() -> (TcpListener, SocketAddr) {
    let listener = crate::test_ports::reserve_v4_tcp().unwrap();
    let address = listener.local_addr().unwrap();
    (listener, address)
}

fn wait_until(mut predicate: impl FnMut() -> bool) {
    let deadline = Instant::now() + BOUND;
    while !predicate() {
        assert!(
            Instant::now() < deadline,
            "notification publication deadline"
        );
        thread::sleep(Duration::from_millis(2));
    }
}

#[test]
fn notification_host_prepare_start_finish_and_external_clones() {
    let source = Source::new(false);
    let (reserved, address) = reservation();
    let plan = builder(address)
        .with_network_notifications(source.clone())
        .prepare()
        .unwrap();
    let authority = plan.network_authority();
    assert_eq!(source.registrations.load(Ordering::Acquire), 0);
    assert_eq!(source.reads.load(Ordering::Acquire), 0);
    assert_eq!(
        authority.begin_candidate().unwrap_err(),
        NetworkAdmissionError::NoDefaultPath
    );
    drop(reserved);
    let instance = plan.start().unwrap();
    assert_eq!(source.registrations.load(Ordering::Acquire), 1);
    assert_eq!(authority.begin_candidate().unwrap().path().id, PathId(7));
    let initial_scope = authority.resolver_scope();
    *source.snapshot.lock().unwrap() = Ok(snapshot(2));
    source.notify();
    wait_until(|| authority.snapshot().accepted_sequence == 2);
    assert_eq!(authority.resolver_scope(), initial_scope);
    let control = instance.control();
    assert!(control.network_monitor_status().unwrap().collections >= 2);
    control.request_shutdown();
    control.request_shutdown();
    let report = instance.wait().unwrap();
    assert!(Arc::ptr_eq(&report, &control.shutdown_and_wait().unwrap()));
    assert!(authority.snapshot().stopped);
    assert_eq!(source.stops.load(Ordering::Acquire), 1);
    assert!(control.network_monitor_status().unwrap().worker_joined);
    let reads = source.reads.load(Ordering::Acquire);
    source.notify();
    thread::sleep(Duration::from_millis(25));
    assert_eq!(source.reads.load(Ordering::Acquire), reads);
    assert_eq!(authority.snapshot().accepted_sequence, 2);
}

#[test]
fn notification_host_registration_initial_query_and_later_bind_failures_rollback() {
    for failure in 0..3 {
        let source = Source::new(failure == 0);
        if failure == 1 {
            *source.snapshot.lock().unwrap() = Err(NetworkSourceError::Incomplete);
        }
        let (reserved, address) = reservation();
        let plan = builder(address)
            .with_network_notifications(source.clone())
            .prepare()
            .unwrap();
        let authority = plan.network_authority();
        let error = plan.start().unwrap_err();
        if failure == 2 {
            assert!(matches!(
                error.failure(),
                CoreStartFailure::NativeRawSocks { .. }
            ));
        } else {
            assert!(matches!(
                error.failure(),
                CoreStartFailure::NetworkNotifications { .. }
            ));
        }
        assert!(authority.snapshot().stopped);
        assert_eq!(source.stops.load(Ordering::Acquire), 1);
        assert_eq!(
            authority.begin_candidate().unwrap_err(),
            NetworkAdmissionError::Stopped
        );
        drop(reserved);
    }
}

#[test]
fn notification_host_stop_overlapping_collection_revokes_old_publish() {
    let source = Source::new(false);
    let (reserved, address) = reservation();
    let plan = builder(address)
        .with_network_notifications(source.clone())
        .prepare()
        .unwrap();
    let authority = plan.network_authority();
    drop(reserved);
    let instance = plan.start().unwrap();
    let (entered_tx, entered_rx) = mpsc::sync_channel(0);
    let (release_tx, release_rx) = mpsc::sync_channel(0);
    *source.snapshot.lock().unwrap() = Ok(snapshot(2));
    *source.gate.lock().unwrap() = Some((entered_tx, release_rx));
    source.notify();
    entered_rx.recv_timeout(BOUND).unwrap();
    let finishing = thread::spawn(move || instance.shutdown().unwrap());
    wait_until(|| authority.snapshot().stopped);
    source.notify();
    release_tx.send(()).unwrap();
    let report = finishing.join().unwrap();
    assert_eq!(report.cleanup_failures(), []);
    assert_eq!(authority.snapshot().accepted_sequence, 1);
    assert_eq!(source.stops.load(Ordering::Acquire), 1);
    let reads = source.reads.load(Ordering::Acquire);
    source.notify();
    thread::sleep(Duration::from_millis(25));
    assert_eq!(source.reads.load(Ordering::Acquire), reads);
}

#[test]
fn notification_host_prestart_cancel_and_dropped_plan_do_not_register() {
    for cancel in [false, true] {
        let source = Source::new(false);
        let (reserved, address) = reservation();
        let plan = builder(address)
            .with_network_notifications(source.clone())
            .prepare()
            .unwrap();
        if cancel {
            let authority = plan.network_authority();
            plan.control().request_shutdown();
            assert_eq!(
                plan.start().unwrap_err().failure(),
                CoreStartFailure::Cancelled
            );
            assert!(authority.snapshot().stopped);
        } else {
            drop(plan);
        }
        assert_eq!(source.registrations.load(Ordering::Acquire), 0);
        assert_eq!(source.reads.load(Ordering::Acquire), 0);
        assert_eq!(source.stops.load(Ordering::Acquire), 0);
        drop(reserved);
    }
}

#[test]
fn notification_host_supervisor_failure_joins_monitor_and_unregisters() {
    struct Reject;
    impl super::CoreSupervisorSpawner for Reject {
        fn spawn(
            &self,
            task: super::CoreSupervisorTask,
        ) -> Result<thread::JoinHandle<()>, std::io::ErrorKind> {
            drop(task);
            Err(std::io::ErrorKind::Other)
        }
    }
    let source = Source::new(false);
    let (reserved, address) = reservation();
    let plan = builder(address)
        .with_network_notifications(source.clone())
        .prepare()
        .unwrap();
    let authority = plan.network_authority();
    let control = plan.control();
    drop(reserved);
    let error = plan.start_with(&Reject).unwrap_err();
    assert!(matches!(
        error.failure(),
        CoreStartFailure::SupervisorThread { .. }
    ));
    assert!(authority.snapshot().stopped);
    assert_eq!(source.stops.load(Ordering::Acquire), 1);
    assert!(control.network_monitor_status().unwrap().worker_joined);
    TcpListener::bind(address).unwrap();
}

#[test]
fn notification_host_monitor_failures_are_reported_by_core_cleanup() {
    for panic in [false, true] {
        let source = Source::new(false);
        let (reserved, address) = reservation();
        let plan = builder(address)
            .with_network_notifications(source.clone())
            .prepare()
            .unwrap();
        let authority = plan.network_authority();
        drop(reserved);
        let instance = plan.start().unwrap();
        if panic {
            source.panic_query.store(true, Ordering::Release);
            source.notify();
            wait_until(|| source.reads.load(Ordering::Acquire) == 2);
            wait_until(|| {
                instance
                    .control()
                    .network_monitor_status()
                    .unwrap()
                    .worker_panicked
            });
            wait_until(|| authority.snapshot().stopped);
            assert!(matches!(
                authority.begin_candidate(),
                Err(NetworkAdmissionError::Stopped)
            ));
        } else {
            source.pending.store(1, Ordering::Release);
        }
        let report = instance.shutdown().unwrap();
        assert!(report.cleanup_failures().iter().any(|failure| matches!(
            failure,
            super::CoreCleanupFailure::NetworkNotifications {
                worker_panicked,
                pending_registrations,
            } if *worker_panicked == panic && *pending_registrations == usize::from(!panic)
        )));
        assert_eq!(source.stops.load(Ordering::Acquire), 1);
    }
}

#[test]
fn notification_host_startup_failure_retains_registration_cleanup_diagnostics() {
    let source = Source::new(false);
    *source.snapshot.lock().unwrap() = Err(NetworkSourceError::Incomplete);
    source.pending.store(1, Ordering::Release);
    let (reserved, address) = reservation();
    let plan = builder(address)
        .with_network_notifications(source.clone())
        .prepare()
        .unwrap();
    let control = plan.control();
    let error = plan.start().unwrap_err();
    assert!(matches!(
        error.failure(),
        CoreStartFailure::NetworkNotifications { .. }
    ));
    assert!(
        error
            .report()
            .cleanup_failures()
            .iter()
            .any(|failure| matches!(
                failure,
                super::CoreCleanupFailure::NetworkNotifications {
                    worker_panicked: false,
                    pending_registrations: 1,
                }
            ))
    );
    let status = control.network_monitor_status().unwrap();
    assert!(status.stopped && status.worker_joined);
    assert_eq!(status.pending_registrations, 1);
    assert_eq!(source.stops.load(Ordering::Acquire), 1);
    drop(reserved);
}

fn configured_exchange(socks: SocketAddr, target: SocketAddr) {
    let domain = b"notification-target.test";
    let mut socket = TcpStream::connect_timeout(&socks, BOUND).unwrap();
    socket.set_read_timeout(Some(BOUND)).unwrap();
    socket.set_write_timeout(Some(BOUND)).unwrap();
    socket.write_all(&[5, 1, 0]).unwrap();
    let mut method = [0; 2];
    socket.read_exact(&mut method).unwrap();
    assert_eq!(method, [5, 0]);
    let mut request = vec![5, 1, 0, 3, u8::try_from(domain.len()).unwrap()];
    request.extend_from_slice(domain);
    request.extend_from_slice(&target.port().to_be_bytes());
    socket.write_all(&request).unwrap();
    let mut reply = [0; 10];
    socket.read_exact(&mut reply).unwrap();
    assert_eq!(&reply[..4], &[5, 0, 0, 1]);
    socket.write_all(b"ping").unwrap();
    socket.shutdown(Shutdown::Write).unwrap();
    let mut response = Vec::new();
    socket.read_to_end(&mut response).unwrap();
    assert_eq!(response, b"pong");
}

#[test]
fn notification_host_configured_builder_starts_source_before_dns_and_updates() {
    let source = Source::new(false);
    let (reserved, address) = reservation();
    let (target, target_address) = reservation();
    let config = parse_native_config_json(&format!(
        r#"{{"general":{{"schema":{{"major":1,"minor":0}}}},"inbound":[{{"tag":"local","protocol":"socks","listen":{{"address":"127.0.0.1","port":{}}},"settings":{{"versions":["5"],"udpRelay":false}}}}],"dns":{{"resolvers":[{{"tag":"hosts","type":"hosts","settings":{{"entries":{{"notification-target.test":"127.0.0.1"}}}}}}],"final":"hosts"}},"outbound":[{{"tag":"direct","protocol":"direct","dial":{{"domainResolver":"hosts"}}}}],"route":{{"final":"direct"}}}}"#,
        address.port()
    ))
    .unwrap();
    let plan = super::ConfiguredCoreInstanceBuilder::new(
        config,
        FirstAddress,
        PlatformNetwork::default(),
        host_policy(),
    )
    .with_network_notifications(source.clone())
    .prepare()
    .unwrap();
    assert_eq!(source.registrations.load(Ordering::Acquire), 0);
    assert_eq!(source.reads.load(Ordering::Acquire), 0);
    let authority = plan.network_authority();
    let shared = Arc::clone(&plan.shared);
    *source.before_dns_start.lock().unwrap() = Some(Arc::downgrade(&shared));
    drop(reserved);
    let core = plan.start().unwrap();
    assert!(source.initial_order_checked.load(Ordering::Acquire));
    assert!(
        super::lock_recover(&shared.state)
            .network_cancellation
            .is_some()
    );
    let peer = thread::spawn(move || {
        for _ in 0..2 {
            let (mut socket, _) = target.accept().unwrap();
            socket.set_read_timeout(Some(BOUND)).unwrap();
            socket.set_write_timeout(Some(BOUND)).unwrap();
            let mut received = Vec::new();
            socket.read_to_end(&mut received).unwrap();
            assert_eq!(received, b"ping");
            socket.write_all(b"pong").unwrap();
            socket.shutdown(Shutdown::Write).unwrap();
        }
    });
    configured_exchange(core.listener_addrs()[0], target_address);
    let before = authority.resolver_scope();
    let mut update = snapshot(2);
    update.resolver_view = 2;
    *source.snapshot.lock().unwrap() = Ok(update);
    source.notify();
    wait_until(|| authority.snapshot().accepted_sequence == 2);
    assert!(authority.resolver_scope().resolver_version() > before.resolver_version());
    configured_exchange(core.listener_addrs()[0], target_address);
    peer.join().unwrap();
    let control = core.control();
    let report = core.shutdown().unwrap();
    assert!(report.is_clean(), "{report:?}");
    assert_eq!(report.configured_network().unwrap().commands_admitted(), 2);
    assert_eq!(report.configured_network().unwrap().lookups_succeeded(), 2);
    assert_eq!(report.dispatcher().established(), 2);
    assert!(authority.snapshot().stopped);
    assert_eq!(source.stops.load(Ordering::Acquire), 1);
    assert!(control.network_monitor_status().unwrap().worker_joined);
}
