// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::*;
use crate::{NetworkPath, PathId};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc;
use std::time::Instant;

type CollectionGate = (mpsc::SyncSender<()>, mpsc::Receiver<()>);
struct Source {
    notifier: Mutex<Option<NetworkChangeNotifier>>,
    sequence: AtomicU64,
    failures: AtomicU64,
    stopped: AtomicBool,
    gate: Mutex<Option<CollectionGate>>,
    full_required: AtomicBool,
    partial_pending: AtomicBool,
}
impl Source {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            notifier: Mutex::new(None),
            sequence: AtomicU64::new(0),
            failures: AtomicU64::new(0),
            stopped: AtomicBool::new(false),
            gate: Mutex::new(None),
            full_required: AtomicBool::new(false),
            partial_pending: AtomicBool::new(false),
        })
    }
    fn notifier(&self) -> NetworkChangeNotifier {
        self.notifier.lock().unwrap().clone().unwrap()
    }
    fn block_next(&self) -> (mpsc::Receiver<()>, mpsc::SyncSender<()>) {
        let (entered_tx, entered_rx) = mpsc::sync_channel(1);
        let (release_tx, release_rx) = mpsc::sync_channel(1);
        *self.gate.lock().unwrap() = Some((entered_tx, release_rx));
        (entered_rx, release_tx)
    }
}
impl NetworkSource for Source {
    fn snapshot(&self) -> Result<NetworkSourceSnapshot, NetworkSourceError> {
        if let Some((entered, release)) = self.gate.lock().unwrap().take() {
            entered.send(()).unwrap();
            release.recv_timeout(Duration::from_secs(3)).unwrap();
        }
        if self
            .failures
            .try_update(Ordering::AcqRel, Ordering::Acquire, |n| n.checked_sub(1))
            .is_ok()
        {
            return Err(NetworkSourceError::Unknown);
        }
        Ok(NetworkSourceSnapshot {
            source_epoch: 1,
            accepted_sequence: self.sequence.fetch_add(1, Ordering::AcqRel) + 1,
            default_ipv4: Some(PathId(1)),
            paths: vec![NetworkPath::new(
                PathId(1),
                Some("127.0.0.1".parse().unwrap()),
            )],
            resolver_view: 1,
        })
    }
    fn stop(&self) {
        self.stopped.store(true, Ordering::Release);
    }
}
impl NetworkChangeSource for Source {
    fn register(&self, notifier: NetworkChangeNotifier) -> Result<(), NetworkSourceError> {
        notifier.notify(); // A synchronous callback before initial snapshot.
        *self.notifier.lock().unwrap() = Some(notifier);
        Ok(())
    }
    fn reconcile(
        &self,
        require_complete: bool,
    ) -> Result<NetworkSourceSnapshot, NetworkSourceError> {
        self.full_required
            .store(require_complete, Ordering::Release);
        if require_complete {
            self.partial_pending.store(false, Ordering::Release);
        }
        self.snapshot()
    }
    fn needs_reconciliation(&self) -> bool {
        self.partial_pending.load(Ordering::Acquire)
    }
}
fn wait_until(predicate: impl Fn() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(3);
    while !predicate() {
        assert!(Instant::now() < deadline, "observation deadline");
        thread::sleep(Duration::from_millis(2));
    }
}

struct NegativeFactSource {
    current: Mutex<NegativeSourceStep>,
    notifier: Mutex<Option<NetworkChangeNotifier>>,
    stopped: AtomicBool,
    gate: Mutex<Option<CollectionGate>>,
}
struct NegativeSourceStep {
    snapshot: Result<NetworkSourceSnapshot, NetworkSourceError>,
    loss: Option<crate::ConfirmedBindingLoss>,
}
impl NegativeFactSource {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            current: Mutex::new(NegativeSourceStep {
                snapshot: Ok(negative_fact_snapshot(1, 1, 1)),
                loss: None,
            }),
            notifier: Mutex::new(None),
            stopped: AtomicBool::new(false),
            gate: Mutex::new(None),
        })
    }
    fn publish(
        &self,
        snapshot: Result<NetworkSourceSnapshot, NetworkSourceError>,
        loss: Option<crate::ConfirmedBindingLoss>,
    ) {
        *self.current.lock().unwrap() = NegativeSourceStep { snapshot, loss };
        self.notifier.lock().unwrap().as_ref().unwrap().notify();
    }
}
impl NetworkSource for NegativeFactSource {
    fn snapshot(&self) -> Result<NetworkSourceSnapshot, NetworkSourceError> {
        if let Some((entered, release)) = self.gate.lock().unwrap().take() {
            entered.send(()).unwrap();
            release.recv_timeout(Duration::from_secs(3)).unwrap();
        }
        self.current.lock().unwrap().snapshot.clone()
    }
    fn stop(&self) {
        self.stopped.store(true, Ordering::Release);
    }
}
impl NetworkChangeSource for NegativeFactSource {
    fn register(&self, notifier: NetworkChangeNotifier) -> Result<(), NetworkSourceError> {
        *self.notifier.lock().unwrap() = Some(notifier);
        Ok(())
    }
    fn needs_reconciliation(&self) -> bool {
        self.current.lock().unwrap().snapshot.is_err()
    }
    fn confirmed_binding_loss(&self) -> Option<crate::ConfirmedBindingLoss> {
        self.current.lock().unwrap().loss.clone()
    }
}
fn negative_fact_identity(epoch: u64, incarnation: u64) -> crate::NetworkInterfaceIdentity {
    crate::NetworkInterfaceIdentity {
        interface_index: 11,
        luid: 1,
        guid: "11111111-1111-1111-1111-111111111111".into(),
        incarnation,
        source_epoch: epoch,
    }
}
fn negative_fact_snapshot(epoch: u64, sequence: u64, incarnation: u64) -> NetworkSourceSnapshot {
    NetworkSourceSnapshot {
        source_epoch: epoch,
        accepted_sequence: sequence,
        default_ipv4: Some(PathId(1)),
        paths: vec![
            NetworkPath::new(PathId(1), Some("127.0.0.1".parse().unwrap()))
                .with_interface_identity(negative_fact_identity(epoch, incarnation)),
            NetworkPath::new(PathId(2), Some("127.0.0.2".parse().unwrap())),
        ],
        resolver_view: 1,
    }
}
fn negative_fact_loss(sequence: u64) -> crate::ConfirmedBindingLoss {
    crate::ConfirmedBindingLoss {
        interface_identity: negative_fact_identity(1, 1),
        local_address: "127.0.0.1".parse().unwrap(),
        source_epoch: 1,
        observed_sequence: sequence,
    }
}

#[test]
fn confirmed_binding_loss_revokes_during_unknown_without_publishing_unknown_view() {
    let source = NegativeFactSource::new();
    let mut monitor = NetworkMonitor::start(source.clone()).unwrap();
    let authority = monitor.authority();
    let old_scope = authority.resolver_scope();
    let lease = authority
        .commit_candidate(authority.begin_candidate().unwrap())
        .unwrap();
    let aborted = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let observed = Arc::clone(&aborted);
    lease.register_abort(move || {
        observed.fetch_add(1, Ordering::AcqRel);
    });
    let full_publications = monitor.status().publications;
    let loss = negative_fact_loss(3);
    source.publish(Err(NetworkSourceError::Unknown), Some(loss.clone()));
    wait_until(|| monitor.status().confirmed_binding_revocations == 1);
    assert!(lease.is_cancelled());
    assert_eq!(aborted.load(Ordering::Acquire), 1);
    assert_eq!(
        authority.begin_candidate().unwrap_err(),
        NetworkAdmissionError::NoDefaultPath
    );
    assert!(authority.publish_resolution(old_scope, ()).is_err());
    let snapshot = authority.snapshot();
    assert_eq!(snapshot.accepted_sequence, 3);
    assert_eq!(snapshot.last_confirmed_binding_loss, Some(loss));
    assert!(snapshot.selected_path.is_none());
    assert!(!snapshot.paths[0].available);
    assert!(snapshot.paths[1].available);
    let status = monitor.status();
    assert_eq!(status.publications, full_publications);
    assert_eq!(status.last_error, Some(NetworkSourceError::Unknown));
    assert!(status.failures >= 1 && status.last_binding_revocation_error.is_none());
    // An older complete view cannot undo the accepted negative watermark.
    assert!(
        !authority
            .apply_snapshot(negative_fact_snapshot(1, 2, 1))
            .unwrap()
            .accepted
    );
    assert_eq!(
        authority.begin_candidate().unwrap_err(),
        NetworkAdmissionError::NoDefaultPath
    );
    source.publish(Ok(negative_fact_snapshot(1, 4, 2)), None);
    wait_until(|| {
        authority.snapshot().accepted_sequence == 4 && monitor.status().last_error.is_none()
    });
    let fresh = authority
        .commit_candidate(authority.begin_candidate().unwrap())
        .unwrap();
    authority.publish_candidate(&fresh).unwrap();
    assert!(!fresh.is_cancelled());
    assert!(lease.is_cancelled());
    assert!(authority.snapshot().last_confirmed_binding_loss.is_none());
    assert_eq!(monitor.status().last_error, None);
    assert_eq!(aborted.load(Ordering::Acquire), 1);
    monitor.stop();
    assert!(fresh.is_cancelled());
    assert!(monitor.status().worker_joined && source.stopped.load(Ordering::Acquire));
    drop((lease, fresh));
    assert_eq!(authority.snapshot().active_leases, 0);
}

#[test]
fn confirmed_binding_loss_rejects_late_incarnation_epoch_source_and_address() {
    let authority = NetworkAuthority::from_snapshot(negative_fact_snapshot(1, 1, 1)).unwrap();
    let old = authority
        .commit_candidate(authority.begin_candidate().unwrap())
        .unwrap();
    authority
        .revoke_confirmed_binding(negative_fact_loss(2))
        .unwrap();
    authority
        .apply_snapshot(negative_fact_snapshot(2, 1, 2))
        .unwrap();
    let fresh = authority
        .commit_candidate(authority.begin_candidate().unwrap())
        .unwrap();
    for loss in [
        crate::ConfirmedBindingLoss {
            observed_sequence: 99,
            ..negative_fact_loss(2)
        },
        crate::ConfirmedBindingLoss {
            source_epoch: 3,
            observed_sequence: 1,
            ..negative_fact_loss(2)
        },
        crate::ConfirmedBindingLoss {
            interface_identity: negative_fact_identity(2, 2),
            local_address: "127.0.0.9".parse().unwrap(),
            source_epoch: 2,
            observed_sequence: 2,
        },
    ] {
        assert!(!authority.revoke_confirmed_binding(loss).unwrap().accepted);
        assert!(!fresh.is_cancelled());
        authority.publish_candidate(&fresh).unwrap();
        assert_eq!(authority.snapshot().source_epoch, 2);
        assert_eq!(authority.snapshot().accepted_sequence, 1);
    }
    let outcome = authority
        .revoke_confirmed_binding(crate::ConfirmedBindingLoss {
            interface_identity: negative_fact_identity(2, 2),
            local_address: "127.0.0.1".parse().unwrap(),
            source_epoch: 2,
            observed_sequence: 2,
        })
        .unwrap();
    assert!(outcome.accepted && fresh.is_cancelled() && old.is_cancelled());
    assert_eq!(outcome.invalidated_paths, vec![PathId(1)]);
    assert!(authority.snapshot().paths[1].available);
    drop((old, fresh));
    assert_eq!(authority.snapshot().active_leases, 0);
}

#[test]
fn stopped_monitor_fences_late_confirmed_binding_loss_after_collection() {
    let source = NegativeFactSource::new();
    let monitor = NetworkMonitor::start(source.clone()).unwrap();
    let authority = monitor.authority();
    let observer = monitor.observer();
    let (entered_tx, entered_rx) = mpsc::sync_channel(1);
    let (release_tx, release_rx) = mpsc::sync_channel(1);
    *source.gate.lock().unwrap() = Some((entered_tx, release_rx));
    source.publish(
        Err(NetworkSourceError::Discontinuous),
        Some(negative_fact_loss(2)),
    );
    entered_rx.recv_timeout(Duration::from_secs(3)).unwrap();
    let stopped = thread::spawn(move || {
        let mut monitor = monitor;
        monitor.stop();
    });
    wait_until(|| authority.snapshot().stopped && observer.status().stopped);
    release_tx.send(()).unwrap();
    stopped.join().unwrap();
    let status = observer.status();
    assert!(status.worker_joined);
    assert_eq!(status.confirmed_binding_revocations, 0);
    assert!(authority.snapshot().last_confirmed_binding_loss.is_none());
    assert!(source.stopped.load(Ordering::Acquire));
}

#[test]
fn registration_initial_overlap_no_change_and_late_clone_are_fenced() {
    let source = Source::new();
    let mut monitor = NetworkMonitor::start(source.clone()).unwrap();
    wait_until(|| monitor.status().publications >= 2);
    let authority = monitor.authority();
    let before = authority.snapshot();
    let lease = authority
        .commit_candidate(authority.begin_candidate().unwrap())
        .unwrap();
    let notifier = source.notifier();
    notifier.notify();
    wait_until(|| monitor.status().publications >= 3);
    let after = authority.snapshot();
    assert_eq!(before.selection_version, after.selection_version);
    assert_eq!(before.path_version, after.path_version);
    assert_eq!(before.resolver_version, after.resolver_version);
    assert!(!lease.is_cancelled());
    monitor.stop();
    monitor.stop();
    let stopped = monitor.status();
    notifier.notify();
    notifier.notify_overflow();
    assert_eq!(monitor.status().notifications, stopped.notifications);
    assert!(stopped.worker_joined && stopped.stopped && lease.is_cancelled());
    assert!(source.stopped.load(Ordering::Acquire));
    assert!(authority.snapshot().stopped);
}

#[test]
fn failed_query_retries_without_another_notification() {
    let source = Source::new();
    let mut monitor = NetworkMonitor::start(source.clone()).unwrap();
    wait_until(|| monitor.status().publications >= 2);
    source.failures.store(1, Ordering::Release);
    source.notifier().notify();
    wait_until(|| monitor.status().failures == 1 && monitor.status().publications >= 3);
    assert_eq!(monitor.status().last_error, None);
    monitor.stop();
}

#[test]
fn accepted_partial_keeps_full_reconciliation_pending_without_another_hint() {
    let source = Source::new();
    let mut monitor = NetworkMonitor::start(source.clone()).unwrap();
    wait_until(|| monitor.status().publications >= 2);
    let before = monitor.status().publications;
    source.partial_pending.store(true, Ordering::Release);
    source.notifier().notify();
    wait_until(|| monitor.status().publications >= before + 2);
    assert!(source.full_required.load(Ordering::Acquire));
    assert!(!source.partial_pending.load(Ordering::Acquire));
    monitor.stop();
}

#[test]
fn burst_mailbox_overflow_reconciles_after_inflight_query() {
    let source = Source::new();
    let mut monitor = NetworkMonitor::start(source.clone()).unwrap();
    wait_until(|| monitor.status().publications >= 2);
    let before = monitor.status();
    let (entered, release) = source.block_next();
    let notifier = source.notifier();
    notifier.notify();
    entered.recv_timeout(Duration::from_secs(3)).unwrap();
    for _ in 0..20_000 {
        notifier.notify();
    }
    notifier.notify_overflow();
    release.send(()).unwrap();
    wait_until(|| monitor.status().publications >= before.publications + 2);
    assert_eq!(monitor.status().collections, before.collections + 2);
    assert!(monitor.status().coalesced_notifications >= 20_000);
    assert!(source.full_required.load(Ordering::Acquire));
    assert_eq!(monitor.status().overflows, 1);
    monitor.stop();
}

#[test]
fn stop_during_collection_rejects_late_result_and_joins_worker() {
    let source = Source::new();
    let monitor = NetworkMonitor::start(source.clone()).unwrap();
    wait_until(|| monitor.status().publications >= 2);
    let before = monitor.status().publications;
    let observer = monitor.observer();
    let authority = monitor.authority();
    let (entered, release) = source.block_next();
    source.notifier().notify();
    entered.recv_timeout(Duration::from_secs(3)).unwrap();
    let stop = thread::spawn(move || {
        let mut monitor = monitor;
        monitor.stop();
    });
    wait_until(|| observer.status().stopped);
    wait_until(|| authority.snapshot().stopped);
    source.notifier().notify();
    release.send(()).unwrap();
    stop.join().unwrap();
    assert_eq!(observer.status().publications, before);
    assert!(observer.status().worker_joined);
}

#[test]
fn initial_query_failure_unwinds_source_without_worker() {
    let source = Source::new();
    source.failures.store(1, Ordering::Release);
    assert!(NetworkMonitor::start(source.clone()).is_err());
    assert!(source.stopped.load(Ordering::Acquire));
    let notifier = source.notifier();
    notifier.notify();
}

#[test]
fn worker_panic_revokes_admission_before_owner_shutdown() {
    let source = Source::new();
    let mut monitor = NetworkMonitor::start(source.clone()).unwrap();
    wait_until(|| monitor.status().publications >= 2);
    let authority = monitor.authority();
    let lease = authority
        .commit_candidate(authority.begin_candidate().unwrap())
        .unwrap();
    let (entered, release) = source.block_next();
    source.notifier().notify();
    entered.recv_timeout(Duration::from_secs(3)).unwrap();
    // Disconnecting this deterministic source gate panics its collection call.
    drop(release);
    wait_until(|| monitor.status().worker_panicked);
    wait_until(|| authority.snapshot().stopped);
    assert!(monitor.status().stopped);
    assert!(authority.snapshot().stopped);
    assert!(lease.is_revoked());
    assert!(matches!(
        authority.begin_candidate(),
        Err(NetworkAdmissionError::Stopped)
    ));
    wait_until(|| lease.is_cancelled());
    let notifications = monitor.status().notifications;
    source.notifier().notify();
    assert_eq!(monitor.status().notifications, notifications);
    monitor.stop();
    assert!(monitor.status().worker_joined && monitor.status().worker_panicked);
    assert!(source.stopped.load(Ordering::Acquire));
}

#[cfg(windows)]
#[test]
fn shared_native_source_rejection_cannot_stop_first_owner() {
    let source = WindowsNetworkSource::new();
    let mut first = NetworkMonitor::start(source.clone()).unwrap();
    assert_eq!(source.remaining_registrations(), 3);
    assert!(matches!(
        NetworkMonitor::start(source.clone()),
        Err(NetworkAdmissionError::Source(NetworkSourceError::Invalid))
    ));
    assert_eq!(source.remaining_registrations(), 3);
    assert!(!first.authority().snapshot().stopped);
    first.stop();
    assert_eq!(first.status().pending_registrations, 0);
    assert_eq!(source.remaining_registrations(), 0);
}
