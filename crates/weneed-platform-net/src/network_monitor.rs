// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Instance-owned continuous network observation. Hints only request recollection.
use std::sync::{Arc, Condvar, Mutex};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use crate::{
    NetworkAdmissionError, NetworkAuthority, NetworkSource, NetworkSourceError,
    NetworkSourceSnapshot,
};

mod normalize;
pub use normalize::NetworkFactReducer;
pub use weneed_network_source::{Completeness, FactScope, Observation, ScopeSnapshot};

/// A registered hint source. `register` may deliver callbacks synchronously.
/// `stop` must unregister and drain callbacks; it must not call back into the owner.
pub trait NetworkChangeSource: NetworkSource {
    /// Claims an exclusive lifetime before startup cleanup assumes ownership.
    /// Shared implementations must reject a second owner here, without touching
    /// the first owner's registration. A failed claim is never stopped by us.
    /// # Errors
    /// Returns `Invalid` when another monitor owns this source lifetime.
    fn claim(&self) -> Result<(), NetworkSourceError> {
        Ok(())
    }
    /// # Errors
    /// Returns registration failure; the monitor still calls `stop` to unwind.
    fn register(&self, notifier: NetworkChangeNotifier) -> Result<(), NetworkSourceError>;

    /// Recollect facts. On overflow, `require_complete` forbids publication of
    /// facts that depend on continuity. Implementations returning merged partial
    /// observations must override this method and enforce this requirement.
    /// # Errors
    /// Returns query/completeness failures without inventing an empty view.
    fn reconcile(
        &self,
        _require_complete: bool,
    ) -> Result<NetworkSourceSnapshot, NetworkSourceError> {
        self.snapshot()
    }
    fn pending_registrations(&self) -> usize {
        0
    }
    /// Nonblocking indication that an accepted merged Partial view still needs
    /// a complete follow-up; the monitor keeps one bounded retry pending.
    fn needs_reconciliation(&self) -> bool {
        false
    }
    /// A trusted negative interface/address fact may be known even while an
    /// unrelated scope prevents a complete snapshot. Unknown alone is never
    /// such evidence; the exact prior binding and observation are required.
    fn confirmed_binding_loss(&self) -> Option<crate::ConfirmedBindingLoss> {
        None
    }

    /// Multiple exact negative facts established by one observation. The
    /// default preserves the original single-fixed-binding source contract.
    fn confirmed_binding_losses(&self) -> Vec<crate::ConfirmedBindingLoss> {
        self.confirmed_binding_loss().into_iter().collect()
    }
}

#[derive(Clone, Debug, Default)]
pub struct NetworkMonitorStatus {
    pub notifications: u64,
    pub initial_notifications: u64,
    pub non_initial_notifications: u64,
    pub coalesced_notifications: u64,
    pub overflows: u64,
    pub collections: u64,
    pub publications: u64,
    pub confirmed_binding_revocations: u64,
    pub confirmed_binding_losses: u64,
    pub last_binding_revocation_error: Option<NetworkAdmissionError>,
    pub failures: u64,
    pub last_sequence: u64,
    pub last_error: Option<NetworkSourceError>,
    pub stopped: bool,
    pub worker_joined: bool,
    pub worker_panicked: bool,
    pub pending_registrations: usize,
}

#[derive(Default)]
struct WakeState {
    dirty: bool,
    require_complete: bool,
    status: NetworkMonitorStatus,
}
#[derive(Default)]
struct Shared {
    wake: Mutex<WakeState>,
    changed: Condvar,
    // Serializes publication against the stop linearization point. Callback
    // paths use only `wake`, never this gate or the authority lock.
    publication_open: Mutex<bool>,
}

/// Clones retain only a fenced hint endpoint, not the source or worker.
#[derive(Clone)]
pub struct NetworkChangeNotifier {
    shared: Arc<Shared>,
}
impl NetworkChangeNotifier {
    pub fn notify(&self) {
        self.hint(false, None);
    }
    pub fn notify_overflow(&self) {
        self.hint(true, None);
    }
    fn hint(&self, overflow: bool, initial: Option<bool>) {
        let mut state = self
            .shared
            .wake
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if state.status.stopped {
            return;
        }
        state.status.notifications = state.status.notifications.saturating_add(1);
        if let Some(initial) = initial {
            if initial {
                state.status.initial_notifications =
                    state.status.initial_notifications.saturating_add(1);
            } else {
                state.status.non_initial_notifications =
                    state.status.non_initial_notifications.saturating_add(1);
            }
        }
        if state.dirty {
            state.status.coalesced_notifications =
                state.status.coalesced_notifications.saturating_add(1);
        }
        if overflow {
            state.require_complete = true;
            state.status.overflows = state.status.overflows.saturating_add(1);
        }
        state.dirty = true;
        self.shared.changed.notify_one();
    }
}

#[derive(Clone)]
pub struct NetworkMonitorObserver {
    shared: Arc<Shared>,
}
impl NetworkMonitorObserver {
    #[must_use]
    pub fn status(&self) -> NetworkMonitorStatus {
        self.shared
            .wake
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .status
            .clone()
    }
}

/// Exactly one worker and a one-slot dirty mailbox per Core. The owner is not
/// cloneable; external source/notifier/authority clones cannot prolong its run.
pub struct NetworkMonitor {
    source: Arc<dyn NetworkChangeSource>,
    authority: NetworkAuthority,
    shared: Arc<Shared>,
    worker: Option<JoinHandle<()>>,
    source_stopped: bool,
}
impl NetworkMonitor {
    /// # Errors
    /// Returns initial registration/query/publication or thread creation failure.
    pub fn start(source: Arc<dyn NetworkChangeSource>) -> Result<Self, NetworkAdmissionError> {
        let authority = NetworkAuthority::from_snapshot(NetworkSourceSnapshot {
            source_epoch: 0,
            accepted_sequence: 0,
            default_ipv4: None,
            paths: Vec::new(),
            resolver_view: 0,
        })?;
        Self::start_into(source, authority)
    }

    /// Registers before initial collection. Hints interleaving with that query
    /// remain dirty and are recollected by the worker before it becomes idle.
    /// # Errors
    /// Returns startup failure after draining the source and stopping authority.
    pub fn start_into(
        source: Arc<dyn NetworkChangeSource>,
        authority: NetworkAuthority,
    ) -> Result<Self, NetworkAdmissionError> {
        Self::start_into_observed(source, authority, &mut None)
    }

    /// Starts monitoring `source` into `authority`, retaining an observer even on startup error.
    ///
    /// # Errors
    /// Returns [`NetworkAdmissionError`] if claiming/registering the source, initial publication,
    /// or spawning the monitor worker thread fails.
    pub fn start_into_observed(
        source: Arc<dyn NetworkChangeSource>,
        authority: NetworkAuthority,
        observer: &mut Option<NetworkMonitorObserver>,
    ) -> Result<Self, NetworkAdmissionError> {
        *observer = None;
        authority.set_selection_knowledge_required(source.selection_knowledge_required());
        source.claim().map_err(NetworkAdmissionError::Source)?;
        let shared = Arc::new(Shared::default());
        *shared
            .publication_open
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = true;
        let mut monitor = Self {
            source,
            authority,
            shared,
            worker: None,
            source_stopped: false,
        };
        *observer = Some(monitor.observer());
        monitor
            .source
            .register(NetworkChangeNotifier {
                shared: Arc::clone(&monitor.shared),
            })
            .map_err(NetworkAdmissionError::Source)?;
        collect_and_publish(
            monitor.source.as_ref(),
            &monitor.authority,
            &monitor.shared,
            true,
        )?;
        if monitor.status().publications == 0 {
            return Err(NetworkAdmissionError::InvalidSource);
        }
        let source = Arc::clone(&monitor.source);
        let authority = monitor.authority.clone();
        let shared = Arc::clone(&monitor.shared);
        monitor.worker = Some(
            thread::Builder::new()
                .name("core-network-source".into())
                .spawn(move || {
                    let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                        run_worker(source.as_ref(), &authority, &shared);
                    }));
                    if outcome.is_err() {
                        stop_publication(&shared);
                        {
                            let mut state = shared
                                .wake
                                .lock()
                                .unwrap_or_else(std::sync::PoisonError::into_inner);
                            state.status.worker_panicked = true;
                            state.status.failures = state.status.failures.saturating_add(1);
                            state.status.last_error = Some(NetworkSourceError::Unknown);
                        }
                        authority.stop();
                    }
                })
                .map_err(|_| NetworkAdmissionError::Source(NetworkSourceError::Unknown))?,
        );
        Ok(monitor)
    }
    #[must_use]
    pub fn authority(&self) -> NetworkAuthority {
        self.authority.clone()
    }
    #[must_use]
    pub fn observer(&self) -> NetworkMonitorObserver {
        NetworkMonitorObserver {
            shared: Arc::clone(&self.shared),
        }
    }
    #[must_use]
    pub fn status(&self) -> NetworkMonitorStatus {
        self.observer().status()
    }

    pub fn stop(&mut self) {
        stop_publication(&self.shared);
        self.authority.stop();
        if !self.source_stopped {
            self.source_stopped = true;
            self.source.stop();
        }
        let panicked = self
            .worker
            .take()
            .is_some_and(|worker| worker.join().is_err());
        let pending_registrations = self.source.pending_registrations();
        let mut state = self
            .shared
            .wake
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        state.status.worker_joined = true;
        state.status.worker_panicked |= panicked;
        state.status.pending_registrations = pending_registrations;
    }
}
impl Drop for NetworkMonitor {
    fn drop(&mut self) {
        self.stop();
    }
}

fn stop_publication(shared: &Shared) {
    let mut open = shared
        .publication_open
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    *open = false;
    let mut state = shared
        .wake
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    state.status.stopped = true;
    state.dirty = false;
    shared.changed.notify_all();
}

fn collect_and_publish(
    source: &dyn NetworkChangeSource,
    authority: &NetworkAuthority,
    shared: &Shared,
    require_complete: bool,
) -> Result<(), NetworkAdmissionError> {
    shared
        .wake
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .status
        .collections += 1;
    let observation = source.reconcile(require_complete);
    let confirmed_losses = observation
        .as_ref()
        .err()
        .map_or_else(Vec::new, |_| source.confirmed_binding_losses());
    let needs_reconciliation = source.needs_reconciliation();
    let open = shared
        .publication_open
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if !*open {
        return Err(NetworkAdmissionError::Stopped);
    }
    // This gate also fences negative facts after stop. Preserve the original
    // Unknown/Incomplete/Discontinuous error and its retry independently.
    if let Err(error) = observation.as_ref() {
        authority.note_source_error(*error)?;
    }
    let revocation = confirmed_losses
        .first()
        .map(|first| first.observed_sequence)
        .map(|sequence| {
            authority
                .revoke_confirmed_bindings(confirmed_losses)
                .map(|outcome| (outcome, sequence))
        });
    let result = observation
        .map_err(NetworkAdmissionError::Source)
        .and_then(|snapshot| {
            let sequence = snapshot.accepted_sequence;
            authority
                .apply_snapshot(snapshot)
                .map(|outcome| (outcome, sequence))
        });
    let mut state = shared
        .wake
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if let Some(revocation) = revocation {
        match revocation {
            Ok((outcome, sequence)) => {
                if outcome.accepted {
                    state.status.confirmed_binding_revocations += 1;
                    state.status.confirmed_binding_losses +=
                        outcome.confirmed_binding_losses as u64;
                    state.status.last_sequence = sequence;
                }
                state.status.last_binding_revocation_error = None;
            }
            Err(error) => state.status.last_binding_revocation_error = Some(error),
        }
    }
    match result {
        Ok((outcome, sequence)) => {
            if outcome.accepted {
                state.status.publications += 1;
                state.status.last_sequence = sequence;
                // Do not clear an overflow that arrived during collection.
                if needs_reconciliation {
                    state.dirty = true;
                    state.require_complete = true;
                } else if !state.dirty {
                    state.require_complete = false;
                }
            }
            state.status.last_error = None;
            Ok(())
        }
        Err(error) => {
            state.require_complete |= needs_reconciliation;
            state.status.failures += 1;
            state.status.last_error = Some(match error {
                NetworkAdmissionError::Source(error) => error,
                _ => NetworkSourceError::Invalid,
            });
            Err(error)
        }
    }
}

fn run_worker(source: &dyn NetworkChangeSource, authority: &NetworkAuthority, shared: &Shared) {
    loop {
        let mut state = shared
            .wake
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        while !state.dirty && !state.status.stopped {
            state = shared
                .changed
                .wait(state)
                .unwrap_or_else(std::sync::PoisonError::into_inner);
        }
        if state.status.stopped {
            break;
        }
        state.dirty = false;
        let require_complete = state.require_complete;
        drop(state);
        if collect_and_publish(source, authority, shared, require_complete).is_err() {
            let mut state = shared
                .wake
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if state.status.stopped {
                break;
            }
            // One pending retry, no tasks or event history. Stop wakes the wait.
            state.dirty = true;
            let _ = shared
                .changed
                .wait_timeout(state, Duration::from_millis(100))
                .unwrap_or_else(std::sync::PoisonError::into_inner);
        }
    }
}

#[cfg(windows)]
mod native {
    use super::{
        Completeness, NetworkChangeNotifier, NetworkChangeSource, NetworkSource,
        NetworkSourceError, NetworkSourceSnapshot, normalize,
    };
    use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
    use std::sync::{Arc, Mutex};
    use std::time::Duration;
    static NEXT_EPOCH: AtomicU64 = AtomicU64::new(1);

    pub struct WindowsNetworkSource {
        epoch: u64,
        sequence: AtomicU64,
        claimed: AtomicBool,
        needs_complete: AtomicBool,
        watcher: Mutex<Option<weneed_network_source::NativeWatcher>>,
        knowledge: Mutex<normalize::NetworkFactReducer>,
    }
    impl WindowsNetworkSource {
        #[must_use]
        pub fn new() -> Arc<Self> {
            Arc::new(Self {
                epoch: NEXT_EPOCH.fetch_add(1, Ordering::Relaxed),
                sequence: AtomicU64::new(0),
                claimed: AtomicBool::new(false),
                needs_complete: AtomicBool::new(false),
                watcher: Mutex::new(None),
                knowledge: Mutex::new(normalize::NetworkFactReducer::default()),
            })
        }
        /// Resolve and pin the real interface before any outbound admission.
        /// Subsequent observations can invalidate or restore this exact identity,
        /// but an interface which reuses its numeric index is never adopted.
        ///
        /// # Errors
        /// Reports invalid configuration, incomplete platform knowledge, or an
        /// unavailable configured interface/source address without socket work.
        pub fn fixed_ipv4(
            interface_index: u32,
            local: std::net::Ipv4Addr,
        ) -> Result<Arc<Self>, crate::NetworkAdmissionError> {
            let source = Self::new();
            source
                .snapshot()
                .map_err(crate::NetworkAdmissionError::Source)?;
            source
                .knowledge
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .pin_fixed_ipv4(interface_index, local)?;
            Ok(source)
        }

        #[must_use]
        pub fn fixed_identity(&self) -> Option<crate::NetworkInterfaceIdentity> {
            self.knowledge
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .fixed_identity()
        }

        /// Creates a dynamic IPv4 source which excludes this instance's TUN.
        /// Every admitted path carries its actual LUID/GUID/index and lifetime.
        ///
        /// # Errors
        /// Returns invalid self-TUN identity, source query failure, or no usable default.
        pub fn follow_system_ipv4(
            tun_interface_index: u32,
        ) -> Result<Arc<Self>, crate::NetworkAdmissionError> {
            Self::follow_system_ipv4_excluding(&[tun_interface_index])
        }

        /// Creates a dynamic IPv4 source which excludes all owned TUN interfaces.
        ///
        /// # Errors
        /// Returns invalid self-TUN identity, source query failure, or no usable default.
        pub fn follow_system_ipv4_excluding(
            tun_interface_indices: &[u32],
        ) -> Result<Arc<Self>, crate::NetworkAdmissionError> {
            if tun_interface_indices.is_empty()
                || tun_interface_indices
                    .iter()
                    .any(|&idx| idx == 0 || idx > 0x00ff_ffff)
            {
                return Err(crate::NetworkAdmissionError::InvalidSource);
            }
            let source = Self::new();
            source
                .knowledge
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .follow_system_ipv4_excluding(tun_interface_indices)?;
            let snapshot = source
                .snapshot()
                .map_err(crate::NetworkAdmissionError::Source)?;
            if snapshot.default_ipv4.is_none() {
                return Err(crate::NetworkAdmissionError::NoDefaultPath);
            }
            Ok(source)
        }

        #[must_use]
        pub fn selected_path(&self) -> Option<crate::NetworkPath> {
            self.knowledge
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .selected_path()
        }

        #[must_use]
        pub fn remaining_registrations(&self) -> usize {
            self.watcher
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .as_ref()
                .map_or(
                    0,
                    weneed_network_source::NativeWatcher::remaining_registrations,
                )
        }
    }
    impl NetworkSource for WindowsNetworkSource {
        fn snapshot(&self) -> Result<NetworkSourceSnapshot, NetworkSourceError> {
            self.reconcile(false)
        }
        fn stop(&self) {
            if let Some(watcher) = self
                .watcher
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .as_ref()
            {
                watcher.stop();
            }
        }

        fn selection_knowledge_required(&self) -> bool {
            self.knowledge
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .selection_knowledge_required()
        }
    }
    impl NetworkChangeSource for WindowsNetworkSource {
        fn claim(&self) -> Result<(), NetworkSourceError> {
            self.claimed
                .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
                .map(|_| ())
                .map_err(|_| NetworkSourceError::Invalid)
        }
        fn register(&self, notifier: NetworkChangeNotifier) -> Result<(), NetworkSourceError> {
            let mut watcher = self
                .watcher
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if watcher.is_some() {
                return Err(NetworkSourceError::Invalid);
            }
            match weneed_network_source::NativeWatcher::register(move |initial| {
                notifier.hint(false, Some(initial));
            }) {
                Ok(owner) => {
                    *watcher = Some(owner);
                    Ok(())
                }
                Err((_, owner)) => {
                    *watcher = Some(owner);
                    Err(NetworkSourceError::Unknown)
                }
            }
        }
        fn reconcile(
            &self,
            require_complete: bool,
        ) -> Result<NetworkSourceSnapshot, NetworkSourceError> {
            let mut knowledge = self
                .knowledge
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let sequence = self.sequence.fetch_add(1, Ordering::AcqRel) + 1;
            let observation =
                weneed_network_source::collect_snapshot(self.epoch, sequence, Duration::from_secs(2));
            self.needs_complete.store(
                observation
                    .scopes
                    .iter()
                    .any(|scope| scope.completeness != Completeness::Complete),
                Ordering::Release,
            );
            knowledge.apply(observation, require_complete)
        }
        fn pending_registrations(&self) -> usize {
            self.remaining_registrations()
        }
        fn needs_reconciliation(&self) -> bool {
            self.needs_complete.load(Ordering::Acquire)
        }
        fn confirmed_binding_loss(&self) -> Option<crate::ConfirmedBindingLoss> {
            self.knowledge
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .confirmed_binding_loss()
        }

        fn confirmed_binding_losses(&self) -> Vec<crate::ConfirmedBindingLoss> {
            self.knowledge
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .confirmed_binding_losses()
        }
    }
}
#[cfg(windows)]
pub use native::WindowsNetworkSource;

#[cfg(test)]
mod tests;
