// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Actual raw-session registry/facts implementation shared by production and its focused control.
use super::{VlessRawFailure, VlessRawIoSnapshot};
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use weneed_reality_server_flight::CancellationToken;

/// Bounded bookkeeping invoked while the consumer cancellation token is locked.
/// Implementations must not read that token, block, or invoke user code. This
/// shared module deliberately depends only on the token seam, not the runtime
/// authority namespace, so its focused same-source control remains equivalent.
#[cfg(feature = "tun-tcp")]
pub trait RawNetworkCancellationProbe: Send + Sync {
    fn observe_tun_flow_stop(&self, consumer_cancellation: &CancellationToken) -> bool;
}

/// A transport may need time to finish its own requests before an empty
/// carrier reaches a physical idle deadline. Its owner must be held weakly.
pub(crate) trait CarrierActivity: Send + Sync {
    fn set_idle(&self, idle: bool);
    fn idle_budget(&self) -> Option<std::time::Duration>;
}

/// One eligibility check per physical leg of a proxy multiplex carrier.
/// A check may only deny a new child. It never cancels an admitted stream.
#[derive(Default)]
pub struct CarrierReuse {
    checks: Vec<Box<dyn Fn() -> bool + Send + Sync>>,
    usage: Vec<Box<dyn CarrierActivity>>,
}

impl CarrierReuse {
    #[must_use]
    pub fn allows_new_child(&self) -> bool {
        self.checks.iter().all(|check| check())
            && self.idle_budget().is_none_or(|left| !left.is_zero())
    }

    #[must_use]
    pub fn idle_budget(&self) -> Option<std::time::Duration> {
        self.usage.iter().filter_map(|leg| leg.idle_budget()).min()
    }

    #[must_use]
    pub fn observes_load(&self) -> bool {
        !self.usage.is_empty()
    }

    /// Called under the child admission gate, never from a per-packet path.
    pub fn set_idle(&self, idle: bool) {
        for leg in &self.usage {
            leg.set_idle(idle);
        }
    }
}

pub struct RawSessionFacts {
    pub cancellation: CancellationToken,
    // Live session facts are always available to accounting and lifecycle
    // observers. This flag only governs copies for a detailed report.
    pub(crate) report_details: bool,
    #[cfg(feature = "tun-tcp")]
    network_cancellation: Mutex<Option<Arc<dyn RawNetworkCancellationProbe>>>,
    #[cfg(feature = "tun-tcp")]
    pub selected_outbound: std::sync::OnceLock<usize>,
    #[cfg(feature = "transport-grpc")]
    pub grpc_deadlines: std::sync::OnceLock<crate::GrpcDeadlineHandle>,
    pub active_stats: Mutex<Option<Box<dyn std::any::Any + Send + Sync>>>,
    tls_session_guard: Mutex<Option<weneed_tls_certs::raw_tls_config::ClientTlsSessionGuard>>,
    reuse: Option<Box<Mutex<CarrierReuse>>>,
    state: Mutex<VlessRawIoSnapshot>,
    #[cfg(feature = "experimental-vision-observation")]
    pub vision_observation: Option<weneed_vision_core::VisionObservationSession>,
}
impl RawSessionFacts {
    #[must_use]
    pub fn new() -> Self {
        Self {
            cancellation: CancellationToken::new(),
            report_details: true,
            #[cfg(feature = "tun-tcp")]
            network_cancellation: Mutex::new(None),
            #[cfg(feature = "tun-tcp")]
            selected_outbound: std::sync::OnceLock::new(),
            #[cfg(feature = "transport-grpc")]
            grpc_deadlines: std::sync::OnceLock::new(),
            active_stats: Mutex::new(None),
            tls_session_guard: Mutex::new(None),
            reuse: None,
            state: Mutex::new(VlessRawIoSnapshot::default()),
            #[cfg(feature = "experimental-vision-observation")]
            vision_observation: None,
        }
    }
    /// Only a connection that is itself a carrier can admit another logical flow.
    #[must_use]
    pub fn for_mux_carrier() -> Self {
        Self {
            reuse: Some(Box::default()),
            ..Self::new()
        }
    }

    #[cfg(feature = "transport-xhttp")]
    pub(crate) fn observe_parent<F: Fn() -> bool + Send + Sync + 'static>(&self, build: impl FnOnce() -> F) {
        if let Some(checks) = &self.reuse {
            let check = build();
            checks.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
                .checks.push(Box::new(check));
        }
    }

    /// Transfer the captured checks at publication. A later packet retry on
    /// the same logical session cannot extend the original reuse interval.
    #[must_use]
    pub fn take_carrier_reuse(&self) -> CarrierReuse {
        self.reuse.as_ref().map_or_else(CarrierReuse::default, |checks| {
            std::mem::take(&mut *checks.lock().unwrap_or_else(std::sync::PoisonError::into_inner))
        })
    }

    #[cfg(feature = "transport-xhttp-h3")]
    pub(crate) fn observe_mux_load<F: CarrierActivity + 'static>(&self, build: impl FnOnce() -> F) {
        if let Some(checks) = &self.reuse {
            let callback = build();
            checks.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
                .usage.push(Box::new(callback));
        }
    }

    #[cfg(feature = "experimental-vision-observation")]
    fn with_vision_observation(
        mut self,
        observation: Option<weneed_vision_core::VisionObservationSession>,
    ) -> Self {
        self.vision_observation = observation;
        self
    }
    pub fn update(&self, f: impl FnOnce(&mut VlessRawIoSnapshot)) {
        f(&mut self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner));
    }
    #[cfg(feature = "tun-tcp")]
    pub fn install_network_cancellation_probe(
        &self,
        probe: impl RawNetworkCancellationProbe + 'static,
    ) {
        *self
            .network_cancellation
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(Arc::new(probe));
    }
    #[cfg(feature = "tun-tcp")]
    pub fn cancel_from_tun_stop(&self) {
        let probe = self
            .network_cancellation
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        // Bookkeeping is bounded and has no user callbacks. Both metadata
        // locks have been released before token notification can reenter us.
        self.cancellation.cancel_with_before_notify(|first| {
            if first && let Some(probe) = probe {
                probe.observe_tun_flow_stop(&self.cancellation);
            }
        });
    }
    /// Project immutable session facts without cloning owned diagnostic metadata.
    /// The projection must not block or reenter the session.
    pub fn inspect_io<T>(&self, project: impl FnOnce(&VlessRawIoSnapshot) -> T) -> T {
        let state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        project(&state)
    }

    pub fn snapshot(&self) -> VlessRawIoSnapshot {
        self.inspect_io(Clone::clone)
    }
    pub fn set_tls_session_guard(
        &self,
        guard: weneed_tls_certs::raw_tls_config::ClientTlsSessionGuard,
    ) {
        *self
            .tls_session_guard
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(guard);
    }
    #[must_use]
    pub fn tls_session_guard(
        &self,
    ) -> Option<weneed_tls_certs::raw_tls_config::ClientTlsSessionGuard> {
        self.tls_session_guard
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }
    #[cfg(feature = "transport-grpc")]
    pub fn response_validated(&self) -> bool {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .response_validated_at
            .is_some()
    }
    pub fn fail(&self, error: VlessRawFailure) -> VlessRawFailure {
        self.update(|s| {
            if s.first_failure.is_none() {
                s.first_failure = Some(error);
            }
        });
        error
    }
}

impl Default for RawSessionFacts {
    fn default() -> Self {
        Self::new()
    }
}

/// All frontends sharing a dispatcher allocate from the same generation-local
/// registry. A registration keeps its key reserved through the last I/O step.
#[derive(Default)]
struct SessionEntries {
    cursor: usize,
    live: BTreeMap<usize, Arc<RawSessionFacts>>,
}

#[must_use = "dropping the registration removes the session"]
pub struct SessionRegistration {
    registry: Arc<RawRegistry>,
    id: usize,
    cancellation: CancellationToken,
}

impl SessionRegistration {
    #[must_use]
    pub const fn id(&self) -> usize {
        self.id
    }

    #[must_use]
    pub const fn cancellation(&self) -> &CancellationToken {
        &self.cancellation
    }
}

impl Drop for SessionRegistration {
    fn drop(&mut self) {
        let removed = self
            .registry
            .entries
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .live
            .remove(&self.id);
        // A connection or TLS guard can have its own cleanup lock.
        drop(removed);
    }
}

/// Counts admitted carrier work without allocating a visible raw session.
#[must_use = "keep the drain lease until the admitted work has finished"]
pub struct IngressDrainLease(Arc<RawRegistry>);

impl Drop for IngressDrainLease {
    fn drop(&mut self) {
        self.0.ingress_draining.fetch_sub(1, Ordering::AcqRel);
    }
}

#[derive(Default)]
pub struct RawRegistry {
    entries: Mutex<SessionEntries>,
    ingress_draining: AtomicUsize,
    #[cfg(feature = "experimental-vision-observation")]
    vision_observation: std::sync::OnceLock<weneed_vision_core::VisionObservation>,
    #[cfg(feature = "experimental-vision-observation")]
    session_registered: std::sync::atomic::AtomicBool,
}
impl RawRegistry {
    /// Count the arrival before checking the stop fence. Once admission is fenced,
    /// a racing arrival either holds a lease that the drain can see or is rejected.
    #[must_use]
    pub fn admit_ingress(self: &Arc<Self>, accept_stop: &CancellationToken) -> Option<IngressDrainLease> {
        self.ingress_draining.fetch_add(1, Ordering::AcqRel);
        let lease = IngressDrainLease(Arc::clone(self));
        if accept_stop.is_cancelled() {
            None
        } else {
            Some(lease)
        }
    }

    #[must_use]
    pub fn draining_ingress(&self) -> usize {
        self.ingress_draining.load(Ordering::Acquire)
    }

    pub fn register(self: &Arc<Self>) -> SessionRegistration {
        self.register_with_report_details(true)
    }

    /// Publish a nonzero key and its facts atomically. On wrap the next free
    /// key is found within `live.len() + 1` probes. The map cannot exhaust
    /// `usize` keys because each live entry takes multiple bytes.
    pub fn register_with_report_details(
        self: &Arc<Self>,
        report_details: bool,
    ) -> SessionRegistration {
        let mut entries = self
            .entries
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let SessionEntries { cursor, live } = &mut *entries;
        let vacant = loop {
            *cursor = cursor.wrapping_add(1).max(1);
            if let std::collections::btree_map::Entry::Vacant(slot) = live.entry(*cursor) {
                break slot;
            }
        };
        let id = *vacant.key();
        let facts = RawSessionFacts {
            report_details,
            ..RawSessionFacts::new()
        };
        #[cfg(feature = "experimental-vision-observation")]
        let facts = {
            self.session_registered.store(true, Ordering::Release);
            facts.with_vision_observation(self.vision_observation.get().map(|observation| {
                observation.session(id, weneed_vision_core::VisionObservationDirection::Downlink)
            }))
        };
        let cancellation = facts.cancellation.clone();
        vacant.insert(Arc::new(facts));
        SessionRegistration {
            registry: Arc::clone(self),
            id,
            cancellation,
        }
    }
    #[cfg(feature = "experimental-vision-observation")]
    pub fn vision_observation_enabled(&self) -> bool {
        self.vision_observation.get().is_some()
    }
    #[cfg(feature = "experimental-vision-observation")]
    pub fn enable_vision_observation(&self) -> bool {
        // Serialize only experiment registration with the existing session
        // registration lock. No payload collection takes this lock.
        let _entries = self
            .entries
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if self.vision_observation.get().is_some() {
            return true;
        }
        if self.session_registered.load(Ordering::Acquire) {
            return false;
        }
        self.vision_observation
            .set(weneed_vision_core::VisionObservation::new())
            .is_ok()
    }
    #[cfg(feature = "experimental-vision-observation")]
    pub fn vision_observation_snapshot(
        &self,
    ) -> Option<weneed_vision_core::VisionObservationSnapshot> {
        self.vision_observation
            .get()
            .map(weneed_vision_core::VisionObservation::snapshot)
    }
    pub fn get(&self, id: usize) -> Option<Arc<RawSessionFacts>> {
        self.entries
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .live
            .get(&id)
            .cloned()
    }
    #[cfg(feature = "transport-grpc")]
    pub fn grpc_session_ids(&self) -> Box<[usize]> {
        self.entries
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .live
            .iter()
            .filter_map(|(id, facts)| facts.grpc_deadlines.get().map(|_| *id))
            .collect()
    }
    pub fn cancel(&self, id: usize) -> bool {
        if let Some(facts) = self.get(id) {
            facts.cancellation.cancel();
            true
        } else {
            false
        }
    }
    #[must_use]
    pub fn len(&self) -> usize {
        self.entries
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .live
            .len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .live
            .is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wrap_skips_zero_and_live_owners_and_cancellation_is_local() {
        let registry = Arc::new(RawRegistry::default());
        let first = registry.register();
        assert_eq!(first.id(), 1);
        registry.entries.lock().expect("registry").cursor = usize::MAX - 1;
        let last = registry.register();
        assert_eq!(last.id(), usize::MAX);
        let next = registry.register();
        assert_eq!(next.id(), 2);
        assert_eq!(registry.len(), 3);
        assert!(registry.cancel(next.id()));
        assert!(next.cancellation().is_cancelled());
        assert!(!first.cancellation().is_cancelled());
        assert!(!last.cancellation().is_cancelled());
        drop(next);
        assert!(registry.get(2).is_none());
        drop((last, first));
        assert!(registry.is_empty());
    }

    #[test]
    fn concurrent_producers_hold_disjoint_entries_and_release_only_their_own() {
        let shared = Arc::new(RawRegistry::default());
        let groups = std::thread::scope(|scope| {
            let mut producers = Vec::new();
            for _ in 0..4 {
                producers
                    .push(scope.spawn(|| (0..48).map(|_| shared.register()).collect::<Vec<_>>()));
            }
            producers
                .into_iter()
                .map(|worker| worker.join().expect("session producer"))
                .collect::<Vec<_>>()
        });
        let unique: std::collections::BTreeSet<_> = groups
            .iter()
            .flatten()
            .map(SessionRegistration::id)
            .collect();
        assert_eq!(unique.len(), 192);
        assert_eq!(unique.len(), shared.len());
        for (step, group) in groups.into_iter().enumerate() {
            assert!(group.iter().all(|s| shared.get(s.id()).is_some()));
            drop(group);
            assert_eq!(shared.len(), 48 * (3 - step));
        }
    }
}
