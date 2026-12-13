// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Actual raw-session registry/facts implementation shared by production and its focused control.
use super::{VlessRawFailure, VlessRawIoSnapshot};
use weneed_reality_server_flight::CancellationToken;
use std::collections::BTreeMap;
#[cfg(feature = "experimental-vision-observation")]
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};

/// Bounded bookkeeping invoked while the consumer cancellation token is locked.
/// Implementations must not read that token, block, or invoke user code. This
/// shared module deliberately depends only on the token seam, not the runtime
/// authority namespace, so its focused same-source control remains equivalent.
#[cfg(feature = "tun-tcp")]
pub trait RawNetworkCancellationProbe: Send + Sync {
    fn observe_tun_flow_stop(&self, consumer_cancellation: &CancellationToken) -> bool;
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
            state: Mutex::new(VlessRawIoSnapshot::default()),
            #[cfg(feature = "experimental-vision-observation")]
            vision_observation: None,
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
        let state = self.state.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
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

#[derive(Default)]
pub struct RawRegistry {
    entries: Mutex<BTreeMap<usize, Arc<RawSessionFacts>>>,
    #[cfg(feature = "experimental-vision-observation")]
    vision_observation: std::sync::OnceLock<weneed_vision_core::VisionObservation>,
    #[cfg(feature = "experimental-vision-observation")]
    session_registered: std::sync::atomic::AtomicBool,
}
impl RawRegistry {
    /// Registers a new session facts entry under `id`.
    ///
    /// # Panics
    /// Panics if `id` is already present in this registry.
    pub fn insert(&self, id: usize) {
        self.insert_with_report_details(id, true);
    }

    /// Register a session and specify whether its writer should copy owned
    /// diagnostic fields into the terminal report.
    ///
    /// # Panics
    /// Panics if this session ID is already registered.
    pub fn insert_with_report_details(&self, id: usize, report_details: bool) {
        let mut entries = self
            .entries
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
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
        let old = entries.insert(id, Arc::new(facts));
        assert!(old.is_none(), "raw Core identity reused");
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
            .get(&id)
            .cloned()
    }
    #[cfg(feature = "transport-grpc")]
    pub fn grpc_session_ids(&self) -> Box<[usize]> {
        self.entries
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .iter()
            .filter_map(|(id, facts)| facts.grpc_deadlines.get().map(|_| *id))
            .collect()
    }
    pub fn remove(&self, id: usize) {
        self.entries
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(&id);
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
            .len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .is_empty()
    }
}
