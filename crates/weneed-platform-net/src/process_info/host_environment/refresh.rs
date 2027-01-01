// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! One launch per cache miss. Async subscribers and synchronous readers
//! share the immutable result, not the initiator's request lifetime.
use super::{CachedHostEnv, Observation, RuntimeHostNetworkEnvProvider};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock, PoisonError, RwLock};
use std::time::Instant;
use tokio::sync::Notify;
use weneed_routing_core::HostNetworkSnapshot;

#[derive(Debug)]
pub(super) struct Flight {
    pub(super) start: Instant,
    claimed: AtomicBool,
    result: OnceLock<Arc<HostNetworkSnapshot>>,
    published: Notify,
}

impl Flight {
    pub(super) fn new(start: Instant) -> Self {
        Self {
            start,
            claimed: AtomicBool::new(false),
            result: OnceLock::new(),
            published: Notify::new(),
        }
    }

    pub(super) fn wait(&self) -> Arc<HostNetworkSnapshot> {
        Arc::clone(self.result.wait())
    }

    pub(super) async fn receive(self: Arc<Self>) -> Arc<HostNetworkSnapshot> {
        // Capture the notification generation before checking the value.
        // notify_waiters also covers a future not yet polled by its runtime.
        let published = self.published.notified();
        if let Some(view) = self.result.get() {
            return Arc::clone(view);
        }
        published.await;
        self.wait()
    }

    fn claim(&self) -> bool {
        self.claimed
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
    }
}

pub(super) struct Job {
    cache: Arc<RwLock<CachedHostEnv>>,
    flight: Arc<Flight>,
    running: bool,
}

impl Job {
    pub(super) fn new(provider: &RuntimeHostNetworkEnvProvider, flight: &Arc<Flight>) -> Self {
        Self {
            cache: Arc::clone(&provider.cache),
            flight: Arc::clone(flight),
            running: false,
        }
    }

    pub(super) fn run(mut self, collect: impl FnOnce() -> Observation) {
        if self.flight.claim() {
            self.running = true;
            let sample = collect();
            self.running = false;
            self.finish(sample);
        }
    }

    fn finish(&self, sample: Observation) {
        let quality = sample.quality;
        let (view, report) = self
            .cache
            .write()
            .unwrap_or_else(PoisonError::into_inner)
            .publish(&self.flight, sample);
        self.flight.result.get_or_init(|| view);
        self.flight.published.notify_waiters();
        if report && let Some(message) = quality.warning() {
            crate::log_runtime::emit_global_runtime_warn("route", message);
        }
    }
}

impl Drop for Job {
    fn drop(&mut self) {
        // A queued task may be dropped on shutdown. If a synchronous reader
        // already claimed that task it alone publishes the actual sample.
        if self.running || self.flight.claim() {
            self.finish(Observation::failed());
        }
    }
}
