// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! The worker owns QUIC teardown. Let it finish idle parents before the host
//! revokes the network, without extending the caller's existing drain window.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Condvar, Mutex, PoisonError};
use std::time::{Duration, Instant};

use super::listeners::NativeRawCoreService;

#[derive(Default)]
pub(super) struct TransportExit {
    exited: Mutex<bool>,
    changed: Condvar,
}

pub(super) struct Worker<'a>(pub(super) &'a TransportExit);

impl Drop for Worker<'_> {
    fn drop(&mut self) {
        *self.0.exited.lock().unwrap_or_else(PoisonError::into_inner) = true;
        self.0.changed.notify_all();
    }
}

impl TransportExit {
    fn wait(&self, deadline: Instant, skip: &AtomicBool) {
        let mut done = self.exited.lock().unwrap_or_else(PoisonError::into_inner);
        while !*done && !skip.load(Ordering::Acquire) {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                break;
            }
            // The transport notifies directly. Check the host's independent
            // request to skip the drain at the same cadence as active flows.
            let (observed, _) = self
                .changed
                .wait_timeout(done, remaining.min(Duration::from_millis(10)))
                .unwrap_or_else(PoisonError::into_inner);
            done = observed;
        }
    }
}

impl NativeRawCoreService {
    pub(crate) fn wait_for_idle_quic(&self, deadline: Instant, skip: &AtomicBool) {
        let Some(pools) = self
            .observer
            .quic
            .as_ref()
            .and_then(weneed_quic_transport::runtime::Monitor::snapshot)
        else {
            return;
        };
        // This observation can only opt in to waiting. It cannot release an
        // owner, stop a worker, make a revoked path usable or certify success.
        if pools.streams == 0
            && (pools.connections != 0 || pools.sockets_opened > pools.sockets_closed)
        {
            self.observer.transport_exit.wait(deadline, skip);
        }
    }
}
