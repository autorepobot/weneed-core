// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Lightweight accept-loop shutdown synchronization signal shared across
//! listeners and the certificate manager.

use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

use weneed_reality_server_flight::CancellationToken;

#[derive(Clone, Default)]
pub struct AcceptStopSignal {
    pub cancel: CancellationToken,
    pub stopped: Arc<(Mutex<bool>, Condvar)>,
}

impl AcceptStopSignal {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    pub fn mark_stopped(&self) {
        let (lock, cvar) = &*self.stopped;
        let mut stopped = lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        *stopped = true;
        cvar.notify_all();
    }

    pub fn trigger_and_wait(&self, is_finished: impl Fn() -> bool) {
        self.cancel.cancel();
        let (lock, cvar) = &*self.stopped;
        let mut stopped = lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let deadline = Instant::now() + Duration::from_secs(2);
        while !*stopped && !is_finished() {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                break;
            }
            let (guard, result) = cvar
                .wait_timeout(stopped, remaining)
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            stopped = guard;
            if result.timed_out() {
                break;
            }
        }
    }
}
