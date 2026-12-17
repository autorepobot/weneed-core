// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Stop admitting new streams independently of the lifetime of accepted sessions.
//! Release is acknowledged after the primary loop and all address leases close.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::Instant;
use weneed_reality_server_flight::CancellationToken;

#[derive(Default)]
struct AcceptProgress {
    primary_stopped: bool,
    additional: usize,
}

impl AcceptProgress {
    fn complete(&self) -> bool {
        self.primary_stopped && self.additional == 0
    }
}

#[derive(Default)]
struct State {
    progress: Mutex<AcceptProgress>,
    changed: Condvar,
    sessions: AtomicUsize,
}

impl State {
    fn update(&self, change: impl FnOnce(&mut AcceptProgress)) {
        let mut progress = self
            .progress
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        change(&mut progress);
        if progress.complete() {
            self.changed.notify_all();
        }
    }
}

#[derive(Clone, Default)]
pub struct AcceptStopSignal {
    pub cancel: CancellationToken,
    state: Arc<State>,
}

/// Keep the acknowledgement pending while a separately scheduled listener
/// still owns its address. Drop this lease after closing the listening socket.
#[must_use = "the listener must retain its lease until its address is released"]
pub struct AcceptLease(Arc<State>);

impl AcceptLease {
    /// Register before passing a socket to a session task. Holding this lease
    /// prevents a concurrent accept stop from reporting idle before publication.
    pub fn session(&self) -> AcceptedSession {
        self.0.sessions.fetch_add(1, Ordering::AcqRel);
        AcceptedSession(Arc::clone(&self.0))
    }
}

impl Drop for AcceptLease {
    fn drop(&mut self) {
        self.0.update(|s| s.additional -= 1);
    }
}

/// Used by stream services without their own session registry.
#[must_use = "keep the session guard until the last stream operation"]
pub struct AcceptedSession(Arc<State>);

impl Drop for AcceptedSession {
    fn drop(&mut self) {
        self.0.sessions.fetch_sub(1, Ordering::AcqRel);
    }
}

impl AcceptStopSignal {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Register another accept loop before the owner publishes readiness.
    /// Registration is closed once the primary loop acknowledges its stop.
    pub fn track_listener(&self) -> Option<AcceptLease> {
        let mut progress = self
            .state
            .progress
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if progress.primary_stopped {
            return None;
        }
        progress.additional += 1;
        Some(AcceptLease(Arc::clone(&self.state)))
    }

    pub fn mark_stopped(&self) {
        self.state.update(|s| s.primary_stopped = true);
    }

    #[must_use]
    pub fn has_active_sessions(&self) -> bool {
        self.state.sessions.load(Ordering::Acquire) != 0
    }

    #[must_use]
    pub fn is_stopped(&self) -> bool {
        self.state
            .progress
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .complete()
    }

    /// All signals sharing the same caller deadline may be triggered first.
    /// A timeout leaves the acknowledgement available to subsequent waiters.
    #[must_use]
    pub fn wait_stopped(&self, deadline: Instant) -> bool {
        let state = &self.state;
        let progress = state
            .progress
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let (progress, _) = state
            .changed
            .wait_timeout_while(
                progress,
                deadline.saturating_duration_since(Instant::now()),
                |s| !s.complete(),
            )
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        progress.complete()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn acknowledgement_counts_distinct_addresses_and_is_idempotent() {
        let signal = AcceptStopSignal::new();
        let first = signal.track_listener().expect("register first address");
        let other = signal.track_listener().expect("register second address");
        let session = other.session();
        drop(first);
        assert!(!signal.is_stopped());
        signal.mark_stopped();
        signal.mark_stopped();
        assert!(!signal.wait_stopped(Instant::now()));
        assert!(signal.track_listener().is_none());
        drop(other);
        assert!(signal.wait_stopped(Instant::now()));
        assert!(signal.has_active_sessions());
        drop(session);
        assert!(!signal.has_active_sessions());
    }

    #[test]
    fn accept_stop_signal_cancels_and_unblocks_waiters() {
        let signal = AcceptStopSignal::new();
        let worker = signal.clone();
        let task = std::thread::spawn(move || {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .build()
                .expect("test runtime");
            runtime.block_on(worker.cancel.cancelled());
            worker.mark_stopped();
        });
        signal.cancel.cancel();
        assert!(signal.wait_stopped(Instant::now() + Duration::from_secs(30)));
        assert!(signal.cancel.is_cancelled());
        task.join().expect("owner exits");
    }
}
