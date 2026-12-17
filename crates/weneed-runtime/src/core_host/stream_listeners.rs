// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! The DNS, challenge and proxy listeners for one running generation.
//! Signals do not own worker threads or access the Core from a callback.

use super::{AcceptStopSignal, lock_recover};
use std::sync::Mutex;
use std::time::{Duration, Instant};

#[derive(Default)]
pub(super) struct StreamListeners {
    signals: Mutex<Vec<AcceptStopSignal>>,
}

impl StreamListeners {
    /// Called during startup, before the running generation is published.
    pub(super) fn register(&self, signal: AcceptStopSignal) {
        lock_recover(&self.signals).push(signal);
    }

    /// Notify all sources before waiting. A timeout must not consume the
    /// signals or allow a second waiter to assume the addresses are free.
    pub(super) fn stop(&self, timeout: Duration) -> bool {
        let deadline = Instant::now() + timeout;
        let signals = lock_recover(&self.signals).clone();
        for signal in &signals {
            signal.cancel.cancel();
        }
        signals.iter().all(|signal| signal.wait_stopped(deadline))
    }

    pub(super) fn released(&self) -> bool {
        lock_recover(&self.signals)
            .iter()
            .all(AcceptStopSignal::is_stopped)
    }

    pub(super) fn busy(&self) -> bool {
        lock_recover(&self.signals).iter().any(|signal| {
            (signal.cancel.is_cancelled() && !signal.is_stopped()) || signal.has_active_sessions()
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_deadline_never_confirms_unreleased_addresses_or_drops_a_waiter() {
        let group = StreamListeners::default();
        let raw = AcceptStopSignal::new();
        let dns = AcceptStopSignal::new();
        let lease = dns.track_listener().expect("DNS listener");
        group.register(raw.clone());
        group.register(dns.clone());
        assert!(!group.busy());
        assert!(!group.stop(Duration::ZERO));
        assert!(raw.cancel.is_cancelled() && dns.cancel.is_cancelled());
        raw.mark_stopped();
        dns.mark_stopped();
        assert!(!group.stop(Duration::ZERO));
        assert!(!group.released());
        assert!(group.busy());
        let connection = lease.session();
        drop(lease);
        assert!(group.stop(Duration::ZERO));
        assert!(group.released());
        assert!(group.busy());
        drop(connection);
        assert!(!group.busy());
    }
}
