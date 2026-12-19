// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Synchronous-and-async drain signal watching the `vlessReverse` 4-state
//! [`WorkerPoolLedger`], plus re-exports of the protocol-neutral reverse executor.

use std::sync::{Condvar, Mutex};

use tokio::sync::Notify;

pub use crate::reverse::{CloseBudget, ReverseIoRuntime, ReverseShutdown};
use super::super::ledger::{WorkerPoolLedger, effective_drain_timeout};

/// Notifies both async Mux stream loops and the synchronous owner watching
/// the same `vlessReverse` worker ledger without holding any lock across `.await`.
#[derive(Default)]
pub(super) struct DrainSignal {
    pub wake: Notify,
    idle: Condvar,
}

impl DrainSignal {
    pub(super) fn notify_waiters(&self) {
        self.idle.notify_all();
        self.wake.notify_waiters();
    }

    pub(super) fn wait(&self, ledger: &Mutex<WorkerPoolLedger>, seconds: u64, budget: CloseBudget) {
        let grace = effective_drain_timeout(seconds, budget.trigger).min(budget.limit);
        let remaining = grace.saturating_sub(budget.start.elapsed());
        if remaining.is_zero() {
            return;
        }
        let state = ledger
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        drop(
            self.idle
                .wait_timeout_while(state, remaining, |s| s.has_any_draining_with_active())
                .unwrap_or_else(std::sync::PoisonError::into_inner),
        );
    }
}
