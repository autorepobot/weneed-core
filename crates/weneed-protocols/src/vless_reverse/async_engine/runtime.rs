// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Synchronous-and-async drain signal watching the `vlessReverse` 4-state
//! [`WorkerPoolLedger`], plus re-exports of the protocol-neutral reverse executor.

use std::sync::{Condvar, Mutex};
use std::time::{Duration, Instant};

use tokio::sync::Notify;

use super::super::ledger::{WorkerPoolLedger, effective_drain_timeout};
pub use crate::reverse::{CloseBudget, ReverseIoRuntime, ReverseShutdown};

const MAX_POST_CANCEL_REAP_HEADROOM: Duration = Duration::from_secs(2);

/// Caps the graceful drain wait so `finish_shutdown` always retains headroom
/// inside `budget.limit` to join freshly-cancelled workers via `io_runtime.shutdown`.
fn drain_wait_budget_at(seconds: u64, budget: CloseBudget, now: Instant) -> Duration {
    let grace = effective_drain_timeout(seconds, budget.trigger);
    let reap_headroom = (budget.limit / 4).min(MAX_POST_CANCEL_REAP_HEADROOM);
    let max_drain = budget.limit.saturating_sub(reap_headroom);
    grace
        .min(max_drain)
        .saturating_sub(now.saturating_duration_since(budget.start))
}

/// Notifies both async Mux stream loops and the synchronous owner watching
/// the same `vlessReverse` worker ledger without holding any lock across `.await`.
#[derive(Default)]
pub(super) struct DrainSignal {
    pub wake: Notify,
    idle: Condvar,
    #[cfg(test)]
    wait_entered: Notify,
}

impl DrainSignal {
    pub(super) fn notify_waiters(&self) {
        self.idle.notify_all();
        self.wake.notify_waiters();
    }

    pub(super) fn wait(&self, ledger: &Mutex<WorkerPoolLedger>, seconds: u64, budget: CloseBudget) {
        let state = ledger
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let remaining = drain_wait_budget_at(seconds, budget, Instant::now());
        if remaining.is_zero() {
            return;
        }
        drop(
            self.idle
                .wait_timeout_while(state, remaining, |s| {
                    let draining = s.has_any_draining();
                    #[cfg(test)]
                    if draining {
                        self.wait_entered.notify_one();
                    }
                    draining
                })
                .unwrap_or_else(std::sync::PoisonError::into_inner),
        );
    }

    #[cfg(test)]
    pub(super) async fn wait_for_drain_waiter(&self) {
        tokio::time::timeout(Duration::from_secs(10), self.wait_entered.notified())
            .await
            .expect("pool must enter the drain wait with an unfinished worker");
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::vless_reverse::DrainTrigger;

    #[test]
    fn drain_wait_budget_preserves_reap_headroom_when_grace_reaches_limit() {
        let start = Instant::now();
        let tight = CloseBudget {
            start,
            limit: Duration::from_secs(4),
            trigger: DrainTrigger::Reload {
                reload_drain_secs: 30,
            },
        };
        let roomy = CloseBudget {
            limit: Duration::from_secs(10),
            ..tight
        };
        let immediate = CloseBudget {
            trigger: DrainTrigger::Shutdown {
                shutdown_drain_secs: 0,
            },
            ..roomy
        };
        assert_eq!(
            drain_wait_budget_at(30, tight, start),
            Duration::from_secs(3)
        );
        assert_eq!(
            drain_wait_budget_at(30, roomy, start),
            Duration::from_secs(8)
        );
        assert_eq!(
            drain_wait_budget_at(1, roomy, start),
            Duration::from_secs(1)
        );
        assert_eq!(
            drain_wait_budget_at(1, roomy, start + Duration::from_millis(250)),
            Duration::from_millis(750)
        );
        assert!(drain_wait_budget_at(1, roomy, start + Duration::from_secs(2)).is_zero());
        assert!(drain_wait_budget_at(10, immediate, start).is_zero());
    }
}
