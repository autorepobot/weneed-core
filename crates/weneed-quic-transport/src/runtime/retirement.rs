// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Bound endpoint retirement independently of the idle interval used for reuse.

use std::sync::{OnceLock, atomic::Ordering::Relaxed};
use std::time::{Duration, Instant};

use weneed_reality_server_flight::CancellationToken;

use super::drivers::Tasks;
use weneed_platform_net::PathLease;
use weneed_platform_net::network_causal::NetworkOwnerKind;

const MIN_WAIT: Duration = Duration::from_secs(2);
const RETIRE_BUDGET: Duration = Duration::from_secs(10);
// Only extend autonomous cleanup when Quinn has actually armed a long
// timer. Shared endpoints and explicit stops retain the normal budget.
const MAX_TIMED_RETIRE: Duration = Duration::from_secs(15);
const TIMER_SLACK: Duration = Duration::from_secs(1);
const JOIN_RESERVE: Duration = Duration::from_millis(250);
const SUPERVISOR_RESERVE: Duration = Duration::from_millis(50);

pub struct Retirement<'a> {
    pub stop: &'a CancellationToken,
    pub shutdown: &'a OnceLock<Instant>,
    pub lease: &'a PathLease,
    pub graceful: bool,
    pub endpoint_kind: &'static str,
    /// Only a dedicated connection can describe the whole endpoint.
    /// A shared root or an unknown timer must use the bounded fallback.
    pub close_deadline: Option<Instant>,
}

fn reserve(end: Instant, now: Instant, allowance: Duration) -> Instant {
    end.checked_sub(allowance.min(end.saturating_duration_since(now) / 4))
        .unwrap_or(end)
}

fn retirement_limits(
    now: Instant,
    close_deadline: Option<Instant>,
    shutting_down: bool,
) -> (Instant, Instant) {
    let normal = now + RETIRE_BUDGET;
    let fallback = now + RETIRE_BUDGET.saturating_sub(JOIN_RESERVE);
    let latest = if shutting_down {
        fallback
    } else {
        now + MAX_TIMED_RETIRE.saturating_sub(JOIN_RESERVE)
    };
    let idle = close_deadline.map_or(fallback, |at| {
        at.checked_add(TIMER_SLACK)
            .unwrap_or(latest)
            .clamp(now + MIN_WAIT, latest)
    });
    (idle, normal.max(idle + JOIN_RESERVE))
}

impl Retirement<'_> {
    fn report_expiry(&self, started: Instant) {
        let reason = if self.shutdown.get().is_some() {
            "shutdown"
        } else {
            "retirement"
        };
        let remaining = self
            .shutdown
            .get()
            .map(|end| end.saturating_duration_since(Instant::now()));
        weneed_platform_net::log_runtime::emit_global_runtime_warn(
            "transport.quic",
            &format!(
                "QUIC endpoint idle timeout: kind={} cause={reason} elapsed={:?} shutdown_remaining={remaining:?}",
                self.endpoint_kind,
                started.elapsed(),
            ),
        );
    }

    // An idle retirement may already be running when shutdown starts. Observe
    // the first shutdown deadline in both phases without restarting either.
    async fn expired(&self, limit: Instant, reserve_for_join: Duration) {
        if self.shutdown.get().is_none() {
            tokio::select! {
                () = self.stop.cancelled() => {}
                () = tokio::time::sleep_until(limit.into()) => return,
            }
        }
        let end = self.shutdown.get().copied().map_or(limit, |at| {
            reserve(at, Instant::now(), reserve_for_join).min(limit)
        });
        tokio::time::sleep_until(end.into()).await;
    }

    pub async fn close(self, drivers: &Tasks, endpoint: quinn::Endpoint, code: u32) {
        let now = Instant::now();
        endpoint.close(code.into(), b"");
        let (idle_end, driver_end) =
            retirement_limits(now, self.close_deadline, self.shutdown.get().is_some());
        let revoked = self.lease.cancelled_by(NetworkOwnerKind::QuicParent);
        let abort = if self.graceful && !self.lease.is_revoked() {
            tokio::select! {
                biased;
                () = revoked => {
                    drivers.counters().path_revocations.fetch_add(1, Relaxed);
                    true
                }
                () = endpoint.wait_idle() => false,
                () = self.expired(idle_end, JOIN_RESERVE) => {
                    if drivers.counters().endpoint_idle_timeouts.fetch_add(1, Relaxed) == 0 {
                        self.report_expiry(now);
                    }
                    true
                }
            }
        } else {
            if self.lease.is_revoked() {
                drivers.counters().path_revocations.fetch_add(1, Relaxed);
            }
            true
        };
        drop(endpoint);
        drivers
            .drain_until(self.expired(driver_end, SUPERVISOR_RESERVE), abort)
            .await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lifecycle_close_timer_is_padded_capped_and_never_refreshes_shutdown() {
        let now = Instant::now();
        let actual = now + Duration::from_secs(6);
        let end = now + RETIRE_BUDGET;
        let cap = now + RETIRE_BUDGET.saturating_sub(JOIN_RESERVE);
        for stopping in [false, true] {
            let limits = |timer| retirement_limits(now, timer, stopping);
            assert_eq!(limits(Some(actual)), (actual + TIMER_SLACK, end));
            assert_eq!(limits(Some(now)), (now + MIN_WAIT, end));
            assert_eq!(limits(None), (cap, end));
        }
        let long = now + Duration::from_secs(40);
        assert_eq!(retirement_limits(now, Some(long), true), (cap, end));
        assert_eq!(reserve(now, now, JOIN_RESERVE), now);
        assert!(reserve(actual, now, JOIN_RESERVE) < reserve(actual, now, SUPERVISOR_RESERVE));
    }

    #[test]
    fn only_known_natural_close_timers_can_extend_the_normal_budget() {
        let now = Instant::now();
        let timer = now + Duration::from_secs(12);
        let idle = timer + TIMER_SLACK;
        assert_eq!(
            retirement_limits(now, Some(timer), false),
            (idle, idle + JOIN_RESERVE)
        );
        let end = now + MAX_TIMED_RETIRE;
        assert_eq!(
            retirement_limits(now, Some(now + Duration::from_secs(40)), false),
            (now + MAX_TIMED_RETIRE.saturating_sub(JOIN_RESERVE), end)
        );
    }

    #[tokio::test]
    async fn lifecycle_shutdown_shortens_an_already_armed_retirement() {
        let authority = weneed_platform_net::NetworkAuthority::default();
        let lease = authority
            .commit_candidate(authority.begin_candidate().expect("network candidate"))
            .expect("network lease");
        let stop = CancellationToken::new();
        let shutdown = OnceLock::new();
        let retiring = Retirement {
            stop: &stop,
            shutdown: &shutdown,
            lease: &lease,
            graceful: true,
            endpoint_kind: "shared",
            close_deadline: None,
        };
        let original = Instant::now() + MAX_TIMED_RETIRE;
        let mut wait = Box::pin(retiring.expired(original, JOIN_RESERVE));
        std::future::poll_fn(|cx| {
            assert!(wait.as_mut().poll(cx).is_pending());
            std::task::Poll::Ready(())
        })
        .await;
        shutdown.set(Instant::now()).expect("first shutdown");
        stop.cancel();
        tokio::time::timeout(Duration::from_secs(2), wait)
            .await
            .expect("shutdown unblocks retirement");
        assert!(Instant::now() < original);
    }
}
