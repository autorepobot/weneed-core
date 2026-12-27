// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Bound an individual in-flight UDP write independently of queue activity.
//! The caller owns cancellation, policy revocation, and the explicit END
//! budget. This module never spawns a detached task or resubmits a packet.

use super::MUX_DRAIN_LIMIT;
use std::future::poll_fn;
use std::task::Poll;
use std::time::Duration;
use tokio::time::Instant;
use weneed_protocols::adaptive_udp_nat_pool::AdaptiveUdpNatPool;
use weneed_reality_server_flight::CancellationToken;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Expired {
    Idle,
    Write,
}

pub(super) async fn in_flight<T>(
    pool: Option<&AdaptiveUdpNatPool>,
    setup: Duration,
    drain: &CancellationToken,
    operation: impl Future<Output = T>,
) -> Result<T, Expired> {
    if drain.is_cancelled() {
        return Ok(operation.await);
    }
    // A routed submission can also open a new destination. Do not turn an
    // unlimited session idle policy into an unlimited wait on one writer.
    let hard = Instant::now()
        .checked_add(setup.saturating_add(MUX_DRAIN_LIMIT))
        .ok_or(Expired::Write)?;
    tokio::pin!(operation);
    tokio::select! {
        biased;
        () = drain.cancelled() => Ok(operation.await),
        result = &mut operation => {
            if !drain.is_cancelled() && Instant::now() >= hard {
                Err(Expired::Write)
            } else {
                Ok(result)
            }
        }
        reason = expiry(pool, hard) => {
            if drain.is_cancelled() {
                // END claimed the existing operation. Only the enclosing
                // absolute deadline can grant it time to finish.
                Ok(operation.await)
            } else {
                Err(reason)
            }
        }
    }
}

async fn expiry(pool: Option<&AdaptiveUdpNatPool>, hard: Instant) -> Expired {
    let alarm = tokio::time::sleep_until(hard);
    tokio::pin!(alarm);
    poll_fn(|cx| {
        // A routing future can install a shorter (or unlimited) policy on
        // any poll. Recheck after each suspension of the same send, even
        // when the previous policy had no timer. Receipts and real replies
        // update the pool's activity clock. Merely receiving a KEEP does not.
        let now = Instant::now();
        if now >= hard {
            return Poll::Ready(Expired::Write);
        }
        let mut next = hard;
        if let Some(pool) = pool
            && let Some(idle) = pool.effective_session_idle()
        {
            let remaining = idle.saturating_sub(pool.idle_elapsed());
            if remaining.is_zero() {
                return Poll::Ready(Expired::Idle);
            }
            if let Some(limit) = now.checked_add(remaining) {
                next = next.min(limit);
            }
        }
        // Retain an earlier alarm across ordinary wakes. Re-arm it on real
        // progress at expiry; a busy sibling cannot slide the hard limit.
        if alarm.deadline() > next || alarm.deadline() <= now {
            alarm.as_mut().reset(next);
        }
        if alarm.as_mut().poll(cx).is_ready() {
            // The timer fired between checking the clock and polling it.
            // Re-read the policy before deciding whether to terminate.
            cx.waker().wake_by_ref();
        }
        Poll::Pending
    })
    .await
}

#[cfg(test)]
mod tests;
