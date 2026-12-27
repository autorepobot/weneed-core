// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! An idle interval belongs to one published carrier. Reservations invalidate
//! it even when a stream opens and closes in a single executor turn.

use std::sync::{Arc, Weak};
use std::time::{Duration, Instant};

use tokio::sync::Mutex;
use tokio::task::JoinSet;

use super::{CarrierBackend, CarrierEntry, DialSlots, MuxPoolState, Ordering, OutboundMuxPool};

/// Idle traffic on a shared transport can move its physical deadline, but
/// cannot restart this carrier's empty interval. The admission gate is
/// checked separately before removal.
async fn idle_interval(timeout: Duration, remaining: impl Fn() -> Option<Duration> + Send) {
    if timeout.is_zero() {
        return std::future::pending().await;
    }
    let end = tokio::time::Instant::now() + timeout;
    loop {
        let now = tokio::time::Instant::now();
        if now >= end {
            return;
        }
        let left = end - now;
        let wait = remaining().map_or(left, |physical| physical.min(left));
        if wait.is_zero() {
            return;
        }
        tokio::time::sleep_until(now + wait).await;
    }
}

#[cfg(test)]
#[tokio::test(start_paused = true)]
async fn a_refreshed_transport_never_restarts_the_child_idle_timer() {
    use std::sync::atomic::AtomicUsize;
    use tokio::time::{Instant as Timer, timeout_at};

    let calls = AtomicUsize::new(0);
    let start = Timer::now();
    let interval = Duration::from_secs(30);
    idle_interval(interval, || {
        Some(if calls.fetch_add(1, Ordering::Relaxed) == 0 {
            Duration::from_secs(12)
        } else {
            Duration::from_secs(29)
        })
    })
    .await;
    assert_eq!(Timer::now() - start, interval);
    assert_eq!(calls.load(Ordering::Relaxed), 2);

    let start = Timer::now();
    idle_interval(interval, || Some(Duration::ZERO)).await;
    assert_eq!(Timer::now(), start);
    assert!(
        timeout_at(
            start + interval,
            idle_interval(Duration::ZERO, || Some(Duration::ZERO))
        )
        .await
        .is_err()
    );
}

impl CarrierEntry {
    pub(super) async fn wait_for_streams(&self) {
        loop {
            let released = self.activity.notified();
            tokio::pin!(released);
            released.as_mut().enable();
            if self.reserved_opening.load(Ordering::Acquire) == 0 {
                break;
            }
            released.await;
        }
        match &self.backend {
            CarrierBackend::SingMux(session) => session.wait_until_idle().await,
            CarrierBackend::MuxCool(session) => session.wait_until_idle().await,
        }
    }

    pub(super) async fn watch_idle(
        self: &Arc<Self>,
        registry: Weak<Mutex<MuxPoolState>>,
        dials: &DialSlots,
        timeout: Duration,
        drain: &super::CancellationToken,
    ) {
        loop {
            tokio::select! {
                biased;
                () = self.cancel.cancelled() => {}
                () = self.wait_transport_end() => {}
                () = self.wait_for_streams() => {}
            }
            let opened = self.activity.notified();
            tokio::pin!(opened);
            opened.as_mut().enable();
            if !self.cancel.is_cancelled() && !self.transport_ended() {
                if self.effective_load() != 0 {
                    continue;
                }
                if self.reuse.observes_load() {
                    let Some(owner) = registry.upgrade() else {
                        return;
                    };
                    let state = owner.lock().await;
                    if state.closed || !state.carriers.iter().any(|item| Arc::ptr_eq(item, self)) {
                        return;
                    }
                    if opened.as_mut().enable() || self.effective_load() != 0 {
                        continue;
                    }
                    self.reuse.set_idle(true);
                }
                tokio::select! {
                    biased;
                    () = self.cancel.cancelled() => {}
                    () = self.wait_transport_end() => {}
                    () = &mut opened => continue,
                    () = drain.cancelled() => {}
                    () = idle_interval(timeout, || self.reuse.idle_budget()) => {}
                }
            }
            let Some(owner) = registry.upgrade() else {
                return;
            };
            let mut state = owner.lock().await;
            if state.closed {
                return;
            }
            // A new opening can also have completed while waiting for the
            // gate. Poll the already-registered notification under the gate.
            if !self.cancel.is_cancelled()
                && !self.transport_ended()
                && (opened.as_mut().enable() || self.effective_load() != 0)
            {
                continue;
            }
            if let Some(index) = state
                .carriers
                .iter()
                .position(|item| Arc::ptr_eq(item, self))
            {
                let entry = state.carriers.swap_remove(index);
                dials.retiring.push(entry, &dials.changed);
            }
            return;
        }
    }
}

#[derive(Default)]
pub(super) struct IdleWorkers {
    workers: JoinSet<()>,
    failed: bool,
}

impl IdleWorkers {
    pub(super) fn track(&mut self, pool: &OutboundMuxPool, entry: &Arc<CarrierEntry>) {
        while let Some(result) = self.workers.try_join_next() {
            self.failed |= result.is_err_and(|error| !error.is_cancelled());
        }
        let owner = Arc::downgrade(&pool.state);
        let dials = Arc::clone(&pool.dials);
        let timeout = Duration::from_secs(u64::from(pool.plan.idle_timeout_secs));
        let watched = Arc::clone(entry);
        let drain = pool.idle_drain.clone();
        self.workers.spawn(async move {
            watched.watch_idle(owner, &dials, timeout, &drain).await;
            drop(watched);
            dials.changed.notify_waiters();
        });
    }

    pub(super) fn stop(&mut self) {
        self.workers.abort_all();
    }

    pub(super) async fn join(&mut self, deadline: Instant) -> bool {
        loop {
            match tokio::time::timeout_at(deadline.into(), self.workers.join_next()).await {
                Ok(Some(Ok(()))) => {}
                Ok(Some(Err(error))) => self.failed |= !error.is_cancelled(),
                Ok(None) => return !self.failed,
                Err(_) => return false,
            }
        }
    }
}
