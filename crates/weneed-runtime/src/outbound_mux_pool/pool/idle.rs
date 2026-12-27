// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! An idle interval belongs to one published carrier. Reservations invalidate
//! it even when a stream opens and closes in a single executor turn.

use std::sync::{Arc, Weak};
use std::time::{Duration, Instant};

use tokio::sync::Mutex;
use tokio::task::JoinSet;

use super::{CarrierBackend, CarrierEntry, DialSlots, MuxPoolState, Ordering, OutboundMuxPool};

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
                    () = tokio::time::sleep(timeout), if !timeout.is_zero() => {}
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
