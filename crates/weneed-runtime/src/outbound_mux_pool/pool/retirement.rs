// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Every removed or unpublished carrier remains owned until the transport
//! workers have actually exited. No admission decision consults this set for
//! reusable connections, but these carriers still consume physical capacity.

use super::{Arc, CarrierEntry, Instant, Mutex, Notify, Ordering};
use std::future::poll_fn;
use std::sync::Weak;
use std::sync::atomic::AtomicBool;
use std::sync::{Mutex as Registry, MutexGuard};
use tokio::task::JoinSet;
use tokio::time::timeout_at;

use super::super::MUX_DRAIN_LIMIT;
use super::carrier_end::EndFailure;

struct Pending {
    entry: Arc<CarrierEntry>,
    running: AtomicBool,
}

// A short-lived caller runtime may go away while it is draining an old
// carrier. Return ownership to the registry even if the job never ran.
struct Attempt {
    retry: Weak<Pending>,
    changed: Arc<Notify>,
}

impl Drop for Attempt {
    fn drop(&mut self) {
        if let Some(item) = self.retry.upgrade() {
            item.running.store(false, Ordering::Release);
        }
        self.changed.notify_waiters();
    }
}

impl Pending {
    // The registry gate is closed. Existing reservations must either fail
    // or publish their logical stream before the final writer drain.
    async fn reclaim(self: Arc<Self>, registry: Weak<Registry<Ledger>>, mut attempt: Attempt) {
        let idle = tokio::select! {
            biased;
            () = self.entry.cancel.cancelled() => false,
            () = self.entry.wait_for_streams() => true,
        };
        // Never re-poll a failed transport operation. Decide who owns its
        // error after joining the drivers, when the drain state is final.
        let graceful = idle
            && self
                .entry
                .returned
                .as_ref()
                .is_none_or(|io| io.driver_error().is_none());
        let deadline = (tokio::time::Instant::now() + MUX_DRAIN_LIMIT).into_std();
        let mut outcome = Ok(());
        if graceful {
            outcome = timeout_at(deadline.into(), self.entry.drain_writer())
                .await
                .unwrap_or(Err(EndFailure::Write(std::io::ErrorKind::TimedOut)));
            if outcome.is_ok() {
                outcome = self.entry.drain_replies(deadline).await;
            }
        }
        // Even when the write budget is exhausted, cancellation and joining
        // remain owned. Any outer shutdown still has its own absolute bound.
        let join_by = if outcome.is_ok() {
            deadline
        } else {
            (tokio::time::Instant::now() + MUX_DRAIN_LIMIT).into_std()
        };
        if self.entry.retire(join_by).await {
            if idle
                && outcome.is_ok()
                && let Some(transport) = &self.entry.returned
            {
                outcome = match transport.driver_error() {
                    // Earlier failures on live streams have already been
                    // reported. An idle drain has no stream to report to.
                    Some(_) if !graceful && !self.entry.backend.idle_drain_started() => Ok(()),
                    Some(error) => Err(error),
                    None => transport.finish_outbound(deadline.into()).await,
                };
            }
            if let Some(owner) = registry.upgrade() {
                let mut ledger = Ledger::lock(&owner);
                ledger.release(&self);
                if let Err(error) = outcome {
                    ledger.failed |= !matches!(error, EndFailure::Revoked | EndFailure::IdleExpired);
                    drop(ledger);
                    crate::h2_diag_observe::note_lifecycle_event("mux:carrier_end", || {
                        format!("{error:?}")
                    });
                }
            }
        } else if tokio::time::Instant::now() < join_by.into() {
            // A terminal worker failure stays visible to shutdown. Do not
            // spin on an immediate error. Timed out attempts can be retried.
            attempt.retry = Weak::new();
        }
        drop(self);
    }
}

#[derive(Default)]
struct Ledger {
    entries: Vec<Arc<Pending>>,
    workers: JoinSet<()>,
    stopping: bool,
    failed: bool,
}

impl Ledger {
    fn lock(registry: &Registry<Self>) -> MutexGuard<'_, Self> {
        registry
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn release(&mut self, item: &Arc<Pending>) {
        if let Some(index) = self.entries.iter().position(|old| Arc::ptr_eq(old, item)) {
            self.entries.swap_remove(index);
        }
    }

    fn collect(&mut self) {
        if self.stopping {
            return;
        }
        while let Some(result) = self.workers.try_join_next() {
            self.failed |= result.is_err_and(|error| !error.is_cancelled());
        }
    }

    fn start(
        &mut self,
        item: &Arc<Pending>,
        changed: &Arc<Notify>,
        registry: &Arc<Registry<Self>>,
    ) {
        // A future can also be dropped on a non-runtime thread. In this
        // case ownership is already secure and the next pool poll can join.
        if self.stopping {
            return;
        }
        let Ok(handle) = tokio::runtime::Handle::try_current() else {
            return;
        };
        if item.running.swap(true, Ordering::AcqRel) {
            return;
        }
        let attempt = Attempt {
            retry: Arc::downgrade(item),
            changed: Arc::clone(changed),
        };
        self.workers.spawn_on(
            Arc::clone(item).reclaim(Arc::downgrade(registry), attempt),
            &handle,
        );
    }
}

#[derive(Default)]
pub(super) struct Retirements {
    registry: Arc<Registry<Ledger>>,
    shutdown: Mutex<()>,
}

impl Retirements {
    pub(super) fn pending(&self) -> bool {
        !self.lock().entries.is_empty()
    }

    fn lock(&self) -> MutexGuard<'_, Ledger> {
        Ledger::lock(&self.registry)
    }

    pub(super) fn push(&self, entry: Arc<CarrierEntry>, changed: &Arc<Notify>) {
        let item = Arc::new(Pending {
            entry,
            running: AtomicBool::new(false),
        });
        let mut ledger = self.lock();
        ledger.collect();
        ledger.entries.push(Arc::clone(&item));
        ledger.start(&item, changed, &self.registry);
    }

    pub(super) fn occupied(&self, changed: &Arc<Notify>) -> usize {
        let mut ledger = self.lock();
        ledger.collect();
        for index in 0..ledger.entries.len() {
            let item = &ledger.entries[index];
            if !item.running.load(Ordering::Acquire) {
                let next = Arc::clone(item);
                ledger.start(&next, changed, &self.registry);
            }
        }
        ledger.entries.len()
    }

    // Once stopping is set no reaper can be added. The dial gate must also
    // drain before the final snapshot, since an interrupted registration can
    // still deposit a carrier synchronously from Drop.
    pub(super) fn stop(&self) {
        let snapshot = {
            let mut ledger = self.lock();
            ledger.collect();
            ledger.stopping = true;
            ledger.workers.abort_all();
            ledger.entries.clone()
        };
        for item in snapshot {
            item.entry.cancel.cancel();
        }
    }

    pub(super) async fn shutdown_bounded(&self, deadline: Instant) -> bool {
        let limit = deadline.into();
        let Ok(_owner) = timeout_at(limit, self.shutdown.lock()).await else {
            return false;
        };
        let entries = self.lock().entries.clone();
        let mut clean = true;
        for item in entries {
            if item.entry.retire(deadline).await {
                self.lock().release(&item);
            } else {
                clean = false;
            }
        }
        loop {
            let next = poll_fn(|cx| self.lock().workers.poll_join_next(cx));
            match timeout_at(limit, next).await {
                Ok(Some(Ok(()))) => {}
                Ok(Some(Err(error))) => self.lock().failed |= !error.is_cancelled(),
                Ok(None) => break,
                Err(_) => return false,
            }
        }
        let ledger = self.lock();
        clean && !ledger.failed && ledger.entries.is_empty()
    }
}
