// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Every removed or unpublished carrier remains owned until the transport
//! workers have actually exited. No admission decision consults this set for
//! reusable connections, but these carriers still consume physical capacity.

use super::{Arc, CarrierBackend, CarrierEntry, Instant, Mutex, Notify, Ordering};
use std::future::poll_fn;
use std::sync::Weak;
use std::sync::atomic::AtomicBool;
use std::sync::{Mutex as Registry, MutexGuard};
use tokio::task::JoinSet;
use tokio::time::timeout_at;

use super::super::MUX_DRAIN_LIMIT;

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
    async fn wait_for_streams(&self, changed: &Notify) {
        loop {
            let released = changed.notified();
            tokio::pin!(released);
            released.as_mut().enable();
            if self.entry.reserved_opening.load(Ordering::Acquire) == 0 {
                break;
            }
            released.await;
        }
        // The registry gate is closed and the last reservation has either
        // failed or published its logical stream. No later open can appear.
        match &self.entry.backend {
            CarrierBackend::SingMux(session) => session.wait_until_idle().await,
            CarrierBackend::MuxCool(session) => session.wait_until_idle().await,
        }
    }

    async fn reclaim(self: Arc<Self>, registry: Weak<Registry<Ledger>>, mut attempt: Attempt) {
        tokio::select! {
            biased;
            () = self.entry.cancel.cancelled() => {}
            () = self.wait_for_streams(&attempt.changed) => {
                if tokio::time::timeout(MUX_DRAIN_LIMIT,self.entry.drain_writer()).await.is_err() {
                    self.entry.cancel.cancel();
                }
            }
        }
        let deadline = Instant::now() + MUX_DRAIN_LIMIT;
        if self.entry.retire(deadline).await {
            if let Some(owner) = registry.upgrade() {
                Ledger::lock(&owner).release(&self);
            }
        } else if Instant::now() < deadline {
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
