// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! A physical reverse pool can outlive the generation that claimed a flow.
//! The current owner must retain its carriers for every origin. A previous
//! owner still drains its own requests, without waiting on newer users.

use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};

#[cfg(test)]
#[path = "pool_lease_tests.rs"]
mod tests;

#[derive(Default)]
struct Physical {
    active: usize,
    sealed: bool,
    retiring: bool,
}

#[derive(Default)]
struct View {
    physical: Arc<Mutex<Physical>>,
    local: AtomicUsize,
    sealed: AtomicBool,
    transferred: AtomicBool,
    paused: AtomicBool,
}

/// A generation's view of one physical pool. Cloning preserves the origin.
/// Only a newly staged generation gets a successor view.
#[derive(Clone, Default)]
pub struct PoolActivity(Arc<View>);

/// Keeps a pending claim or a live flow visible through adoption, even if
/// the claimant's task has not been polled yet. Never held by a standby.
#[must_use]
pub struct PoolLease {
    activity: PoolActivity,
}

impl PoolActivity {
    fn lock(&self) -> MutexGuard<'_, Physical> {
        self.0
            .physical
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    #[must_use]
    pub fn successor(&self) -> Self {
        Self(Arc::new(View {
            physical: Arc::clone(&self.0.physical),
            local: AtomicUsize::new(0),
            sealed: AtomicBool::new(false),
            transferred: AtomicBool::new(false),
            paused: AtomicBool::new(false),
        }))
    }

    /// Reserve work before taking a carrier or handing a stream to a task.
    /// Once retirement wins, a late request cannot reopen the pool.
    #[must_use]
    pub fn claim(&self) -> Option<PoolLease> {
        let mut pool = self.lock();
        if pool.sealed
            || self.0.sealed.load(Ordering::Acquire)
            || self.0.paused.load(Ordering::Acquire)
            || (pool.retiring && self.0.transferred.load(Ordering::Acquire))
        {
            return None;
        }
        pool.active = pool.active.checked_add(1)?;
        self.0.local.fetch_add(1, Ordering::Release);
        Some(PoolLease {
            activity: self.clone(),
        })
    }

    fn local(&self) -> usize {
        self.0.local.load(Ordering::Acquire)
    }

    pub(super) fn transfer(&self) {
        self.0.transferred.store(true, Ordering::Release);
    }

    pub(super) fn inherited(&self) -> bool {
        let pool = self.lock();
        pool.active != self.local()
    }

    pub(super) fn busy(&self) -> bool {
        self.lock().active != 0
    }

    pub(super) fn local_busy(&self) -> bool {
        self.local() != 0
    }

    // Never fence just one sibling after a negative decision. Two draining
    // generations can reference the same physical pools in different orders.
    // Lock each distinct pool once, in the same order, before sealing any.
    pub(super) fn try_seal<'a>(
        owners: impl Iterator<Item = &'a Self>,
        transferred: &'a [Self],
        interrupt_local: bool,
    ) -> bool {
        let mut all: Vec<_> = owners
            .map(|view| (view, true))
            .chain(transferred.iter().map(|view| (view, false)))
            .collect();
        all.sort_unstable_by_key(|(view, _)| Arc::as_ptr(&view.0.physical));
        let mut locked = Vec::with_capacity(all.len());
        for group in all.chunk_by(|(a, _), (b, _)| Arc::ptr_eq(&a.0.physical, &b.0.physical)) {
            let Some((first, _)) = group.first() else {
                continue;
            };
            let pool = first.lock();
            for (view, owner) in group {
                let local = view.local();
                if (!interrupt_local && local != 0) || (*owner && pool.active != local) {
                    return false;
                }
            }
            locked.push((group, pool));
        }
        for (group, mut pool) in locked {
            for (view, owner) in group {
                if *owner {
                    pool.sealed = true;
                } else {
                    view.0.sealed.store(true, Ordering::Release);
                }
            }
        }
        true
    }
}

/// Temporarily fence late claims from earlier generations before an
/// irreversible release. Dropping the guard reopens an aborted handoff.
/// A staged successor has a separate view and does not inherit the pause.
#[must_use]
pub struct ClaimFence {
    owners: Vec<PoolActivity>,
}

impl ClaimFence {
    pub(super) fn acquire<'a>(
        owners: impl Iterator<Item = &'a PoolActivity>,
        require_idle: bool,
    ) -> Option<Self> {
        let mut owners: Vec<_> = owners.cloned().collect();
        owners.sort_unstable_by_key(|view| Arc::as_ptr(&view.0.physical));
        owners.dedup_by(|a, b| Arc::ptr_eq(&a.0.physical, &b.0.physical));
        let mut guards = Vec::with_capacity(owners.len());
        for view in &owners {
            let pool = view.lock();
            if pool.retiring || pool.active != view.local() || (require_idle && pool.active > 0) {
                return None;
            }
            guards.push(pool);
        }
        for (view, mut pool) in owners.iter().zip(guards) {
            pool.retiring = true;
            view.0.paused.store(require_idle, Ordering::Release);
        }
        Some(Self { owners })
    }
}

impl Drop for ClaimFence {
    fn drop(&mut self) {
        for view in &self.owners {
            let mut pool = view.lock();
            view.0.paused.store(false, Ordering::Release);
            pool.retiring = false;
        }
    }
}

impl Drop for PoolLease {
    fn drop(&mut self) {
        let mut pool = self.activity.lock();
        pool.active -= 1;
        self.activity.0.local.fetch_sub(1, Ordering::Release);
    }
}
