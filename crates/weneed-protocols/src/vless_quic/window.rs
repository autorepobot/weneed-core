// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! One bounded successor per closing window, local to a client or session pool.

use std::sync::{Arc, Mutex, MutexGuard, Weak};

use tokio::sync::oneshot;

use super::drivers::Counters;
use crate::quic_shared::QuicMemoryBudget;

pub(super) struct WindowHandoffs<K> {
    entries: Mutex<Vec<Weak<Window<K>>>>,
}

impl<K> Default for WindowHandoffs<K> {
    fn default() -> Self {
        Self {
            entries: Mutex::default(),
        }
    }
}

pub(super) struct WindowSource<K> {
    pool: Arc<WindowHandoffs<K>>,
    budget: Weak<QuicMemoryBudget>,
    owner: Weak<Counters>,
    cost: u64,
    key: K,
}

pub(super) struct Window<K> {
    source: WindowSource<K>,
    state: Mutex<State>,
}

enum State {
    Active(quinn::Connection),
    Closing(Option<oneshot::Sender<()>>),
    Released,
}

impl<K: PartialEq> WindowHandoffs<K> {
    pub(super) fn source(
        self: &Arc<Self>,
        budget: &Arc<QuicMemoryBudget>,
        owner: &Arc<Counters>,
        cost: u64,
        key: impl FnOnce() -> K,
    ) -> Option<WindowSource<K>> {
        (budget.limit_bytes() != 0).then(|| WindowSource {
            pool: Arc::clone(self),
            budget: Arc::downgrade(budget),
            owner: Arc::downgrade(owner),
            cost: cost.max(1),
            key: key(),
        })
    }

    // A hot shrink below current use cannot be resolved by replacing one
    // equal-cost connection. Check the limit before touching the pool lock.
    pub(super) fn claim(
        &self,
        budget: &Arc<QuicMemoryBudget>,
        owner: &Arc<Counters>,
        cost: u64,
        key: &K,
    ) -> Option<oneshot::Receiver<()>> {
        let cost = cost.max(1);
        let limit = budget.limit_bytes();
        if cost > limit {
            return None;
        }
        let used = budget.used_bytes();
        if used > limit || cost <= limit - used {
            return None;
        }
        let entries = self
            .entries
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        entries.iter().filter_map(Weak::upgrade).find_map(|entry| {
            let source = &entry.source;
            if source.cost != cost
                || source.budget.as_ptr() != Arc::as_ptr(budget)
                || source.owner.as_ptr() != Arc::as_ptr(owner)
                || source.key != *key
            {
                return None;
            }
            entry.claim()
        })
    }
}

impl<K> WindowSource<K> {
    pub(super) fn publish(self, conn: &quinn::Connection) -> Arc<Window<K>> {
        let window = Arc::new(Window {
            source: self,
            state: Mutex::new(State::Active(conn.clone())),
        });
        {
            let mut entries = window
                .source
                .pool
                .entries
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            // Sweep before growth. Avoid scanning all live windows on every
            // successful admission when opening a large pool.
            if entries.len() == entries.capacity() {
                entries.retain(|entry| entry.strong_count() != 0);
            }
            entries.push(Arc::downgrade(&window));
        }
        window
    }
}

impl<K> Window<K> {
    fn state(&self) -> MutexGuard<'_, State> {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn claim(&self) -> Option<oneshot::Receiver<()>> {
        let mut state = self.state();
        match &*state {
            // Close can precede the supervisor's next poll. Never wait for a
            // healthy parent to become idle or initiate its close here.
            State::Active(conn) if conn.close_reason().is_none() => return None,
            State::Closing(Some(tx)) if !tx.is_closed() => return None,
            State::Released => return None,
            _ => {}
        }
        let (tx, rx) = oneshot::channel();
        *state = State::Closing(Some(tx));
        Some(rx)
    }

    pub(super) fn retire(&self) {
        let mut state = self.state();
        if matches!(*state, State::Active(_)) {
            *state = State::Closing(None);
        }
    }

    // Called after joining the drivers and dropping the actual reservation.
    // Dropping the owner on an aborted supervisor cancels the receiver.
    pub(super) fn released(&self) {
        let old = std::mem::replace(&mut *self.state(), State::Released);
        if let State::Closing(Some(tx)) = old {
            let _ = tx.send(());
        }
    }
}
