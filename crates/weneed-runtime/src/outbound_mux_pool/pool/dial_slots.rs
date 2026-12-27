// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! A pending connection owns one pool reservation until publication or retirement.
//! An abandoned carrier moves into the pool's drain set before the dial
//! disappears from the active count.

use super::retirement::Retirements;
use super::{Arc, AtomicUsize, CarrierEntry, Instant, Notify, Ordering};

#[derive(Default)]
pub(super) struct DialSlots {
    active: AtomicUsize,
    pub(super) retiring: Retirements,
    pub(super) changed: Arc<Notify>,
}

impl DialSlots {
    pub(super) fn count(&self) -> usize {
        self.active.load(Ordering::Acquire)
    }

    // Called only while holding the carrier registry lock and after checking its gate.
    pub(super) fn reserve(&self) -> DialSlot<'_> {
        self.active.fetch_add(1, Ordering::AcqRel);
        DialSlot {
            slots: self,
            unpublished: None,
            brutal_tcp: None,
        }
    }

    pub(super) async fn drained(&self, deadline: Instant) -> bool {
        loop {
            let next = self.changed.notified();
            tokio::pin!(next);
            next.as_mut().enable();
            if self.count() == 0 {
                return true;
            }
            if tokio::time::timeout_at(deadline.into(), next)
                .await
                .is_err()
            {
                return false;
            }
        }
    }
}

pub(super) struct DialSlot<'a> {
    slots: &'a DialSlots,
    unpublished: Option<Arc<CarrierEntry>>,
    pub(super) brutal_tcp: Option<crate::sing_mux::BrutalTcpHandle>,
}

impl DialSlot<'_> {
    pub(super) fn track(&mut self, entry: CarrierEntry) -> Arc<CarrierEntry> {
        let entry = Arc::new(entry);
        self.unpublished = Some(Arc::clone(&entry));
        entry
    }

    pub(super) fn published(&mut self) {
        self.unpublished = None;
    }

    pub(super) async fn retire(&mut self, deadline: Instant) {
        if let Some(entry) = &self.unpublished
            && entry.retire(deadline).await
        {
            self.unpublished = None;
        }
    }
}

impl Drop for DialSlot<'_> {
    fn drop(&mut self) {
        if let Some(entry) = self.unpublished.take() {
            entry.cancel.cancel();
            self.slots.retiring.push(entry, &self.slots.changed);
        }
        self.slots.active.fetch_sub(1, Ordering::AcqRel);
        self.slots.changed.notify_waiters();
    }
}
