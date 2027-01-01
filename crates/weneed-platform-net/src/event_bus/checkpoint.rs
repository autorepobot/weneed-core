// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! A subscription can prefetch a frame before the transport accepts it.
//! Keep the last completed position separate from that speculative read.

use std::sync::{Arc, OnceLock, Weak};
use weneed_reality_server_flight::CancellationToken;

use super::{EventBus, EventBusState, EventDelivery, EventSubscription};

/// All equivalent bindings share a cancellation signal and its exact upper
/// bound. An exclusive rebind can end a listener without clearing host replay.
pub struct EventRevocation {
    token: CancellationToken,
    bus: Weak<EventBus>,
    end: OnceLock<u64>,
}

impl EventRevocation {
    #[must_use]
    pub fn for_bus(bus: &Arc<EventBus>) -> Arc<Self> {
        Arc::new(Self {
            token: CancellationToken::new(),
            bus: Arc::downgrade(bus),
            end: OnceLock::new(),
        })
    }

    #[must_use]
    pub fn end_for(&self, bus: &Arc<EventBus>) -> Option<u64> {
        if self.bus.ptr_eq(&Arc::downgrade(bus)) {
            self.end.get().copied()
        } else {
            None
        }
    }

    /// Order the first revocation against event appends without invalidating
    /// the shared history of listeners that kept the same authority.
    pub fn cancel(&self) {
        let Some(bus) = self.bus.upgrade() else {
            self.token.cancel();
            return;
        };
        let state = bus.locked();
        self.token.cancel_with_before_notify(move |first| {
            if first {
                // Only this transition can initialize the marker. Never
                // replace it on a repeated close or after a raw cancellation.
                self.end.get_or_init(|| state.next_seq);
            }
            // No history lock may reach a synchronous cancellation waker.
            drop(state);
        });
    }
}

// Backend admission checks borrow the existing signal without owning the bus.
impl std::ops::Deref for EventRevocation {
    type Target = CancellationToken;

    fn deref(&self) -> &Self::Target {
        &self.token
    }
}

impl EventBusState {
    pub(super) fn epoch(&mut self) -> Arc<OnceLock<u64>> {
        Arc::clone(self.epoch.get_or_insert_with(Arc::default))
    }

    pub(super) fn seal_epoch(&mut self) {
        if let Some(end) = self.epoch.take() {
            end.get_or_init(|| self.next_seq);
        }
    }
}

/// First unwritten sequence and its original authorization interval.
/// The shared marker retains no payload, publisher or subscription.
pub struct EventCheckpoint {
    next: u64,
    end: Arc<OnceLock<u64>>,
}

impl EventSubscription {
    /// Initial position for a framed subscriber. A pending eviction gap
    /// still covers unwritten sequences. An invalid boot or older authority
    /// cannot establish a position in this epoch.
    #[doc(hidden)]
    #[must_use]
    pub fn checkpoint(&self) -> EventCheckpoint {
        let next = match &self.pending_gap {
            Some(EventDelivery::Gap {
                reason: "evicted",
                from_seq,
                ..
            }) => *from_seq,
            _ => self.cursor_next,
        };
        EventCheckpoint {
            next,
            end: Arc::clone(&self.epoch),
        }
    }
}

impl EventCheckpoint {
    /// Commit a complete local frame. This is not a remote acknowledgement.
    pub fn written(&mut self, subscription: &EventSubscription) {
        self.next = subscription.cursor_next;
        if !Arc::ptr_eq(&self.end, &subscription.epoch) {
            self.end = Arc::clone(&subscription.epoch);
        }
    }

    /// The first applicable cut bounds the old reader, even if more events
    /// or rotations occurred before it ran. Never infer a cut from a live tail.
    #[must_use]
    pub fn revoked_gap(&self, listener_end: Option<u64>) -> EventDelivery {
        let next_seq = self
            .end
            .get()
            .copied()
            .into_iter()
            .chain(listener_end)
            .min()
            .unwrap_or(self.next);
        let from_seq = self.next.min(next_seq);
        EventDelivery::Gap {
            reason: "authChanged",
            dropped_count: next_seq - from_seq,
            from_seq,
            next_seq,
        }
    }
}
