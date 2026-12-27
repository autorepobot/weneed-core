// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Admission remains synchronous. A paired, native HTTP request may pace
//! its success response against consumption of the prefix it made readable.
//! This is a local flow-control decision, never evidence of target delivery.

use super::{Arc, PacketInbox, PacketUpAccept, PacketUpServerShared, PacketUpServerTermination};
use tokio::time::Instant;
use weneed_transport_core::PacketRetryPolicy;

pub(crate) struct AdmittedPacket {
    pub(crate) accepted: PacketUpAccept,
    pub(crate) turn: Option<ResponseTurn>,
}

pub(crate) struct ResponseTurn {
    // This is the original queue. Never look a session up again by name.
    queue: Arc<PacketUpServerShared>,
    through: u64,
    deadline: Instant,
}

#[cfg(all(test, feature = "transport-xhttp"))]
mod tests;

impl ResponseTurn {
    /// Called under the original admission lock only for a new request
    /// filling the earliest hole. Higher out-of-order packets return early
    /// so they cannot occupy the request slot needed by a gap filler.
    pub(super) fn capture(queue: &Arc<PacketUpServerShared>, inbox: &PacketInbox) -> Option<Self> {
        let through = inbox.first_missing();
        (inbox.next_sequence() < through).then(|| Self {
            queue: Arc::clone(queue),
            through,
            deadline: Instant::now() + PacketRetryPolicy::standard().response_timeout(),
        })
    }

    fn released(&self) -> Option<bool> {
        let state = self.queue.lock_state();
        // The first poll may be delayed just as much as a resumed poll.
        // A completed read must not revive an already expired response.
        if Instant::now() >= self.deadline || self.queue.cancellation.is_cancelled() {
            return Some(false);
        }
        if state.inbox.next_sequence() >= self.through {
            return Some(true);
        }
        (state.termination != PacketUpServerTermination::Open).then_some(false)
    }

    /// A packet may be read in pieces. Only releasing its last byte frees
    /// the packet slot. A later POST must never move this fixed target.
    pub(crate) async fn wait(self) -> bool {
        let expired = tokio::time::sleep_until(self.deadline);
        tokio::pin!(expired);
        loop {
            let changed = self.queue.response_ready.notified();
            tokio::pin!(changed);
            changed.as_mut().enable();
            if let Some(released) = self.released() {
                return released;
            }
            tokio::select! {
                biased;
                () = self.queue.cancellation.cancelled() => return false,
                () = &mut expired => return false,
                () = &mut changed => {}
            }
        }
    }
}
