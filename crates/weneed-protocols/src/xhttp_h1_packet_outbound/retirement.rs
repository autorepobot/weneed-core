// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! The last reusable flow owns the remaining idle POST sockets. A pending
//! close keeps the physical reservation and is polled outside the pool lock.

use super::{Entry, EntryState, Half, PostSocket, RawIo, Slot, locked};
use crate::xhttp_h1_close::{PEER_GRACE, Shutdown};
use std::future::{Future, poll_fn};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

pub(super) struct PendingClose {
    owner: Half,
    work: Pin<Box<dyn Future<Output = ()> + Send>>,
}

impl PendingClose {
    pub(super) fn new(owner: Half, future: impl Future<Output = ()> + Send + 'static) -> Self {
        Self {
            owner,
            work: Box::pin(future),
        }
    }

    pub(super) fn owned_by(&self, half: Half) -> bool {
        self.owner == half
    }

    pub(super) fn poll(&mut self, cx: &mut Context<'_>) -> Poll<()> {
        self.work.as_mut().poll(cx)
    }
}

struct Closing {
    io: RawIo,
    shutdown: Shutdown,
}

impl Closing {
    fn new(io: RawIo) -> Self {
        let tls = io.has_standard_tls();
        Self {
            io,
            shutdown: Shutdown::new(PEER_GRACE, tls),
        }
    }

    fn poll(&mut self, cx: &mut Context<'_>) -> Poll<()> {
        match self.shutdown.poll(cx, &mut self.io) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Ok(peer)) => {
                peer.observe("client_post");
                Poll::Ready(())
            }
            Poll::Ready(Err(error)) => {
                weneed_transport_core::diag_observe::note_lifecycle_event(
                    "h1:post_shutdown_failure",
                    || format!("local={} kind={:?}", self.shutdown.sending(), error.kind()),
                );
                // This socket no longer carries an outstanding request. A
                // failed physical close cannot invalidate a confirmed POST.
                Poll::Ready(())
            }
        }
    }
}

pub(super) async fn finish_post(io: RawIo) {
    let mut closing = Closing::new(io);
    poll_fn(|cx| closing.poll(cx)).await;
}

/// An idle socket counts against physical capacity until its close is
/// complete. Cancellation releases the sockets before waking the next waiter.
pub(super) struct Batch {
    entry: Arc<Entry>,
    count: usize,
    sockets: Vec<PostSocket>,
}

impl Batch {
    /// Transfer a reservation already counted by checkout.
    pub(super) fn checked_out(entry: &Arc<Entry>, socket: PostSocket) -> Self {
        Self {
            entry: Arc::clone(entry),
            count: 1,
            sockets: vec![socket],
        }
    }
    pub(super) fn detach(entry: &Arc<Entry>, state: &mut EntryState, keep: usize) -> Option<Self> {
        if state.idle_uploads.len() <= keep {
            return None;
        }
        let sockets = if keep == 0 {
            std::mem::take(&mut state.idle_uploads)
        } else {
            state.idle_uploads.split_off(keep)
        };
        let count = sockets.len();
        state.busy_uploads += count;
        Some(Self {
            entry: Arc::clone(entry),
            sockets,
            count,
        })
    }

    pub(super) async fn finish(mut self) {
        // Poll the complete set in parallel. Never pay one timeout per
        // physical connection and never hold a blocking lock over I/O.
        let mut closing: Vec<_> = self
            .sockets
            .drain(..)
            .filter(|s| !s.revoked())
            .map(|s| Closing::new(s.io))
            .collect();
        poll_fn(|cx| {
            closing.retain_mut(|post| post.poll(cx).is_pending());
            if closing.is_empty() {
                Poll::Ready(())
            } else {
                Poll::Pending
            }
        })
        .await;
    }

    pub(super) fn release_after_cancel(self) {
        // An abandoned GET or an unsubmitted flow may leave idle sockets.
        // Transfer them only to a live, managed task set.
        let Some(tasks) = self.entry.owner.upgrade() else {
            return;
        };
        if tasks.stop().is_cancelled() || tokio::runtime::Handle::try_current().is_err() {
            return;
        }
        let stop = tasks.stop().clone();
        if tasks
            .launch(async move {
                tokio::select! {
                    biased;
                    () = stop.cancelled() => {}
                    () = self.finish() => {}
                }
            })
            .is_err()
        {
            weneed_transport_core::diag_observe::note_lifecycle_event(
                "h1:retirement_owner_closed",
                || "cancelled POST".to_owned(),
            );
        }
    }
}

impl Drop for Batch {
    fn drop(&mut self) {
        self.sockets.clear();
        locked(&self.entry.state).busy_uploads -= self.count;
        self.entry.changed.notify_waiters();
    }
}

impl Slot {
    pub(super) fn end_upload(&mut self) -> Option<Batch> {
        if self.upload_ended {
            return None;
        }
        self.upload_ended = true;
        let mut state = locked(&self.entry.state);
        state.uploaders -= 1;
        if state.uploaders == 0 {
            Batch::detach(&self.entry, &mut state, 0)
        } else {
            None
        }
    }
}
