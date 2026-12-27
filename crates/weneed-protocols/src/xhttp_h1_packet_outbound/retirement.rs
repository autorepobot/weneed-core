// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! The last reusable flow owns the remaining idle POST sockets. A pending
//! close keeps the physical reservation and is polled outside the pool lock.

use super::{Entry, EntryState, PostSocket, RawIo, Slot, XhttpTcpTasks, locked};
use crate::xhttp_h1_close::{PEER_GRACE, Shutdown};
use std::future::poll_fn;
use std::io;
use std::sync::{Arc, Weak};
use std::task::{Context, Poll};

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

    fn poll(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.shutdown.poll(cx, &mut self.io) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Ok(peer)) => {
                peer.observe("client_post");
                Poll::Ready(Ok(()))
            }
            Poll::Ready(Err(error)) => {
                weneed_transport_core::diag_observe::note_lifecycle_event(
                    "h1:post_shutdown_failure",
                    || format!("local={} kind={:?}", self.shutdown.sending(), error.kind()),
                );
                Poll::Ready(Err(error))
            }
        }
    }
}

pub(super) async fn finish_post(io: RawIo) -> io::Result<()> {
    let mut closing = Closing::new(io);
    poll_fn(|cx| closing.poll(cx)).await
}

/// An idle socket counts against physical capacity until its close is
/// complete. Cancellation releases the sockets before waking the next waiter.
pub(super) struct Batch {
    entry: Arc<Entry>,
    count: usize,
    sockets: Vec<PostSocket>,
}

impl Batch {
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
        Some(Self { entry: Arc::clone(entry), sockets, count })
    }

    pub(super) async fn finish(mut self) -> io::Result<()> {
        // Poll the complete set in parallel. Never pay one timeout per
        // physical connection and never hold a blocking lock over I/O.
        let mut closing: Vec<_> = self.sockets.drain(..)
            .filter(|s| !s.revoked())
            .map(|s| Closing::new(s.io))
            .collect();
        let mut failure = None;
        poll_fn(|cx| {
            closing.retain_mut(|post| match post.poll(cx) {
                Poll::Pending => true,
                Poll::Ready(result) => {
                    if let Err(error) = result {
                        failure.get_or_insert(error);
                    }
                    false
                }
            });
            if closing.is_empty() {
                Poll::Ready(failure.take().map_or(Ok(()), Err))
            } else {
                Poll::Pending
            }
        }).await
    }

    pub(super) fn release_after_cancel(self, owner: &Weak<XhttpTcpTasks>) {
        // An abandoned GET or an unsubmitted flow may leave idle sockets.
        // Transfer them only to a live, managed task set.
        let Some(tasks) = owner.upgrade() else { return };
        if tasks.stop().is_cancelled() || tokio::runtime::Handle::try_current().is_err() {
            return;
        }
        if tasks.launch(async move {
            if let Err(error) = self.finish().await {
                weneed_transport_core::diag_observe::note_lifecycle_event(
                    "h1:cancelled_post_retirement", || format!("{:?}", error.kind()),
                );
            }
        }).is_err() {
            weneed_transport_core::diag_observe::note_lifecycle_event(
                "h1:retirement_owner_closed", || "cancelled POST".to_owned(),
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
