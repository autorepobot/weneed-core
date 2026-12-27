// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Bounded END delivery for rejections and completed server streams.
//! The carrier reader never waits for writer capacity. The oldest END stays
//! pending through physical flush, even while a DATA write is blocked.

use super::{MUX_DRAIN_LIMIT, MUX_WRITER_CAP};
use std::collections::{BTreeMap, VecDeque};
use std::io;
use std::sync::{Arc, Mutex, MutexGuard};
use tokio::sync::Notify;
use tokio::time::Instant;
use weneed_reality_server_flight::CancellationToken;
use weneed_stream_transport::mux_activity::{MuxActivity, MuxLease};

#[cfg(test)]
mod tests;

struct Terminal {
    id: u16,
    expires: Instant,
    failed: bool,
    _lease: MuxLease,
}

#[derive(Default)]
struct Pending {
    queue: VecDeque<Terminal>,
    draining: BTreeMap<u16, Instant>,
    closed: bool,
    failure: Option<io::ErrorKind>,
}

impl Pending {
    fn deadline(&self) -> Option<Instant> {
        self.queue
            .front()
            .map(|terminal| terminal.expires)
            .into_iter()
            .chain(self.draining.values().copied())
            .min()
    }

    fn full(&self) -> bool {
        self.queue.len() + self.draining.len() >= MUX_WRITER_CAP
    }
}

#[derive(Default)]
struct Shared {
    pending: Mutex<Pending>,
    changed: Notify,
    activity: MuxActivity,
    shutdown_started: CancellationToken,
}

#[derive(Clone, Default)]
pub(super) struct EndQueue(Arc<Shared>);

impl EndQueue {
    pub(super) fn tracking(activity: &MuxActivity) -> Self {
        Self(Arc::new(Shared {
            activity: activity.clone(),
            ..Shared::default()
        }))
    }

    pub(super) fn shutdown_started(&self) -> &CancellationToken {
        &self.0.shutdown_started
    }

    pub(super) fn acquire(&self) -> Option<MuxLease> {
        self.0.activity.acquire()
    }

    fn lock(&self) -> MutexGuard<'_, Pending> {
        self.0
            .pending
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    pub(super) fn contains(&self, id: u16) -> bool {
        let state = self.lock();
        state.draining.contains_key(&id) || state.queue.iter().any(|terminal| terminal.id == id)
    }

    pub(super) fn empty(&self) -> bool {
        let state = self.lock();
        state.queue.is_empty() && state.draining.is_empty()
    }

    /// Reserve the SID while an explicitly closed association completes its
    /// uploads. Other streams' ready terminals need not wait behind it.
    #[cfg(feature = "udp-relay")]
    pub(super) fn begin_drain(&self, id: u16, deadline: Instant) {
        let mut state = self.lock();
        if state.closed || state.failure.is_some() {
            return;
        }
        if state.full() {
            state.failure = Some(io::ErrorKind::WouldBlock);
        } else if state
            .draining
            .insert(id, deadline + MUX_DRAIN_LIMIT)
            .is_some()
        {
            state.failure = Some(io::ErrorKind::InvalidData);
        }
        drop(state);
        self.0.changed.notify_waiters();
    }

    /// Keep the route paired with its own carrier. A detached XUDP
    /// destination has no remaining peer to notify on this writer.
    pub(super) fn enqueue(&self, id: u16) {
        self.publish(id, false, false);
    }

    #[cfg(feature = "udp-relay")]
    pub(super) fn complete_upload(&self, id: u16, failed: bool) {
        self.publish(id, true, failed);
    }

    fn publish(&self, id: u16, upload: bool, failed: bool) {
        let mut state = self.lock();
        let reserved = upload && state.draining.remove(&id).is_some();
        if (state.closed && !reserved) || state.failure.is_some() {
            return;
        }
        if state.full() {
            state.failure = Some(io::ErrorKind::WouldBlock);
        } else {
            let Some(lease) = self.0.activity.acquire() else {
                state.failure = Some(io::ErrorKind::ConnectionAborted);
                drop(state);
                self.0.changed.notify_waiters();
                return;
            };
            state.queue.push_back(Terminal {
                id,
                expires: Instant::now() + MUX_DRAIN_LIMIT,
                failed,
                _lease: lease,
            });
        }
        drop(state);
        self.0.changed.notify_waiters();
    }

    pub(super) fn seal(&self) {
        self.lock().closed = true;
    }

    pub(super) fn check(&self) -> io::Result<()> {
        self.lock().failure.map_or(Ok(()), |kind| Err(kind.into()))
    }

    pub(super) async fn next(&self) -> io::Result<u16> {
        loop {
            let changed = self.0.changed.notified();
            tokio::pin!(changed);
            changed.as_mut().enable();
            {
                let state = self.lock();
                if let Some(kind) = state.failure {
                    return Err(kind.into());
                }
                if let Some(head) = state.queue.front() {
                    return Ok(head.id);
                }
            }
            changed.await;
        }
    }

    pub(super) fn message(&self, id: u16) -> io::Result<super::MuxWireMsg> {
        let state = self.lock();
        let head = state
            .queue
            .front()
            .filter(|pending| pending.id == id)
            .ok_or(io::ErrorKind::InvalidData)?;
        let mut end = super::mux_end_msg(id);
        if head.failed {
            end.frame.opt |= crate::vless_reverse::MUX_OPT_ERROR;
        }
        Ok(end)
    }

    /// Only the wire writer can acknowledge the head of the queue.
    pub(super) fn flushed(&self, id: u16) -> io::Result<()> {
        let mut state = self.lock();
        let front = state.queue.pop_front().ok_or(io::ErrorKind::InvalidData)?;
        if front.id != id {
            return Err(io::ErrorKind::InvalidData.into());
        }
        if front.expires <= Instant::now() {
            return Err(io::ErrorKind::TimedOut.into());
        }
        let failure = state.failure;
        drop(state);
        self.0.changed.notify_waiters();
        failure.map_or(Ok(()), |kind| Err(kind.into()))
    }

    pub(super) async fn failure(&self) -> io::Error {
        loop {
            let changed = self.0.changed.notified();
            tokio::pin!(changed);
            changed.as_mut().enable();
            let deadline = {
                let state = self.lock();
                if let Some(kind) = state.failure {
                    return kind.into();
                }
                state.deadline()
            };
            if let Some(deadline) = deadline {
                if tokio::time::timeout_at(deadline, changed).await.is_err()
                    && self
                        .lock()
                        .deadline()
                        .is_some_and(|expiry| expiry <= Instant::now())
                {
                    return io::ErrorKind::TimedOut.into();
                }
            } else {
                changed.await;
            }
        }
    }
}
