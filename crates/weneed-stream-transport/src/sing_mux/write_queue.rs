// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Ordered writes for a framed mux session. The socket reader can publish
//! bounded control responses without waiting for application queue space.
use super::{
    frame_end::EndReceipt,
    frames::{Framing, QueuedPsh},
    wire::WRITER_QUEUE_CAPACITY,
};
use bytes::Bytes;
use std::collections::VecDeque;
use std::future::{Future, poll_fn};
use std::io;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::task::{Context, Poll};
use tokio::io::{AsyncWrite, AsyncWriteExt};
use tokio::sync::{Notify, futures::OwnedNotified, oneshot};

#[cfg(test)]
mod queued_data_tests;

// The SID is a wire address, not a lifetime. Queued work retains only its
// cancellation identity, never the flow's receive buffers or wakers.
#[derive(Clone)]
pub(super) struct WriteOwner {
    sid: u32,
    reset: Option<Arc<AtomicBool>>,
}

impl WriteOwner {
    pub(super) fn new(sid: u32) -> Self {
        Self {
            sid,
            reset: Some(Arc::new(AtomicBool::new(false))),
        }
    }

    fn control(sid: u32) -> Self {
        Self { sid, reset: None }
    }

    fn matches(&self, other: &Self) -> bool {
        matches!((&self.reset, &other.reset), (Some(a), Some(b)) if Arc::ptr_eq(a, b))
    }

    pub(super) fn revoke(&self) {
        if let Some(reset) = &self.reset {
            reset.store(true, Ordering::Release);
        }
    }

    fn revoked(&self) -> bool {
        self.reset
            .as_ref()
            .is_some_and(|value| value.load(Ordering::Acquire))
    }
}

enum Write {
    Frame(WriteOwner, Bytes),
    PartialPsh(WriteOwner, QueuedPsh),
    Reply(WriteOwner, Bytes),
    Credit {
        framing: Framing,
        owner: WriteOwner,
        count: u32,
    },
    Flush(WriteOwner, oneshot::Sender<()>),
    Shutdown(WriteOwner, Arc<EndReceipt>),
}

impl Write {
    fn owner(&self) -> &WriteOwner {
        match self {
            Self::Frame(owner, _)
            | Self::PartialPsh(owner, _)
            | Self::Reply(owner, _)
            | Self::Credit { owner, .. }
            | Self::Flush(owner, _)
            | Self::Shutdown(owner, _) => owner,
        }
    }
}

#[derive(Default)]
pub(super) struct CapacityWait(Option<Pin<Box<OwnedNotified>>>);

struct State {
    pending: VecDeque<Write>,
    writing: Option<u32>,
    replies: usize,
    shutdown: Option<Arc<EndReceipt>>,
    closed: bool,
}

impl State {
    fn accepting(&self) -> bool {
        !self.closed && self.shutdown.is_none()
    }
}

pub(super) struct WriteQueue {
    state: Mutex<State>,
    data: Notify,
    space: Arc<Notify>,
}

impl WriteQueue {
    pub(super) fn new() -> Self {
        Self {
            state: Mutex::new(State {
                pending: VecDeque::new(),
                writing: None,
                replies: 0,
                shutdown: None,
                closed: false,
            }),
            data: Notify::new(),
            space: Arc::new(Notify::new()),
        }
    }

    fn state(&self) -> MutexGuard<'_, State> {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    pub(super) fn close(&self) {
        let pending = {
            let mut state = self.state();
            state.closed = true;
            std::mem::take(&mut state.pending)
        };
        // Dropping completion senders wakes flush waiters with an error.
        drop(pending);
        self.space.notify_waiters();
        self.data.notify_one();
    }

    /// Register under the same lock as the capacity check. A parked writer
    /// never retains a data slot or bytes from a cancelled `poll_write`.
    fn poll_insert(
        &self,
        cx: &mut Context<'_>,
        wait: &mut CapacityWait,
        insert: impl FnOnce(&mut VecDeque<Write>) -> io::Result<bool>,
    ) -> Poll<io::Result<()>> {
        loop {
            {
                let mut state = self.state();
                if !state.accepting() {
                    return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
                }
                if state.pending.len() < WRITER_QUEUE_CAPACITY {
                    wait.0 = None;
                    if insert(&mut state.pending)? {
                        drop(state);
                        self.data.notify_one();
                    }
                    return Poll::Ready(Ok(()));
                }
                wait.0
                    .get_or_insert_with(|| Box::pin(Arc::clone(&self.space).notified_owned()));
            }
            if let Some(notified) = &mut wait.0 {
                std::task::ready!(notified.as_mut().poll(cx));
            }
            wait.0 = None;
        }
    }

    /// Reuse only the unsubmitted tail of this owner. A control message,
    /// a flush receipt, or a different owner is always a queue boundary.
    pub(super) fn poll_data<'a>(
        &self,
        cx: &mut Context<'_>,
        wait: &mut CapacityWait,
        framing: Framing,
        limit: usize,
        admit: impl FnOnce() -> io::Result<(&'a WriteOwner, &'a [u8])>,
    ) -> Poll<io::Result<()>> {
        self.poll_insert(cx, wait, |pending| {
            let (owner, mut bytes) = admit()?;
            if framing != Framing::Yamux && limit < framing.max_payload() {
                if let Some(Write::PartialPsh(previous, payload)) = pending.back_mut()
                    && previous.matches(owner)
                {
                    let tail = payload.append(framing, limit, bytes);
                    if tail.is_empty() {
                        // A partial frame already in the queue owns a
                        // notification. No new item or owner is needed.
                        return Ok(false);
                    }
                    bytes = tail;
                }
                if bytes.len() < limit {
                    let encoded = QueuedPsh::new(framing, owner.sid, bytes);
                    pending.push_back(Write::PartialPsh(owner.clone(), encoded));
                    return Ok(true);
                }
            }
            let frame = framing.data(owner.sid, bytes);
            pending.push_back(Write::Frame(owner.clone(), frame));
            Ok(true)
        })
    }

    pub(super) async fn enqueue(
        &self,
        mut build: impl FnMut() -> io::Result<Option<(WriteOwner, Bytes)>>,
    ) -> io::Result<()> {
        let mut wait = CapacityWait::default();
        poll_fn(|cx| {
            self.poll_insert(cx, &mut wait, |pending| {
                let Some((owner, bytes)) = build()? else {
                    return Ok(false);
                };
                pending.push_back(Write::Frame(owner, bytes));
                Ok(true)
            })
        })
        .await
    }

    pub(super) fn accepts_open(&self, sid: u32) -> bool {
        let state = self.state();
        state.accepting()
            && state.pending.len() < WRITER_QUEUE_CAPACITY
            && state.writing != Some(sid)
            && !state.pending.iter().any(|item| item.owner().sid == sid)
    }

    // Bound extra space for ACK, PONG and rejections separately from
    // application capacity. Never overwrite an opaque ping ID. When the
    // peer refuses to drain even this reserve, fail the carrier explicitly.
    pub(super) fn reply(&self, sid: u32, bytes: Bytes) -> io::Result<()> {
        self.reply_for(WriteOwner::control(sid), bytes)
    }

    pub(super) fn reply_for(&self, owner: WriteOwner, bytes: Bytes) -> io::Result<()> {
        let mut state = self.state();
        if !state.accepting() {
            return Err(io::ErrorKind::BrokenPipe.into());
        }
        if state.replies >= WRITER_QUEUE_CAPACITY {
            return Err(io::Error::new(
                io::ErrorKind::ConnectionAborted,
                "mux control backlog exhausted",
            ));
        }
        state.pending.push_back(Write::Reply(owner, bytes));
        state.replies += 1;
        drop(state);
        self.data.notify_one();
        Ok(())
    }

    // Only the read half of an existing stream may schedule these. Under
    // saturation, merge subsequent grants into one marker per stream. Smux
    // reports a cumulative count, whereas yamux grants additional bytes.
    pub(super) fn credit(
        &self,
        framing: Framing,
        owner: &WriteOwner,
        count: u32,
    ) -> io::Result<()> {
        let mut state = self.state();
        if !state.accepting() {
            return Err(io::ErrorKind::BrokenPipe.into());
        }
        if state.pending.len() >= WRITER_QUEUE_CAPACITY {
            for entry in state.pending.iter_mut().rev() {
                if let Write::Credit {
                    framing: kind,
                    owner: prior,
                    count: pending,
                } = entry
                    && prior.matches(owner)
                    && *kind == framing
                {
                    *pending = if framing == Framing::Yamux {
                        pending
                            .checked_add(count)
                            .ok_or(io::ErrorKind::InvalidData)?
                    } else {
                        count
                    };
                    return Ok(());
                }
            }
        }
        state.pending.push_back(Write::Credit {
            framing,
            owner: owner.clone(),
            count,
        });
        drop(state);
        self.data.notify_one();
        Ok(())
    }

    // Each stream can have one outstanding flush and a single terminal
    // frame. Neither may overtake accepted bytes, even from Drop. No new
    // stream can enter while the queue is above its high-water mark.
    fn control(&self, item: Write) -> io::Result<()> {
        let mut state = self.state();
        if !state.accepting() {
            return Err(io::ErrorKind::BrokenPipe.into());
        }
        state.pending.push_back(item);
        drop(state);
        self.data.notify_one();
        Ok(())
    }

    pub(super) fn finish(&self, owner: &WriteOwner, frame: Bytes) -> io::Result<()> {
        self.control(Write::Frame(owner.clone(), frame))
    }

    pub(super) fn discard(&self, reset: &WriteOwner) {
        // One partially written frame may still be on the wire. Never cut
        // that frame short or discard data belonging to a sibling stream.
        let mut state = self.state();
        let full = state.pending.len() >= WRITER_QUEUE_CAPACITY;
        // A dropped future and a later waiter may both own receipts. Never
        // run either waker under the queue lock.
        let mut discarded = Vec::new();
        // Rotate the original queue once, preserving every surviving entry
        // in FIFO order without allocating a second queue for live work.
        for _ in 0..state.pending.len() {
            let Some(item) = state.pending.pop_front() else {
                break;
            };
            if item.owner().matches(reset) {
                state.replies -= usize::from(matches!(item, Write::Reply(..)));
                discarded.push(item);
            } else {
                state.pending.push_back(item);
            }
        }
        let ready = full && state.pending.len() < WRITER_QUEUE_CAPACITY;
        drop(state);
        drop(discarded);
        if ready {
            self.space.notify_waiters();
        }
    }

    pub(super) fn flush(&self, owner: &WriteOwner) -> io::Result<oneshot::Receiver<()>> {
        let (tx, rx) = oneshot::channel();
        self.control(Write::Flush(owner.clone(), tx))?;
        Ok(rx)
    }

    pub(super) async fn flush_pending(&self) -> io::Result<()> {
        enum Barrier {
            Flush(oneshot::Receiver<()>),
            Shutdown(Arc<EndReceipt>),
        }
        // Choose the receipt under the same lock as the final enqueue.
        // A shutdown barrier is terminal, so no flush can follow it.
        let barrier = {
            let mut state = self.state();
            if let Some(end) = &state.shutdown {
                Barrier::Shutdown(Arc::clone(end))
            } else if state.closed {
                return Err(io::ErrorKind::BrokenPipe.into());
            } else {
                let (tx, rx) = oneshot::channel();
                state
                    .pending
                    .push_back(Write::Flush(WriteOwner::control(0), tx));
                Barrier::Flush(rx)
            }
        };
        match barrier {
            Barrier::Flush(flushed) => {
                self.data.notify_one();
                flushed.await.map_err(|_| io::ErrorKind::BrokenPipe.into())
            }
            Barrier::Shutdown(end) => end.wait().await,
        }
    }

    pub(super) fn finish_requests(&self, receipt: Arc<EndReceipt>) -> io::Result<()> {
        let mut state = self.state();
        if !state.accepting() {
            return Err(io::ErrorKind::BrokenPipe.into());
        }
        state.shutdown = Some(Arc::clone(&receipt));
        state
            .pending
            .push_back(Write::Shutdown(WriteOwner::control(0), receipt));
        drop(state);
        self.space.notify_waiters();
        self.data.notify_one();
        Ok(())
    }

    async fn next(&self) -> io::Result<(Write, bool)> {
        loop {
            {
                let mut state = self.state();
                if state.closed {
                    return Err(io::ErrorKind::BrokenPipe.into());
                }
                // The single writer has finished the preceding frame.
                state.writing = None;
                if let Some(item) = state.pending.pop_front() {
                    state.writing = Some(item.owner().sid);
                    if matches!(item, Write::Reply(..)) {
                        state.replies -= 1;
                    }
                    let len = state.pending.len();
                    drop(state);
                    if len == WRITER_QUEUE_CAPACITY - 1 {
                        self.space.notify_waiters();
                    }
                    return Ok((item, len == 0));
                }
            }
            // A single consumer uses the stored notify_one permit.
            self.data.notified().await;
        }
    }

    pub(super) async fn run(&self, mut writer: impl AsyncWrite + Unpin) -> io::Result<()> {
        loop {
            tokio::task::consume_budget().await;
            let (item, idle) = self.next().await?;
            match item {
                Write::Frame(owner, bytes) | Write::Reply(owner, bytes) => {
                    write_frame(&mut writer, &owner, &bytes).await?;
                }
                Write::PartialPsh(owner, payload) => {
                    write_frame(&mut writer, &owner, payload.encoded()).await?;
                }
                Write::Credit {
                    framing,
                    owner,
                    count,
                } => {
                    write_frame(&mut writer, &owner, &framing.update(owner.sid, count)).await?;
                }
                Write::Flush(owner, done) => {
                    writer.flush().await?;
                    if !owner.revoked() && done.send(()).is_err() {
                        // The caller cancelled its flush after enqueue.
                    }
                    continue;
                }
                Write::Shutdown(_, done) => {
                    // All earlier stream FINs have passed this FIFO barrier.
                    done.complete(writer.shutdown().await.map_err(|error| error.kind()));
                    // Finishing this future would cancel the original reader.
                    return std::future::pending().await;
                }
            }
            if idle {
                writer.flush().await?;
            }
        }
    }
}

async fn write_frame(
    writer: &mut (impl AsyncWrite + Unpin),
    owner: &WriteOwner,
    data: &[u8],
) -> io::Result<()> {
    // A reset can retract a parked first write. Once any prefix belongs to
    // the carrier, finish exactly that frame before selecting another SID.
    let accepted = poll_fn(|cx| {
        if owner.revoked() {
            return Poll::Ready(Ok(None));
        }
        Pin::new(&mut *writer).poll_write(cx, data).map_ok(Some)
    })
    .await?;
    match accepted {
        None => Ok(()),
        Some(0) => Err(io::ErrorKind::WriteZero.into()),
        Some(n) if n == data.len() => Ok(()),
        Some(n) => {
            writer
                .write_all(data.get(n..).ok_or(io::ErrorKind::InvalidData)?)
                .await
        }
    }
}
