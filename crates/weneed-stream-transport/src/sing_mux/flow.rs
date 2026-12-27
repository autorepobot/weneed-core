// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Shared stream state. The driver changes credit and terminal state under
//! the same short lock in which the stream registers its read/write wakers.
use super::frame_end::InputEnd;
use super::frames::{Credit, Framing, Inbound};
use super::wire::{
    SMUX_DEFAULT_WINDOW, SMUX_MAX_FRAME_SIZE, STREAM_CHANNEL_CAPACITY, YAMUX_INITIAL_WINDOW,
};
use super::write_queue::{CapacityWait, WriteOwner, WriteQueue};
use bytes::{Buf, BytesMut};
use std::collections::VecDeque;
use std::io;
use std::sync::{Mutex, MutexGuard};
use std::task::{Context, Poll, Waker};
use tokio::io::ReadBuf;

// A byte bound avoids stalling the entire connection on 64 tiny frames.
// Smux v1 has no peer window. Its local byte limit is independent of
// the protocol credit tracked for the other two frame formats.
const MAX_BUFFERED: usize = STREAM_CHANNEL_CAPACITY * SMUX_MAX_FRAME_SIZE;
// Smux v2 peers can send this much before seeing our first UPD. A
// subsequent, smaller window cannot retract bytes already in flight.
const SMUX_INITIAL_PEER_WINDOW: usize = 256 * 1024;

#[cfg(test)]
mod tests;

enum Window {
    Unmetered,
    Smux {
        sent: u32,
        acknowledged: u32,
        advertised: u32,
    },
    Yamux(u32),
}

impl Window {
    fn available(&self) -> u32 {
        match self {
            Self::Unmetered => u32::MAX,
            Self::Smux {
                sent,
                acknowledged,
                advertised,
            } => advertised.saturating_sub(sent.wrapping_sub(*acknowledged)),
            Self::Yamux(left) => *left,
        }
    }

    fn charge(&mut self, bytes: u32) {
        match self {
            Self::Unmetered => {}
            Self::Smux { sent, .. } => *sent = sent.wrapping_add(bytes),
            Self::Yamux(left) => *left -= bytes,
        }
    }

    fn grant(&mut self, credit: Credit) -> io::Result<()> {
        match (self, credit) {
            (Self::Yamux(left), Credit::Yamux(extra)) => {
                *left = left.checked_add(extra).ok_or(io::ErrorKind::InvalidData)?;
            }
            (
                Self::Smux {
                    sent,
                    acknowledged,
                    advertised,
                },
                Credit::Smux { consumed, window },
            ) => {
                // Smux v2 byte counters are cumulative modulo 2^32. A duplicate
                // report may resize the window but cannot re-credit in-flight data.
                if consumed.wrapping_sub(*acknowledged) > sent.wrapping_sub(*acknowledged) {
                    return Err(io::ErrorKind::InvalidData.into());
                }
                *acknowledged = consumed;
                *advertised = window;
            }
            _ => return Err(io::ErrorKind::InvalidData.into()),
        }
        Ok(())
    }
}

#[derive(Default)]
struct ReceiveBuffer {
    frames: VecDeque<BytesMut>,
    bytes: usize,
}

impl ReceiveBuffer {
    fn push(&mut self, data: BytesMut) {
        self.bytes += data.len();
        // Keep the payload allocation when possible. Many tiny frames may
        // share the last slot so the descriptor bound never blocks credit.
        if self.frames.len() >= STREAM_CHANNEL_CAPACITY
            && let Some(last) = self.frames.back_mut()
        {
            last.extend_from_slice(&data);
        } else {
            self.frames.push_back(data);
        }
    }

    fn read(&mut self, output: &mut ReadBuf<'_>) -> Option<usize> {
        let head = self.frames.front_mut()?;
        let count = head.len().min(output.remaining());
        output.put_slice(&head[..count]);
        head.advance(count);
        self.bytes -= count;
        if head.is_empty() {
            self.frames.pop_front();
        }
        Some(count)
    }
}

struct State {
    outbound: Window,
    inbound: ReceiveBuffer,
    // At most the physical reader's two complete frames, transferred only
    // on exit. Never enlarge a live stream's receive window.
    decoded_tail: Option<Box<ReceiveBuffer>>,
    receive_credit: usize,
    producer: Option<Waker>,
    remote_fin: bool,
    // A stream FIN alone does not stop peer window updates. Only a complete
    // carrier input end seals the remaining response credit.
    sealed_input: Option<InputEnd>,
    error: Option<io::ErrorKind>,
    reader: Option<Waker>,
    writer: Option<Waker>,
}

pub(super) struct Flow {
    pub(super) framing: Framing,
    pub(super) id: u32,
    pub(super) writes: WriteOwner,
    state: Mutex<State>,
}

fn wake(waker: Option<Waker>) {
    if let Some(waker) = waker {
        waker.wake();
    }
}

impl Flow {
    pub(super) fn new(framing: Framing, id: u32) -> Self {
        let outbound = match framing {
            Framing::SmuxV1 => Window::Unmetered,
            Framing::SmuxV2 => Window::Smux {
                sent: 0,
                acknowledged: 0,
                advertised: SMUX_DEFAULT_WINDOW,
            },
            Framing::Yamux => Window::Yamux(YAMUX_INITIAL_WINDOW),
        };
        Self {
            framing,
            id,
            writes: WriteOwner::new(id),
            state: Mutex::new(State {
                outbound,
                inbound: ReceiveBuffer::default(),
                decoded_tail: None,
                receive_credit: match framing {
                    Framing::SmuxV1 => usize::MAX,
                    Framing::SmuxV2 => SMUX_INITIAL_PEER_WINDOW,
                    Framing::Yamux => YAMUX_INITIAL_WINDOW as usize,
                },
                producer: None,
                remote_fin: false,
                sealed_input: None,
                error: None,
                reader: None,
                writer: None,
            }),
        }
    }

    fn state(&self) -> MutexGuard<'_, State> {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    pub(super) fn stop(&self, error: io::ErrorKind) {
        let (reader, writer, producer) = {
            let mut state = self.state();
            state.error.get_or_insert(error);
            (
                state.reader.take(),
                state.writer.take(),
                state.producer.take(),
            )
        };
        wake(producer);
        wake(reader);
        wake(writer);
    }

    pub(super) fn reset(&self) {
        {
            let mut state = self.state();
            self.writes.revoke();
            state.remote_fin = false;
            state.inbound = ReceiveBuffer::default();
            state.decoded_tail = None;
            state.error = Some(io::ErrorKind::ConnectionReset);
        }
        self.stop(io::ErrorKind::ConnectionReset);
    }

    #[cfg(test)]
    pub(super) async fn receive(&self, mut frame: Inbound) -> io::Result<()> {
        std::future::poll_fn(|cx| self.try_receive(&mut frame, Some(cx.waker()))).await
    }

    // A full byte window leaves the entire frame with the caller. The
    // optional waiter registers under the lock that guards the byte count.
    pub(super) fn try_receive(
        &self,
        frame: &mut Inbound,
        waiter: Option<&Waker>,
    ) -> Poll<io::Result<()>> {
        let mut state = self.state();
        if state.error.is_some() {
            return Poll::Ready(Ok(()));
        }
        if state.remote_fin {
            frame.data.clear();
        }
        if frame.data.len() > state.receive_credit {
            return Poll::Ready(Err(io::ErrorKind::InvalidData.into()));
        }
        if frame.data.len() > MAX_BUFFERED.saturating_sub(state.inbound.bytes) {
            // The driver is the only producer for this stream.
            state.producer = waiter.cloned();
            return Poll::Pending;
        }
        if let Some(credit) = frame.credit.take() {
            state.outbound.grant(credit)?;
        }
        let writer = if state.outbound.available() > 0 {
            state.writer.take()
        } else {
            None
        };
        if !state.remote_fin && !frame.data.is_empty() {
            if self.framing != Framing::SmuxV1 {
                state.receive_credit -= frame.data.len();
            }
            state.inbound.push(std::mem::take(&mut frame.data));
        }
        state.remote_fin |= frame.fin;
        let reader = if state.remote_fin || state.inbound.bytes != 0 {
            state.reader.take()
        } else {
            None
        };
        drop(state);
        wake(writer);
        wake(reader);
        Poll::Ready(Ok(()))
    }

    pub(super) fn end_carrier_input(&self, input: &InputEnd) {
        let mut state = self.state();
        if state.error.is_some() {
            return;
        }
        if !state.remote_fin {
            // Preserve buffered bytes and any independent, completed
            // sibling. No further data can finish this particular request.
            drop(state);
            input.fail(io::ErrorKind::UnexpectedEof);
            self.stop(io::ErrorKind::ConnectionReset);
            return;
        }
        state.sealed_input = Some(input.clone());
        let writer = state.writer.take();
        drop(state);
        wake(writer);
    }

    pub(super) fn retain_decoded_tail(&self, frame: Inbound) {
        let mut state = self.state();
        if self.framing != Framing::SmuxV1 || state.error.is_some() || state.remote_fin {
            return;
        }
        if !frame.data.is_empty() {
            state.decoded_tail.get_or_insert_default().push(frame.data);
        }
        state.remote_fin = frame.fin;
        // A peer half-close can leave the writer alive until a final reply.
        // Owner::drop is no longer the only wakeup for this decoded tail.
        let reader = state.reader.take();
        drop(state);
        wake(reader);
    }

    pub(super) fn poll_read(
        &self,
        cx: &Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<usize>> {
        let mut state = self.state();
        if let Some(count) = state.inbound.read(output) {
            let producer = state.producer.take();
            drop(state);
            wake(producer);
            return Poll::Ready(Ok(count));
        }
        if let Some(tail) = &mut state.decoded_tail
            && let Some(count) = tail.read(output)
        {
            if tail.bytes == 0 {
                state.decoded_tail = None;
            }
            return Poll::Ready(Ok(count));
        }
        if state.remote_fin {
            return Poll::Ready(Ok(0));
        }
        if let Some(error) = state.error {
            return Poll::Ready(Err(error.into()));
        }
        state.reader = Some(cx.waker().clone());
        Poll::Pending
    }

    pub(super) fn return_credit(&self, output: &WriteQueue, count: u32) -> io::Result<()> {
        let mut state = self.state();
        if let Some(kind) = state.error {
            return Err(kind.into());
        }
        let remaining = match self.framing {
            Framing::SmuxV1 => return Ok(()),
            Framing::SmuxV2 => state
                .receive_credit
                .max((SMUX_DEFAULT_WINDOW as usize).saturating_sub(state.inbound.bytes)),
            Framing::Yamux => state
                .receive_credit
                .checked_add(count as usize)
                .filter(|left| *left <= YAMUX_INITIAL_WINDOW as usize)
                .ok_or(io::ErrorKind::InvalidData)?,
        };
        output.credit(self.framing, &self.writes, count)?;
        state.receive_credit = remaining;
        Ok(())
    }

    pub(super) fn send_fin(&self, output: &WriteQueue) -> io::Result<()> {
        let state = self.state();
        if let Some(error) = state.error {
            return Err(error.into());
        }
        output.finish(&self.writes, self.framing.finish(self.id))
    }

    pub(super) fn begin_flush(
        &self,
        output: &WriteQueue,
    ) -> io::Result<tokio::sync::oneshot::Receiver<()>> {
        // Serialize queue publication with reset, as with DATA and FIN.
        let state = self.state();
        if let Some(error) = state.error {
            return Err(error.into());
        }
        output.flush(&self.writes)
    }

    pub(super) fn check_write(&self) -> io::Result<()> {
        self.state().error.map_or(Ok(()), |kind| Err(kind.into()))
    }

    pub(super) fn register_flush(&self, cx: &Context<'_>) -> io::Result<()> {
        let mut state = self.state();
        if let Some(error) = state.error {
            return Err(error.into());
        }
        state.writer = Some(cx.waker().clone());
        Ok(())
    }

    pub(super) fn poll_write(
        &self,
        cx: &mut Context<'_>,
        output: &WriteQueue,
        pending: &mut CapacityWait,
        limit: usize,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let mut state = self.state();
        if let Some(error) = state.error {
            return Poll::Ready(Err(error.into()));
        }
        let take = buf
            .len()
            .min(limit)
            .min(state.outbound.available() as usize);
        if take == 0 {
            if let Some(input) = &state.sealed_input {
                // The exact last byte and a subsequent FIN need no grant.
                // Only a real attempt to send more data is a failure.
                input.fail(io::ErrorKind::UnexpectedEof);
                state.error = Some(io::ErrorKind::BrokenPipe);
                return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
            }
            state.writer = Some(cx.waker().clone());
            return Poll::Pending;
        }
        let queued = output.poll_data(cx, pending, self.framing, limit, || {
            let prefix = buf.get(..take).ok_or(io::ErrorKind::InvalidInput)?;
            let count = u32::try_from(take).map_err(|_| io::ErrorKind::InvalidInput)?;
            state.outbound.charge(count);
            Ok((&self.writes, prefix))
        });
        if queued.is_pending() {
            // A reset must also wake a writer parked on a full output queue.
            state.writer = Some(cx.waker().clone());
        } else {
            state.writer = None;
        }
        queued.map_ok(|()| take)
    }
}
