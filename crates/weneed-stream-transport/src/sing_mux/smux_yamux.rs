// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Async I/O for smux and yamux substreams. The session driver owns the
//! carrier. A stream owns its application-facing halves and its FIN.
use super::driver::FramedSession;
use super::flow::Flow;
use super::frames::Framing;
use super::wire::{SMUX_DEFAULT_WINDOW, YAMUX_INITIAL_WINDOW};
use super::write_queue::CapacityWait;
use super::{
    Arc, AsyncRead, AsyncWrite, AtomicUsize, Context, MuxSubStream, Ordering, Pin, Poll, ReadBuf,
    io,
};
use std::task::ready;
use tokio::sync::oneshot;

pub(super) struct FramedStream {
    session: Arc<FramedSession>,
    flow: Arc<Flow>,
    capacity: CapacityWait,
    consumed: u32,
    unreported: u32,
    advertised: bool,
    dirty: bool,
    flush: Option<oneshot::Receiver<()>>,
    sent_fin: bool,
}

impl FramedStream {
    pub(super) fn new(session: Arc<FramedSession>, flow: Arc<Flow>) -> Self {
        Self {
            session,
            flow,
            capacity: CapacityWait::default(),
            consumed: 0,
            unreported: 0,
            advertised: false,
            dirty: false,
            flush: None,
            sent_fin: false,
        }
    }

    fn consumed(&mut self, count: u32) {
        let kind = self.flow.framing;
        let threshold = match kind {
            Framing::SmuxV1 => return,
            Framing::SmuxV2 => SMUX_DEFAULT_WINDOW / 2,
            Framing::Yamux => YAMUX_INITIAL_WINDOW / 2,
        };
        self.consumed = self.consumed.wrapping_add(count);
        self.unreported = self.unreported.saturating_add(count);
        if self.unreported >= threshold || (kind == Framing::SmuxV2 && !self.advertised) {
            let credit = if kind == Framing::Yamux {
                self.unreported
            } else {
                self.consumed
            };
            match self.flow.return_credit(&self.session.output, credit) {
                Ok(()) => {
                    self.advertised = true;
                    self.unreported = 0;
                }
                // Bytes were already returned to the caller. Surface a failed
                // credit update on the next I/O rather than undoing the read.
                Err(error) => self.flow.stop(error.kind()),
            }
        }
    }

    fn poll_completion(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if let Some(rx) = &mut self.flush {
            // A peer may close its carrier immediately after reading the
            // flushed bytes. A completed flush remains successful in that case.
            let state = self.flow.register_flush(cx);
            let Poll::Ready(result) = Pin::new(rx).poll(cx) else {
                if state.is_err() {
                    // A late physical completion cannot reverse an error
                    // already observed by the caller.
                    self.flush = None;
                }
                state?;
                return Poll::Pending;
            };
            self.flush = None;
            if result.is_err() {
                self.flow.check_write()?;
                return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
            }
            self.dirty = false;
        }
        Poll::Ready(Ok(()))
    }

    fn send_fin(&mut self) -> io::Result<()> {
        self.flow.send_fin(&self.session.output)?;
        self.sent_fin = true;
        self.dirty = true;
        Ok(())
    }
}

impl AsyncRead for FramedStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if output.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        let count = ready!(self.flow.poll_read(cx, output))?;
        if count != 0 {
            // The receive buffer is bounded well below u32::MAX.
            self.consumed(u32::try_from(count).map_err(|_| io::ErrorKind::InvalidData)?);
        }
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for FramedStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = &mut *self;
        if this.sent_fin {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        if data.is_empty() {
            return Poll::Ready(Ok(0));
        }
        ready!(this.poll_completion(cx))?;
        let len = data.len().min(this.session.max_send_payload);
        let accepted = ready!(this.flow.poll_write(
            cx,
            &this.session.output,
            &mut this.capacity,
            &data[..len]
        ))?;
        this.dirty = true;
        Poll::Ready(Ok(accepted))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.dirty && self.flush.is_none() {
            self.flush = Some(self.flow.begin_flush(&self.session.output)?);
        } else if !self.dirty && !self.sent_fin {
            self.flow.check_write()?;
        }
        self.poll_completion(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if !self.sent_fin {
            ready!(self.poll_completion(cx))?;
            self.send_fin()?;
        }
        self.poll_flush(cx)
    }
}

impl Drop for FramedStream {
    fn drop(&mut self) {
        if !self.sent_fin
            && let Err(error) = self.send_fin()
        {
            self.flow.stop(error.kind());
        }
        self.session.retire(&self.flow);
    }
}

pub(super) struct ActiveStream(Arc<AtomicUsize>);

impl ActiveStream {
    pub(super) fn new(active: Arc<AtomicUsize>) -> Self {
        active.fetch_add(1, Ordering::AcqRel);
        Self(active)
    }
}

impl Drop for ActiveStream {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

pub struct TrackedMuxStream {
    pub(super) inner: Box<dyn MuxSubStream>,
    _active: ActiveStream,
}

impl TrackedMuxStream {
    pub(super) fn new<S: MuxSubStream>(inner: S, active: ActiveStream) -> Self {
        Self {
            inner: Box::new(inner),
            _active: active,
        }
    }
}

impl AsyncRead for TrackedMuxStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut *self.inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for TrackedMuxStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut *self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut *self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut *self.inner).poll_shutdown(cx)
    }
}
