// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! One owned asynchronous write behind a poll-based writer. The caller
//! chooses a bounded input prefix; the operation owns all of that prefix.
//! There is no background task and no stored byte count to replay.
use std::io;
use std::pin::Pin;
use std::task::{Context, Poll, ready};

type Operation<W> = Pin<Box<dyn Future<Output = (W, io::Result<()>)> + Send>>;

/// Error state for an adapter that owns a framed prefix before it polls
/// the transport. Never ask the caller to resubmit that prefix.
#[derive(Default)]
pub struct DrainState {
    deferred: Option<io::Error>,
    failed: Option<io::ErrorKind>,
}

impl DrainState {
    /// # Errors
    /// A delivery failure is reported on the next operation, then remains terminal.
    pub fn check(&mut self) -> io::Result<()> {
        if let Some(error) = self.deferred.take() {
            return Err(error);
        }
        if let Some(kind) = self.failed {
            return Err(kind.into());
        }
        Ok(())
    }

    /// Finish a poll of an already owned suffix. A transient interruption
    /// retries the same cursor on a new turn, allowing cancellation to run.
    ///
    /// # Errors
    /// Carries the original transport error when the drain cannot resume.
    pub fn finish(
        &mut self,
        cx: &Context<'_>,
        result: Poll<io::Result<()>>,
    ) -> Poll<io::Result<()>> {
        match result {
            Poll::Ready(Err(error)) if error.kind() == io::ErrorKind::Interrupted => {
                cx.waker().wake_by_ref();
                Poll::Pending
            }
            Poll::Ready(Err(error)) => {
                self.failed = Some(error.kind());
                Poll::Ready(Err(error))
            }
            other => other,
        }
    }

    /// Preserve the first error when the current poll already accepted input.
    pub fn defer(&mut self, error: io::Error) {
        self.failed = Some(error.kind());
        self.deferred = Some(error);
    }
}

/// A cancelled native operation is terminal for its adapter. Returning
/// `Interrupted` again from a terminal state makes Tokio retry indefinitely
/// inside a single poll. Keep the original error as the source.
#[must_use]
pub fn terminal_io_error(error: io::Error) -> io::Error {
    if error.kind() == io::ErrorKind::Interrupted {
        io::Error::new(io::ErrorKind::ConnectionAborted, error)
    } else {
        error
    }
}

pub struct BufferedWrite<W> {
    idle: Option<W>,
    pending: Option<Operation<W>>,
    failed: Option<io::ErrorKind>,
}

impl<W> BufferedWrite<W> {
    pub const fn new(writer: W) -> Self {
        Self {
            idle: Some(writer),
            pending: None,
            failed: None,
        }
    }

    pub const fn is_pending(&self) -> bool {
        self.pending.is_some()
    }

    pub const fn idle(&self) -> Option<&W> {
        self.idle.as_ref()
    }

    pub const fn idle_mut(&mut self) -> Option<&mut W> {
        self.idle.as_mut()
    }

    /// Take the idle writer for shutdown. Drain an outstanding operation first.
    pub fn take_idle(&mut self) -> Option<W> {
        self.idle.take()
    }

    /// # Errors
    /// Reports a terminal IO error. A failed operation is never replayed.
    pub fn poll_drain(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if let Some(kind) = self.failed {
            return Poll::Ready(Err(kind.into()));
        }
        if let Some(operation) = &mut self.pending {
            let (writer, result) = ready!(operation.as_mut().poll(cx));
            self.pending = None;
            if let Err(error) = result {
                let error = terminal_io_error(error);
                self.failed = Some(error.kind());
                return Poll::Ready(Err(error));
            }
            self.idle = Some(writer);
        }
        Poll::Ready(Ok(()))
    }

    /// Accept an owned, bounded write. A pending result always belongs to
    /// the preceding write and leaves the current input entirely untouched.
    ///
    /// # Errors
    /// Returns an IO error if draining fails or the writer has already closed.
    pub fn poll_submit<F>(
        &mut self,
        cx: &mut Context<'_>,
        len: usize,
        build: impl FnOnce(W) -> F,
    ) -> Poll<io::Result<usize>>
    where
        F: Future<Output = (W, io::Result<()>)> + Send + 'static,
    {
        if len == 0 {
            return Poll::Ready(Ok(0));
        }
        ready!(self.poll_drain(cx))?;
        let writer = self.idle.take().ok_or(io::ErrorKind::BrokenPipe)?;
        self.pending = Some(Box::pin(build(writer)));
        if let Poll::Ready(Err(error)) = self.poll_drain(cx) {
            return Poll::Ready(Err(error));
        }
        Poll::Ready(Ok(len))
    }
}
