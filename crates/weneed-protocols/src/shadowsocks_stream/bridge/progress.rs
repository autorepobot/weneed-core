// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! The duplex buffer reports local admission only. Track completion of the
//! matching physical writes separately without moving the two carrier halves
//! onto different task wakers.

use std::io;
use std::pin::Pin;
use std::sync::{Arc, Mutex, MutexGuard};
use std::task::{Context, Poll, Waker, ready};
use tokio::io::{AsyncRead, AsyncWrite, DuplexStream, ReadBuf};
use weneed_reality_server_flight::CancellationToken;

#[derive(Default)]
struct State {
    sent: usize,
    finished: bool,
    failure: Option<Arc<io::Error>>,
    waiting: Option<Waker>,
}

fn restored(saved: &Arc<io::Error>) -> io::Error {
    saved.raw_os_error().map_or_else(
        || io::Error::new(saved.kind(), Arc::clone(saved)),
        io::Error::from_raw_os_error,
    )
}

#[derive(Clone, Default)]
pub(super) struct Progress(Arc<Mutex<State>>);

impl Progress {
    fn lock(&self) -> MutexGuard<'_, State> {
        self.0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    pub(super) fn error(&self) -> Option<io::Error> {
        self.lock().failure.as_ref().map(restored)
    }

    pub(super) fn record(&self, error: io::Error) {
        self.remember(error);
    }

    pub(super) fn fail(&self, error: io::Error) -> io::Error {
        restored(&self.remember(error))
    }

    fn remember(&self, error: io::Error) -> Arc<io::Error> {
        let (waiting, fault) = {
            let mut state = self.lock();
            let fault = Arc::clone(state.failure.get_or_insert_with(|| Arc::new(error)));
            (state.waiting.take(), fault)
        };
        if let Some(waker) = waiting {
            waker.wake();
        }
        fault
    }

    pub(super) fn writer(&self) -> PhysicalWriter {
        PhysicalWriter(self.clone())
    }

    fn poll(&self, cx: &Context<'_>, accepted: usize, finish: bool) -> Poll<io::Result<()>> {
        let mut state = self.lock();
        if let Some(error) = &state.failure {
            return Poll::Ready(Err(restored(error)));
        }
        if state.sent == accepted && (!finish || state.finished) {
            return Poll::Ready(Ok(()));
        }
        if state.finished {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        if state
            .waiting
            .as_ref()
            .is_none_or(|w| !w.will_wake(cx.waker()))
        {
            state.waiting = Some(cx.waker().clone());
        }
        Poll::Pending
    }
}

pub(super) struct PhysicalWriter(Progress);

impl PhysicalWriter {
    pub(super) fn sent(&self, count: usize) {
        let waiting = {
            let mut state = self.0.lock();
            // Only equality is observed. Even on 32-bit targets the buffer
            // and the one in-flight chunk together are well below one wrap.
            state.sent = state.sent.wrapping_add(count);
            state.waiting.take()
        };
        if let Some(waker) = waiting {
            waker.wake();
        }
    }

    pub(super) fn finish(&self, result: io::Result<()>) -> io::Result<()> {
        result.map_err(|error| self.0.fail(error))?;
        let waiting = {
            let mut state = self.0.lock();
            state.finished = true;
            state.waiting.take()
        };
        if let Some(waker) = waiting {
            waker.wake();
        }
        Ok(())
    }
}

impl Drop for PhysicalWriter {
    fn drop(&mut self) {
        let waiting = {
            let mut state = self.0.lock();
            if !state.finished && state.failure.is_none() {
                state.failure = Some(Arc::new(io::ErrorKind::ConnectionAborted.into()));
            }
            state.waiting.take()
        };
        if let Some(waker) = waiting {
            waker.wake();
        }
    }
}

pub(crate) struct BridgeStream {
    pipe: DuplexStream,
    progress: Progress,
    accepted: usize,
    closing: bool,
    client: Option<CancellationToken>,
}

// The wrapper adds completion semantics only. It exposes the same unframed
// byte budget as the duplex endpoint it wraps.
impl weneed_platform_net::RecordPlaintextBudget for BridgeStream {}

impl BridgeStream {
    pub(super) const fn new(
        pipe: DuplexStream,
        progress: Progress,
        client: Option<CancellationToken>,
    ) -> Self {
        Self {
            pipe,
            progress,
            client,
            accepted: 0,
            closing: false,
        }
    }

    fn submit(
        &mut self,
        write: impl FnOnce(Pin<&mut DuplexStream>) -> Poll<io::Result<usize>>,
    ) -> Poll<io::Result<usize>> {
        if let Some(error) = self.progress.error() {
            return Poll::Ready(Err(error));
        }
        if self.closing {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        let count = ready!(write(Pin::new(&mut self.pipe)))
            .map_err(|error| self.progress.error().unwrap_or(error))?;
        self.accepted = self.accepted.wrapping_add(count);
        Poll::Ready(Ok(count))
    }
}

impl AsyncWrite for BridgeStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.submit(|pipe| pipe.poll_write(cx, bytes))
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        self.submit(|pipe| pipe.poll_write_vectored(cx, bytes))
    }

    fn is_write_vectored(&self) -> bool {
        self.pipe.is_write_vectored()
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.progress.poll(cx, self.accepted, false)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if !self.closing {
            if let Some(error) = self.progress.error() {
                return Poll::Ready(Err(error));
            }
            ready!(Pin::new(&mut self.pipe).poll_shutdown(cx))
                .map_err(|error| self.progress.error().unwrap_or(error))?;
            self.closing = true;
        }
        self.progress.poll(cx, self.accepted, true)
    }
}

impl AsyncRead for BridgeStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        out: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if out.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        let before = out.filled().len();
        let result = ready!(Pin::new(&mut self.pipe).poll_read(cx, out));
        if before == out.filled().len()
            && let Some(error) = self.progress.error()
        {
            return Poll::Ready(Err(error));
        }
        Poll::Ready(result)
    }
}

impl Drop for BridgeStream {
    fn drop(&mut self) {
        // Give the mux I/O owner the original transport error before waking
        // cancellation observers. Early cancellation would hide its cause.
        let failed = self.progress.lock().failure.is_some();
        if failed && let Some(client) = &self.client {
            client.cancel();
        }
    }
}
