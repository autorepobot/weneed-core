// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! The initial connect and a possible unsent suffix can be polled by either
//! half. Give each operation a stable wake target across split IO and cancellation.
use super::{
    DeferredPath, DeferredTfoCancellation, PlatformNetworkError, platform_error_to_io_error,
    wait_for_lease_cancel,
};
use bytes::{Buf, Bytes};
use std::io;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Wake, Waker, ready};
use tokio::io::AsyncWrite;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Interest {
    Submit,
    Read,
    Write,
    Flush,
}

#[derive(Default)]
struct Waiters {
    read: Option<Waker>,
    write: Option<Waker>,
    flush: Option<Waker>,
}

#[derive(Default)]
pub(super) struct Progress(Mutex<Waiters>);

impl Progress {
    pub(super) fn poll<T>(
        self: &Arc<Self>,
        interest: Interest,
        cx: &Context<'_>,
        operation: impl FnOnce(&mut Context<'_>) -> Poll<T>,
    ) -> Poll<T> {
        {
            let mut waiters = self
                .0
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            match interest {
                // Submission acknowledges ownership immediately. The caller
                // does not need a wake for an operation that returned Ready.
                Interest::Submit => {}
                Interest::Read => waiters.read = Some(cx.waker().clone()),
                Interest::Write => waiters.write = Some(cx.waker().clone()),
                Interest::Flush => waiters.flush = Some(cx.waker().clone()),
            }
        }
        let shared = Waker::from(Arc::clone(self));
        let result = operation(&mut Context::from_waker(&shared));
        if result.is_ready() {
            self.notify(Some(interest));
        }
        result
    }

    fn notify(&self, completed: Option<Interest>) {
        let waiters = std::mem::take(
            &mut *self
                .0
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner),
        );
        // join! can give two operations the same waker. A ready branch
        // must still schedule the sibling it polled earlier in this turn.
        for (interest, waiter) in [
            (Interest::Read, waiters.read),
            (Interest::Write, waiters.write),
            (Interest::Flush, waiters.flush),
        ] {
            if completed != Some(interest)
                && let Some(waiter) = waiter
            {
                waiter.wake();
            }
        }
    }
}

impl Wake for Progress {
    fn wake(self: Arc<Self>) {
        self.notify(None);
    }

    fn wake_by_ref(self: &Arc<Self>) {
        self.notify(None);
    }
}

/// A partial native send (including a zero-byte fallback) transfers only
/// the unsent suffix into the established socket's output buffer.
pub(super) struct Unsent {
    data: Bytes,
    target: std::net::SocketAddr,
    path: DeferredPath,
    cancellation: DeferredTfoCancellation,
    cancelled: Pin<Box<dyn Future<Output = PlatformNetworkError> + Send>>,
    progress: Arc<Progress>,
}

impl Unsent {
    pub(super) fn after_connect(
        initial: &Bytes,
        sent: usize,
        target: std::net::SocketAddr,
        cancellation: &DeferredTfoCancellation,
        path: DeferredPath,
    ) -> io::Result<Option<Box<Self>>> {
        if sent > initial.len() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid initial TCP send count",
            ));
        }
        if sent == initial.len() {
            return Ok(None);
        }
        let stop = cancellation.clone();
        let lease = path.lease().cloned();
        let cancelled = Box::pin(async move {
            tokio::select! {
                biased;
                () = stop.cancelled() => PlatformNetworkError::Cancelled,
                () = wait_for_lease_cancel(lease.as_ref()) => {
                    PlatformNetworkError::NetworkAdmission(crate::NetworkAdmissionError::StaleCandidate)
                }
            }
        });
        Ok(Some(Box::new(Self {
            data: initial.slice(sent..),
            target,
            path,
            cancellation: cancellation.clone(),
            cancelled,
            progress: Arc::default(),
        })))
    }

    pub(super) const fn target(&self) -> std::net::SocketAddr {
        self.target
    }

    pub(super) fn cancel(&self) {
        self.cancellation.cancel_external();
    }

    pub(super) fn poll_drain(
        &mut self,
        stream: &mut (impl AsyncWrite + Unpin),
        interest: Interest,
        cx: &Context<'_>,
    ) -> Poll<io::Result<()>> {
        self.progress.poll(interest, cx, |cx| {
            while !self.data.is_empty() {
                if let Poll::Ready(error) = self.cancelled.as_mut().poll(cx) {
                    return Poll::Ready(Err(platform_error_to_io_error(error)));
                }
                // Notification is a wake source. Revocation can already be
                // visible while the notifier is still running.
                self.path.check().map_err(platform_error_to_io_error)?;
                let sent = match ready!(Pin::new(&mut *stream).poll_write(cx, &self.data)) {
                    Err(error) if error.kind() == io::ErrorKind::Interrupted => {
                        // Keep the original cursor. Yield to cancellation before
                        // retrying a transient error on this connected socket.
                        cx.waker().wake_by_ref();
                        return Poll::Pending;
                    }
                    result => result?,
                };
                if sent == 0 {
                    return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
                }
                if sent > self.data.len() {
                    return Poll::Ready(Err(io::ErrorKind::InvalidData.into()));
                }
                self.data.advance(sent);
            }
            Poll::Ready(Ok(()))
        })
    }
}
