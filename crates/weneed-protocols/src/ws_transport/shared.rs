// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Session-owned maintenance of the same bounded WebSocket connection object.
use std::future::{Future, poll_fn};
use std::io;
use std::pin::Pin;
use std::sync::{Arc, Mutex, Weak};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use super::{WsClientIo, WsDeadlineHandle, WsRetirementJoin, WsStream};

/// Scoped authority for the first close intent, without stopping data admission.
#[derive(Clone, Debug)]
pub struct WsCloseBudget {
    deadlines: WsDeadlineHandle,
    timeout: Duration,
}

impl WsCloseBudget {
    pub(super) fn from_stream<IO>(owner: &WsStream<IO>) -> Self {
        Self {
            deadlines: owner.deadline_handle(),
            timeout: owner.options.close_timeout,
        }
    }

    #[must_use]
    pub const fn timeout(&self) -> Duration {
        self.timeout
    }

    #[allow(
        clippy::must_use_candidate,
        reason = "Starting the shared close budget is a side-effecting state transition whose deadline return value callers may ignore"
    )]
    pub fn begin(&self) -> Instant {
        self.deadlines.begin_close(self.timeout)
    }

    pub async fn expired(&self) {
        let mut timer = super::DeadlineTimer::default();
        poll_fn(|cx| {
            if timer.poll(self.deadlines.register_close(cx), cx) {
                Poll::Ready(())
            } else {
                Poll::Pending
            }
        })
        .await;
    }
}

mod sealed {
    pub trait Sealed {}
}

/// The two connection owners supported by session-local WS maintenance.
/// This sealed trait does not provide a second transport or frame writer.
pub trait WsMaintenanceIo: sealed::Sealed + AsyncRead + AsyncWrite + Unpin {
    #[doc(hidden)]
    fn poll_ws_maintenance(&mut self, cx: &mut Context<'_>);
    #[doc(hidden)]
    fn ws_deadlines(&self) -> WsDeadlineHandle;
    #[doc(hidden)]
    fn ws_preferred_write_chunk(&self) -> Option<usize> {
        None
    }
}

impl<IO: AsyncRead + AsyncWrite + Unpin> sealed::Sealed for WsStream<IO> {}
impl<IO: AsyncRead + AsyncWrite + Unpin> WsMaintenanceIo for WsStream<IO> {
    fn poll_ws_maintenance(&mut self, cx: &mut Context<'_>) {
        self.maintain(cx);
    }
    fn ws_deadlines(&self) -> WsDeadlineHandle {
        self.deadline_handle()
    }
    fn ws_preferred_write_chunk(&self) -> Option<usize> {
        self.preferred_write_chunk()
    }
}

impl<IO: AsyncRead + AsyncWrite + Unpin + Send + 'static> sealed::Sealed for WsClientIo<IO> {}
impl<IO: AsyncRead + AsyncWrite + Unpin + Send + 'static> WsMaintenanceIo for WsClientIo<IO> {
    fn poll_ws_maintenance(&mut self, cx: &mut Context<'_>) {
        self.maintain(cx);
    }
    fn ws_deadlines(&self) -> WsDeadlineHandle {
        self.deadline_handle()
    }
    fn ws_preferred_write_chunk(&self) -> Option<usize> {
        self.preferred_write_chunk()
    }
}

/// Application I/O facade sharing one WS owner with its session maintenance.
/// The mutex covers one bounded poll and is never held across an await.
pub struct SharedWsIo<T> {
    pub(super) inner: Arc<Mutex<T>>,
}

impl<T> Clone for SharedWsIo<T> {
    fn clone(&self) -> Self {
        Self {
            inner: Arc::clone(&self.inner),
        }
    }
}

impl<T> SharedWsIo<T> {
    /// A scoped clone for another non-overlapping session phase.
    #[must_use]
    pub fn maintenance(&self) -> WsMaintenance<T> {
        WsMaintenance {
            inner: Arc::clone(&self.inner),
        }
    }
}

impl<T> std::fmt::Debug for SharedWsIo<T> {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("SharedWsIo")
            .field("owners", &Arc::strong_count(&self.inner))
            .finish_non_exhaustive()
    }
}

impl<T: WsMaintenanceIo> SharedWsIo<T> {
    #[must_use]
    pub fn deadline_handle(&self) -> WsDeadlineHandle {
        self.inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .ws_deadlines()
    }

    #[must_use]
    pub const fn supports_half_close(&self) -> bool {
        false
    }

    #[must_use]
    pub fn preferred_write_chunk(&self) -> Option<usize> {
        self.inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .ws_preferred_write_chunk()
    }
}

impl<T: WsMaintenanceIo> weneed_platform_net::RecordPlaintextBudget for SharedWsIo<T> {
    fn preferred_write_chunk(&self) -> Option<usize> {
        self.preferred_write_chunk()
    }
}

impl<T: WsMaintenanceIo> AsyncRead for SharedWsIo<T> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let mut owner = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        Pin::new(&mut *owner).poll_read(cx, output)
    }
}

impl<T: WsMaintenanceIo> AsyncWrite for SharedWsIo<T> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        input: &[u8],
    ) -> Poll<io::Result<usize>> {
        let mut owner = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        Pin::new(&mut *owner).poll_write(cx, input)
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let mut owner = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        Pin::new(&mut *owner).poll_write_vectored(cx, bufs)
    }

    fn is_write_vectored(&self) -> bool {
        self.inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .is_write_vectored()
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let mut owner = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        Pin::new(&mut *owner).poll_flush(cx)
    }
    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let mut owner = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        Pin::new(&mut *owner).poll_shutdown(cx)
    }
}

/// A branch of the existing session select; no task is spawned.
///
/// This future stays Pending, including on terminal I/O. The owner retains the
/// terminal for application I/O after valid bytes have been submitted. Dropping
/// this future and the application facades releases the final connection Arc.
pub struct WsMaintenance<T> {
    inner: Arc<Mutex<T>>,
}

impl<T> Clone for WsMaintenance<T> {
    fn clone(&self) -> Self {
        Self {
            inner: Arc::clone(&self.inner),
        }
    }
}

/// A read-only view of the server's parser. It cannot retain the connection
/// or drive its shutdown.
pub(crate) struct WsPeerClose<IO>(Weak<Mutex<WsStream<IO>>>);

impl<IO> Clone for WsPeerClose<IO> {
    fn clone(&self) -> Self {
        Self(self.0.clone())
    }
}

impl<IO> WsPeerClose<IO> {
    pub(crate) fn deadlines(&self) -> Option<WsDeadlineHandle> {
        self.0.upgrade().map(|owner| {
            owner.lock().unwrap_or_else(std::sync::PoisonError::into_inner).deadlines.clone()
        })
    }

    pub(crate) fn received(&self) -> bool {
        self.0.upgrade().is_some_and(|owner| {
            owner
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .close_flags
                .received
        })
    }
}

impl<IO: AsyncRead + AsyncWrite + Unpin> WsMaintenance<WsStream<IO>> {
    pub(crate) fn peer_close(&self) -> WsPeerClose<IO> {
        WsPeerClose(Arc::downgrade(&self.inner))
    }

    pub fn close_budget(&self) -> WsCloseBudget {
        let owner = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        WsCloseBudget::from_stream(&owner)
    }

    pub async fn join_retirement(&mut self) -> WsRetirementJoin {
        poll_fn(|cx| {
            self.inner
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .poll_join_retirement(cx)
        })
        .await
    }
}

impl<IO: AsyncRead + AsyncWrite + Unpin + Send + 'static> WsMaintenance<WsClientIo<IO>> {
    pub(crate) fn deadlines(&self) -> WsDeadlineHandle {
        self.inner.lock().unwrap_or_else(std::sync::PoisonError::into_inner).deadline_handle()
    }

    pub(crate) fn upload_stop(&self) -> weneed_reality_server_flight::CancellationToken {
        self.inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .deadline_handle()
            .upload_stop()
    }

    pub fn close_budget(&self) -> Option<WsCloseBudget> {
        self.inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .close_budget()
    }

    /// Whether the client parser accepted a peer Close. No new frames may
    /// be admitted once this is true.
    #[must_use]
    pub fn peer_close_received(&self) -> bool {
        self.inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .peer_close_received()
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn closure_snapshot_for_test(&self) -> Option<super::WsClosureSnapshot> {
        self.inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .closure_snapshot()
    }
    pub async fn join_retirement(&mut self) -> WsRetirementJoin {
        poll_fn(|cx| {
            self.inner
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .poll_join_retirement(cx)
        })
        .await
    }
}

impl<T> std::fmt::Debug for WsMaintenance<T> {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("WsMaintenance")
            .field("owners", &Arc::strong_count(&self.inner))
            .finish_non_exhaustive()
    }
}

impl<T: WsMaintenanceIo> Future for WsMaintenance<T> {
    type Output = ();
    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
        self.inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .poll_ws_maintenance(cx);
        Poll::Pending
    }
}

/// Share one WS owner between application I/O and an in-session maintenance branch.
#[must_use]
pub fn shared_with_maintenance<T: WsMaintenanceIo>(io: T) -> (SharedWsIo<T>, WsMaintenance<T>) {
    let inner = Arc::new(Mutex::new(io));
    (
        SharedWsIo {
            inner: Arc::clone(&inner),
        },
        WsMaintenance { inner },
    )
}
