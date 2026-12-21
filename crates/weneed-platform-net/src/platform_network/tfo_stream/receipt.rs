// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Optional publication barrier for transports which transfer their IO
//! object into a protocol driver before a deferred TCP open has finished.
use std::future::poll_fn;
use std::io;
use std::pin::Pin;
use std::sync::{Arc, OnceLock};
use std::task::Poll;

/// A protocol driver may replace the socket error with only its display
/// text. Keep the original independently, including for late observers.
#[derive(Clone)]
pub(super) struct OpenFailure(Arc<io::Error>);

impl OpenFailure {
    pub(super) fn new(error: io::Error) -> Self {
        Self(Arc::new(error))
    }

    pub(super) fn closed() -> Self {
        Self::new(io::ErrorKind::ConnectionAborted.into())
    }

    pub(super) fn to_io_error(&self) -> io::Error {
        if let Some(code) = self.0.raw_os_error() {
            return io::Error::from_raw_os_error(code);
        }
        let kind = self.0.kind();
        let Some(cause) = self.0.get_ref() else {
            return kind.into();
        };
        // Callers use direct downcasts to distinguish admission, cancellation
        // and platform deadlines from a peer closing the transport.
        if let Some(error) = cause.downcast_ref::<super::PlatformNetworkError>() {
            return io::Error::new(kind, *error);
        }
        if let Some(error) = cause.downcast_ref::<crate::NetworkAdmissionError>() {
            return io::Error::new(kind, *error);
        }
        io::Error::new(kind, Arc::clone(&self.0))
    }
}

#[derive(Clone)]
pub struct TcpOpenReceipt(Arc<OnceLock<Result<(), OpenFailure>>>);

impl TcpOpenReceipt {
    pub(super) fn new() -> Self {
        Self(Arc::default())
    }

    pub(super) fn complete(&self, result: Result<(), OpenFailure>) {
        self.0.get_or_init(|| result);
    }

    /// Drive the very same protocol connection that owns the socket.
    /// Only that driver's polls can change the receipt, so checking it
    /// immediately after each poll needs no second wake source. Drop the
    /// driver if this wait is cancelled or the establishment deadline expires.
    ///
    /// # Errors
    /// Returns the TCP failure, or early termination of the protocol driver.
    pub async fn confirm<E>(
        self,
        driver: &mut (impl Future<Output = Result<(), E>> + Unpin),
    ) -> io::Result<()>
    where
        E: std::error::Error + Send + Sync + 'static,
    {
        if let Some(result) = self.0.get() {
            return result.as_ref().copied().map_err(OpenFailure::to_io_error);
        }
        poll_fn(|cx| {
            let status = Pin::new(&mut *driver).poll(cx);
            if let Some(Err(error)) = self.0.get() {
                return Poll::Ready(Err(error.to_io_error()));
            }
            match status {
                Poll::Ready(Ok(())) => Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into())),
                Poll::Ready(Err(error)) => Poll::Ready(Err(io::Error::other(error))),
                Poll::Pending if self.0.get().is_some() => Poll::Ready(Ok(())),
                Poll::Pending => Poll::Pending,
            }
        })
        .await
    }
}
