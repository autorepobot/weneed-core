// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Reclaim a transport only after the multiplex driver releases its last
//! half. The original reader (including a partially polled read) and writer
//! move together. No second task competes for an I/O waker.

use super::RawMuxCarrierIo;
use crate::socks_async_session::AsyncSocksSessionError;
use crate::{SocksRelayDirection, SocksRelayOperation, SocksSessionError};
use std::io;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::time::{Instant, timeout_at};
use weneed_reality_server_flight::CancellationToken;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum EndFailure {
    Read(io::ErrorKind),
    Write(io::ErrorKind),
    Shutdown(io::ErrorKind),
    Panicked,
    Revoked,
    IdleExpired,
    Aborted,
}

impl EndFailure {
    fn classify(error: &io::Error, operation: fn(io::ErrorKind) -> Self) -> Self {
        use crate::vless_raw_state::{VlessRawFailure, VlessRawFailureKind, VlessRawPhase};
        if VlessRawFailure::io(VlessRawPhase::Shutdown, error).kind
            == VlessRawFailureKind::Cancelled
        {
            Self::Revoked
        } else if crate::vless_raw_state::CarrierReuse::is_idle_expiry(error) {
            Self::IdleExpired
        } else {
            operation(error.kind())
        }
    }

    pub(super) fn inbound(self) -> AsyncSocksSessionError {
        let (direction, operation, kind) = match self {
            Self::Read(kind) => (SocksRelayDirection::Uplink, SocksRelayOperation::Read, kind),
            Self::IdleExpired => (
                SocksRelayDirection::Uplink,
                SocksRelayOperation::Read,
                io::ErrorKind::TimedOut,
            ),
            Self::Write(kind) => (
                SocksRelayDirection::Downlink,
                SocksRelayOperation::Write,
                kind,
            ),
            Self::Shutdown(kind) => (
                SocksRelayDirection::Downlink,
                SocksRelayOperation::HalfClose,
                kind,
            ),
            Self::Panicked => {
                return SocksSessionError::RelayWorkerPanicked {
                    direction: SocksRelayDirection::Downlink,
                }
                .into();
            }
            Self::Revoked | Self::Aborted => return SocksSessionError::RelayAborted.into(),
        };
        SocksSessionError::RelayIo {
            direction,
            operation,
            kind,
        }
        .into()
    }
}

pub(super) struct Returned<T = RawMuxCarrierIo> {
    io: Mutex<Option<Box<T>>>,
    end: CancellationToken,
    driver_error: std::sync::OnceLock<EndFailure>,
    read_eof: AtomicBool,
    packet_without_fin: bool,
}

pub(super) struct Borrowed<T> {
    io: Option<Box<T>>,
    returned: Arc<Returned<T>>,
}

impl<T> Returned<T> {
    pub(super) fn lend(transport: T, packet_without_fin: bool) -> (Borrowed<T>, Arc<Self>) {
        let returned = Arc::new(Self {
            io: Mutex::new(None),
            end: CancellationToken::new(),
            driver_error: std::sync::OnceLock::new(),
            read_eof: AtomicBool::new(false),
            packet_without_fin,
        });
        (
            Borrowed {
                io: Some(Box::new(transport)),
                returned: Arc::clone(&returned),
            },
            returned,
        )
    }

    pub(super) fn ended(&self) -> bool {
        self.end.is_cancelled()
    }

    pub(super) fn expects_response_end(&self) -> bool {
        !self.packet_without_fin
    }

    pub(super) fn driver_error(&self) -> Option<EndFailure> {
        self.driver_error.get().copied()
    }

    fn observe<V>(&self, result: &Poll<io::Result<V>>, operation: fn(io::ErrorKind) -> EndFailure) {
        if let Poll::Ready(Err(error)) = result {
            self.driver_error.get_or_init(|| {
                let failure = EndFailure::classify(error, operation);
                crate::h2_diag_observe::note_lifecycle_event("mux:driver_io", || {
                    format!("{failure:?}")
                });
                failure
            });
            self.end.cancel();
        }
    }

    pub(super) async fn wait_end(&self) {
        self.end.cancelled().await;
    }
}

impl<T: AsyncRead + AsyncWrite + Unpin> Returned<T> {
    pub(super) async fn finish(&self, deadline: Instant) -> Result<(), EndFailure> {
        self.drain(deadline).await.map(drop)
    }

    async fn drain(&self, deadline: Instant) -> Result<Box<T>, EndFailure> {
        let mut io = self
            .io
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take()
            .ok_or(EndFailure::Aborted)?;
        let (mut reader, mut writer) = tokio::io::split(&mut *io);
        let downlink = async {
            if self.packet_without_fin || self.read_eof.load(Ordering::Acquire) {
                return Ok(());
            }
            // Once the framing owner has left, no payload may silently
            // acquire a delivery receipt from the transport close.
            match timeout_at(deadline, reader.read(&mut [0])).await {
                Ok(Ok(0)) => Ok(()),
                Ok(Ok(_)) => Err(EndFailure::Read(io::ErrorKind::InvalidData)),
                Ok(Err(error)) => Err(EndFailure::classify(&error, EndFailure::Read)),
                Err(_) => Err(EndFailure::Read(io::ErrorKind::TimedOut)),
            }
        };
        let uplink = async {
            timeout_at(deadline, writer.shutdown())
                .await
                .map_err(|_| EndFailure::Shutdown(io::ErrorKind::TimedOut))?
                .map_err(|error| EndFailure::classify(&error, EndFailure::Shutdown))
        };
        tokio::try_join!(biased; uplink, downlink)?;
        Ok(io)
    }
}

impl Returned<RawMuxCarrierIo> {
    pub(super) async fn finish_outbound(&self, deadline: Instant) -> Result<(), EndFailure> {
        let mut io = self.drain(deadline).await?;
        timeout_at(deadline, io.writer.finish_response())
            .await
            .map_err(|_| EndFailure::Shutdown(io::ErrorKind::TimedOut))?
            .map_err(|error| EndFailure::classify(&error, EndFailure::Shutdown))
    }
}

impl<T> Drop for Borrowed<T> {
    fn drop(&mut self) {
        *self
            .returned
            .io
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = self.io.take();
        self.returned.end.cancel();
    }
}

impl<T> Borrowed<T> {
    fn io(&mut self) -> io::Result<&mut T> {
        self.io
            .as_deref_mut()
            .ok_or_else(|| io::ErrorKind::NotConnected.into())
    }
}

impl<T: AsyncRead + Unpin> AsyncRead for Borrowed<T> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let before = output.remaining();
        let result = Pin::new(self.io()?).poll_read(cx, output);
        self.returned.observe(&result, EndFailure::Read);
        if before != 0 && output.remaining() == before && matches!(result, Poll::Ready(Ok(()))) {
            self.returned.read_eof.store(true, Ordering::Release);
            self.returned.end.cancel();
        }
        result
    }
}

impl<T: AsyncWrite + Unpin> AsyncWrite for Borrowed<T> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        let result = Pin::new(self.io()?).poll_write(cx, bytes);
        self.returned.observe(&result, EndFailure::Write);
        result
    }
    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        iov: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let result = Pin::new(self.io()?).poll_write_vectored(cx, iov);
        self.returned.observe(&result, EndFailure::Write);
        result
    }
    fn is_write_vectored(&self) -> bool {
        self.io.as_ref().is_some_and(AsyncWrite::is_write_vectored)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let result = Pin::new(self.io()?).poll_flush(cx);
        self.returned.observe(&result, EndFailure::Write);
        result
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let result = Pin::new(self.io()?).poll_shutdown(cx);
        self.returned.observe(&result, EndFailure::Shutdown);
        result
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[tokio::test(start_paused = true)]
    async fn carrier_end_reports_the_direction_and_preserves_a_parked_read() {
        for trailing in [false, true] {
            let (local, mut peer) = tokio::io::duplex(32);
            let (mut loan, owner) = Returned::lend(local, false);
            let mut byte = [0];
            tokio::select! {
                biased;
                _ = loan.read(&mut byte) => panic!("peer has not sent anything"),
                () = std::future::ready(()) => {}
            }
            assert!(!owner.ended());
            drop(loan);
            assert!(owner.ended());
            if trailing {
                peer.write_all(&[1]).await.expect("late byte");
            }
            let result = owner.finish(Instant::now() + Duration::from_secs(5)).await;
            let expected = if trailing {
                io::ErrorKind::InvalidData
            } else {
                io::ErrorKind::TimedOut
            };
            assert_eq!(result, Err(EndFailure::Read(expected)));
            assert_eq!(peer.read(&mut byte).await.expect("write half closed"), 0);
        }
    }
}
