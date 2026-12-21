// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! TLS shutdown for streams with two authenticated application terminals.
//! The first mKCP CLOSE withdraws the peer's write admission. Exchange both
//! TLS alerts before allowing that signal to leave the session.

use std::io;
use std::pin::Pin;
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};
use std::task::{Context, Poll, ready};

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use weneed_stream_transport::reality_async::{RustlsAsyncStream, RustlsTlsConnection};

/// Poll only after both application directions finished. The caller owns the
/// retirement deadline and cancellation. Never accept trailing application data.
pub(crate) fn poll_retire<C: RustlsTlsConnection + Unpin, IO: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut RustlsAsyncStream<C, IO>,
    cx: &mut Context<'_>,
) -> Poll<io::Result<()>> {
    ready!(stream.poll_flush_close_notify(cx))?;
    let mut byte = [0];
    let mut buf = ReadBuf::new(&mut byte);
    ready!(Pin::new(&mut *stream).poll_read(cx, &mut buf))?;
    if !buf.filled().is_empty() {
        return Poll::Ready(Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "data after the authenticated stream terminal",
        )));
    }
    if stream.closure_snapshot().peer_close_notify_at.is_none() {
        return Poll::Ready(Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "mKCP closed before the peer TLS notification",
        )));
    }
    Pin::new(stream).poll_shutdown(cx)
}

pub(crate) type Accepted = RustlsAsyncStream<rustls::ServerConnection, super::Stream>;

/// The authenticated command and cipher are only known after the handshake.
/// Other users of this listener retain the ordinary TLS shutdown sequence.
#[derive(Clone, Default)]
pub(crate) struct Retirement(Arc<AtomicBool>);

impl Retirement {
    pub(crate) fn arm(&self) {
        self.0.store(true, Ordering::Release);
    }
}

pub(crate) struct Inbound {
    tls: Accepted,
    retirement: Retirement,
}

impl weneed_platform_net::RecordPlaintextBudget for Inbound {
    fn effective_max_plaintext(&self) -> Option<usize> {
        self.tls.effective_max_plaintext()
    }

    fn preferred_write_chunk(&self) -> Option<usize> {
        weneed_platform_net::RecordPlaintextBudget::preferred_write_chunk(&self.tls)
    }
}

impl Inbound {
    pub(crate) fn new(tls: Accepted) -> (Self, Retirement) {
        let retirement = Retirement::default();
        let io = Self {
            tls,
            retirement: retirement.clone(),
        };
        (io, retirement)
    }
}

impl AsyncRead for Inbound {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        out: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.tls).poll_read(cx, out)
    }
}

impl AsyncWrite for Inbound {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.tls).poll_write(cx, data)
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        slices: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.tls).poll_write_vectored(cx, slices)
    }

    fn is_write_vectored(&self) -> bool {
        self.tls.is_write_vectored()
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.tls).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.retirement.0.load(Ordering::Acquire) {
            poll_retire(&mut self.tls, cx)
        } else {
            Pin::new(&mut self.tls).poll_shutdown(cx)
        }
    }
}
