// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::io::{self, IoSlice};
use std::ops::Deref;
use std::pin::Pin;
use std::task::{Context, Poll};

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use crate::connection_budget::ConnectionPermit;

/// Owns one OS socket and the instance's physical socket reservation.
#[derive(Debug)]
pub struct OutboundSocket<S, P = Option<ConnectionPermit>> {
    socket: S,
    permit: P,
}

impl<S, P> OutboundSocket<S, P> {
    pub const fn new(socket: S, permit: P) -> Self {
        Self { socket, permit }
    }

    pub const fn permit(&self) -> &P {
        &self.permit
    }

    pub fn into_parts(self) -> (P, S) {
        (self.permit, self.socket)
    }

    /// Transforms the inner socket via `register` while preserving its permit ownership.
    ///
    /// # Errors
    /// Propagates any error returned by `register`.
    pub fn map<T, E>(
        self,
        register: impl FnOnce(S) -> Result<T, E>,
    ) -> Result<OutboundSocket<T, P>, E> {
        let Self { socket, permit } = self;
        register(socket).map(|socket| OutboundSocket::new(socket, permit))
    }
}

impl<S, P> Deref for OutboundSocket<S, P> {
    type Target = S;

    fn deref(&self) -> &S {
        &self.socket
    }
}

impl<S: AsyncRead + Unpin, P: Unpin> AsyncRead for OutboundSocket<S, P> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().socket).poll_read(cx, buffer)
    }
}

impl<S: AsyncWrite + Unpin, P: Unpin> AsyncWrite for OutboundSocket<S, P> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().socket).poll_write(cx, bytes)
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buffers: &[IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().socket).poll_write_vectored(cx, buffers)
    }

    fn is_write_vectored(&self) -> bool {
        self.socket.is_write_vectored()
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().socket).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().socket).poll_shutdown(cx)
    }
}

impl<S: crate::RecordPlaintextBudget, P> crate::RecordPlaintextBudget for OutboundSocket<S, P> {
    fn effective_max_plaintext(&self) -> Option<usize> {
        self.socket.effective_max_plaintext()
    }

    fn preferred_write_chunk(&self) -> Option<usize> {
        self.socket.preferred_write_chunk()
    }
}
