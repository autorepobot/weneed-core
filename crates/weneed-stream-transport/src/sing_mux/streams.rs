// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::opening::{Opening, Response};
use super::{
    AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, Buf, BytesMut, Context, Destination, Pin,
    Poll, ReadBuf, STREAM_STATUS_SUCCESS, StreamRequest, decode_socks_addr_slice,
    encode_socks_addr, encode_stream_error_response, io,
};
use bytes::Bytes;
use std::task::ready;

pub trait MuxSubStream: AsyncRead + AsyncWrite + Unpin + Send + 'static {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send + 'static> MuxSubStream for T {}

/// A client substream with an ordered request prefix and response status.
pub struct SingMuxClientStream<S> {
    pub(super) inner: S,
    opening: Opening,
    response: Response,
}

impl<S> SingMuxClientStream<S> {
    /// # Errors
    /// Returns an error if the stream request cannot be encoded.
    pub fn new(inner: S, request: &StreamRequest) -> io::Result<Self> {
        Self::new_with_preferred_write_chunk(inner, request, None)
    }

    /// # Errors
    /// Returns an error if the stream request cannot be encoded.
    pub fn new_with_preferred_write_chunk(
        inner: S,
        request: &StreamRequest,
        preferred_write_chunk: Option<usize>,
    ) -> io::Result<Self> {
        Ok(Self {
            inner,
            opening: Opening::new(request.encode()?.into(), preferred_write_chunk),
            response: Response::default(),
        })
    }

    /// Steady-state hint. A split relay may cache it for the whole session.
    #[must_use]
    pub const fn preferred_write_chunk(&self) -> Option<usize> {
        self.opening.preferred()
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncRead for SingMuxClientStream<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        let this = self.get_mut();
        if this.opening.awaiting_flush() {
            ready!(this.opening.poll_flush(Pin::new(&mut this.inner), cx))?;
        }
        ready!(this.response.poll(&mut this.inner, cx))?;
        Pin::new(&mut this.inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for SingMuxClientStream<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        this.response.check()?;
        this.opening.poll_write(&mut this.inner, cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        this.opening.poll_flush(Pin::new(&mut this.inner), cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        ready!(self.as_mut().poll_flush(cx))?;
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// A server substream starts with one success status or a terminal refusal.
pub struct SingMuxServerStream<S> {
    pub(super) inner: S,
    opening: Opening,
}

impl<S: AsyncWrite + Unpin> SingMuxServerStream<S> {
    pub fn new(inner: S) -> Self {
        Self::new_with_preferred_write_chunk(inner, None)
    }

    pub fn new_with_preferred_write_chunk(inner: S, preferred_write_chunk: Option<usize>) -> Self {
        Self {
            inner,
            opening: Opening::new(
                Bytes::from_static(&[STREAM_STATUS_SUCCESS]),
                preferred_write_chunk,
            ),
        }
    }

    #[must_use]
    pub const fn preferred_write_chunk(&self) -> Option<usize> {
        self.opening.preferred()
    }

    /// # Errors
    /// Returns any error while writing or flushing the status.
    pub async fn send_success(&mut self) -> io::Result<()> {
        if self.opening.awaiting_flush() {
            self.flush().await?;
        }
        Ok(())
    }

    /// # Errors
    /// Finishes shutdown even on rejection failure and returns the first error.
    pub async fn send_error_and_close(mut self, message: &str) -> io::Result<()> {
        let result = if self.opening.unsent() {
            let bytes = encode_stream_error_response(message);
            match self.inner.write_all(&bytes).await {
                Ok(()) => self.inner.flush().await,
                Err(error) => Err(error),
            }
        } else {
            Ok(())
        };
        let closed = self.inner.shutdown().await;
        result.and(closed)
    }
}

impl<S: AsyncWrite + Unpin> weneed_platform_net::RecordPlaintextBudget for SingMuxServerStream<S> {
    fn preferred_write_chunk(&self) -> Option<usize> {
        self.opening.preferred()
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for SingMuxServerStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for SingMuxServerStream<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        this.opening.poll_write(&mut this.inner, cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        this.opening.poll_flush(Pin::new(&mut this.inner), cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        ready!(self.as_mut().poll_flush(cx))?;
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// UDP packet codec over an opened `sing-mux` sub-stream (either fixed-dest or `packetAddr`).
pub struct SingMuxUdpStream<S> {
    pub(super) inner: S,
    pub(super) packet_addr: bool,
    pub(super) fixed_dest: Destination,
    pub(super) read_buf: BytesMut,
    pub(super) eof: bool,
}

impl<S: AsyncRead + AsyncWrite + Unpin> SingMuxUdpStream<S> {
    pub fn new(inner: S, packet_addr: bool, fixed_dest: Destination) -> Self {
        Self {
            inner,
            packet_addr,
            fixed_dest,
            read_buf: BytesMut::with_capacity(8192),
            eof: false,
        }
    }

    /// Keep framing state with the reader. A blocked packet flush must not
    /// prevent a server from observing request EOF on the same substream.
    #[must_use]
    pub fn into_split(
        self,
    ) -> (
        SingMuxUdpStream<tokio::io::ReadHalf<S>>,
        SingMuxUdpStream<tokio::io::WriteHalf<S>>,
    ) {
        let (input, output) = tokio::io::split(self.inner);
        (
            SingMuxUdpStream {
                inner: input,
                packet_addr: self.packet_addr,
                fixed_dest: self.fixed_dest.clone(),
                read_buf: self.read_buf,
                eof: self.eof,
            },
            SingMuxUdpStream {
                inner: output,
                packet_addr: self.packet_addr,
                fixed_dest: self.fixed_dest,
                read_buf: BytesMut::new(),
                eof: false,
            },
        )
    }
}

impl<S: AsyncWrite + Unpin> SingMuxUdpStream<S> {
    /// # Errors
    ///
    /// Returns an `io::Error` if the underlying transport, framing, or I/O operation fails.
    pub async fn send_packet(
        &mut self,
        dest: &Destination,
        payload: &[u8],
    ) -> io::Result<()> {
        let len_u16 = u16::try_from(payload.len())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "UDP datagram exceeds 65535"))?;
        let mut frame = Vec::with_capacity(64 + payload.len());
        if self.packet_addr {
            encode_socks_addr(&mut frame, dest)?;
        }
        frame.extend_from_slice(&len_u16.to_be_bytes());
        frame.extend_from_slice(payload);
        self.inner.write_all(&frame).await?;
        self.inner.flush().await
    }
}

impl<S: AsyncRead + Unpin> SingMuxUdpStream<S> {
    /// # Errors
    ///
    /// Returns an `io::Error` if the underlying transport, framing, or I/O operation fails.
    pub async fn recv_packet(&mut self) -> io::Result<Option<(Destination, Vec<u8>)>> {
        loop {
            if let Some(parsed) = self.try_parse_frame()? {
                return Ok(Some(parsed));
            }
            if self.eof {
                if self.read_buf.is_empty() {
                    return Ok(None);
                }
                return Err(io::Error::from(io::ErrorKind::UnexpectedEof));
            }
            let n = self.inner.read_buf(&mut self.read_buf).await?;
            if n == 0 {
                self.eof = true;
            }
        }
    }

    pub(super) fn try_parse_frame(&mut self) -> io::Result<Option<(Destination, Vec<u8>)>> {
        if self.packet_addr {
            let (dest, addr_len) = match decode_socks_addr_slice(&self.read_buf) {
                Ok(v) => v,
                Err(err) if err.kind() == io::ErrorKind::UnexpectedEof => return Ok(None),
                Err(err) => return Err(err),
            };
            let Some(&len_bytes) = self.read_buf.get(addr_len..).and_then(|s| s.first_chunk::<2>()) else {
                return Ok(None);
            };
            let len = usize::from(u16::from_be_bytes(len_bytes));
            let total = addr_len + 2 + len;
            if self.read_buf.len() < total {
                return Ok(None);
            }
            self.read_buf.advance(addr_len + 2);
            let payload = self.read_buf.split_to(len).to_vec();
            return Ok(Some((dest, payload)));
        }

        let Some(&len_bytes) = self.read_buf.first_chunk::<2>() else {
            return Ok(None);
        };
        let len = usize::from(u16::from_be_bytes(len_bytes));
        if self.read_buf.len() < 2 + len {
            return Ok(None);
        }
        self.read_buf.advance(2);
        let payload = self.read_buf.split_to(len).to_vec();
        Ok(Some((self.fixed_dest.clone(), payload)))
    }
}

