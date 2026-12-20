// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::{AsyncRead, AsyncWrite, StreamRequest, io, Pin, Context, ReadBuf, Poll, STREAM_STATUS_SUCCESS, STREAM_STATUS_ERROR, MAX_STREAM_ERROR_LEN, AsyncWriteExt, encode_stream_error_response, Destination, BytesMut, encode_socks_addr, AsyncReadExt, decode_socks_addr_slice, Buf, SendStream, Bytes, RecvStream, Future, H2_MAX_FRAME_SIZE};

pub trait MuxSubStream: AsyncRead + AsyncWrite + Unpin + Send + 'static {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send + 'static> MuxSubStream for T {}

/// Wraps a raw sub-stream on the client side: coalesces `StreamRequest` onto the first write
/// (or flushes it before reading if server-speaks-first) and validates `StreamResponse` on read.
pub struct SingMuxClientStream<S> {
    pub(super) inner: S,
    pub(super) pending_request: Vec<u8>,
    pub(super) req_pos: usize,
    pub(super) resp_state: ClientRespState,
    pub(super) resp_len: usize,
    pub(super) resp_shift: u32,
    pub(super) resp_err: Vec<u8>,
    pub(super) flushing_req_in_read: bool,
    pub(super) preferred_write_chunk: Option<usize>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum ClientRespState {
    AwaitingStatus,
    ReadingErrorLen,
    ReadingErrorMsg,
    Ready,
}

impl<S> SingMuxClientStream<S> {
    /// # Errors
    ///
    /// Returns an `io::Error` if the underlying transport, framing, or I/O operation fails.
    pub fn new(inner: S, request: &StreamRequest) -> io::Result<Self> {
        Self::new_with_preferred_write_chunk(inner, request, None)
    }

    /// # Errors
    ///
    /// Returns an `io::Error` if the underlying transport, framing, or I/O operation fails.
    pub fn new_with_preferred_write_chunk(
        inner: S,
        request: &StreamRequest,
        preferred_write_chunk: Option<usize>,
    ) -> io::Result<Self> {
        Ok(Self {
            inner,
            pending_request: request.encode()?,
            req_pos: 0,
            resp_state: ClientRespState::AwaitingStatus,
            resp_len: 0,
            resp_shift: 0,
            resp_err: Vec::new(),
            flushing_req_in_read: false,
            preferred_write_chunk,
        })
    }

    #[must_use]
    pub const fn preferred_write_chunk(&self) -> Option<usize> {
        self.preferred_write_chunk
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncRead for SingMuxClientStream<S> {
    #[allow(
        clippy::too_many_lines,
        reason = "Keep client stream status-header decoding, buffered drain, and inner read state machine in one poll"
    )]
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = &mut *self;
        if this.req_pos < this.pending_request.len() {
            this.flushing_req_in_read = true;
            while let Some(pending) = this.pending_request.get(this.req_pos..)
                && !pending.is_empty()
            {
                match Pin::new(&mut this.inner).poll_write(cx, pending) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
                    Poll::Ready(Ok(0)) => {
                        return Poll::Ready(Err(io::Error::from(io::ErrorKind::WriteZero)));
                    }
                    Poll::Ready(Ok(n)) => this.req_pos += n,
                }
            }
            if let Poll::Ready(res) = Pin::new(&mut this.inner).poll_flush(cx) {
                res?;
            } else {
                return Poll::Pending;
            }
            this.flushing_req_in_read = false;
        } else if this.flushing_req_in_read {
            if let Poll::Ready(res) = Pin::new(&mut this.inner).poll_flush(cx) {
                res?;
            } else {
                return Poll::Pending;
            }
            this.flushing_req_in_read = false;
        }

        loop {
            match this.resp_state {
                ClientRespState::Ready => return Pin::new(&mut this.inner).poll_read(cx, buf),
                ClientRespState::AwaitingStatus => {
                    let mut one = [0u8; 1];
                    let mut sub = ReadBuf::new(&mut one);
                    match Pin::new(&mut this.inner).poll_read(cx, &mut sub) {
                        Poll::Pending => return Poll::Pending,
                        Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
                        Poll::Ready(Ok(())) => {
                            if sub.filled().is_empty() {
                                return Poll::Ready(Err(io::Error::from(
                                    io::ErrorKind::UnexpectedEof,
                                )));
                            }
                            match one[0] {
                                STREAM_STATUS_SUCCESS => {
                                    this.resp_state = ClientRespState::Ready;
                                }
                                STREAM_STATUS_ERROR => {
                                    this.resp_state = ClientRespState::ReadingErrorLen;
                                    this.resp_len = 0;
                                    this.resp_shift = 0;
                                }
                                _ => {
                                    return Poll::Ready(Err(io::Error::new(
                                        io::ErrorKind::InvalidData,
                                        "unknown sing-mux stream response status",
                                    )));
                                }
                            }
                        }
                    }
                }
                ClientRespState::ReadingErrorLen => {
                    let mut one = [0u8; 1];
                    let mut sub = ReadBuf::new(&mut one);
                    match Pin::new(&mut this.inner).poll_read(cx, &mut sub) {
                        Poll::Pending => return Poll::Pending,
                        Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
                        Poll::Ready(Ok(())) => {
                            if sub.filled().is_empty() {
                                return Poll::Ready(Err(io::Error::from(
                                    io::ErrorKind::UnexpectedEof,
                                )));
                            }
                            let b = one[0];
                            if this.resp_shift >= 14 {
                                return Poll::Ready(Err(io::Error::new(
                                    io::ErrorKind::InvalidData,
                                    "sing-mux error length exceeds bound",
                                )));
                            }
                            this.resp_len |= usize::from(b & 0x7f) << this.resp_shift;
                            this.resp_shift += 7;
                            if b & 0x80 == 0 {
                                if this.resp_len > MAX_STREAM_ERROR_LEN {
                                    return Poll::Ready(Err(io::Error::new(
                                        io::ErrorKind::InvalidData,
                                        "sing-mux error message too long",
                                    )));
                                }
                                this.resp_err.clear();
                                this.resp_state = ClientRespState::ReadingErrorMsg;
                            }
                        }
                    }
                }
                ClientRespState::ReadingErrorMsg => {
                    if this.resp_err.len() == this.resp_len {
                        let msg = String::from_utf8_lossy(&this.resp_err).into_owned();
                        return Poll::Ready(Err(io::Error::other(format!(
                            "sing-mux remote error: {msg}"
                        ))));
                    }
                    let rem = this.resp_len - this.resp_err.len();
                    let mut tmp = [0u8; 512];
                    let take = rem.min(tmp.len());
                    let Some(slice) = tmp.get_mut(..take) else {
                        return Poll::Ready(Ok(()));
                    };
                    let mut sub = ReadBuf::new(slice);
                    match Pin::new(&mut this.inner).poll_read(cx, &mut sub) {
                        Poll::Pending => return Poll::Pending,
                        Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
                        Poll::Ready(Ok(())) => {
                            let filled = sub.filled();
                            if filled.is_empty() {
                                return Poll::Ready(Err(io::Error::from(
                                    io::ErrorKind::UnexpectedEof,
                                )));
                            }
                            this.resp_err.extend_from_slice(filled);
                        }
                    }
                }
            }
        }
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for SingMuxClientStream<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = &mut *self;
        if let Some(pending) = this.pending_request.get(this.req_pos..)
            && !pending.is_empty()
        {
            let mut combined = Vec::with_capacity(pending.len() + buf.len());
            combined.extend_from_slice(pending);
            combined.extend_from_slice(buf);
            let req_rem = pending.len();
            return match Pin::new(&mut this.inner).poll_write(cx, &combined) {
                Poll::Pending => Poll::Pending,
                Poll::Ready(Err(err)) => Poll::Ready(Err(err)),
                Poll::Ready(Ok(0)) => Poll::Ready(Err(io::Error::from(io::ErrorKind::WriteZero))),
                Poll::Ready(Ok(n)) => {
                    if n <= req_rem {
                        this.req_pos += n;
                        // Ensure we drive until at least 1 payload byte enters if buf wasn't empty.
                        if buf.is_empty() {
                            return Poll::Ready(Ok(0));
                        }
                        cx.waker().wake_by_ref();
                        Poll::Pending
                    } else {
                        this.req_pos = this.pending_request.len();
                        Poll::Ready(Ok(n - req_rem))
                    }
                }
            };
        }
        Pin::new(&mut this.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = &mut *self;
        while let Some(pending) = this.pending_request.get(this.req_pos..)
            && !pending.is_empty()
        {
            match Pin::new(&mut this.inner).poll_write(cx, pending) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::from(io::ErrorKind::WriteZero)));
                }
                Poll::Ready(Ok(n)) => this.req_pos += n,
            }
        }
        Pin::new(&mut this.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if let Poll::Ready(res) = self.as_mut().poll_flush(cx) {
            if res.is_err() {
                return Poll::Ready(res);
            }
        } else {
            return Poll::Pending;
        }
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// Server sub-stream wrapper that sends `STATUS_SUCCESS` (`[0x00]`) before or coalesced with
/// the first outbound write, or sends a typed error before closing.
pub struct SingMuxServerStream<S> {
    pub(super) inner: S,
    pub(super) status_sent: bool,
    pub(super) status_pos: usize,
    pub(super) pending_status: Vec<u8>,
    pub(super) preferred_write_chunk: Option<usize>,
}

impl<S: AsyncWrite + Unpin> SingMuxServerStream<S> {
    pub fn new(inner: S) -> Self {
        Self::new_with_preferred_write_chunk(inner, None)
    }

    pub fn new_with_preferred_write_chunk(inner: S, preferred_write_chunk: Option<usize>) -> Self {
        Self {
            inner,
            status_sent: false,
            status_pos: 0,
            pending_status: vec![STREAM_STATUS_SUCCESS],
            preferred_write_chunk,
        }
    }

    #[must_use]
    pub const fn preferred_write_chunk(&self) -> Option<usize> {
        self.preferred_write_chunk
    }

    /// # Errors
    ///
    /// Returns an `io::Error` if the underlying transport, framing, or I/O operation fails.
    pub async fn send_success(&mut self) -> io::Result<()> {
        if !self.status_sent {
            if let Some(pending) = self.pending_status.get(self.status_pos..) {
                self.inner.write_all(pending).await?;
            }
            self.status_pos = self.pending_status.len();
            self.status_sent = true;
            self.inner.flush().await?;
        }
        Ok(())
    }

    /// # Errors
    ///
    /// Returns an `io::Error` if the underlying transport, framing, or I/O operation fails.
    pub async fn send_error_and_close(mut self, message: &str) -> io::Result<()> {
        if !self.status_sent {
            let err_bytes = encode_stream_error_response(message);
            let _ = self.inner.write_all(&err_bytes).await;
            let _ = self.inner.flush().await;
            self.status_sent = true;
        }
        self.inner.shutdown().await
    }
}

impl<S: AsyncWrite + Unpin> weneed_platform_net::RecordPlaintextBudget for SingMuxServerStream<S> {
    fn preferred_write_chunk(&self) -> Option<usize> {
        self.preferred_write_chunk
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
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = &mut *self;
        if !this.status_sent {
            let pending = this.pending_status.get(this.status_pos..).unwrap_or(&[]);
            let mut combined = Vec::with_capacity(pending.len() + buf.len());
            combined.extend_from_slice(pending);
            combined.extend_from_slice(buf);
            let rem = pending.len();
            return match Pin::new(&mut this.inner).poll_write(cx, &combined) {
                Poll::Pending => Poll::Pending,
                Poll::Ready(Err(err)) => Poll::Ready(Err(err)),
                Poll::Ready(Ok(0)) => Poll::Ready(Err(io::Error::from(io::ErrorKind::WriteZero))),
                Poll::Ready(Ok(n)) => {
                    if n <= rem {
                        this.status_pos += n;
                        if buf.is_empty() {
                            return Poll::Ready(Ok(0));
                        }
                        cx.waker().wake_by_ref();
                        Poll::Pending
                    } else {
                        this.status_pos = this.pending_status.len();
                        this.status_sent = true;
                        Poll::Ready(Ok(n - rem))
                    }
                }
            };
        }
        Pin::new(&mut this.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = &mut *self;
        if !this.status_sent {
            while let Some(pending) = this.pending_status.get(this.status_pos..)
                && !pending.is_empty()
            {
                match Pin::new(&mut this.inner).poll_write(cx, pending) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
                    Poll::Ready(Ok(0)) => {
                        return Poll::Ready(Err(io::Error::from(io::ErrorKind::WriteZero)));
                    }
                    Poll::Ready(Ok(n)) => this.status_pos += n,
                }
            }
            this.status_sent = true;
        }
        Pin::new(&mut this.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if let Poll::Ready(res) = self.as_mut().poll_flush(cx) {
            if res.is_err() {
                return Poll::Ready(res);
            }
        } else {
            return Poll::Pending;
        }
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

// ============================================================================
// H2Mux (HTTP/2 carrier)
// ============================================================================

pub(super) struct H2ClientStreamIo {
    pub(super) send: SendStream<Bytes>,
    pub(super) state: H2ClientRecvState,
    pub(super) recv_buf: Bytes,
    pub(super) recv_eof: bool,
    pub(super) send_closed: bool,
}

pub(super) enum H2ClientRecvState {
    AwaitingHeaders(h2::client::ResponseFuture),
    Ready(RecvStream),
    Done,
}

impl H2ClientStreamIo {
    pub(super) fn new(send: SendStream<Bytes>, response: h2::client::ResponseFuture) -> Self {
        Self {
            send,
            state: H2ClientRecvState::AwaitingHeaders(response),
            recv_buf: Bytes::new(),
            recv_eof: false,
            send_closed: false,
        }
    }
}

impl AsyncRead for H2ClientStreamIo {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = &mut *self;
        loop {
            if !this.recv_buf.is_empty() {
                let take = this.recv_buf.len().min(buf.remaining());
                if let Some(chunk) = this.recv_buf.get(..take) {
                    buf.put_slice(chunk);
                }
                this.recv_buf.advance(take);
                return Poll::Ready(Ok(()));
            }
            if this.recv_eof {
                return Poll::Ready(Ok(()));
            }
            match &mut this.state {
                H2ClientRecvState::Done => {
                    this.recv_eof = true;
                    return Poll::Ready(Ok(()));
                }
                H2ClientRecvState::AwaitingHeaders(resp_fut) => {
                    match Pin::new(resp_fut).poll(cx) {
                        Poll::Pending => return Poll::Pending,
                        Poll::Ready(Err(err)) => {
                            this.state = H2ClientRecvState::Done;
                            return Poll::Ready(Err(io::Error::other(format!(
                                "h2mux response failed: {err}"
                            ))));
                        }
                        Poll::Ready(Ok(resp)) => {
                            if resp.status() != http::StatusCode::OK {
                                this.state = H2ClientRecvState::Done;
                                return Poll::Ready(Err(io::Error::new(
                                    io::ErrorKind::InvalidData,
                                    format!("h2mux rejected stream status {}", resp.status()),
                                )));
                            }
                            this.state = H2ClientRecvState::Ready(resp.into_body());
                        }
                    }
                }
                H2ClientRecvState::Ready(recv) => match recv.poll_data(cx) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(None) => {
                        this.recv_eof = true;
                        this.state = H2ClientRecvState::Done;
                        return Poll::Ready(Ok(()));
                    }
                    Poll::Ready(Some(Err(err))) => {
                        this.state = H2ClientRecvState::Done;
                        return Poll::Ready(Err(map_h2_error(&err)));
                    }
                    Poll::Ready(Some(Ok(chunk))) => {
                        let len = chunk.len();
                        let _ = recv.flow_control().release_capacity(len);
                        if !chunk.is_empty() {
                            this.recv_buf = chunk;
                        }
                    }
                },
            }
        }
    }
}

impl AsyncWrite for H2ClientStreamIo {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let closed = self.send_closed;
        poll_h2_send_write(&mut self.send, closed, cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if !self.send_closed {
            self.send_closed = true;
            let _ = self.send.send_data(Bytes::new(), true);
        }
        Poll::Ready(Ok(()))
    }
}

pub(super) struct H2ServerStreamIo {
    pub(super) send: SendStream<Bytes>,
    pub(super) recv: RecvStream,
    pub(super) recv_buf: Bytes,
    pub(super) recv_eof: bool,
    pub(super) send_closed: bool,
}

impl H2ServerStreamIo {
    pub(super) fn new(send: SendStream<Bytes>, recv: RecvStream) -> Self {
        Self {
            send,
            recv,
            recv_buf: Bytes::new(),
            recv_eof: false,
            send_closed: false,
        }
    }
}

impl AsyncRead for H2ServerStreamIo {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = &mut *self;
        loop {
            if !this.recv_buf.is_empty() {
                let take = this.recv_buf.len().min(buf.remaining());
                if let Some(chunk) = this.recv_buf.get(..take) {
                    buf.put_slice(chunk);
                }
                this.recv_buf.advance(take);
                return Poll::Ready(Ok(()));
            }
            if this.recv_eof {
                return Poll::Ready(Ok(()));
            }
            match this.recv.poll_data(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(None) => {
                    this.recv_eof = true;
                    return Poll::Ready(Ok(()));
                }
                Poll::Ready(Some(Err(err))) => return Poll::Ready(Err(map_h2_error(&err))),
                Poll::Ready(Some(Ok(chunk))) => {
                    let len = chunk.len();
                    let _ = this.recv.flow_control().release_capacity(len);
                    if !chunk.is_empty() {
                        this.recv_buf = chunk;
                    }
                }
            }
        }
    }
}

impl AsyncWrite for H2ServerStreamIo {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let closed = self.send_closed;
        poll_h2_send_write(&mut self.send, closed, cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if !self.send_closed {
            self.send_closed = true;
            let _ = self.send.send_data(Bytes::new(), true);
        }
        Poll::Ready(Ok(()))
    }
}

pub(super) fn poll_h2_send_write(
    send: &mut SendStream<Bytes>,
    send_closed: bool,
    cx: &mut Context<'_>,
    buf: &[u8],
) -> Poll<io::Result<usize>> {
    if send_closed {
        return Poll::Ready(Err(io::Error::from(io::ErrorKind::BrokenPipe)));
    }
    if buf.is_empty() {
        return Poll::Ready(Ok(0));
    }
    let max_chunk = usize::try_from(H2_MAX_FRAME_SIZE).unwrap_or(16384);
    let wanted = buf.len().min(max_chunk);
    send.reserve_capacity(wanted);
    match send.poll_capacity(cx) {
        Poll::Pending => Poll::Pending,
        Poll::Ready(None) => Poll::Ready(Err(io::Error::from(io::ErrorKind::BrokenPipe))),
        Poll::Ready(Some(Err(err))) => Poll::Ready(Err(map_h2_error(&err))),
        Poll::Ready(Some(Ok(cap))) => {
            if cap == 0 {
                cx.waker().wake_by_ref();
                return Poll::Pending;
            }
            let take = buf.len().min(cap).min(max_chunk);
            send.send_data(Bytes::copy_from_slice(buf.get(..take).unwrap_or(buf)), false)
                .map_err(|err| map_h2_error(&err))?;
            Poll::Ready(Ok(take))
        }
    }
}

pub(super) fn map_h2_error(err: &h2::Error) -> io::Error {
    if err.is_io()
        && let Some(kind) = err.get_io().map(io::Error::kind)
    {
        return io::Error::new(kind, format!("h2mux stream error: {err}"));
    }
    if err.is_reset() {
        return io::Error::new(
            io::ErrorKind::ConnectionReset,
            format!("h2mux stream reset: {err}"),
        );
    }
    io::Error::other(format!("h2mux error: {err}"))
}

// ============================================================================
// Smux (v1 / v2)
// ============================================================================

