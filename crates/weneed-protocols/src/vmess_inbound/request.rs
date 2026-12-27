// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! A single decoder owns the end of the `VMess` request for byte streams,
//! multiplexed carriers and datagram associations.

use std::collections::VecDeque;
use std::io;
use std::pin::Pin;
use std::task::{Context, Poll, ready};
#[cfg(feature = "udp-relay")]
use tokio::io::AsyncReadExt;
use tokio::io::{AsyncRead, ReadBuf};
use weneed_vmess_wire::BodyDecoder;

#[cfg(all(test, feature = "transport-xhttp"))]
#[path = "../unit_tests/vmess_upload_end.rs"]
mod xhttp_upload_end;

/// Bound immediately after header authentication, before command dispatch.
/// Every command therefore carries the same protocol-end notification.
pub(super) struct RequestDecoder {
    pub(super) codec: BodyDecoder,
    #[cfg(feature = "transport-xhttp")]
    pub(super) boundary: Option<weneed_xhttp::upload_boundary::UploadBoundary>,
}

pub(super) struct VmessServerReadHalf<R> {
    #[cfg(feature = "transport-xhttp")]
    upload_boundary: Option<weneed_xhttp::upload_boundary::UploadBoundary>,
    inner: R,
    decoder: BodyDecoder,
    chunks: VecDeque<Vec<u8>>,
    front_offset: usize,
    raw_buf: Vec<u8>,
    eof: bool,
    #[cfg(feature = "transport-ws")]
    frame_order: Option<crate::ws_transport::WsDeadlineHandle>,
}

impl<R: AsyncRead + Unpin> VmessServerReadHalf<R> {
    pub(super) fn new(inner: R, decoder: RequestDecoder) -> Self {
        Self {
            #[cfg(feature = "transport-xhttp")]
            upload_boundary: decoder.boundary,
            inner,
            decoder: decoder.codec,
            chunks: VecDeque::new(),
            front_offset: 0,
            raw_buf: vec![0u8; 8192],
            eof: false,
            #[cfg(feature = "transport-ws")]
            frame_order: None,
        }
    }

    #[cfg(feature = "transport-ws")]
    pub(super) fn track_close(&mut self, order: Option<crate::ws_transport::WsDeadlineHandle>) {
        self.frame_order = order;
    }

    /// Notify the HTTP body owner as soon as the terminal is decoded. Return
    /// already verified data before surfacing a sticky error on the next read.
    fn poll_frames(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while self.chunks.is_empty() {
            if self.decoder.saw_trailing_bytes() {
                return Poll::Ready(Err(trailing_data()));
            }
            if self.eof || self.decoder.is_terminated() {
                #[cfg(feature = "transport-xhttp")]
                if self
                    .upload_boundary
                    .as_ref()
                    .is_some_and(weneed_xhttp::upload_boundary::UploadBoundary::has_trailing_data)
                {
                    return Poll::Ready(Err(trailing_data()));
                }
                #[cfg(feature = "transport-ws")]
                if self.decoder.is_terminated()
                    && let Some(order) = self.frame_order.take()
                {
                    order.received_terminal();
                }
                break;
            }
            let mut buffer = ReadBuf::new(&mut self.raw_buf);
            ready!(Pin::new(&mut self.inner).poll_read(cx, &mut buffer))?;
            if buffer.filled().is_empty() {
                self.decoder
                    .finish()
                    .map_err(|e| io::Error::new(io::ErrorKind::UnexpectedEof, e))?;
                self.eof = true;
                break;
            }
            let frames = self
                .decoder
                .decode(buffer.filled())
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
            self.chunks.extend(frames);
            #[cfg(feature = "transport-xhttp")]
            if self.decoder.is_terminated()
                && let Some(boundary) = &self.upload_boundary
            {
                if self.decoder.saw_trailing_bytes() {
                    boundary.reject_trailing();
                } else {
                    boundary.protocol_finished();
                }
            }
        }
        Poll::Ready(Ok(()))
    }

    /// Keep accepting late replies until the entire carrier closes or the
    /// association times out. The `VMess` terminal ends only the upload.
    #[cfg(feature = "udp-relay")]
    pub(super) async fn read_datagram_or_close(
        &mut self,
        up_done: bool,
    ) -> io::Result<Option<Vec<u8>>> {
        if !up_done {
            return self.read_packet().await;
        }
        if self.inner.read(&mut [0; 1]).await? != 0 {
            return Err(trailing_data());
        }
        Ok(None)
    }

    #[cfg(feature = "udp-relay")]
    async fn read_packet(&mut self) -> io::Result<Option<Vec<u8>>> {
        std::future::poll_fn(|cx| self.poll_frames(cx)).await?;
        let Some(mut packet) = self.chunks.pop_front() else {
            #[cfg(feature = "transport-xhttp")]
            if let Some(boundary) = &self.upload_boundary {
                boundary.datagrams_consumed();
            }
            return Ok(None);
        };
        if self.front_offset > 0 {
            packet.drain(..self.front_offset);
            self.front_offset = 0;
        }
        Ok(Some(packet))
    }
}

fn trailing_data() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "data after VMess terminal")
}

impl<R: AsyncRead + Unpin> AsyncRead for VmessServerReadHalf<R> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        out: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if out.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        let this = &mut *self;
        ready!(this.poll_frames(cx))?;
        if let Some(front) = this.chunks.front() {
            let avail = front.get(this.front_offset..).unwrap_or(&[]);
            let to_copy = avail.len().min(out.remaining());
            if let Some(chunk) = avail.get(..to_copy) {
                out.put_slice(chunk);
            }
            this.front_offset += to_copy;
            if this.front_offset >= front.len() {
                this.chunks.pop_front();
                this.front_offset = 0;
            }
        }
        Poll::Ready(Ok(()))
    }
}
