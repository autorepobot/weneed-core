// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Single-owner progress for the substream request, response and first data.
//! Only the protocol prefix survives a pending write. A future cancelled
//! before an application byte is accepted may retry with a different slice.

use super::wire::{
    MAX_STREAM_ERROR_LEN, SMUX_MAX_FRAME_SIZE, STREAM_STATUS_ERROR, STREAM_STATUS_SUCCESS,
};
use bytes::{Buf, Bytes};
use std::io;
use std::pin::Pin;
use std::task::{Context, Poll, ready};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

pub(super) struct Opening {
    prefix: Bytes,
    preferred: Option<usize>,
    flushing: bool,
}

impl Opening {
    pub(super) fn new(prefix: Bytes, preferred: Option<usize>) -> Self {
        Self {
            prefix,
            preferred,
            flushing: false,
        }
    }

    pub(super) const fn preferred(&self) -> Option<usize> {
        self.preferred
    }

    pub(super) fn unsent(&self) -> bool {
        !self.prefix.is_empty()
    }

    pub(super) fn awaiting_flush(&self) -> bool {
        self.unsent() || self.flushing
    }

    fn offer(&self, size: usize) -> usize {
        self.preferred.map_or(size, |limit| size.min(limit.max(1)))
    }

    fn consume_prefix(&mut self, count: usize) {
        if count == self.prefix.len() {
            // Advancing an empty view would keep its owner alive for the entire stream.
            self.prefix = Bytes::new();
        } else {
            self.prefix.advance(count);
        }
    }

    pub(super) fn poll_write<W: AsyncWrite + Unpin>(
        &mut self,
        writer: &mut W,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        if data.is_empty() {
            return Poll::Ready(Ok(0));
        }
        if self.prefix.is_empty() {
            let n = self.offer(data.len());
            return Pin::new(writer).poll_write(cx, &data[..n]);
        }
        // Cap the temporary copy even for a generic transport with no hint.
        let room = self.offer(SMUX_MAX_FRAME_SIZE);
        let header = room.min(self.prefix.len());
        let body = (room - header).min(data.len());
        let n = if body == 0 {
            ready!(Pin::new(writer).poll_write(cx, &self.prefix[..header]))?
        } else {
            let mut combined = Vec::with_capacity(header + body);
            combined.extend_from_slice(&self.prefix[..header]);
            combined.extend_from_slice(&data[..body]);
            ready!(Pin::new(writer).poll_write(cx, &combined))?
        };
        if n == 0 {
            return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
        }
        if n > header + body {
            return Poll::Ready(Err(io::ErrorKind::InvalidData.into()));
        }
        self.consume_prefix(n.min(header));
        if n <= header {
            self.flushing = true;
            // Progress belonged only to this stream's prefix, not the caller.
            cx.waker().wake_by_ref();
            return Poll::Pending;
        }
        Poll::Ready(Ok(n - header))
    }

    pub(super) fn poll_flush<W: AsyncWrite + Unpin>(
        &mut self,
        mut writer: Pin<&mut W>,
        cx: &mut Context<'_>,
    ) -> Poll<io::Result<()>> {
        if self.unsent() {
            self.flushing = true;
        }
        while !self.prefix.is_empty() {
            let end = self.offer(self.prefix.len());
            let n = ready!(writer.as_mut().poll_write(cx, &self.prefix[..end]))?;
            if n == 0 {
                return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
            }
            if n > end {
                return Poll::Ready(Err(io::ErrorKind::InvalidData.into()));
            }
            self.consume_prefix(n);
        }
        ready!(writer.poll_flush(cx))?;
        self.flushing = false;
        Poll::Ready(Ok(()))
    }
}

#[derive(Default)]
pub(super) enum Response {
    #[default]
    Status,
    Length {
        value: usize,
        shift: u32,
    },
    Detail {
        length: usize,
        bytes: Vec<u8>,
    },
    Ready,
    Failed(io::ErrorKind),
}

impl Response {
    pub(super) fn check(&self) -> io::Result<()> {
        match self {
            Self::Failed(kind) => Err((*kind).into()),
            _ => Ok(()),
        }
    }

    pub(super) fn poll<R: AsyncRead + Unpin>(
        &mut self,
        reader: &mut R,
        cx: &mut Context<'_>,
    ) -> Poll<io::Result<()>> {
        self.check()?;
        if matches!(self, Self::Ready) {
            return Poll::Ready(Ok(()));
        }
        let result = self.decode(reader, cx);
        if let Poll::Ready(Err(error)) = &result
            && !matches!(
                error.kind(),
                io::ErrorKind::Interrupted | io::ErrorKind::WouldBlock
            )
        {
            *self = Self::Failed(error.kind());
        }
        result
    }

    fn decode<R: AsyncRead + Unpin>(
        &mut self,
        reader: &mut R,
        cx: &mut Context<'_>,
    ) -> Poll<io::Result<()>> {
        let mut tmp = [0u8; 512];
        for _ in 0..16 {
            let size = match self {
                Self::Status | Self::Length { .. } => 1,
                Self::Detail { length, bytes } if bytes.len() == *length => {
                    let detail = String::from_utf8_lossy(bytes);
                    return Poll::Ready(Err(io::Error::other(format!(
                        "sing-mux remote error: {detail}"
                    ))));
                }
                Self::Detail { length, bytes } => (*length - bytes.len()).min(tmp.len()),
                Self::Ready => return Poll::Ready(Ok(())),
                Self::Failed(kind) => return Poll::Ready(Err((*kind).into())),
            };
            let mut buf = ReadBuf::new(&mut tmp[..size]);
            ready!(Pin::new(&mut *reader).poll_read(cx, &mut buf))?;
            let Some(&first) = buf.filled().first() else {
                return Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into()));
            };
            match self {
                Self::Status => match first {
                    STREAM_STATUS_SUCCESS => *self = Self::Ready,
                    STREAM_STATUS_ERROR => *self = Self::Length { value: 0, shift: 0 },
                    _ => {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "unknown sing-mux stream response status",
                        )));
                    }
                },
                Self::Length { value, shift } => {
                    *value |= usize::from(first & 0x7f) << *shift;
                    if *value > MAX_STREAM_ERROR_LEN || (first & 0x80 != 0 && *shift >= 7) {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "sing-mux error length exceeds bound",
                        )));
                    }
                    if first & 0x80 == 0 {
                        *self = Self::Detail {
                            length: *value,
                            bytes: Vec::new(),
                        };
                    } else {
                        *shift += 7;
                    }
                }
                Self::Detail { bytes, .. } => bytes.extend_from_slice(buf.filled()),
                Self::Ready | Self::Failed(_) => {
                    return Poll::Ready(Err(io::ErrorKind::InvalidData.into()));
                }
            }
        }
        cx.waker().wake_by_ref();
        Poll::Pending
    }
}
