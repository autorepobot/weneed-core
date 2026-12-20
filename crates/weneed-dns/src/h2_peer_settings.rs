// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Confirm the first complete peer SETTINGS before publishing an H2 connection.

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::oneshot;

const H2_FRAME_HEADER_BYTES: usize = 9;
pub const H2_SETTINGS_FRAME_TYPE: u8 = 4;

pub struct FirstServerSettingsIo<IO> {
    inner: IO,
    frame_header: [u8; H2_FRAME_HEADER_BYTES],
    frame_header_length: usize,
    payload_remaining: Option<usize>,
    first_frame_is_settings: bool,
    first_settings: Option<oneshot::Sender<()>>,
}

impl<IO> FirstServerSettingsIo<IO> {
    pub fn new(inner: IO) -> (Self, oneshot::Receiver<()>) {
        let (first_settings, receiver) = oneshot::channel();
        (
            Self {
                inner,
                frame_header: [0; H2_FRAME_HEADER_BYTES],
                frame_header_length: 0,
                payload_remaining: None,
                first_frame_is_settings: false,
                first_settings: Some(first_settings),
            },
            receiver,
        )
    }

    pub fn observe_read(&mut self, mut bytes: &[u8]) {
        if self.first_settings.is_none() {
            return;
        }
        while !bytes.is_empty() {
            if let Some(remaining) = self.payload_remaining.as_mut() {
                let consumed = (*remaining).min(bytes.len());
                *remaining -= consumed;
                let Some((_, rest)) = bytes.split_at_checked(consumed) else {
                    return;
                };
                bytes = rest;
                if *remaining == 0 {
                    if self.first_frame_is_settings {
                        self.signal_first_settings();
                    } else {
                        self.first_settings.take();
                    }
                    return;
                }
                continue;
            }

            let missing = H2_FRAME_HEADER_BYTES.saturating_sub(self.frame_header_length);
            let consumed = missing.min(bytes.len());
            let Some((chunk, rest)) = bytes.split_at_checked(consumed) else {
                return;
            };
            let Some(dst) = self
                .frame_header
                .get_mut(self.frame_header_length..self.frame_header_length.saturating_add(consumed))
            else {
                self.first_settings.take();
                return;
            };
            dst.copy_from_slice(chunk);
            self.frame_header_length += consumed;
            bytes = rest;
            if self.frame_header_length != H2_FRAME_HEADER_BYTES {
                return;
            }
            let [len0, len1, len2, frame_type, flags, id0, id1, id2, id3] = self.frame_header;
            let payload_length =
                usize::from(len0) << 16 | usize::from(len1) << 8 | usize::from(len2);
            let stream_id = u32::from_be_bytes([id0, id1, id2, id3]) & 0x7fff_ffff;
            self.first_frame_is_settings = frame_type == H2_SETTINGS_FRAME_TYPE
                && stream_id == 0
                && flags == 0
                && payload_length % 6 == 0;
            if !self.first_frame_is_settings {
                self.first_settings.take();
                return;
            }
            self.payload_remaining = Some(payload_length);
            if payload_length == 0 {
                if self.first_frame_is_settings {
                    self.signal_first_settings();
                } else {
                    self.first_settings.take();
                }
                return;
            }
        }
    }

    fn signal_first_settings(&mut self) {
        if let Some(first_settings) = self.first_settings.take() {
            let _ = first_settings.send(());
        }
    }
}

impl<IO> AsyncRead for FirstServerSettingsIo<IO>
where
    IO: AsyncRead + Unpin,
{
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        context: &mut std::task::Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        let filled_before = buffer.filled().len();
        let result = std::pin::Pin::new(&mut self.inner).poll_read(context, buffer);
        if matches!(result, std::task::Poll::Ready(Ok(())))
            && let Some(newly_filled) = buffer.filled().get(filled_before..)
        {
            self.observe_read(newly_filled);
        }
        result
    }
}

impl<IO> AsyncWrite for FirstServerSettingsIo<IO>
where
    IO: AsyncWrite + Unpin,
{
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        context: &mut std::task::Context<'_>,
        buffer: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        std::pin::Pin::new(&mut self.inner).poll_write(context, buffer)
    }

    fn poll_write_vectored(
        mut self: std::pin::Pin<&mut Self>,
        context: &mut std::task::Context<'_>,
        buffers: &[std::io::IoSlice<'_>],
    ) -> std::task::Poll<std::io::Result<usize>> {
        std::pin::Pin::new(&mut self.inner).poll_write_vectored(context, buffers)
    }

    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }

    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        context: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_flush(context)
    }

    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        context: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_shutdown(context)
    }
}

impl<IO: weneed_platform_net::RecordPlaintextBudget> weneed_platform_net::RecordPlaintextBudget
    for FirstServerSettingsIo<IO>
{
    fn effective_max_plaintext(&self) -> Option<usize> {
        self.inner.effective_max_plaintext()
    }

    fn preferred_write_chunk(&self) -> Option<usize> {
        self.inner.preferred_write_chunk()
    }
}
