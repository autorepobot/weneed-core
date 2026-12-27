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
    settings_entry: [u8; 6],
    settings_entry_len: usize,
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
                settings_entry: [0; 6],
                settings_entry_len: 0,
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
                let Some(chunk) = bytes.get(..consumed) else {
                    return;
                };
                let mut offset = 0;
                while offset < chunk.len() {
                    let need = 6 - self.settings_entry_len;
                    let take = need.min(chunk.len() - offset);
                    let end = self.settings_entry_len + take;
                    if let (Some(src), Some(dst)) = (
                        chunk.get(offset..offset + take),
                        self.settings_entry.get_mut(self.settings_entry_len..end),
                    ) {
                        dst.copy_from_slice(src);
                    } else {
                        self.first_settings.take();
                        return;
                    }
                    self.settings_entry_len = end;
                    offset += take;
                    if end == 6 {
                        let id =
                            u16::from_be_bytes([self.settings_entry[0], self.settings_entry[1]]);
                        let value = u32::from_be_bytes([
                            self.settings_entry[2],
                            self.settings_entry[3],
                            self.settings_entry[4],
                            self.settings_entry[5],
                        ]);
                        let valid = match id {
                            0x02 => value == 0,
                            0x04 => value <= 0x7fff_ffff,
                            0x05 => (16_384..=16_777_215).contains(&value),
                            0x08 => value <= 1,
                            _ => true,
                        };
                        if !valid {
                            self.first_settings.take();
                            return;
                        }
                        self.settings_entry_len = 0;
                    }
                }
                if *remaining == 0 {
                    self.signal_first_settings();
                }
                return;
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
            let valid_header = frame_type == H2_SETTINGS_FRAME_TYPE
                && stream_id == 0
                && flags & 1 == 0
                && payload_length <= 16_384
                && payload_length % 6 == 0;
            if !valid_header {
                self.first_settings.take();
                return;
            }
            self.payload_remaining = Some(payload_length);
            if payload_length == 0 {
                self.signal_first_settings();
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

#[cfg(test)]
mod server_settings_payload_validation_tests {
    use super::{FirstServerSettingsIo, H2_SETTINGS_FRAME_TYPE};

    fn entries_payload(pairs: &[(u16, u32)]) -> Vec<u8> {
        let mut out = Vec::new();
        for &(id, value) in pairs {
            out.extend_from_slice(&id.to_be_bytes());
            out.extend_from_slice(&value.to_be_bytes());
        }
        out
    }

    fn settings_frame(payload: &[u8]) -> Vec<u8> {
        let Ok(len) = u32::try_from(payload.len()) else {
            return Vec::new();
        };
        let bytes = len.to_be_bytes();
        let mut frame = vec![
            bytes[1],
            bytes[2],
            bytes[3],
            H2_SETTINGS_FRAME_TYPE,
            0,
            0,
            0,
            0,
            0,
        ];
        frame.extend_from_slice(payload);
        frame
    }

    #[test]
    fn invalid_server_settings_values_rejected() {
        let cases = [
            entries_payload(&[(0x02, 1)]),
            entries_payload(&[(0x02, 2)]),
            entries_payload(&[(0x04, 0x8000_0000)]),
            entries_payload(&[(0x05, 16_383)]),
            entries_payload(&[(0x05, 16_777_216)]),
            entries_payload(&[(0x08, 2)]),
            entries_payload(&[(0x02, 1), (0x03, 100), (0x05, 16_384)]),
        ];
        for payload in &cases {
            let wire = settings_frame(payload);
            for step in [1, 3, 7, wire.len()] {
                let (mut io, mut signal) = FirstServerSettingsIo::new(());
                for part in wire.chunks(step) {
                    io.observe_read(part);
                }
                assert!(
                    signal.try_recv().is_err(),
                    "server_initial_settings_invalid_values_accepted"
                );
            }
        }
    }

    #[test]
    fn valid_unknown_and_header_cases_preserved() {
        let valid_payloads = [
            Vec::new(),
            entries_payload(&[
                (0x01, 8_192),
                (0x02, 0),
                (0x03, 0),
                (0x04, 65_535),
                (0x05, 16_384),
                (0x06, u32::MAX),
                (0x08, 1),
                (0x0999, 0xdead_beef),
            ]),
            entries_payload(&[(0x04, 0), (0x05, 16_777_215), (0x08, 0), (0xffff, u32::MAX)]),
            entries_payload(&[(0x04, 0x7fff_ffff), (0x03, u32::MAX)]),
        ];
        for payload in &valid_payloads {
            let mut wire = settings_frame(payload);
            wire.extend_from_slice(&[0, 0, 0, H2_SETTINGS_FRAME_TYPE, 1, 0, 0, 0, 0]);
            for step in [1, 2, 5, 11, wire.len()] {
                let (mut io, mut signal) = FirstServerSettingsIo::new(());
                for part in wire.chunks(step) {
                    io.observe_read(part);
                }
                assert!(
                    signal.try_recv().is_ok(),
                    "valid_server_initial_settings_not_confirmed"
                );
            }
        }

        let (mut io, mut signal) = FirstServerSettingsIo::new(());
        io.observe_read(&[0, 0, 0, H2_SETTINGS_FRAME_TYPE, 0x80, 0, 0, 0, 0]);
        assert!(signal.try_recv().is_ok(), "unknown flags are ignored");
        for bad_header in [
            settings_frame(&vec![0; 16_386]),
            vec![0, 0, 0, H2_SETTINGS_FRAME_TYPE, 1, 0, 0, 0, 0],
            vec![0, 0, 6, H2_SETTINGS_FRAME_TYPE, 0, 0, 0, 0, 1],
            vec![0, 0, 1, H2_SETTINGS_FRAME_TYPE, 0, 0, 0, 0, 0],
            vec![0, 0, 0, 1, 0, 0, 0, 0, 0],
        ] {
            let (mut io, mut signal) = FirstServerSettingsIo::new(());
            io.observe_read(&bad_header);
            assert!(
                signal.try_recv().is_err(),
                "non_settings_first_frame_confirmed"
            );
        }
    }
}
