// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Stateful `VMess` stream codecs owned by the shared raw directional IO.
//!
//! The response header buffer is bounded by the AEAD header format. A read may
//! contain both header and body: exactly `consumed` bytes are removed and the
//! remainder is decoded as body without a second socket read. Upload frames,
//! including the one termination frame, stay in a resumable drain buffer.
use std::io;

use weneed_vmess_wire::{BodyEncoder, ClientResponse, VmessError};

const MAX_RESPONSE_HEADER_PLAINTEXT: usize = 4 + 255;
const RESPONSE_LENGTH_AEAD_BYTES: usize = 2 + 16;
const RESPONSE_HEADER_AEAD_OVERHEAD: usize = 16;
pub const MAX_RESPONSE_HEADER_BYTES: usize =
    RESPONSE_LENGTH_AEAD_BYTES + MAX_RESPONSE_HEADER_PLAINTEXT + RESPONSE_HEADER_AEAD_OVERHEAD;

pub struct VmessRawReader {
    response: ClientResponse,
    header: Vec<u8>,
    plaintext: Vec<u8>,
    plaintext_offset: usize,
    #[cfg(feature = "transport-ws")]
    pub(crate) frame_order: Option<crate::ws_transport::WsDeadlineHandle>,
}

impl VmessRawReader {
    #[must_use]
    pub fn new(response: ClientResponse) -> Self {
        Self {
            response,
            header: Vec::with_capacity(MAX_RESPONSE_HEADER_BYTES),
            plaintext: Vec::new(),
            plaintext_offset: 0,
            #[cfg(feature = "transport-ws")]
            frame_order: None,
        }
    }

    #[must_use]
    pub fn validated(&self) -> bool {
        self.response.header().is_some()
    }

    #[must_use]
    pub fn header_read_remaining(&self) -> usize {
        MAX_RESPONSE_HEADER_BYTES.saturating_sub(self.header.len())
    }

    pub fn push_header(&mut self, input: &[u8]) {
        debug_assert!(input.len() <= self.header_read_remaining());
        self.header.extend_from_slice(input);
    }

    /// Returns the authenticated header size once, or `None` when more bytes
    /// are required. Any bytes after `consumed` are already authenticated body
    /// input and are decoded before this method returns.
    ///
    /// # Errors
    ///
    /// Returns a [`VmessError`] if response header authentication or trailing body decoding fails.
    pub fn decode_header(&mut self) -> Result<Option<usize>, VmessError> {
        let Some((_metadata, consumed)) = self.response.decode_header(&self.header)? else {
            return Ok(None);
        };
        let body = self.header.split_off(consumed);
        self.header.clear();
        self.decode_body(&body)?;
        Ok(Some(consumed))
    }

    /// Decodes authenticated `VMess` response body frames into the plaintext buffer.
    ///
    /// # Errors
    ///
    /// Returns a [`VmessError`] if frame authentication or decryption fails.
    pub fn decode_body(&mut self, input: &[u8]) -> Result<(), VmessError> {
        for frame in self.response.decode_body(input)? {
            self.plaintext.extend_from_slice(&frame);
        }
        Ok(())
    }

    /// Verifies that the response stream ended cleanly at a frame boundary.
    ///
    /// # Errors
    ///
    /// Returns a [`VmessError`] if the stream was truncated before its terminal frame.
    pub fn finish_body(&self) -> Result<(), VmessError> {
        self.response.finish_body()
    }

    pub(crate) fn received_terminal(&self) -> bool {
        self.response.is_terminated()
    }

    pub(crate) fn saw_trailing_bytes(&self) -> bool {
        self.response.saw_trailing_bytes()
    }

    /// Returns buffered plaintext, terminal EOF, or `None` when another socket
    /// fragment is needed to finish a body frame.
    pub fn read(&mut self, output: &mut [u8]) -> Option<usize> {
        if self.plaintext_offset < self.plaintext.len() {
            let avail = self.plaintext.get(self.plaintext_offset..)?;
            let count = output.len().min(avail.len());
            if let (Some(dst), Some(src)) = (output.get_mut(..count), avail.get(..count)) {
                dst.copy_from_slice(src);
            }
            self.plaintext_offset += count;
            if self.plaintext_offset >= self.plaintext.len() {
                self.plaintext.clear();
                self.plaintext_offset = 0;
            }
            return Some(count);
        }
        if !self.response.is_terminated() {
            return None;
        }
        #[cfg(feature = "transport-ws")]
        if let Some(order) = self.frame_order.take() {
            order.received_terminal();
        }
        Some(0)
    }
}

pub struct VmessRawWriter {
    encoder: BodyEncoder,
    #[cfg(any(feature = "transport-legacy-http", feature = "transport-xhttp"))]
    pub(crate) response_end: Option<std::sync::Arc<crate::vless_raw_io::FramedResponse>>,
    pending: Vec<u8>,
    pending_offset: usize,
}

impl VmessRawWriter {
    #[must_use]
    pub const fn new(encoder: BodyEncoder) -> Self {
        Self {
            encoder,
            #[cfg(any(feature = "transport-legacy-http", feature = "transport-xhttp"))]
            response_end: None,
            pending: Vec::new(),
            pending_offset: 0,
        }
    }

    #[must_use]
    pub const fn has_terminal_frame(&self) -> bool {
        self.encoder.has_terminal_frame()
    }

    pub(crate) fn preferred_write_chunk(&self, carrier: Option<usize>) -> usize {
        self.encoder.stream_batch_limit(carrier, 0)
    }

    /// Encodes one bounded prefix. The caller retains the unaccepted suffix.
    /// Socket cancellation never rewinds this state or the unacknowledged
    /// ciphertext retained in `pending`.
    ///
    /// # Errors
    ///
    /// Returns an `InvalidData` I/O error if body encryption fails.
    pub fn encode(&mut self, input: &[u8]) -> io::Result<usize> {
        self.encode_for_carrier(input, None)
    }

    pub(crate) fn encode_for_carrier(
        &mut self,
        input: &[u8],
        carrier: Option<usize>,
    ) -> io::Result<usize> {
        let count = input.len().min(self.preferred_write_chunk(carrier));
        let prefix = input.get(..count).ok_or(io::ErrorKind::InvalidInput)?;
        let encoded = self
            .encoder
            .encode_stream(prefix)
            .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
        if self.pending.is_empty() {
            self.pending = encoded;
        } else {
            self.pending.extend_from_slice(&encoded);
        }
        Ok(count)
    }

    /// Generates the default empty termination frame at most once. Repeated
    /// calls after a dropped drain/shutdown future only retain the same frame.
    ///
    /// # Errors
    ///
    /// Returns an `InvalidData` I/O error if terminal frame generation fails.
    pub fn finish(&mut self) -> io::Result<()> {
        if self.encoder.is_terminated() {
            return Ok(());
        }
        let terminal = self
            .encoder
            .finish()
            .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
        self.pending.extend_from_slice(&terminal);
        Ok(())
    }

    #[must_use]
    pub fn front(&self) -> &[u8] {
        self.pending.get(self.pending_offset..).unwrap_or(&[])
    }

    pub fn consume(&mut self, count: usize) {
        debug_assert!(count <= self.front().len());
        self.pending_offset += count;
        if self.pending_offset == self.pending.len() {
            self.pending.clear();
            self.pending_offset = 0;
        }
    }
}

#[cfg(test)]
#[path = "unit_tests/inline/vmess_raw_io_tests.rs"]
mod tests;
