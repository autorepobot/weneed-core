// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! 2-byte big-endian length-framed UDP-over-TLS (`UoT`) encoder and streaming decoder.

use std::fmt;

use bytes::{Buf, BufMut, Bytes, BytesMut};

use crate::wire::NowhereAddress;

/// Maximum `UoT` addressed body length (`Address || Payload`, `65_535` bytes).
pub const UOT_MAX_BODY_LEN: usize = u16::MAX as usize;

/// Decoded UDP datagram extracted from a complete `UoT` frame.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct UotDatagram {
    /// Decoded target (upload) or sender (download) NW3 address.
    pub address: NowhereAddress,
    /// Raw UDP payload bytes following the address (may be empty for a 0-byte UDP packet).
    pub payload: Bytes,
}

/// Decoded `UoT` frame retaining both parsed `(address, payload)` and the original
/// contiguous `Address || Payload` body slice for zero-copy Egress bridging.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct UotBridgedFrame {
    /// Decoded target or sender NW3 address.
    pub address: NowhereAddress,
    /// Raw UDP payload bytes.
    pub payload: Bytes,
    /// Complete contiguous `Address || Payload` body (`1..=65_535` bytes).
    pub addressed_body: Bytes,
}

/// Errors encountered while encoding or finishing a `UoT` stream.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum UotError {
    /// `Address || Payload` exceeds 65,535 bytes (or empty raw body on raw encode).
    OversizedDatagram {
        /// Attempted addressed body length.
        body_len: usize,
    },
    /// Stream reached EOF inside a 2-byte length header or inside a declared frame body.
    TruncatedFrame {
        /// Unconsumed payload/header bytes buffered after the last frame boundary.
        buffered_bytes: usize,
        /// Declared 2-byte body length when at least 2 header bytes were read, or `None` when 1 byte was read.
        expected_body_len: Option<usize>,
    },
}

impl fmt::Display for UotError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::OversizedDatagram { body_len } => {
                write!(f, "UoT datagram body length {body_len} exceeds 65535 bytes")
            }
            Self::TruncatedFrame {
                buffered_bytes,
                expected_body_len: Some(expected),
            } => write!(
                f,
                "truncated UoT frame body at EOF ({buffered_bytes} of {expected} bytes received)"
            ),
            Self::TruncatedFrame {
                buffered_bytes,
                expected_body_len: None,
            } => write!(
                f,
                "truncated UoT 2-byte length header at EOF ({buffered_bytes} byte received)"
            ),
        }
    }
}

impl std::error::Error for UotError {}

/// Encodes one `(address, payload)` UDP datagram as a 2-byte big-endian length-prefixed
/// `UoT` frame into `out`.
///
/// # Errors
/// Returns [`UotError::OversizedDatagram`] without writing to `out` if
/// `address.encoded_len() + payload.len() > 65_535`.
pub fn encode_uot_datagram(
    address: &NowhereAddress,
    payload: &[u8],
    out: &mut BytesMut,
) -> Result<(), UotError> {
    let addr_len = address.encoded_len();
    let body_len = addr_len
        .checked_add(payload.len())
        .ok_or(UotError::OversizedDatagram {
            body_len: usize::MAX,
        })?;
    let len_u16 =
        u16::try_from(body_len).map_err(|_| UotError::OversizedDatagram { body_len })?;
    out.reserve(2 + body_len);
    out.put_slice(&len_u16.to_be_bytes());
    address.encode_into_buf(out);
    out.put_slice(payload);
    Ok(())
}

/// Encodes one `(address, payload)` UDP datagram into a `Vec<u8>`.
///
/// # Errors
/// Returns [`UotError::OversizedDatagram`] if `address.encoded_len() + payload.len() > 65_535`.
pub fn encode_uot_datagram_vec(
    address: &NowhereAddress,
    payload: &[u8],
    out: &mut Vec<u8>,
) -> Result<(), UotError> {
    let addr_len = address.encoded_len();
    let body_len = addr_len
        .checked_add(payload.len())
        .ok_or(UotError::OversizedDatagram {
            body_len: usize::MAX,
        })?;
    let len_u16 =
        u16::try_from(body_len).map_err(|_| UotError::OversizedDatagram { body_len })?;
    out.reserve(2 + body_len);
    out.extend_from_slice(&len_u16.to_be_bytes());
    address.encode_into(out);
    out.extend_from_slice(payload);
    Ok(())
}

/// Encodes an already assembled `Address || Payload` body as a `UoT` frame into `out`.
///
/// # Errors
/// Returns [`UotError::OversizedDatagram`] if `addressed_body` is empty or exceeds 65,535 bytes.
pub fn encode_uot_addressed_body(
    addressed_body: &[u8],
    out: &mut BytesMut,
) -> Result<(), UotError> {
    if addressed_body.is_empty() {
        return Err(UotError::OversizedDatagram { body_len: 0 });
    }
    let len_u16 = u16::try_from(addressed_body.len()).map_err(|_| UotError::OversizedDatagram {
        body_len: addressed_body.len(),
    })?;
    out.reserve(2 + addressed_body.len());
    out.put_slice(&len_u16.to_be_bytes());
    out.put_slice(addressed_body);
    Ok(())
}

/// Stateful streaming `UoT` frame decoder handling arbitrary TLS/TCP read boundaries.
///
/// - Discards zero-length (`0x0000`) frames and continues.
/// - Discards complete frames whose inner `NowhereAddress` is malformed and continues.
/// - Cleanly ends on EOF at an exact frame boundary.
/// - Reports [`UotError::TruncatedFrame`] on EOF inside the 2-byte length or inside the body.
#[derive(Clone, Debug, Default)]
pub struct UotDecoder {
    buf: BytesMut,
    dropped_zero_frames: u64,
    dropped_invalid_address_frames: u64,
}

impl UotDecoder {
    /// Creates an empty `UoT` streaming decoder.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Creates an empty `UoT` streaming decoder with pre-allocated buffer capacity.
    #[must_use]
    pub fn with_capacity(capacity: usize) -> Self {
        Self {
            buf: BytesMut::with_capacity(capacity),
            dropped_zero_frames: 0,
            dropped_invalid_address_frames: 0,
        }
    }

    /// Appends newly read bytes from the TLS stream into the internal frame buffer.
    pub fn push_bytes(&mut self, chunk: &[u8]) {
        self.buf.extend_from_slice(chunk);
    }

    /// Exposes the internal [`BytesMut`] for direct `AsyncReadExt::read_buf` calls.
    #[must_use]
    pub fn buffer_mut(&mut self) -> &mut BytesMut {
        &mut self.buf
    }

    /// Currently buffered unconsumed byte count.
    #[must_use]
    pub fn buffered_len(&self) -> usize {
        self.buf.len()
    }

    /// Count of zero-length (`0x0000`) `UoT` frames discarded so far.
    #[must_use]
    pub const fn dropped_zero_frames(&self) -> u64 {
        self.dropped_zero_frames
    }

    /// Count of complete `UoT` frames discarded due to an invalid inner `NowhereAddress`.
    #[must_use]
    pub const fn dropped_invalid_address_frames(&self) -> u64 {
        self.dropped_invalid_address_frames
    }

    /// Extracts the next valid [`UotDatagram`], skipping zero-length frames and
    /// complete frames with invalid addresses. Returns `None` when more stream
    /// bytes are required.
    pub fn decode_next(&mut self) -> Option<UotDatagram> {
        self.decode_bridged_next().map(|frame| UotDatagram {
            address: frame.address,
            payload: frame.payload,
        })
    }

    /// Extracts the next valid [`UotBridgedFrame`] (including the contiguous
    /// `Address || Payload` [`Bytes`] slice), skipping zero-length frames and
    /// complete frames with invalid addresses.
    pub fn decode_bridged_next(&mut self) -> Option<UotBridgedFrame> {
        while self.buf.len() >= 2 {
            let body_len = usize::from(u16::from_be_bytes([self.buf[0], self.buf[1]]));
            if body_len == 0 {
                self.buf.advance(2);
                self.dropped_zero_frames = self.dropped_zero_frames.saturating_add(1);
                continue;
            }
            if self.buf.len() < 2 + body_len {
                return None;
            }
            self.buf.advance(2);
            let addressed_body = self.buf.split_to(body_len).freeze();
            match NowhereAddress::decode(&addressed_body) {
                Ok((address, addr_len)) => {
                    let payload = addressed_body.slice(addr_len..);
                    return Some(UotBridgedFrame {
                        address,
                        payload,
                        addressed_body,
                    });
                }
                Err(_) => {
                    self.dropped_invalid_address_frames =
                        self.dropped_invalid_address_frames.saturating_add(1);
                }
            }
        }
        None
    }

    /// Drains the next complete frame if present; otherwise verifies clean EOF
    /// at a frame boundary (`Ok(None)`) or returns [`UotError::TruncatedFrame`].
    ///
    /// # Errors
    /// Returns [`UotError::TruncatedFrame`] if trailing bytes remain that do not
    /// form a complete `UoT` frame.
    pub fn decode_eof(&mut self) -> Result<Option<UotDatagram>, UotError> {
        if let Some(dgram) = self.decode_next() {
            return Ok(Some(dgram));
        }
        self.finish_eof()?;
        Ok(None)
    }

    /// Verifies that no partial frame bytes remain after `decode_next()` has
    /// returned `None` at stream EOF.
    ///
    /// # Errors
    /// Returns [`UotError::TruncatedFrame`] if 1 header byte or an incomplete
    /// declared body remains buffered.
    pub fn finish_eof(&self) -> Result<(), UotError> {
        if self.buf.is_empty() {
            return Ok(());
        }
        if self.buf.len() == 1 {
            return Err(UotError::TruncatedFrame {
                buffered_bytes: 1,
                expected_body_len: None,
            });
        }
        let expected = usize::from(u16::from_be_bytes([self.buf[0], self.buf[1]]));
        Err(UotError::TruncatedFrame {
            buffered_bytes: self.buf.len() - 2,
            expected_body_len: Some(expected),
        })
    }
}
