// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! NW3 QUIC UDP 30-bit `FlowId` derivation, `DATA`/`FRAGMENT`/`CLOSE` frame
//! codec, addressed UDP body helpers, and MTU-aware datagram splitter.

use std::fmt;
use std::num::NonZeroU32;
use std::sync::atomic::{AtomicU32, Ordering};

use bytes::{BufMut, Bytes, BytesMut};

use crate::wire::{NowhereAddress, WireError};

/// Maximum valid 30-bit NW3 QUIC UDP `FlowId` (`2^30 - 1 = 1_073_741_823`).
pub const FLOW_ID_MAX: u32 = (1u32 << 30) - 1;

/// Highest usable raw client-initiated bidirectional QUIC stream ID (`4_294_967_288`).
pub const MAX_CLIENT_BIDI_STREAM_ID: u64 = 4_294_967_288;

/// Highest usable raw server-initiated bidirectional QUIC stream ID (`4_294_967_289`).
pub const MAX_SERVER_BIDI_STREAM_ID: u64 = 4_294_967_289;

/// Byte width of the `DATA` and `CLOSE` base word (`4`).
pub const QUIC_BASE_WORD_LEN: usize = 4;

/// Byte width of the `FRAGMENT` header (`12`).
pub const QUIC_FRAGMENT_HEADER_LEN: usize = 12;

/// Maximum addressed UDP body length (`Address || Payload`, `65_535` bytes).
pub const MAX_UDP_ADDRESSED_BODY_LEN: usize = u16::MAX as usize;

/// Minimum fragment count for a fragmented datagram (`2`).
pub const MIN_FRAGMENT_COUNT: u8 = 2;

/// Maximum fragment count for a fragmented datagram (`255`).
pub const MAX_FRAGMENT_COUNT: u8 = u8::MAX;

const FRAME_TYPE_DATA: u32 = 0;
const FRAME_TYPE_FRAGMENT: u32 = 1;
const FRAME_TYPE_CLOSE: u32 = 2;
const FLOW_ID_MASK: u32 = FLOW_ID_MAX;

/// Expected QUIC bidirectional business stream initiator role.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum QuicStreamInitiator {
    /// Vector -> Portal leg: client-initiated bidirectional streams (`0, 4, 8, ...`).
    Client,
    /// Portal -> Egress leg: server-initiated bidirectional streams (`1, 5, 9, ...`).
    Server,
}

impl QuicStreamInitiator {
    /// Expected bit 0 of the raw 62-bit QUIC stream ID (`0` for Client, `1` for Server).
    #[must_use]
    pub const fn initiator_bit(self) -> u64 {
        match self {
            Self::Client => 0,
            Self::Server => 1,
        }
    }
}

/// Errors encountered when deriving `FlowId` or encoding/decoding/splitting QUIC UDP frames.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum QuicFrameError {
    /// QUIC stream ID has bit 1 set (unidirectional stream).
    UnidirectionalStream(u64),
    /// QUIC stream ID bit 0 does not match the expected role initiator.
    WrongStreamInitiator {
        /// Raw QUIC stream ID.
        stream_id: u64,
        /// Expected stream initiator role.
        expected: QuicStreamInitiator,
    },
    /// Derived `FlowId` exceeds `2^30 - 1` (connection must stop admitting new Flows and drain).
    FlowIdExhausted(u64),
    /// Raw 32-bit `FlowId` is zero or exceeds `2^30 - 1`.
    InvalidFlowId(u32),
    /// QUIC DATAGRAM payload is shorter than the required header.
    FrameTooShort(usize),
    /// Reserved frame type `3` in bits 31..=30.
    InvalidFrameType(u8),
    /// `CLOSE` frame contained unexpected trailing bytes after the 4-byte base word.
    TrailingBytesInClose(usize),
    /// `FRAGMENT` Packet ID was zero.
    ZeroPacketId,
    /// `FRAGMENT` Count was `< 2`.
    InvalidFragmentCount(u8),
    /// `FRAGMENT` Index was `>= Count`.
    FragmentIndexOutOfBounds {
        /// Zero-based fragment index.
        index: u8,
        /// Total fragment count.
        count: u8,
    },
    /// `FRAGMENT` Total len was smaller than Count.
    TotalLenSmallerThanCount {
        /// Declared total addressed body length.
        total_len: u16,
        /// Declared fragment count.
        count: u8,
    },
    /// `FRAGMENT` body slice was empty.
    EmptyFragmentSlice,
    /// `FRAGMENT` slice did not leave at least 1 byte for every other slice.
    FragmentSliceExceedsShare {
        /// Slice byte length.
        slice_len: usize,
        /// Declared fragment count.
        count: u8,
        /// Declared total length.
        total_len: u16,
    },
    /// Addressed UDP body length is zero or exceeds 65,535 bytes.
    InvalidUdpBodyLength(usize),
    /// Current `max_datagram_data_len` is `<= 12` bytes and cannot carry fragments.
    DatagramLimitTooSmall {
        /// Available QUIC DATAGRAM data bytes.
        limit: usize,
        /// Addressed UDP body bytes.
        body_len: usize,
    },
    /// Splitting the addressed UDP body at `max_datagram_data_len` would require `> 255` fragments.
    TooManyFragments {
        /// Number of fragments required (`> 255`).
        needed: usize,
    },
}

impl fmt::Display for QuicFrameError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnidirectionalStream(id) => {
                write!(f, "unidirectional QUIC stream {id} cannot carry NW3 Flow")
            }
            Self::WrongStreamInitiator {
                stream_id,
                expected,
            } => write!(
                f,
                "QUIC stream {stream_id} violates expected initiator {expected:?}"
            ),
            Self::FlowIdExhausted(id) => {
                write!(f, "QUIC stream {id} exceeds 30-bit NW3 FlowId range")
            }
            Self::InvalidFlowId(id) => {
                write!(f, "invalid NW3 FlowId {id} (expected 1..=1073741823)")
            }
            Self::FrameTooShort(len) => write!(f, "QUIC UDP frame too short ({len} B)"),
            Self::InvalidFrameType(ty) => write!(f, "invalid QUIC UDP frame type {ty}"),
            Self::TrailingBytesInClose(extra) => {
                write!(f, "QUIC UDP CLOSE frame has {extra} trailing bytes")
            }
            Self::ZeroPacketId => f.write_str("QUIC UDP FRAGMENT Packet ID must be nonzero"),
            Self::InvalidFragmentCount(c) => {
                write!(f, "QUIC UDP FRAGMENT Count {c} must be in 2..=255")
            }
            Self::FragmentIndexOutOfBounds { index, count } => {
                write!(f, "QUIC UDP FRAGMENT index {index} >= count {count}")
            }
            Self::TotalLenSmallerThanCount { total_len, count } => write!(
                f,
                "QUIC UDP FRAGMENT total_len {total_len} < count {count}"
            ),
            Self::EmptyFragmentSlice => f.write_str("QUIC UDP FRAGMENT slice must not be empty"),
            Self::FragmentSliceExceedsShare {
                slice_len,
                count,
                total_len,
            } => write!(
                f,
                "QUIC UDP FRAGMENT slice ({slice_len} B) leaves insufficient bytes for count={count}, total_len={total_len}"
            ),
            Self::InvalidUdpBodyLength(len) => {
                write!(f, "invalid NW3 UDP body length {len} (expected 1..=65535)")
            }
            Self::DatagramLimitTooSmall { limit, body_len } => write!(
                f,
                "QUIC DATAGRAM limit {limit} B is too small to fragment {body_len} B UDP body"
            ),
            Self::TooManyFragments { needed } => write!(
                f,
                "QUIC UDP body requires {needed} fragments (max 255)"
            ),
        }
    }
}

impl std::error::Error for QuicFrameError {}

/// Validated nonzero 30-bit NW3 QUIC UDP Flow identifier (`1..=1_073_741_823`).
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct FlowId(NonZeroU32);

impl FlowId {
    /// Validates a raw 32-bit integer as a 30-bit [`FlowId`] (`1..=2^30 - 1`).
    ///
    /// # Errors
    /// Returns [`QuicFrameError::InvalidFlowId`] if `raw == 0` or `raw > FLOW_ID_MAX`.
    pub const fn new(raw: u32) -> Result<Self, QuicFrameError> {
        if raw == 0 || raw > FLOW_ID_MAX {
            return Err(QuicFrameError::InvalidFlowId(raw));
        }
        match NonZeroU32::new(raw) {
            Some(nz) => Ok(Self(nz)),
            None => Err(QuicFrameError::InvalidFlowId(0)),
        }
    }

    /// Derives a 30-bit [`FlowId`] from a raw 64-bit QUIC stream ID using full
    /// 64-bit arithmetic without truncation:
    /// `flow_id = (stream_id >> 2) + 1`, checking `bit 1 == 0` (bidirectional)
    /// and `bit 0 == expected_initiator.initiator_bit()`.
    ///
    /// # Errors
    /// - [`QuicFrameError::UnidirectionalStream`] if `stream_id & 0b10 != 0`
    /// - [`QuicFrameError::WrongStreamInitiator`] if `stream_id & 0b01 != expected`
    /// - [`QuicFrameError::FlowIdExhausted`] if `(stream_id >> 2) + 1 > 2^30 - 1`
    pub fn from_quic_stream_id(
        stream_id: u64,
        expected_initiator: QuicStreamInitiator,
    ) -> Result<Self, QuicFrameError> {
        if (stream_id & 0b10) != 0 {
            return Err(QuicFrameError::UnidirectionalStream(stream_id));
        }
        if (stream_id & 0b01) != expected_initiator.initiator_bit() {
            return Err(QuicFrameError::WrongStreamInitiator {
                stream_id,
                expected: expected_initiator,
            });
        }
        let raw_flow_id = (stream_id >> 2)
            .checked_add(1)
            .ok_or(QuicFrameError::FlowIdExhausted(stream_id))?;
        if raw_flow_id == 0 || raw_flow_id > u64::from(FLOW_ID_MAX) {
            return Err(QuicFrameError::FlowIdExhausted(stream_id));
        }
        let narrowed =
            u32::try_from(raw_flow_id).map_err(|_| QuicFrameError::FlowIdExhausted(stream_id))?;
        Self::new(narrowed)
    }

    /// Returns the raw `u32` value in `1..=1_073_741_823`.
    #[must_use]
    pub const fn get(self) -> u32 {
        self.0.get()
    }

    /// Returns the underlying [`NonZeroU32`].
    #[must_use]
    pub const fn non_zero(self) -> NonZeroU32 {
        self.0
    }
}

impl fmt::Display for FlowId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(&self.0, f)
    }
}

/// Thread-safe nonzero 32-bit `Packet ID` generator for fragmented QUIC UDP datagrams.
///
/// Starts at `1` and wraps `u32::MAX -> 1`, never yielding `0`.
#[derive(Debug)]
pub struct NextPacketId(AtomicU32);

impl NextPacketId {
    /// Creates a new `Packet ID` sequence starting at `1`.
    #[must_use]
    pub const fn new() -> Self {
        Self(AtomicU32::new(1))
    }

    /// Allocates the next nonzero `Packet ID`.
    #[must_use]
    pub fn next_id(&self) -> NonZeroU32 {
        let mut current = self.0.load(Ordering::Relaxed);
        loop {
            let valid = if current == 0 { 1 } else { current };
            let next = if valid == u32::MAX { 1 } else { valid + 1 };
            match self
                .0
                .compare_exchange_weak(current, next, Ordering::Relaxed, Ordering::Relaxed)
            {
                Ok(_) => {
                    return NonZeroU32::new(valid).unwrap_or(NonZeroU32::MIN);
                }
                Err(actual) => current = actual,
            }
        }
    }
}

impl Default for NextPacketId {
    fn default() -> Self {
        Self::new()
    }
}

/// NW3 UDP frame carried inside one QUIC DATAGRAM (`DATA`, `FRAGMENT`, or `CLOSE`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum QuicUdpFrame {
    /// Type `0`: `Base word (4) || Complete addressed body`.
    Data {
        /// Nonzero 30-bit Flow ID.
        flow_id: FlowId,
        /// Complete `Address || Payload` body bytes.
        body: Bytes,
    },
    /// Type `1`: `Base word (4) || Packet ID (4) || Index (1) || Count (1) || Total len (2) || Slice`.
    Fragment {
        /// Nonzero 30-bit Flow ID.
        flow_id: FlowId,
        /// Nonzero 32-bit Packet ID distinguishing concurrent fragmented datagrams.
        packet_id: NonZeroU32,
        /// Zero-based fragment index (`0..count`).
        index: u8,
        /// Total fragment count (`2..=255`).
        count: u8,
        /// Total length of the complete `Address || Payload` body.
        total_len: u16,
        /// Nonempty slice of `Address || Payload`.
        slice: Bytes,
    },
    /// Type `2`: `Base word (4)` requesting termination of the identified UDP Flow.
    Close {
        /// Nonzero 30-bit Flow ID.
        flow_id: FlowId,
    },
}

impl QuicUdpFrame {
    /// Returns the 30-bit [`FlowId`] carried in the frame's base word.
    #[must_use]
    pub const fn flow_id(&self) -> FlowId {
        match self {
            Self::Data { flow_id, .. }
            | Self::Fragment { flow_id, .. }
            | Self::Close { flow_id } => *flow_id,
        }
    }

    /// Exact encoded byte length of this QUIC DATAGRAM payload.
    #[must_use]
    pub fn encoded_len(&self) -> usize {
        match self {
            Self::Data { body, .. } => QUIC_BASE_WORD_LEN + body.len(),
            Self::Fragment { slice, .. } => QUIC_FRAGMENT_HEADER_LEN + slice.len(),
            Self::Close { .. } => QUIC_BASE_WORD_LEN,
        }
    }

    /// Validates frame invariants and appends the wire representation to `out`.
    ///
    /// # Errors
    /// Returns [`QuicFrameError`] if a `Data` body exceeds 65,535 bytes or a
    /// `Fragment` violates count/index/slice invariants.
    pub fn encode_into_buf(&self, out: &mut BytesMut) -> Result<(), QuicFrameError> {
        match self {
            Self::Data { flow_id, body } => {
                if body.len() > MAX_UDP_ADDRESSED_BODY_LEN {
                    return Err(QuicFrameError::InvalidUdpBodyLength(body.len()));
                }
                let base_word = (FRAME_TYPE_DATA << 30) | flow_id.get();
                out.reserve(QUIC_BASE_WORD_LEN + body.len());
                out.put_slice(&base_word.to_be_bytes());
                out.put_slice(body);
                Ok(())
            }
            Self::Fragment {
                flow_id,
                packet_id,
                index,
                count,
                total_len,
                slice,
            } => {
                validate_fragment_fields(*index, *count, *total_len, slice.len())?;
                let base_word = (FRAME_TYPE_FRAGMENT << 30) | flow_id.get();
                out.reserve(QUIC_FRAGMENT_HEADER_LEN + slice.len());
                out.put_slice(&base_word.to_be_bytes());
                out.put_slice(&packet_id.get().to_be_bytes());
                out.put_u8(*index);
                out.put_u8(*count);
                out.put_slice(&total_len.to_be_bytes());
                out.put_slice(slice);
                Ok(())
            }
            Self::Close { flow_id } => {
                let base_word = (FRAME_TYPE_CLOSE << 30) | flow_id.get();
                out.reserve(QUIC_BASE_WORD_LEN);
                out.put_slice(&base_word.to_be_bytes());
                Ok(())
            }
        }
    }

    /// Encodes the frame into an immutable [`Bytes`] suitable for `quinn::Connection::send_datagram`.
    ///
    /// # Errors
    /// Returns [`QuicFrameError`] if frame invariants are violated.
    pub fn encode_to_bytes(&self) -> Result<Bytes, QuicFrameError> {
        let mut buf = BytesMut::with_capacity(self.encoded_len());
        self.encode_into_buf(&mut buf)?;
        Ok(buf.freeze())
    }

    /// Decodes one QUIC DATAGRAM payload into a [`QuicUdpFrame`].
    ///
    /// # Errors
    /// Returns [`QuicFrameError`] on short headers, zero `FlowId`, unknown type `3`,
    /// `CLOSE` with trailing bytes, oversized `DATA`, or invalid `FRAGMENT` headers.
    pub fn decode(datagram: &Bytes) -> Result<Self, QuicFrameError> {
        if datagram.len() < QUIC_BASE_WORD_LEN {
            return Err(QuicFrameError::FrameTooShort(datagram.len()));
        }
        let base_word = u32::from_be_bytes([datagram[0], datagram[1], datagram[2], datagram[3]]);
        let frame_type = base_word >> 30;
        let flow_id = FlowId::new(base_word & FLOW_ID_MASK)?;

        match frame_type {
            FRAME_TYPE_DATA => {
                let body = datagram.slice(QUIC_BASE_WORD_LEN..);
                if body.len() > MAX_UDP_ADDRESSED_BODY_LEN {
                    return Err(QuicFrameError::InvalidUdpBodyLength(body.len()));
                }
                Ok(Self::Data { flow_id, body })
            }
            FRAME_TYPE_FRAGMENT => {
                if datagram.len() < QUIC_FRAGMENT_HEADER_LEN {
                    return Err(QuicFrameError::FrameTooShort(datagram.len()));
                }
                let raw_pid =
                    u32::from_be_bytes([datagram[4], datagram[5], datagram[6], datagram[7]]);
                let packet_id = NonZeroU32::new(raw_pid).ok_or(QuicFrameError::ZeroPacketId)?;
                let index = datagram[8];
                let count = datagram[9];
                let total_len = u16::from_be_bytes([datagram[10], datagram[11]]);
                let slice = datagram.slice(QUIC_FRAGMENT_HEADER_LEN..);
                validate_fragment_fields(index, count, total_len, slice.len())?;
                Ok(Self::Fragment {
                    flow_id,
                    packet_id,
                    index,
                    count,
                    total_len,
                    slice,
                })
            }
            FRAME_TYPE_CLOSE => {
                if datagram.len() != QUIC_BASE_WORD_LEN {
                    return Err(QuicFrameError::TrailingBytesInClose(
                        datagram.len() - QUIC_BASE_WORD_LEN,
                    ));
                }
                Ok(Self::Close { flow_id })
            }
            other => {
                let ty = u8::try_from(other).unwrap_or(3);
                Err(QuicFrameError::InvalidFrameType(ty))
            }
        }
    }
}

pub(crate) fn validate_fragment_fields(
    index: u8,
    count: u8,
    total_len: u16,
    slice_len: usize,
) -> Result<(), QuicFrameError> {
    if count < MIN_FRAGMENT_COUNT {
        return Err(QuicFrameError::InvalidFragmentCount(count));
    }
    if index >= count {
        return Err(QuicFrameError::FragmentIndexOutOfBounds { index, count });
    }
    if slice_len == 0 {
        return Err(QuicFrameError::EmptyFragmentSlice);
    }
    let count_usize = usize::from(count);
    let total_usize = usize::from(total_len);
    if total_usize < count_usize {
        return Err(QuicFrameError::TotalLenSmallerThanCount { total_len, count });
    }
    let other_slices = count_usize - 1;
    if slice_len.saturating_add(other_slices) > total_usize {
        return Err(QuicFrameError::FragmentSliceExceedsShare {
            slice_len,
            count,
            total_len,
        });
    }
    Ok(())
}

/// Encodes `address || payload` into a contiguous [`Bytes`] body (`1..=65_535` bytes).
///
/// # Errors
/// Returns [`WireError::InvalidUdpBodyLength`] if the combined length exceeds 65,535 bytes.
pub fn encode_addressed_udp_body(
    address: &NowhereAddress,
    payload: &[u8],
) -> Result<Bytes, WireError> {
    let total = address
        .encoded_len()
        .checked_add(payload.len())
        .ok_or(WireError::InvalidUdpBodyLength(usize::MAX))?;
    if total == 0 || total > MAX_UDP_ADDRESSED_BODY_LEN {
        return Err(WireError::InvalidUdpBodyLength(total));
    }
    let mut buf = BytesMut::with_capacity(total);
    address.encode_into_buf(&mut buf);
    buf.put_slice(payload);
    Ok(buf.freeze())
}

/// Parses a complete `Address || Payload` UDP body (`1..=65_535` bytes) into
/// `(NowhereAddress, payload_bytes)`.
///
/// # Errors
/// Returns [`WireError::InvalidUdpBodyLength`] if `body` is empty or `> 65_535` bytes,
/// or a [`WireError`] if the leading `NowhereAddress` is incomplete or invalid.
pub fn decode_addressed_udp_body(body: &Bytes) -> Result<(NowhereAddress, Bytes), WireError> {
    if body.is_empty() || body.len() > MAX_UDP_ADDRESSED_BODY_LEN {
        return Err(WireError::InvalidUdpBodyLength(body.len()));
    }
    let (addr, addr_len) = NowhereAddress::decode(body)?;
    Ok((addr, body.slice(addr_len..)))
}

/// Splits a complete `Address || Payload` UDP body for `flow_id` according to
/// `max_datagram_data_len`:
/// - Emits a single `QuicUdpFrame::Data` when `4 + addressed_body.len() <= max_datagram_data_len`.
/// - Otherwise splits into `2..=255` nonempty `QuicUdpFrame::Fragment`s with a
///   12-byte header where `total_len >= count` and every slice leaves `>= 1` byte
///   for all other slices.
///
/// Note: when Morph UDP is enabled on the outer socket, the caller's
/// `max_datagram_data_len` already accounts for the outer 12-byte Morph Nonce
/// deducted from Quinn's path MTU.
///
/// # Errors
/// Returns [`QuicFrameError::InvalidUdpBodyLength`], [`QuicFrameError::DatagramLimitTooSmall`],
/// or [`QuicFrameError::TooManyFragments`] when the datagram cannot fit and must be dropped.
pub fn split_quic_udp_datagram(
    flow_id: FlowId,
    addressed_body: Bytes,
    max_datagram_data_len: usize,
    alloc_packet_id: impl FnOnce() -> NonZeroU32,
) -> Result<Vec<QuicUdpFrame>, QuicFrameError> {
    let body_len = addressed_body.len();
    if body_len == 0 || body_len > MAX_UDP_ADDRESSED_BODY_LEN {
        return Err(QuicFrameError::InvalidUdpBodyLength(body_len));
    }
    let total_len =
        u16::try_from(body_len).map_err(|_| QuicFrameError::InvalidUdpBodyLength(body_len))?;

    if QUIC_BASE_WORD_LEN + body_len <= max_datagram_data_len {
        return Ok(vec![QuicUdpFrame::Data {
            flow_id,
            body: addressed_body,
        }]);
    }

    if max_datagram_data_len <= QUIC_FRAGMENT_HEADER_LEN {
        return Err(QuicFrameError::DatagramLimitTooSmall {
            limit: max_datagram_data_len,
            body_len,
        });
    }

    let max_slice_len = max_datagram_data_len - QUIC_FRAGMENT_HEADER_LEN;
    let count_usize = body_len.div_ceil(max_slice_len);
    if count_usize > usize::from(MAX_FRAGMENT_COUNT) {
        return Err(QuicFrameError::TooManyFragments {
            needed: count_usize,
        });
    }
    let count = u8::try_from(count_usize).map_err(|_| QuicFrameError::TooManyFragments {
        needed: count_usize,
    })?;

    let packet_id = alloc_packet_id();
    let mut frames = Vec::with_capacity(count_usize);
    let mut offset = 0usize;
    for idx in 0..count {
        let end = (offset + max_slice_len).min(body_len);
        let slice = addressed_body.slice(offset..end);
        validate_fragment_fields(idx, count, total_len, slice.len())?;
        frames.push(QuicUdpFrame::Fragment {
            flow_id,
            packet_id,
            index: idx,
            count,
            total_len,
            slice,
        });
        offset = end;
    }
    Ok(frames)
}
