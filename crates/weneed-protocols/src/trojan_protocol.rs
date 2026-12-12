#![forbid(unsafe_code)]
// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause


//! Pure Trojan wire encoding and decoding.
//!
//! This module owns no sockets, DNS resolution, TLS state, or password storage.
//! Every encoder returns an owned buffer only after the complete operation has
//! been validated, so a caller can commit a first write transactionally.

use std::error::Error as StdError;
use std::fmt;
use std::net::{Ipv4Addr, Ipv6Addr};

use aws_lc_rs::digest::{SHA224, SHA256, digest};

/// Number of lowercase ASCII hexadecimal bytes in `hex(SHA224(password))`.
pub const PASSWORD_HASH_HEX_LEN: usize = 56;
/// Maximum legacy UDP application payload, excluding every address/framing byte.
pub const MAX_UDP_PAYLOAD_LEN: usize = 8192;
/// Maximum native UDP application payload permitted by Trojan's `u16` wire length.
pub const MAX_NATIVE_UDP_PAYLOAD_LEN: usize = u16::MAX as usize;
const VISION_SYNC_MARKER_DOMAIN: &[u8] = b"trojan-vision-id:";

const CRLF: &[u8; 2] = b"\r\n";
const CMD_CONNECT: u8 = 1;
const CMD_UDP_ASSOCIATE: u8 = 3;
const CMD_VISION_TCP: u8 = 0x11;
const CMD_VISION_XUDP: u8 = 0x12;
const CMD_MUX: u8 = 0x7F;
const ATYP_IPV4: u8 = 1;
const ATYP_DOMAIN: u8 = 3;
const ATYP_IPV6: u8 = 4;
const HEX: &[u8; 16] = b"0123456789abcdef";

/// A SHA224 password verifier in its exact wire representation.
///
/// Its `Debug` implementation is deliberately redacted: the hash is a
/// bearer-equivalent credential even though the original password is absent.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct PasswordHash([u8; PASSWORD_HASH_HEX_LEN]);

impl PasswordHash {
    /// Construct from precomputed wire bytes, validating every byte as
    /// lowercase hexadecimal ASCII without hashing them again.
    ///
    /// # Errors
    ///
    /// Returns `ProtocolError::InvalidPasswordHex` with the first invalid byte
    /// position. The rejected credential bytes are never included in the error.
    pub fn from_wire_bytes(bytes: [u8; PASSWORD_HASH_HEX_LEN]) -> Result<Self, ProtocolError> {
        for (index, byte) in bytes.iter().copied().enumerate() {
            if !byte.is_ascii_digit() && !(b'a'..=b'f').contains(&byte) {
                return Err(ProtocolError::InvalidPasswordHex { index });
            }
        }
        Ok(Self(bytes))
    }

    /// Borrowed-array counterpart of [`PasswordHash::from_wire_bytes`].
    ///
    /// # Errors
    ///
    /// Returns `ProtocolError::InvalidPasswordHex` for uppercase or non-hex
    /// input without retaining or exposing the rejected bytes.
    pub fn from_wire_bytes_ref(bytes: &[u8; PASSWORD_HASH_HEX_LEN]) -> Result<Self, ProtocolError> {
        Self::from_wire_bytes(*bytes)
    }

    /// Return the 56 lowercase hexadecimal ASCII bytes.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; PASSWORD_HASH_HEX_LEN] {
        &self.0
    }

    /// Consume the wrapper and return the exact wire bytes.
    #[must_use]
    pub const fn into_bytes(self) -> [u8; PASSWORD_HASH_HEX_LEN] {
        self.0
    }
}

impl fmt::Debug for PasswordHash {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("PasswordHash(<redacted>)")
    }
}

/// Derive the domain-separated 16-byte Trojan Vision sync marker:
/// `SHA256(b"trojan-vision-id:" || password_utf8_bytes)[0..16]`.
#[must_use]
pub fn trojan_vision_sync_marker(password: &[u8]) -> [u8; 16] {
    let mut ctx = aws_lc_rs::digest::Context::new(&SHA256);
    ctx.update(VISION_SYNC_MARKER_DOMAIN);
    ctx.update(password);
    let out = ctx.finish();
    let mut marker = [0_u8; 16];
    if let Some(prefix) = out.as_ref().get(..16) {
        marker.copy_from_slice(prefix);
    }
    marker
}

/// Hash the password's raw bytes and lowercase-hex encode the SHA224 digest.
///
/// No UTF-8 conversion, NUL termination, or newline is added.
#[must_use]
pub fn password_hash_hex(password: &[u8]) -> PasswordHash {
    let digest = digest(&SHA224, password);
    let mut encoded = [0_u8; PASSWORD_HASH_HEX_LEN];
    let (pairs, _) = encoded.as_chunks_mut::<2>();
    for (pair, &byte) in pairs.iter_mut().zip(digest.as_ref()) {
        pair[0] = HEX.get(usize::from(byte >> 4)).copied().unwrap_or(b'0');
        pair[1] = HEX.get(usize::from(byte & 0x0f)).copied().unwrap_or(b'0');
    }
    PasswordHash(encoded)
}

/// Trojan request command.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum Command {
    /// TCP CONNECT (`CMD=1`).
    TcpConnect = CMD_CONNECT,
    /// UDP ASSOCIATE (`CMD=3`).
    UdpAssociate = CMD_UDP_ASSOCIATE,
    /// Weneed-private Trojan Vision TCP CONNECT (`CMD=0x11`).
    VisionTcp = CMD_VISION_TCP,
    /// Weneed-private Trojan Vision XUDP (`CMD=0x12`, omits target address).
    VisionXudp = CMD_VISION_XUDP,
    /// Trojan-Go Mux (`CMD=0x7F`).
    Mux = CMD_MUX,
}

impl TryFrom<u8> for Command {
    type Error = ProtocolError;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        match value {
            CMD_CONNECT => Ok(Self::TcpConnect),
            CMD_UDP_ASSOCIATE => Ok(Self::UdpAssociate),
            CMD_VISION_TCP => Ok(Self::VisionTcp),
            CMD_VISION_XUDP => Ok(Self::VisionXudp),
            CMD_MUX => Ok(Self::Mux),
            command => Err(ProtocolError::UnsupportedCommand { command }),
        }
    }
}

/// Incremental validation status for the `[0-9a-f]{56}\r\n` Trojan wire prefix.
#[derive(Clone, Eq, PartialEq)]
pub enum HexPrefixStatus {
    /// All bytes seen so far match `[0-9a-f]{..56}` (or partial `\r`), need more bytes up to 58.
    NeedMore,
    /// First mismatch encountered (non-hex byte, uppercase hex, early `\r\n`, or missing `\r\n`).
    InvalidPrefix,
    /// Complete 58-byte prefix matches lowercase ASCII hex + `\r\n`.
    ReadyHash(PasswordHash),
}

impl fmt::Debug for HexPrefixStatus {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NeedMore => formatter.write_str("HexPrefixStatus::NeedMore"),
            Self::InvalidPrefix => formatter.write_str("HexPrefixStatus::InvalidPrefix"),
            Self::ReadyHash(_) => formatter.write_str("HexPrefixStatus::ReadyHash(<redacted>)"),
        }
    }
}

/// Byte-by-byte validator for fast fail/fallback of arbitrary probes (<58 bytes).
#[must_use]
pub fn validate_hex_prefix_incremental(input: &[u8]) -> HexPrefixStatus {
    let hex_len = input.len().min(PASSWORD_HASH_HEX_LEN);
    let hex_prefix = input.get(..hex_len).unwrap_or(input);
    for &byte in hex_prefix {
        if !byte.is_ascii_digit() && !(b'a'..=b'f').contains(&byte) {
            return HexPrefixStatus::InvalidPrefix;
        }
    }
    if input.get(PASSWORD_HASH_HEX_LEN).is_some_and(|&b| b != b'\r') {
        return HexPrefixStatus::InvalidPrefix;
    }
    if input
        .get(PASSWORD_HASH_HEX_LEN + 1)
        .is_some_and(|&b| b != b'\n')
    {
        return HexPrefixStatus::InvalidPrefix;
    }
    if input.len() < PASSWORD_HASH_HEX_LEN + 2 {
        return HexPrefixStatus::NeedMore;
    }
    let Some((&raw, _)) = input.split_first_chunk::<PASSWORD_HASH_HEX_LEN>() else {
        return HexPrefixStatus::NeedMore;
    };
    HexPrefixStatus::ReadyHash(PasswordHash(raw))
}

/// An address exactly as represented by Trojan, without DNS resolution.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Address {
    /// Four IPv4 octets (`ATYP=1`).
    Ipv4(Ipv4Addr),
    /// One-byte-length, visible-ASCII domain bytes (`ATYP=3`).
    ///
    /// Use ASCII-compatible encoding (normally punycode) before this layer for
    /// internationalized names. The decoder never converts a domain to an IP.
    Domain(Box<[u8]>),
    /// Sixteen IPv6 octets (`ATYP=4`).
    Ipv6(Ipv6Addr),
}

impl Address {
    /// Construct a domain after applying the same validation as the encoder.
    ///
    /// # Errors
    ///
    /// Rejects empty, over-255-byte, non-ASCII, whitespace, and control-byte
    /// domains. Visible ASCII punctuation is retained verbatim.
    pub fn domain(domain: &[u8]) -> Result<Self, ProtocolError> {
        validate_domain(domain)?;
        Ok(Self::Domain(domain.into()))
    }
}

/// Destination address and network-order port.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Destination {
    /// Address retaining its original IP/domain semantics.
    pub address: Address,
    /// Destination port; zero remains representable at the wire layer.
    pub port: u16,
}

impl Destination {
    /// Construct a destination without performing DNS resolution.
    #[must_use]
    pub const fn new(address: Address, port: u16) -> Self {
        Self { address, port }
    }
}

/// Decoded Trojan request header, excluding any following payload.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RequestHeader {
    /// Redacted-by-`Debug` password hash from the wire.
    pub password_hash: PasswordHash,
    /// Strictly validated TCP or UDP command.
    pub command: Command,
    /// Request destination. For UDP this is only the association header target;
    /// each datagram carries its own independent destination.
    pub destination: Destination,
}

/// One complete UDP datagram with its own unresolved destination.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Packet {
    /// This datagram's target, not the association header's target.
    pub destination: Destination,
    /// Exactly `Length` application bytes; never truncated or split.
    pub payload: Vec<u8>,
}

/// Result of decoding one frame from the beginning of a slice.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum DecodeStatus<T> {
    /// More bytes are needed. `minimum` is the total prefix length required for
    /// the next parsing decision, not necessarily for the entire frame.
    NeedMore {
        /// Total required input-prefix length.
        minimum: usize,
    },
    /// One complete frame was decoded. Bytes after `consumed` are untouched.
    Complete {
        /// Owned decoded value.
        value: T,
        /// Exact frame length, including all protocol overhead.
        consumed: usize,
    },
}

/// Location of a required CRLF, used for stable diagnostics.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CrlfContext {
    /// CRLF immediately following the 56-byte password hash.
    Password,
    /// CRLF terminating the initial request header.
    Request,
    /// CRLF between a UDP payload length and its payload.
    UdpPacket,
}

/// Frame kind involved in an EOF/truncation diagnostic.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FrameKind {
    /// One UDP datagram frame.
    UdpPacket,
}

/// Stable, non-secret codec failures.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ProtocolError {
    /// A domain's one-byte length was zero.
    EmptyDomain,
    /// A domain cannot fit Trojan's one-byte length field.
    DomainTooLong {
        /// Actual byte length.
        length: usize,
    },
    /// A domain contained a non-visible-ASCII byte. The byte itself is omitted.
    InvalidDomainByte {
        /// Zero-based byte position in the domain.
        index: usize,
    },
    /// UDP application payload exceeded 8192 bytes, excluding all overhead.
    PayloadTooLarge {
        /// Actual application payload length.
        length: usize,
    },
    /// Only CONNECT=1 and UDP ASSOCIATE=3 are valid.
    UnsupportedCommand {
        /// Rejected command byte.
        command: u8,
    },
    /// Only IPv4=1, domain=3, and IPv6=4 are valid.
    UnsupportedAddressType {
        /// Rejected ATYP byte.
        atyp: u8,
    },
    /// Password hash was not exactly lowercase hexadecimal ASCII.
    InvalidPasswordHex {
        /// Zero-based position in the 56-byte hash field.
        index: usize,
    },
    /// A required two-byte CRLF was not exactly `0d 0a`.
    InvalidCrlf {
        /// Protocol location of the malformed delimiter.
        context: CrlfContext,
    },
    /// EOF arrived with an incomplete frame.
    Truncated {
        /// Incomplete frame kind.
        frame: FrameKind,
        /// Total prefix length needed for the next parsing decision.
        needed: usize,
        /// Bytes actually buffered at EOF.
        available: usize,
    },
    /// A UDP decoder already failed and cannot resynchronize on later bytes.
    UdpDecoderTerminated,
    /// Owned-buffer length arithmetic overflowed.
    SizeOverflow,
    /// Reserving the validated owned buffer failed.
    AllocationFailed,
}

impl fmt::Display for ProtocolError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EmptyDomain => formatter.write_str("Trojan domain is empty"),
            Self::DomainTooLong { length } => {
                write!(formatter, "Trojan domain length {length} exceeds 255 bytes")
            }
            Self::InvalidDomainByte { index } => write!(
                formatter,
                "Trojan domain contains a non-visible-ASCII byte at index {index}"
            ),
            Self::PayloadTooLarge { length } => write!(
                formatter,
                "Trojan UDP payload length {length} exceeds {MAX_UDP_PAYLOAD_LEN} bytes"
            ),
            Self::UnsupportedCommand { command } => {
                write!(formatter, "unsupported Trojan command {command}")
            }
            Self::UnsupportedAddressType { atyp } => {
                write!(formatter, "unsupported Trojan address type {atyp}")
            }
            Self::InvalidPasswordHex { index } => write!(
                formatter,
                "Trojan password hash is not lowercase hex at index {index}"
            ),
            Self::InvalidCrlf { context } => {
                write!(formatter, "invalid Trojan CRLF at {context:?}")
            }
            Self::Truncated {
                frame,
                needed,
                available,
            } => write!(
                formatter,
                "truncated Trojan {frame:?}: need at least {needed} bytes, have {available}"
            ),
            Self::UdpDecoderTerminated => {
                formatter.write_str("Trojan UDP decoder is terminally failed")
            }
            Self::SizeOverflow => formatter.write_str("Trojan encoded buffer size overflow"),
            Self::AllocationFailed => {
                formatter.write_str("failed to allocate Trojan encoded buffer")
            }
        }
    }
}

impl StdError for ProtocolError {}

/// Fully owned bytes for an exactly-once transactional first write.
///
/// Construction validates the entire operation before any wire bytes are
/// generated. The caller can write `as_bytes()` completely, retry I/O as needed,
/// or consume the value with `into_bytes()` without borrowing a codec scratch
/// buffer. `Debug` reveals only the byte count, never credentials or payload.
#[derive(Clone, Eq, PartialEq)]
pub struct FirstWrite {
    bytes: Vec<u8>,
}

impl FirstWrite {
    /// Encode only a TCP CONNECT request header from a plaintext password.
    ///
    /// # Errors
    ///
    /// Returns an address-validation, size, or allocation error and no buffer.
    pub fn tcp_header(password: &[u8], target: &Destination) -> Result<Self, ProtocolError> {
        Self::tcp_header_with_hash(&password_hash_hex(password), target)
    }

    /// Encode only a TCP CONNECT request header from a validated wire hash.
    /// The precomputed hash is written verbatim and is never hashed again.
    ///
    /// # Errors
    ///
    /// Returns an address-validation, size, or allocation error and no buffer.
    pub fn tcp_header_with_hash(
        password_hash: &PasswordHash,
        target: &Destination,
    ) -> Result<Self, ProtocolError> {
        encode_request_header_with_hash(password_hash, Command::TcpConnect, target)
            .map(|bytes| Self { bytes })
    }

    /// Encode a Trojan Vision TCP request header (`CMD=0x11`) from a validated hash.
    ///
    /// # Errors
    ///
    /// Returns an address-validation, size, or allocation error and no buffer.
    pub fn vision_tcp_header_with_hash(
        password_hash: &PasswordHash,
        target: &Destination,
    ) -> Result<Self, ProtocolError> {
        encode_request_header_with_hash(password_hash, Command::VisionTcp, target)
            .map(|bytes| Self { bytes })
    }

    /// Encode a compact Trojan Vision XUDP request header (`CMD=0x12`, omits target address).
    ///
    /// # Errors
    ///
    /// Returns an allocation error and no buffer.
    pub fn vision_xudp_header_with_hash(
        password_hash: &PasswordHash,
    ) -> Result<Self, ProtocolError> {
        let dummy = Destination::new(Address::Ipv4(Ipv4Addr::UNSPECIFIED), 0);
        encode_request_header_with_hash(password_hash, Command::VisionXudp, &dummy)
            .map(|bytes| Self { bytes })
    }

    /// Encode a TCP CONNECT request followed by unframed stream payload.
    ///
    /// The UDP 8192-byte datagram limit deliberately does not apply to TCP.
    ///
    /// # Errors
    ///
    /// Returns an address-validation, size, or allocation error and no buffer.
    pub fn tcp_header_and_payload(
        password: &[u8],
        target: &Destination,
        payload: &[u8],
    ) -> Result<Self, ProtocolError> {
        Self::tcp_header_and_payload_with_hash(&password_hash_hex(password), target, payload)
    }

    /// Encode a TCP CONNECT request and unframed payload from a validated wire
    /// hash. The hash is written verbatim and is never hashed again.
    ///
    /// The UDP 8192-byte datagram limit deliberately does not apply to TCP.
    ///
    /// # Errors
    ///
    /// Returns an address-validation, size, or allocation error and no buffer.
    pub fn tcp_header_and_payload_with_hash(
        password_hash: &PasswordHash,
        target: &Destination,
        payload: &[u8],
    ) -> Result<Self, ProtocolError> {
        let address_len = encoded_destination_len(target)?;
        let header_len = request_header_len(address_len);
        let total_len = header_len
            .checked_add(payload.len())
            .ok_or(ProtocolError::SizeOverflow)?;
        let mut bytes = buffer_with_capacity(total_len)?;
        encode_request_header_with_hash_into(
            &mut bytes,
            password_hash,
            Command::TcpConnect,
            target,
        )?;
        bytes.extend_from_slice(payload);
        debug_assert_eq!(bytes.len(), total_len);
        Ok(Self { bytes })
    }

    /// Encode only a UDP ASSOCIATE request header from a plaintext password.
    ///
    /// # Errors
    ///
    /// Returns an address-validation, size, or allocation error and no buffer.
    pub fn udp_association_header(
        password: &[u8],
        association: &Destination,
    ) -> Result<Self, ProtocolError> {
        Self::udp_association_header_with_hash(&password_hash_hex(password), association)
    }

    /// Encode only a UDP ASSOCIATE request header from a validated wire hash.
    /// The precomputed hash is written verbatim and is never hashed again.
    ///
    /// # Errors
    ///
    /// Returns an address-validation, size, or allocation error and no buffer.
    pub fn udp_association_header_with_hash(
        password_hash: &PasswordHash,
        association: &Destination,
    ) -> Result<Self, ProtocolError> {
        encode_request_header_with_hash(password_hash, Command::UdpAssociate, association)
            .map(|bytes| Self { bytes })
    }

    /// Concatenate a UDP ASSOCIATE header and its first independently targeted
    /// datagram in one owned buffer from a plaintext password.
    ///
    /// # Errors
    ///
    /// Returns a payload/address-validation, size, or allocation error and no
    /// buffer. In particular, an oversized payload never yields a partial header.
    pub fn udp_association_and_packet(
        password: &[u8],
        association: &Destination,
        first_target: &Destination,
        payload: &[u8],
    ) -> Result<Self, ProtocolError> {
        Self::udp_association_and_packet_with_hash(
            &password_hash_hex(password),
            association,
            first_target,
            payload,
        )
    }

    /// Concatenate a UDP ASSOCIATE header and its first independently targeted
    /// datagram in one owned buffer from a validated wire hash. The precomputed
    /// hash is written verbatim and is never hashed again.
    ///
    /// Validation covers the payload limit and both destinations before any
    /// output byte is generated.
    ///
    /// # Errors
    ///
    /// Returns a payload/address-validation, size, or allocation error and no
    /// buffer. In particular, an oversized payload never yields a partial header.
    pub fn udp_association_and_packet_with_hash(
        password_hash: &PasswordHash,
        association: &Destination,
        first_target: &Destination,
        payload: &[u8],
    ) -> Result<Self, ProtocolError> {
        Self::udp_association_and_packet_with_hash_limit(
            password_hash,
            association,
            first_target,
            payload,
            MAX_UDP_PAYLOAD_LEN,
        )
    }

    /// Concatenate a UDP ASSOCIATE header and its first independently targeted
    /// native datagram (up to `65535` bytes) in one owned buffer from a validated wire hash.
    ///
    /// # Errors
    ///
    /// Returns a payload/address-validation, size, or allocation error and no buffer.
    pub fn native_udp_association_and_packet_with_hash(
        password_hash: &PasswordHash,
        association: &Destination,
        first_target: &Destination,
        payload: &[u8],
    ) -> Result<Self, ProtocolError> {
        Self::udp_association_and_packet_with_hash_limit(
            password_hash,
            association,
            first_target,
            payload,
            MAX_NATIVE_UDP_PAYLOAD_LEN,
        )
    }

    fn udp_association_and_packet_with_hash_limit(
        password_hash: &PasswordHash,
        association: &Destination,
        first_target: &Destination,
        payload: &[u8],
        max_payload_len: usize,
    ) -> Result<Self, ProtocolError> {
        validate_payload_len_limit(payload.len(), max_payload_len)?;
        let association_address_len = encoded_destination_len(association)?;
        let first_address_len = encoded_destination_len(first_target)?;
        let header_len = request_header_len(association_address_len);
        let packet_len = udp_packet_len(first_address_len, payload.len());
        let total_len = header_len
            .checked_add(packet_len)
            .ok_or(ProtocolError::SizeOverflow)?;
        let mut bytes = buffer_with_capacity(total_len)?;
        encode_request_header_with_hash_into(
            &mut bytes,
            password_hash,
            Command::UdpAssociate,
            association,
        )?;
        encode_udp_packet_into(&mut bytes, first_target, payload)?;
        debug_assert_eq!(bytes.len(), total_len);
        Ok(Self { bytes })
    }

    /// Borrow the complete owned write buffer.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// Number of bytes to commit before any subsequent application bytes.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.bytes.len()
    }

    /// Whether the buffer is empty. Valid constructors always return `false`.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.bytes.is_empty()
    }

    /// Consume this transactional value and return its allocation.
    #[must_use]
    pub fn into_bytes(self) -> Vec<u8> {
        self.bytes
    }
}

impl fmt::Debug for FirstWrite {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("FirstWrite")
            .field("len", &self.bytes.len())
            .finish_non_exhaustive()
    }
}

/// Encode an initial TCP or UDP request header from a plaintext password.
/// SHA224 is computed exactly once before delegating to the precomputed-hash API.
///
/// # Errors
///
/// Rejects an invalid destination or allocation failure. No partially encoded
/// vector is returned on error.
pub fn encode_request_header(
    password: &[u8],
    command: Command,
    target: &Destination,
) -> Result<Vec<u8>, ProtocolError> {
    encode_request_header_with_hash(&password_hash_hex(password), command, target)
}

/// Encode an initial TCP or UDP request header from a validated wire hash.
/// The 56 precomputed bytes are written verbatim; this function never SHA224-
/// hashes them or otherwise transforms the credential.
///
/// # Errors
///
/// Rejects an invalid destination or allocation failure. No partially encoded
/// vector is returned on error.
pub fn encode_request_header_with_hash(
    password_hash: &PasswordHash,
    command: Command,
    target: &Destination,
) -> Result<Vec<u8>, ProtocolError> {
    if command == Command::VisionXudp {
        let header_len = PASSWORD_HASH_HEX_LEN + 2 + 1 + 2;
        let mut bytes = buffer_with_capacity(header_len)?;
        encode_request_header_with_hash_into(&mut bytes, password_hash, command, target)?;
        debug_assert_eq!(bytes.len(), header_len);
        return Ok(bytes);
    }
    let address_len = encoded_destination_len(target)?;
    let header_len = request_header_len(address_len);
    let mut bytes = buffer_with_capacity(header_len)?;
    encode_request_header_with_hash_into(&mut bytes, password_hash, command, target)?;
    debug_assert_eq!(bytes.len(), header_len);
    Ok(bytes)
}

/// Encode exactly one independently targeted UDP datagram.
///
/// # Errors
///
/// Payloads over 8192 bytes and invalid destinations are rejected before the
/// output vector is allocated or populated. Payload is never truncated.
pub fn encode_udp_packet(target: &Destination, payload: &[u8]) -> Result<Vec<u8>, ProtocolError> {
    encode_udp_packet_with_limit(target, payload, MAX_UDP_PAYLOAD_LEN)
}

/// Encode a single native `0x03` UDP datagram up to `65535` bytes.
///
/// # Errors
///
/// Rejects payloads exceeding `65535` bytes and invalid destinations.
pub fn encode_native_udp_packet(
    target: &Destination,
    payload: &[u8],
) -> Result<Vec<u8>, ProtocolError> {
    encode_udp_packet_with_limit(target, payload, MAX_NATIVE_UDP_PAYLOAD_LEN)
}

fn encode_udp_packet_with_limit(
    target: &Destination,
    payload: &[u8],
    max_payload_len: usize,
) -> Result<Vec<u8>, ProtocolError> {
    validate_payload_len_limit(payload.len(), max_payload_len)?;
    let address_len = encoded_destination_len(target)?;
    let packet_len = udp_packet_len(address_len, payload.len());
    let mut bytes = buffer_with_capacity(packet_len)?;
    encode_udp_packet_into(&mut bytes, target, payload)?;
    debug_assert_eq!(bytes.len(), packet_len);
    Ok(bytes)
}

/// Decode one Trojan-Go `0x7F` `smux` v1 substream header: `CMD(0x01|0x03) + SOCKS5 address`.
///
/// # Errors
///
/// Rejects `CMD = 0x7F` (anti-nesting) or any unknown command/address.
pub fn decode_mux_sub_header(input: &[u8]) -> Result<DecodeStatus<(Command, Destination)>, ProtocolError> {
    let Some((&cmd_byte, rest)) = input.split_first() else {
        return Ok(DecodeStatus::NeedMore { minimum: 1 });
    };
    let command = match cmd_byte {
        CMD_CONNECT => Command::TcpConnect,
        CMD_UDP_ASSOCIATE => Command::UdpAssociate,
        command => return Err(ProtocolError::UnsupportedCommand { command }),
    };
    let (destination, dest_len) = match decode_destination(rest)? {
        DecodeStatus::NeedMore { minimum } => {
            return Ok(DecodeStatus::NeedMore {
                minimum: 1 + minimum,
            });
        }
        DecodeStatus::Complete { value, consumed } => (value, consumed),
    };
    Ok(DecodeStatus::Complete {
        value: (command, destination),
        consumed: 1 + dest_len,
    })
}

/// Encode one Trojan-Go `0x7F` `smux` v1 substream header (`CMD(0x01|0x03) + SOCKS5 address`).
///
/// # Errors
///
/// Rejects `Command::Mux` or invalid destination domain lengths/bytes.
pub fn encode_mux_sub_header(
    command: Command,
    destination: &Destination,
) -> Result<Vec<u8>, ProtocolError> {
    if command == Command::Mux {
        return Err(ProtocolError::UnsupportedCommand { command: CMD_MUX });
    }
    let address_len = encoded_destination_len(destination)?;
    let mut out = buffer_with_capacity(1 + address_len)?;
    out.push(command as u8);
    encode_destination_into(&mut out, destination)?;
    Ok(out)
}

/// Decode one initial request header without consuming a payload suffix.
///
/// Unlike the reference Go parser, unknown commands are rejected rather than
/// silently treated as TCP, and both CRLF positions are exact.
///
/// # Errors
///
/// Returns malformed hash/command/address/CRLF errors. Truncation is represented
/// by `DecodeStatus::NeedMore`, allowing an I/O owner to distinguish it from
/// malformed input at EOF.
pub fn decode_request_header(input: &[u8]) -> Result<DecodeStatus<RequestHeader>, ProtocolError> {
    let Some((&password_hash, after_hash)) = input.split_first_chunk::<PASSWORD_HASH_HEX_LEN>()
    else {
        return Ok(DecodeStatus::NeedMore {
            minimum: PASSWORD_HASH_HEX_LEN,
        });
    };
    for (index, &byte) in password_hash.iter().enumerate() {
        if !byte.is_ascii_digit() && !(b'a'..=b'f').contains(&byte) {
            return Err(ProtocolError::InvalidPasswordHex { index });
        }
    }

    let password_crlf = PASSWORD_HASH_HEX_LEN;
    let Some((pw_crlf_bytes, after_pw_crlf)) = after_hash.split_first_chunk::<2>() else {
        return Ok(DecodeStatus::NeedMore {
            minimum: password_crlf + 2,
        });
    };
    require_crlf(pw_crlf_bytes, CrlfContext::Password)?;

    let command_offset = password_crlf + 2;
    let Some((&cmd_byte, after_cmd)) = after_pw_crlf.split_first() else {
        return Ok(DecodeStatus::NeedMore {
            minimum: command_offset + 1,
        });
    };
    let command = Command::try_from(cmd_byte)?;
    let destination_offset = command_offset + 1;
    let (destination, destination_len) = if command == Command::VisionXudp {
        (Destination::new(Address::Ipv4(Ipv4Addr::UNSPECIFIED), 0), 0)
    } else {
        match decode_destination(after_cmd)? {
            DecodeStatus::NeedMore { minimum } => {
                return Ok(DecodeStatus::NeedMore {
                    minimum: destination_offset + minimum,
                });
            }
            DecodeStatus::Complete { value, consumed } => (value, consumed),
        }
    };

    let request_crlf = destination_offset + destination_len;
    let Some(after_dest) = after_cmd.get(destination_len..) else {
        return Ok(DecodeStatus::NeedMore {
            minimum: request_crlf + 2,
        });
    };
    let Some((req_crlf_bytes, _)) = after_dest.split_first_chunk::<2>() else {
        return Ok(DecodeStatus::NeedMore {
            minimum: request_crlf + 2,
        });
    };
    require_crlf(req_crlf_bytes, CrlfContext::Request)?;

    Ok(DecodeStatus::Complete {
        value: RequestHeader {
            password_hash: PasswordHash(password_hash),
            command,
            destination,
        },
        consumed: request_crlf + 2,
    })
}

/// Decode exactly one UDP datagram, leaving coalesced following frames unread.
///
/// # Errors
///
/// Declared payloads over 8192 bytes are fatal immediately after the length
/// field. Address and CRLF errors are also fatal; no payload truncation occurs.
pub fn decode_udp_packet(input: &[u8]) -> Result<DecodeStatus<Packet>, ProtocolError> {
    decode_udp_packet_with_limit(input, MAX_UDP_PAYLOAD_LEN)
}

/// Decode one native `0x03` UDP datagram up to `65535` bytes.
///
/// # Errors
///
/// Address, CRLF, and allocation errors are fatal; payload truncation never occurs.
pub fn decode_native_udp_packet(input: &[u8]) -> Result<DecodeStatus<Packet>, ProtocolError> {
    decode_udp_packet_with_limit(input, MAX_NATIVE_UDP_PAYLOAD_LEN)
}

fn decode_udp_packet_with_limit(
    input: &[u8],
    max_payload_len: usize,
) -> Result<DecodeStatus<Packet>, ProtocolError> {
    let (destination, destination_len) = match decode_destination(input)? {
        DecodeStatus::NeedMore { minimum } => {
            return Ok(DecodeStatus::NeedMore { minimum });
        }
        DecodeStatus::Complete { value, consumed } => (value, consumed),
    };

    let length_offset = destination_len;
    let Some(after_dest) = input.get(length_offset..) else {
        return Ok(DecodeStatus::NeedMore {
            minimum: length_offset + 2,
        });
    };
    let Some((&len_bytes, after_len)) = after_dest.split_first_chunk::<2>() else {
        return Ok(DecodeStatus::NeedMore {
            minimum: length_offset + 2,
        });
    };
    let payload_len = usize::from(u16::from_be_bytes(len_bytes));
    validate_payload_len_limit(payload_len, max_payload_len)?;

    let crlf_offset = length_offset + 2;
    let Some((crlf_bytes, after_crlf)) = after_len.split_first_chunk::<2>() else {
        return Ok(DecodeStatus::NeedMore {
            minimum: crlf_offset + 2,
        });
    };
    require_crlf(crlf_bytes, CrlfContext::UdpPacket)?;

    let payload_offset = crlf_offset + 2;
    let frame_len = payload_offset + payload_len;
    let Some((payload_slice, _)) = after_crlf.split_at_checked(payload_len) else {
        return Ok(DecodeStatus::NeedMore { minimum: frame_len });
    };
    Ok(DecodeStatus::Complete {
        value: Packet {
            destination,
            payload: payload_slice.to_vec(),
        },
        consumed: frame_len,
    })
}

/// Incremental UDP stream decoder for arbitrary read boundaries.
///
/// `push` accepts empty, one-byte, fragmented, or coalesced input and returns
/// every newly completed datagram in wire order. Any malformed or oversized
/// frame clears buffered bytes and permanently terminates the decoder, because
/// resynchronizing a Trojan UDP byte stream would be unsafe.
#[derive(Debug)]
pub struct UdpDecoder {
    buffered: Vec<u8>,
    terminated: bool,
    deferred_error: Option<ProtocolError>,
    max_payload_len: usize,
}

impl Default for UdpDecoder {
    fn default() -> Self {
        Self::new()
    }
}

impl UdpDecoder {
    /// Construct an empty incremental decoder (8192-byte legacy limit).
    #[must_use]
    pub const fn new() -> Self {
        Self {
            buffered: Vec::new(),
            terminated: false,
            deferred_error: None,
            max_payload_len: MAX_UDP_PAYLOAD_LEN,
        }
    }

    /// Construct an empty incremental decoder for native `0x03` UDP (`65535` bytes max).
    #[must_use]
    pub const fn new_native() -> Self {
        Self {
            buffered: Vec::new(),
            terminated: false,
            deferred_error: None,
            max_payload_len: MAX_NATIVE_UDP_PAYLOAD_LEN,
        }
    }

    /// Add arbitrary stream bytes and return all newly complete datagrams.
    /// Complete frames preceding a bad frame in the same input are returned
    /// first; the saved frame error is surfaced by the next decoding operation.
    ///
    /// # Errors
    ///
    /// Returns a frame error and terminates the decoder on malformed input or a
    /// declared payload over the configured byte limit. Calls after the saved error is observed
    /// return `ProtocolError::UdpDecoderTerminated`.
    pub fn push(&mut self, input: &[u8]) -> Result<Vec<Packet>, ProtocolError> {
        if let Some(error) = self.deferred_error.take() {
            return Err(error);
        }
        if self.terminated {
            return Err(ProtocolError::UdpDecoderTerminated);
        }
        self.buffered.extend_from_slice(input);
        let mut packets = Vec::new();
        loop {
            match decode_udp_packet_with_limit(&self.buffered, self.max_payload_len) {
                Ok(DecodeStatus::NeedMore { .. }) => break,
                Ok(DecodeStatus::Complete { value, consumed }) => {
                    self.buffered.drain(..consumed);
                    packets.push(value);
                }
                Err(error) => {
                    self.buffered.clear();
                    self.terminated = true;
                    if packets.is_empty() {
                        return Err(error);
                    }
                    self.deferred_error = Some(error);
                    return Ok(packets);
                }
            }
        }
        Ok(packets)
    }

    /// Take a saved bad-frame error after complete prefix packets were returned.
    pub fn take_deferred_error(&mut self) -> Option<ProtocolError> {
        self.deferred_error.take()
    }

    /// Check EOF and detect any incomplete trailing frame.
    ///
    /// A clean empty buffer returns `Ok(())`; a partial address, length, CRLF,
    /// or payload returns `ProtocolError::Truncated` with the next byte bound.
    ///
    /// # Errors
    ///
    /// Returns truncation for an incomplete frame or the terminal-state error if
    /// a previous `push` already rejected the stream.
    pub fn finish(mut self) -> Result<(), ProtocolError> {
        if let Some(error) = self.deferred_error.take() {
            return Err(error);
        }
        if self.terminated {
            return Err(ProtocolError::UdpDecoderTerminated);
        }
        if self.buffered.is_empty() {
            return Ok(());
        }
        let available = self.buffered.len();
        let needed = match decode_udp_packet_with_limit(&self.buffered, self.max_payload_len) {
            Ok(DecodeStatus::NeedMore { minimum }) => minimum,
            // `push` drains every complete frame, so this branch is unreachable
            // through the public API. Keep EOF handling total without a panic.
            Ok(DecodeStatus::Complete { consumed, .. }) => consumed,
            Err(_) => available,
        };
        Err(ProtocolError::Truncated {
            frame: FrameKind::UdpPacket,
            needed,
            available,
        })
    }

    /// Number of incomplete-frame bytes currently retained.
    #[must_use]
    pub const fn buffered_len(&self) -> usize {
        self.buffered.len()
    }

    /// Whether a prior error permanently rejected this association stream.
    #[must_use]
    pub const fn is_terminated(&self) -> bool {
        self.terminated
    }
}

fn validate_domain(domain: &[u8]) -> Result<(), ProtocolError> {
    if domain.is_empty() {
        return Err(ProtocolError::EmptyDomain);
    }
    if domain.len() > usize::from(u8::MAX) {
        return Err(ProtocolError::DomainTooLong {
            length: domain.len(),
        });
    }
    if let Some(index) = domain.iter().position(|byte| !(0x21..=0x7e).contains(byte)) {
        return Err(ProtocolError::InvalidDomainByte { index });
    }
    Ok(())
}

fn validate_payload_len_limit(length: usize, max_payload_len: usize) -> Result<(), ProtocolError> {
    if length > max_payload_len {
        return Err(ProtocolError::PayloadTooLarge { length });
    }
    Ok(())
}

fn encoded_destination_len(destination: &Destination) -> Result<usize, ProtocolError> {
    match &destination.address {
        Address::Ipv4(_) => Ok(1 + 4 + 2),
        Address::Domain(domain) => {
            validate_domain(domain)?;
            Ok(1 + 1 + domain.len() + 2)
        }
        Address::Ipv6(_) => Ok(1 + 16 + 2),
    }
}

const fn request_header_len(address_len: usize) -> usize {
    PASSWORD_HASH_HEX_LEN + 2 + 1 + address_len + 2
}

const fn udp_packet_len(address_len: usize, payload_len: usize) -> usize {
    address_len + 2 + 2 + payload_len
}

fn buffer_with_capacity(capacity: usize) -> Result<Vec<u8>, ProtocolError> {
    let mut bytes = Vec::new();
    bytes
        .try_reserve_exact(capacity)
        .map_err(|_| ProtocolError::AllocationFailed)?;
    Ok(bytes)
}

fn encode_request_header_with_hash_into(
    output: &mut Vec<u8>,
    password_hash: &PasswordHash,
    command: Command,
    destination: &Destination,
) -> Result<(), ProtocolError> {
    output.extend_from_slice(password_hash.as_bytes());
    output.extend_from_slice(CRLF);
    output.push(command as u8);
    if command != Command::VisionXudp {
        encode_destination_into(output, destination)?;
    }
    output.extend_from_slice(CRLF);
    Ok(())
}

fn encode_udp_packet_into(
    output: &mut Vec<u8>,
    destination: &Destination,
    payload: &[u8],
) -> Result<(), ProtocolError> {
    encode_destination_into(output, destination)?;
    let payload_len = u16::try_from(payload.len()).map_err(|_| ProtocolError::PayloadTooLarge {
        length: payload.len(),
    })?;
    output.extend_from_slice(&payload_len.to_be_bytes());
    output.extend_from_slice(CRLF);
    output.extend_from_slice(payload);
    Ok(())
}

fn encode_destination_into(
    output: &mut Vec<u8>,
    destination: &Destination,
) -> Result<(), ProtocolError> {
    match &destination.address {
        Address::Ipv4(address) => {
            output.push(ATYP_IPV4);
            output.extend_from_slice(&address.octets());
        }
        Address::Domain(domain) => {
            output.push(ATYP_DOMAIN);
            let domain_len = u8::try_from(domain.len()).map_err(|_| ProtocolError::DomainTooLong {
                length: domain.len(),
            })?;
            output.push(domain_len);
            output.extend_from_slice(domain);
        }
        Address::Ipv6(address) => {
            output.push(ATYP_IPV6);
            output.extend_from_slice(&address.octets());
        }
    }
    output.extend_from_slice(&destination.port.to_be_bytes());
    Ok(())
}

fn decode_destination(input: &[u8]) -> Result<DecodeStatus<Destination>, ProtocolError> {
    let Some((&atyp, rest)) = input.split_first() else {
        return Ok(DecodeStatus::NeedMore { minimum: 1 });
    };
    match atyp {
        ATYP_IPV4 => {
            let Some((&[a, b, c, d, p0, p1], _)) = rest.split_first_chunk::<6>() else {
                return Ok(DecodeStatus::NeedMore { minimum: 1 + 4 + 2 });
            };
            let address = Ipv4Addr::new(a, b, c, d);
            let port = u16::from_be_bytes([p0, p1]);
            Ok(DecodeStatus::Complete {
                value: Destination::new(Address::Ipv4(address), port),
                consumed: 7,
            })
        }
        ATYP_DOMAIN => {
            let Some((&len_u8, after_len)) = rest.split_first() else {
                return Ok(DecodeStatus::NeedMore { minimum: 2 });
            };
            let domain_len = usize::from(len_u8);
            if domain_len == 0 {
                return Err(ProtocolError::EmptyDomain);
            }
            let domain_end = 2 + domain_len;
            let Some((domain_bytes, after_domain)) = after_len.split_at_checked(domain_len) else {
                return Ok(DecodeStatus::NeedMore {
                    minimum: domain_end,
                });
            };
            validate_domain(domain_bytes)?;
            let Some((&port_bytes, _)) = after_domain.split_first_chunk::<2>() else {
                return Ok(DecodeStatus::NeedMore {
                    minimum: domain_end + 2,
                });
            };
            let domain = domain_bytes.to_vec().into_boxed_slice();
            let port = u16::from_be_bytes(port_bytes);
            Ok(DecodeStatus::Complete {
                value: Destination::new(Address::Domain(domain), port),
                consumed: domain_end + 2,
            })
        }
        ATYP_IPV6 => {
            let Some((&octets, after_ip)) = rest.split_first_chunk::<16>() else {
                return Ok(DecodeStatus::NeedMore {
                    minimum: 1 + 16 + 2,
                });
            };
            let Some((&port_bytes, _)) = after_ip.split_first_chunk::<2>() else {
                return Ok(DecodeStatus::NeedMore {
                    minimum: 1 + 16 + 2,
                });
            };
            let port = u16::from_be_bytes(port_bytes);
            Ok(DecodeStatus::Complete {
                value: Destination::new(Address::Ipv6(Ipv6Addr::from(octets)), port),
                consumed: 19,
            })
        }
        atyp => Err(ProtocolError::UnsupportedAddressType { atyp }),
    }
}

fn require_crlf(actual: &[u8], context: CrlfContext) -> Result<(), ProtocolError> {
    if actual == CRLF {
        Ok(())
    } else {
        Err(ProtocolError::InvalidCrlf { context })
    }
}

#[cfg(test)]
#[path = "unit_tests/inline/trojan_protocol_tests.rs"]
mod tests;
