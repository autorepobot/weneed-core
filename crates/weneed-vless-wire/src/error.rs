// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::fmt;
use std::io;

/// Failure produced while encoding or decoding bounded VLESS wire data.
#[derive(Debug)]
pub enum WireError {
    /// The underlying byte stream failed.
    Io(io::Error),
    /// Only VLESS version zero is defined by the frozen compatibility target.
    UnsupportedVersion(u8),
    /// The command byte is not one of the four VLESS v0 commands.
    InvalidCommand(u8),
    /// TCP or UDP was encoded without a destination.
    MissingDestination,
    /// Mux or reverse was encoded with destination bytes.
    UnexpectedDestination,
    /// The address discriminator is unknown.
    InvalidAddressType(u8),
    /// A domain address was empty.
    EmptyDomain,
    /// A domain cannot fit in the one-byte VLESS length field.
    DomainTooLong(usize),
    /// A domain contains bytes the VLESS wire decoder does not accept.
    InvalidDomain,
    /// A protobuf string field was not valid UTF-8.
    InvalidUtf8,
    /// The encoded protobuf addons exceed their one-byte envelope.
    AddonsTooLong(usize),
    /// The addons protobuf is truncated, overflows, or is otherwise malformed.
    MalformedProtobuf,
    /// A packet cannot fit in the VLESS unsigned 16-bit length field.
    PacketTooLong(usize),
    /// A bounded allocation failed.
    AllocationFailed,
}

impl fmt::Display for WireError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(error) => write!(formatter, "VLESS stream I/O failed: {error}"),
            Self::UnsupportedVersion(version) => {
                write!(formatter, "unsupported VLESS version: {version}")
            }
            Self::InvalidCommand(command) => write!(formatter, "invalid VLESS command: {command}"),
            Self::MissingDestination => formatter.write_str("VLESS command requires a destination"),
            Self::UnexpectedDestination => {
                formatter.write_str("VLESS command must not carry a destination")
            }
            Self::InvalidAddressType(kind) => write!(formatter, "invalid address type: {kind}"),
            Self::EmptyDomain => formatter.write_str("VLESS domain is empty"),
            Self::DomainTooLong(length) => write!(formatter, "VLESS domain is too long: {length}"),
            Self::InvalidDomain => formatter.write_str("VLESS domain contains invalid bytes"),
            Self::InvalidUtf8 => formatter.write_str("VLESS addons contain invalid UTF-8"),
            Self::AddonsTooLong(length) => write!(formatter, "VLESS addons are too long: {length}"),
            Self::MalformedProtobuf => formatter.write_str("malformed VLESS addons protobuf"),
            Self::PacketTooLong(length) => write!(formatter, "VLESS packet is too long: {length}"),
            Self::AllocationFailed => formatter.write_str("bounded VLESS allocation failed"),
        }
    }
}

impl std::error::Error for WireError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(error) => Some(error),
            _ => None,
        }
    }
}

impl From<io::Error> for WireError {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}
