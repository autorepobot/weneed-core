// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::fmt;

/// A result returned by `AnyTLS` wire operations.
pub type Result<T> = std::result::Result<T, Error>;

/// The operating system or cryptographic random source failed.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RandomError;

impl fmt::Display for RandomError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("secure random number generation failed")
    }
}

impl std::error::Error for RandomError {}

/// A malformed or unsupported `AnyTLS` wire value.
#[derive(Clone, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum Error {
    InvalidCommand(u8),
    InvalidFrameHeaderLength { actual: usize },
    FrameDataTooLong { len: usize },
    Padding0TooLong { len: usize },
    InvalidUtf8 { context: &'static str },
    InvalidSettings { line: usize, reason: &'static str },
    MissingSetting(&'static str),
    InvalidClientName,
    InvalidPaddingMd5,
    InvalidAddressType(u8),
    TruncatedAddress { needed: usize, actual: usize },
    TrailingAddressData { trailing: usize },
    InvalidDomain { reason: &'static str },
    InvalidScheme { line: usize, reason: &'static str },
    EmptyScheme,
    SchemeTooLarge { len: usize },
    MissingSchemeStop,
    AuthenticationPacket,
    Random(RandomError),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidCommand(command) => write!(f, "unknown AnyTLS command {command}"),
            Self::InvalidFrameHeaderLength { actual } => write!(
                f,
                "invalid AnyTLS frame header length {actual}; expected 7 bytes"
            ),
            Self::FrameDataTooLong { len } => {
                write!(f, "frame data length {len} exceeds 65535 bytes")
            }
            Self::Padding0TooLong { len } => {
                write!(f, "authentication padding length {len} exceeds 65535 bytes")
            }
            Self::InvalidUtf8 { context } => write!(f, "{context} is not valid UTF-8"),
            Self::InvalidSettings { line, reason } => {
                write!(f, "invalid settings at line {line}: {reason}")
            }
            Self::MissingSetting(key) => write!(f, "missing required setting {key}"),
            Self::InvalidClientName => {
                f.write_str("client name must be at most 255 UTF-8 bytes and contain no control characters")
            }
            Self::InvalidPaddingMd5 => {
                f.write_str("padding-md5 must contain exactly 32 lowercase hex digits")
            }
            Self::InvalidAddressType(kind) => write!(f, "unknown SOCKS address type {kind}"),
            Self::TruncatedAddress { needed, actual } => write!(
                f,
                "truncated SOCKS address: need at least {needed} bytes, got {actual}"
            ),
            Self::TrailingAddressData { trailing } => {
                write!(f, "SOCKS address has {trailing} trailing bytes")
            }
            Self::InvalidDomain { reason } => write!(f, "invalid domain name: {reason}"),
            Self::InvalidScheme { line, reason } => {
                write!(f, "invalid padding scheme at line {line}: {reason}")
            }
            Self::EmptyScheme => f.write_str("padding scheme cannot be empty"),
            Self::SchemeTooLarge { len } => {
                write!(f, "padding scheme length {len} exceeds 65535 bytes")
            }
            Self::MissingSchemeStop => f.write_str("padding scheme has no stop value"),
            Self::AuthenticationPacket => {
                f.write_str("packet zero is the authentication write, not a session-padded write")
            }
            Self::Random(error) => error.fmt(f),
        }
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Random(error) => Some(error),
            _ => None,
        }
    }
}

impl From<RandomError> for Error {
    fn from(value: RandomError) -> Self {
        Self::Random(value)
    }
}
