// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::fmt;

/// Terminal `VMess` wire or authentication failure.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum VmessError {
    InvalidAddress,
    InvalidDomain,
    InvalidHeader,
    InvalidCommand(u8),
    UnsupportedSecurity(u8),
    InvalidOptions(u8),
    InvalidPacketAddr,
    InvalidTimestamp,
    InvalidResponseHeader,
    ResponseAuthenticationMismatch,
    UnsupportedResponseCommand(u8),
    AuthenticationFailed,
    NonceExhausted,
    AlreadyTerminated,
    ResponseHeaderRequired,
    TruncatedBody,
    PacketTooLarge { actual: usize, maximum: usize },
    RandomFailure,
    TimeFailure,
}

impl fmt::Display for VmessError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidAddress => formatter.write_str("invalid VMess target address"),
            Self::InvalidDomain => formatter.write_str("invalid VMess target domain"),
            Self::InvalidHeader => formatter.write_str("invalid VMess request header material"),
            Self::InvalidCommand(command) => {
                write!(formatter, "unsupported VMess request command {command:#04x}")
            }
            Self::UnsupportedSecurity(security) => {
                write!(formatter, "unsupported VMess security cipher {security:#04x}")
            }
            Self::InvalidOptions(option) => {
                write!(formatter, "invalid VMess request option bits {option:#04x}")
            }
            Self::InvalidPacketAddr => formatter.write_str("invalid VMess packetAddr datagram"),
            Self::InvalidTimestamp => formatter.write_str("VMess AuthID timestamp out of window"),
            Self::InvalidResponseHeader => {
                formatter.write_str("invalid VMess AEAD response header")
            }
            Self::ResponseAuthenticationMismatch => {
                formatter.write_str("VMess response authentication byte mismatch")
            }
            Self::UnsupportedResponseCommand(command) => {
                write!(formatter, "unsupported VMess response command {command}")
            }
            Self::AuthenticationFailed => formatter.write_str("VMess AEAD authentication failed"),
            Self::NonceExhausted => formatter.write_str("VMess chunk nonce counter exhausted"),
            Self::AlreadyTerminated => formatter.write_str("VMess body is already terminated"),
            Self::ResponseHeaderRequired => {
                formatter.write_str("VMess response header has not been authenticated")
            }
            Self::TruncatedBody => formatter.write_str("VMess body ended inside a frame"),
            Self::PacketTooLarge { actual, maximum } => write!(
                formatter,
                "VMess UDP packet is {actual} bytes; maximum is {maximum}"
            ),
            Self::RandomFailure => formatter.write_str("secure randomness unavailable"),
            Self::TimeFailure => formatter.write_str("system time is before the Unix epoch"),
        }
    }
}

impl std::error::Error for VmessError {}
