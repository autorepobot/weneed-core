// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::fmt;

/// Failures are explicit because any error after target bytes were consumed
/// must abort the undecided connection rather than attempt a truncated
/// fallback.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum FlightError {
    InvalidLimits(&'static str),
    Cancelled,
    DeadlineExceeded,
    Poisoned,
    AllocationFailed,
    ReplayLimitExceeded {
        limit: usize,
        attempted: usize,
    },
    TooManyRecords {
        limit: usize,
    },
    InvalidRecordType(u8),
    InvalidRecordVersion(u16),
    EmptyRecord,
    RecordTooLarge {
        content_type: u8,
        length: usize,
        limit: usize,
    },
    ExpectedServerHelloRecord(u8),
    UnexpectedHandshakeType(u8),
    ServerHelloTooLarge {
        length: usize,
        limit: usize,
    },
    InvalidServerHello(&'static str),
    TruncatedRecordHeader {
        received: usize,
    },
    TruncatedRecordBody {
        expected: usize,
        received: usize,
    },
    TruncatedServerHello,
    IncompleteRecordAtDecision,
    MissingServerHello,
}

impl fmt::Display for FlightError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidLimits(reason) => write!(f, "invalid flight limits: {reason}"),
            Self::Cancelled => f.write_str("target-flight observation was cancelled"),
            Self::DeadlineExceeded => f.write_str("target-flight deadline exceeded"),
            Self::Poisoned => f.write_str("target-flight state is poisoned"),
            Self::AllocationFailed => f.write_str("bounded target-flight allocation failed"),
            Self::ReplayLimitExceeded { limit, attempted } => write!(
                f,
                "fallback replay limit {limit} exceeded by attempted total {attempted}"
            ),
            Self::TooManyRecords { limit } => {
                write!(f, "target-flight record count exceeded limit {limit}")
            }
            Self::InvalidRecordType(value) => {
                write!(f, "invalid TLS record content type {value}")
            }
            Self::InvalidRecordVersion(value) => {
                write!(f, "invalid TLS record legacy version {value:#06x}")
            }
            Self::EmptyRecord => f.write_str("empty TLS record is not accepted"),
            Self::RecordTooLarge {
                content_type,
                length,
                limit,
            } => write!(
                f,
                "TLS record type {content_type} payload {length} exceeds limit {limit}"
            ),
            Self::ExpectedServerHelloRecord(value) => write!(
                f,
                "expected plaintext ServerHello record, received content type {value}"
            ),
            Self::UnexpectedHandshakeType(value) => {
                write!(f, "expected ServerHello handshake type 2, received {value}")
            }
            Self::ServerHelloTooLarge { length, limit } => {
                write!(f, "ServerHello body {length} exceeds limit {limit}")
            }
            Self::InvalidServerHello(reason) => write!(f, "invalid ServerHello: {reason}"),
            Self::TruncatedRecordHeader { received } => {
                write!(f, "truncated TLS record header after {received} bytes")
            }
            Self::TruncatedRecordBody { expected, received } => write!(
                f,
                "truncated TLS record body: expected {expected}, received {received}"
            ),
            Self::TruncatedServerHello => f.write_str("truncated ServerHello handshake"),
            Self::IncompleteRecordAtDecision => {
                f.write_str("authenticated decision attempted between TLS record boundaries")
            }
            Self::MissingServerHello => {
                f.write_str("authenticated decision attempted before a valid ServerHello")
            }
        }
    }
}

impl std::error::Error for FlightError {}
