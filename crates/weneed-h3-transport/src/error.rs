// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Crate-level typed errors.

use std::{error::Error, fmt, io};

use crate::task_runtime::TaskFailure;

/// Unified typed error for the H3 transport substrate.
///
/// Each variant corresponds to a distinct failure domain; protocol violations (peer
/// behavior outside the contract) are separated from local resource failures for
/// precise fault-matrix classification.
#[derive(Debug)]
pub enum H3Error {
    /// rustls-layer failure (certificate, private key, or handshake configuration).
    Tls(rustls::Error),
    /// QUIC crypto configuration rejected by rustls (no usable initial cipher suite).
    QuicCrypto(quinn::crypto::rustls::NoInitialCipherSuite),
    /// Underlying endpoint/UDP I/O failure.
    Io(io::Error),
    /// QUIC connection initiation failure (address or configuration).
    Connect(quinn::ConnectError),
    /// QUIC connection establishment or maintenance failure.
    Connection(quinn::ConnectionError),
    /// HTTP message construction failure.
    Http(http::Error),
    /// HTTP/3 connection-level failure.
    H3Connection(h3::error::ConnectionError),
    /// HTTP/3 stream-level failure.
    H3Stream(h3::error::StreamError),
    /// Raw QUIC notification ending response transmission; preserves STOP, connection close, and unknown failures.
    H3SendCompletion(h3::quic::StreamErrorIncoming),
    /// Driver task ownership or drain failure.
    Task(TaskFailure),
    /// Named step exceeded its budget; payload holds the step name.
    Timeout(&'static str),
    /// Both terminal processing and its owned cleanup failed; neither is hidden.
    TerminalCleanup {
        primary: Box<Self>,
        cleanup: Box<Self>,
    },
    /// Peer violated the protocol contract enforced by this crate (typed protocol violation).
    Protocol(String),
    /// Trust material (CA / certificate / private key) read or parse failure.
    TrustMaterial(String),
}

impl fmt::Display for H3Error {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Tls(error) => write!(formatter, "TLS configuration failed: {error}"),
            Self::QuicCrypto(error) => {
                write!(formatter, "QUIC crypto configuration failed: {error}")
            }
            Self::Io(error) => write!(formatter, "endpoint I/O failed: {error}"),
            Self::Connect(error) => write!(formatter, "QUIC connect failed: {error}"),
            Self::Connection(error) => write!(formatter, "QUIC connection failed: {error}"),
            Self::Http(error) => write!(formatter, "HTTP message construction failed: {error}"),
            Self::H3Connection(error) => write!(formatter, "HTTP/3 connection failed: {error}"),
            Self::H3Stream(error) => write!(formatter, "HTTP/3 stream failed: {error}"),
            Self::H3SendCompletion(error) => {
                write!(formatter, "HTTP/3 send completion failed: {error}")
            }
            Self::Task(error) => write!(formatter, "task ownership failed: {error}"),
            Self::Timeout(step) => write!(formatter, "step timed out: {step}"),
            Self::TerminalCleanup { primary, cleanup } => {
                write!(
                    formatter,
                    "{primary}; terminal cleanup also failed: {cleanup}"
                )
            }
            Self::Protocol(message) => write!(formatter, "protocol violation: {message}"),
            Self::TrustMaterial(message) => {
                write!(formatter, "trust material failed: {message}")
            }
        }
    }
}

impl Error for H3Error {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Tls(error) => Some(error),
            Self::QuicCrypto(error) => Some(error),
            Self::Io(error) => Some(error),
            Self::Connect(error) => Some(error),
            Self::Connection(error) => Some(error),
            Self::Http(error) => Some(error),
            Self::H3Connection(error) => Some(error),
            Self::H3Stream(error) => Some(error),
            Self::H3SendCompletion(error) => Some(error),
            Self::Task(error) => Some(error),
            Self::TerminalCleanup { primary, .. } => Some(primary.as_ref()),
            Self::Timeout(_) | Self::Protocol(_) | Self::TrustMaterial(_) => None,
        }
    }
}

impl From<rustls::Error> for H3Error {
    fn from(error: rustls::Error) -> Self {
        Self::Tls(error)
    }
}

impl From<io::Error> for H3Error {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

impl From<quinn::ConnectError> for H3Error {
    fn from(error: quinn::ConnectError) -> Self {
        Self::Connect(error)
    }
}

impl From<quinn::ConnectionError> for H3Error {
    fn from(error: quinn::ConnectionError) -> Self {
        Self::Connection(error)
    }
}

impl From<http::Error> for H3Error {
    fn from(error: http::Error) -> Self {
        Self::Http(error)
    }
}

impl From<h3::error::ConnectionError> for H3Error {
    fn from(error: h3::error::ConnectionError) -> Self {
        Self::H3Connection(error)
    }
}

impl From<h3::error::StreamError> for H3Error {
    fn from(error: h3::error::StreamError) -> Self {
        Self::H3Stream(error)
    }
}

impl From<TaskFailure> for H3Error {
    fn from(error: TaskFailure) -> Self {
        Self::Task(error)
    }
}

/// Convenience constructor for protocol violation errors.
#[must_use]
pub fn protocol_violation(message: impl Into<String>) -> H3Error {
    H3Error::Protocol(message.into())
}
