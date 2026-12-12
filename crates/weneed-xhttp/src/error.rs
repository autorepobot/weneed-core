// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::error::Error;
use std::fmt;
use std::io;
use std::net::IpAddr;

use weneed_reality_server_flight::FlightError;
use weneed_reality_server::{RealityCertificateGenerationError, RealityServerAuthError};
use weneed_reality_server_runtime::{RealityListenerError, RuntimeError};
use weneed_reality_wire::RealityAuthError;
use rustls::ProtocolVersion;
use rustls::pki_types::InvalidDnsNameError;
use weneed_transport_core::RealityClientConnectionError;

use crate::{PlatformNetworkError, RealityClientPhase};

/// Failure to turn a validated Reality plan into a reusable connector.
#[derive(Debug)]
pub enum RealityClientBuildError {
    /// The configured SNI cannot be represented by Rustls.
    InvalidServerName(InvalidDnsNameError),
    /// Reality authentication material could not be constructed.
    Authentication(RealityAuthError),
    /// The selected frozen TLS profile cannot use the supplied provider policy.
    TlsConfiguration(rustls::Error),
    /// Opening the configured TLS key log file failed.
    KeyLogFile(std::io::Error),
}

impl fmt::Display for RealityClientBuildError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidServerName(error) => {
                write!(formatter, "invalid Reality server name: {error}")
            }
            Self::Authentication(error) => write!(
                formatter,
                "invalid Reality authentication configuration: {error}"
            ),
            Self::TlsConfiguration(error) => {
                write!(formatter, "invalid Reality TLS configuration: {error}")
            }
            Self::KeyLogFile(error) => {
                write!(formatter, "opening TLS keyLogFile: {error}")
            }
        }
    }
}

impl Error for RealityClientBuildError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::InvalidServerName(error) => Some(error),
            Self::Authentication(error) => Some(error),
            Self::TlsConfiguration(error) => Some(error),
            Self::KeyLogFile(error) => Some(error),
        }
    }
}

impl From<InvalidDnsNameError> for RealityClientBuildError {
    fn from(value: InvalidDnsNameError) -> Self {
        Self::InvalidServerName(value)
    }
}

impl From<RealityAuthError> for RealityClientBuildError {
    fn from(value: RealityAuthError) -> Self {
        Self::Authentication(value)
    }
}

/// Cancellation and absolute-deadline failures for one client phase.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RealityClientDeadlineError {
    /// The connection-scoped cancellation token was set.
    Cancelled { phase: RealityClientPhase },
    /// The effective `min(total, phase)` deadline elapsed.
    Expired { phase: RealityClientPhase },
    /// The platform `Instant` cannot represent the configured deadline.
    DeadlineOverflow { phase: RealityClientPhase },
}

impl fmt::Display for RealityClientDeadlineError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Cancelled { phase } => write!(formatter, "{phase} was cancelled"),
            Self::Expired { phase } => write!(formatter, "{phase} deadline expired"),
            Self::DeadlineOverflow { phase } => {
                write!(formatter, "{phase} deadline is not representable")
            }
        }
    }
}

impl Error for RealityClientDeadlineError {}

/// Failure to establish one physical Reality client connection.
#[derive(Debug)]
pub enum RealityClientRuntimeError {
    /// A total or phase lifetime was cancelled, expired, or unrepresentable.
    Deadline(RealityClientDeadlineError),
    /// A socket operation failed.
    Io {
        operation: &'static str,
        source: io::Error,
    },
    /// Instance-scoped physical socket creation/policy/bind/connect failed.
    Platform(PlatformNetworkError),
    /// Fresh one-shot Reality authentication could not be minted.
    Authentication(RealityAuthError),
    /// Rustls connection construction failed after the TCP dial succeeded.
    Connection(RealityClientConnectionError),
    /// Rustls rejected peer handshake bytes.
    Tls(rustls::Error),
    /// The peer closed before completing the TLS handshake.
    UnexpectedHandshakeEof,
    /// Rustls requested neither read nor write while still handshaking.
    HandshakeStalled,
    /// Reality completed using a protocol version other than TLS 1.3.
    UnsupportedProtocolVersion { negotiated: Option<ProtocolVersion> },
    /// TLS completed without selecting Reality authentication or `WebPKI` fallback.
    VerificationPending,
}

impl RealityClientRuntimeError {
    #[must_use]
    pub fn io(operation: &'static str, source: io::Error) -> Self {
        Self::Io { operation, source }
    }
}

impl fmt::Display for RealityClientRuntimeError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Deadline(error) => error.fmt(formatter),
            Self::Io { operation, source } => write!(formatter, "{operation}: {source}"),
            Self::Platform(error) => write!(formatter, "Reality platform network failed: {error}"),
            Self::Authentication(error) => write!(
                formatter,
                "creating one-shot Reality authentication: {error}"
            ),
            Self::Connection(error) => error.fmt(formatter),
            Self::Tls(error) => write!(formatter, "Reality TLS handshake failed: {error}"),
            Self::UnexpectedHandshakeEof => {
                formatter.write_str("peer closed before the Reality TLS handshake completed")
            }
            Self::HandshakeStalled => {
                formatter.write_str("Reality TLS handshake requested neither read nor write")
            }
            Self::UnsupportedProtocolVersion { negotiated } => {
                write!(
                    formatter,
                    "Reality requires TLS 1.3; negotiated {negotiated:?}"
                )
            }
            Self::VerificationPending => formatter
                .write_str("Reality TLS handshake completed without a verification outcome"),
        }
    }
}

impl Error for RealityClientRuntimeError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Deadline(error) => Some(error),
            Self::Io { source, .. } => Some(source),
            Self::Platform(error) => Some(error),
            Self::Authentication(error) => Some(error),
            Self::Connection(error) => Some(error),
            Self::Tls(error) => Some(error),
            Self::UnexpectedHandshakeEof
            | Self::HandshakeStalled
            | Self::UnsupportedProtocolVersion { .. }
            | Self::VerificationPending => None,
        }
    }
}

impl From<RealityClientDeadlineError> for RealityClientRuntimeError {
    fn from(value: RealityClientDeadlineError) -> Self {
        Self::Deadline(value)
    }
}

impl From<PlatformNetworkError> for RealityClientRuntimeError {
    fn from(value: PlatformNetworkError) -> Self {
        Self::Platform(value)
    }
}

impl From<RealityAuthError> for RealityClientRuntimeError {
    fn from(value: RealityAuthError) -> Self {
        Self::Authentication(value)
    }
}

impl From<RealityClientConnectionError> for RealityClientRuntimeError {
    fn from(value: RealityClientConnectionError) -> Self {
        Self::Connection(value)
    }
}

impl From<rustls::Error> for RealityClientRuntimeError {
    fn from(value: rustls::Error) -> Self {
        Self::Tls(value)
    }
}

/// Failure to turn a validated Reality server plan into a bound runtime.
#[derive(Debug)]
pub enum RealityServerBuildError {
    /// The caller resolved a different port than the validated target names.
    ResolvedTargetPortMismatch { configured: u16, resolved: u16 },
    /// A literal configured target resolved to a different IP address.
    ResolvedTargetIpMismatch {
        configured: IpAddr,
        resolved: IpAddr,
    },
    /// Target requires another dialing mode (for example a Unix socket).
    InvalidTarget(&'static str),
    /// The static Reality X25519 authenticator could not be constructed.
    Authentication(RealityServerAuthError),
    /// The process-lifetime ephemeral certificate template could not be generated.
    Certificate(RealityCertificateGenerationError),
    /// Internal deadline or bounded-flight policy construction failed.
    RuntimePolicy(RuntimeError),
    /// Internal target-flight limits were inconsistent.
    FlightLimits(FlightError),
    /// The server listener could not be bound or registered.
    Listener(RealityListenerError),
    /// Opening the configured TLS key log file failed.
    KeyLogFile(std::io::Error),
}

impl fmt::Display for RealityServerBuildError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ResolvedTargetPortMismatch {
                configured,
                resolved,
            } => write!(
                formatter,
                "resolved Reality target port {resolved} does not match configured port {configured}"
            ),
            Self::ResolvedTargetIpMismatch {
                configured,
                resolved,
            } => write!(
                formatter,
                "resolved Reality target IP {resolved} does not match configured literal IP {configured}"
            ),
            Self::InvalidTarget(reason) => write!(formatter, "{reason}"),
            Self::Authentication(error) => {
                write!(formatter, "building Reality server authenticator: {error}")
            }
            Self::Certificate(error) => {
                write!(
                    formatter,
                    "generating Reality server certificate template: {error}"
                )
            }
            Self::RuntimePolicy(error) => {
                write!(formatter, "building Reality server runtime policy: {error}")
            }
            Self::FlightLimits(error) => {
                write!(formatter, "building Reality target-flight limits: {error}")
            }
            Self::Listener(error) => error.fmt(formatter),
            Self::KeyLogFile(error) => write!(formatter, "opening TLS keyLogFile: {error}"),
        }
    }
}

impl Error for RealityServerBuildError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Authentication(error) => Some(error),
            Self::Certificate(error) => Some(error),
            Self::RuntimePolicy(error) => Some(error),
            Self::FlightLimits(error) => Some(error),
            Self::Listener(error) => Some(error),
            Self::KeyLogFile(error) => Some(error),
            Self::ResolvedTargetPortMismatch { .. }
            | Self::ResolvedTargetIpMismatch { .. }
            | Self::InvalidTarget(_) => None,
        }
    }
}

impl From<RealityServerAuthError> for RealityServerBuildError {
    fn from(value: RealityServerAuthError) -> Self {
        Self::Authentication(value)
    }
}

impl From<RealityCertificateGenerationError> for RealityServerBuildError {
    fn from(value: RealityCertificateGenerationError) -> Self {
        Self::Certificate(value)
    }
}

impl From<RuntimeError> for RealityServerBuildError {
    fn from(value: RuntimeError) -> Self {
        Self::RuntimePolicy(value)
    }
}

impl From<FlightError> for RealityServerBuildError {
    fn from(value: FlightError) -> Self {
        Self::FlightLimits(value)
    }
}

impl From<RealityListenerError> for RealityServerBuildError {
    fn from(value: RealityListenerError) -> Self {
        Self::Listener(value)
    }
}
