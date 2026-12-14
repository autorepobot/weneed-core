// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Pure, target- and credential-redacted SOCKS / TCP-dispatch error and
//! observation value types shared by `weneed-xhttp` diagnostics/tests and
//! `weneed-runtime`'s SOCKS frontend and TCP dispatcher.

use std::error::Error;
use std::fmt;
use std::io;

use weneed_platform_net::{PlatformIoErrorKind, PlatformNetworkError};
use weneed_socks_wire::{SocksReplyCode, SocksWireError};

// =========================================================================
// 1. Frontend Socket-Mode Value Types (formerly in socks_frontend_io.rs)
// =========================================================================

/// The exact socket-control syscall that failed in a frontend transaction.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SocksFrontendSocketOperation {
    /// Clear `SO_RCVTIMEO` before attempting nonblocking I/O.
    ClearReadTimeout,
    /// Clear `SO_SNDTIMEO` before attempting nonblocking I/O.
    ClearWriteTimeout,
    /// Enter nonblocking mode on the accepted socket.
    EnterNonblocking,
    /// Restore blocking mode before returning the borrowed socket.
    RestoreBlocking,
    /// Disable both directions after a blocking-mode restoration failure.
    ShutdownBoth,
}

/// Stable socket-control evidence, available even with diagnostics disabled.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SocksFrontendSocketFailure {
    pub operation: SocksFrontendSocketOperation,
    pub kind: io::ErrorKind,
    pub raw_os_error: Option<i32>,
}

/// Restoration failed; the socket is never handed to the relay on this path.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SocksFrontendRestoreFailure {
    pub restore: SocksFrontendSocketFailure,
    /// `None` means the subsequent shutdown succeeded.
    pub shutdown: Option<SocksFrontendSocketFailure>,
}

// =========================================================================
// 2. Handshake Value & Error Types (formerly in socks_handshake.rs)
// =========================================================================

/// One response that must be fully written before the machine can advance.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SocksHandshakeResponse {
    /// RFC 1928 method-selection response.
    Method([u8; 2]),
    /// RFC 1929 authentication response.
    Password([u8; 2]),
    /// SOCKS4 request or authorization rejection.
    ConnectV4([u8; 8]),
}

impl SocksHandshakeResponse {
    /// Return the complete response.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8] {
        match self {
            Self::Method(bytes) | Self::Password(bytes) => bytes,
            Self::ConnectV4(bytes) => bytes,
        }
    }
}

/// Terminal negotiation rejections that already have a complete wire reply.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SocksHandshakeRejection {
    /// The configured method was not offered by the client.
    NoAcceptableMethod,
    /// RFC 1929 credentials did not match a configured account.
    InvalidCredentials,
    /// A SOCKS4-family request was malformed or disabled for this listener.
    ConnectV4Rejected,
}

/// Stable, non-secret handshake-machine failures.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SocksHandshakeError {
    /// A pure wire decoder rejected the buffered prefix.
    Wire(SocksWireError),
    /// A CONNECT envelope was complete enough to carry one stable failure
    /// response before the connection closes.
    ConnectRejected {
        /// The non-secret wire category that selected the reply.
        wire: SocksWireError,
        /// The exact RFC 1928 reply code the session owner must commit.
        reply: SocksReplyCode,
    },
    /// Appending bytes would exceed the fixed handshake storage limit.
    BufferLimitExceeded { attempted: usize, limit: usize },
    /// Input was supplied before a pending response was committed.
    InputWhileResponsePending,
    /// The caller requested another action before committing a response.
    ResponsePending,
    /// A response acknowledgement occurred in a read or terminal state.
    ResponseAcknowledgementOutOfOrder,
    /// The terminal result was already returned.
    AlreadyComplete,
}

impl fmt::Display for SocksHandshakeError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Wire(error) => write!(formatter, "SOCKS wire input was rejected: {error}"),
            Self::ConnectRejected { wire, reply } => write!(
                formatter,
                "SOCKS CONNECT input was rejected with {reply:?}: {wire}"
            ),
            Self::BufferLimitExceeded { attempted, limit } => write!(
                formatter,
                "SOCKS handshake storage limit exceeded ({attempted} > {limit})"
            ),
            Self::InputWhileResponsePending => {
                formatter.write_str("SOCKS input arrived while a response was pending")
            }
            Self::ResponsePending => {
                formatter.write_str("SOCKS response must be committed before advancing")
            }
            Self::ResponseAcknowledgementOutOfOrder => {
                formatter.write_str("SOCKS response acknowledgement was out of order")
            }
            Self::AlreadyComplete => formatter.write_str("SOCKS handshake is already complete"),
        }
    }
}

impl Error for SocksHandshakeError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Wire(error) | Self::ConnectRejected { wire: error, .. } => Some(error),
            Self::BufferLimitExceeded { .. }
            | Self::InputWhileResponsePending
            | Self::ResponsePending
            | Self::ResponseAcknowledgementOutOfOrder
            | Self::AlreadyComplete => None,
        }
    }
}

impl From<SocksWireError> for SocksHandshakeError {
    fn from(error: SocksWireError) -> Self {
        Self::Wire(error)
    }
}

/// Response phase whose complete write failed.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SocksHandshakeResponsePhase {
    /// RFC 1928 method selection.
    Method,
    /// RFC 1929 authentication result.
    Password,
    /// SOCKS4 CONNECT rejection.
    ConnectV4,
}

impl From<SocksHandshakeResponse> for SocksHandshakeResponsePhase {
    fn from(response: SocksHandshakeResponse) -> Self {
        match response {
            SocksHandshakeResponse::Method(_) => Self::Method,
            SocksHandshakeResponse::Password(_) => Self::Password,
            SocksHandshakeResponse::ConnectV4(_) => Self::ConnectV4,
        }
    }
}

/// Socket-timeout operation that failed.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SocksHandshakeTimeoutOperation {
    /// Installing the next bounded read timeout.
    SetRead,
    /// Installing the next bounded write timeout.
    SetWrite,
    /// Clearing the temporary read timeout before handoff.
    ClearRead,
    /// Clearing the temporary write timeout before handoff.
    ClearWrite,
}

/// Stable, redacted errors from the socket-owning handshake executor.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SocksHandshakeIoError {
    /// The bounded action machine rejected input or sequencing.
    Machine(SocksHandshakeError),
    /// A complete method/auth rejection response was committed.
    Rejected(SocksHandshakeRejection),
    /// The connection owner cancelled the handshake.
    Cancelled,
    /// The one admission-time deadline expired.
    DeadlineExceeded,
    /// The admission time plus configured budget could not be represented.
    DeadlineOverflow,
    /// The client closed before a complete CONNECT request.
    UnexpectedEof,
    /// A socket read failed with a stable standard category.
    Read { kind: io::ErrorKind },
    /// A response write failed; `committed` bytes are never replayed.
    Write {
        phase: SocksHandshakeResponsePhase,
        committed: usize,
        kind: io::ErrorKind,
    },
    /// A response writer returned zero before the response was complete.
    WriteZero {
        phase: SocksHandshakeResponsePhase,
        committed: usize,
    },
    /// Installing or clearing a temporary socket timeout failed.
    TimeoutControl {
        operation: SocksHandshakeTimeoutOperation,
        kind: io::ErrorKind,
    },
    /// Preparing the single-owner socket mode failed.
    SocketControl(SocksFrontendSocketFailure),
    /// Blocking-mode restoration failed; both causes remain available.
    SocketRestoreFailed {
        primary: Option<SocksHandshakePrimaryFailure>,
        failure: SocksFrontendRestoreFailure,
    },
}

/// Nonrecursive operation cause retained when restoring socket mode also fails.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SocksHandshakePrimaryFailure {
    /// The bounded action machine rejected input or sequencing.
    Machine(SocksHandshakeError),
    /// A complete method/auth rejection response was committed.
    Rejected(SocksHandshakeRejection),
    /// The connection owner cancelled the handshake.
    Cancelled,
    /// The one admission-time deadline expired.
    DeadlineExceeded,
    /// The admission time plus configured budget could not be represented.
    DeadlineOverflow,
    /// The client closed before a complete CONNECT request.
    UnexpectedEof,
    /// A socket read failed with a stable standard category.
    Read { kind: io::ErrorKind },
    /// A response write failed; `committed` bytes are never replayed.
    Write {
        phase: SocksHandshakeResponsePhase,
        committed: usize,
        kind: io::ErrorKind,
    },
    /// A response writer returned zero before the response was complete.
    WriteZero {
        phase: SocksHandshakeResponsePhase,
        committed: usize,
    },
    /// Installing or clearing a temporary socket timeout failed.
    TimeoutControl {
        operation: SocksHandshakeTimeoutOperation,
        kind: io::ErrorKind,
    },
    /// Preparing the single-owner socket mode failed.
    SocketControl(SocksFrontendSocketFailure),
}

impl From<SocksHandshakeError> for SocksHandshakePrimaryFailure {
    fn from(error: SocksHandshakeError) -> Self {
        Self::Machine(error)
    }
}

impl From<SocksHandshakePrimaryFailure> for SocksHandshakeIoError {
    fn from(error: SocksHandshakePrimaryFailure) -> Self {
        match error {
            SocksHandshakePrimaryFailure::Machine(error) => Self::Machine(error),
            SocksHandshakePrimaryFailure::Rejected(error) => Self::Rejected(error),
            SocksHandshakePrimaryFailure::Cancelled => Self::Cancelled,
            SocksHandshakePrimaryFailure::DeadlineExceeded => Self::DeadlineExceeded,
            SocksHandshakePrimaryFailure::DeadlineOverflow => Self::DeadlineOverflow,
            SocksHandshakePrimaryFailure::UnexpectedEof => Self::UnexpectedEof,
            SocksHandshakePrimaryFailure::Read { kind } => Self::Read { kind },
            SocksHandshakePrimaryFailure::Write {
                phase,
                committed,
                kind,
            } => Self::Write {
                phase,
                committed,
                kind,
            },
            SocksHandshakePrimaryFailure::WriteZero { phase, committed } => {
                Self::WriteZero { phase, committed }
            }
            SocksHandshakePrimaryFailure::TimeoutControl { operation, kind } => {
                Self::TimeoutControl { operation, kind }
            }
            SocksHandshakePrimaryFailure::SocketControl(error) => Self::SocketControl(error),
        }
    }
}

impl fmt::Display for SocksHandshakeIoError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::SocketControl(error) => {
                write!(formatter, "SOCKS frontend socket control failed: {error:?}")
            }
            Self::SocketRestoreFailed { primary, failure } => write!(
                formatter,
                "SOCKS frontend blocking-mode restoration failed: {failure:?}; primary: {primary:?}"
            ),
            Self::Machine(error) => write!(formatter, "SOCKS handshake machine failed: {error}"),
            Self::Rejected(rejection) => {
                write!(formatter, "SOCKS handshake was rejected: {rejection:?}")
            }
            Self::Cancelled => formatter.write_str("SOCKS handshake was cancelled"),
            Self::DeadlineExceeded => formatter.write_str("SOCKS handshake deadline exceeded"),
            Self::DeadlineOverflow => formatter.write_str("SOCKS handshake deadline overflowed"),
            Self::UnexpectedEof => formatter.write_str("SOCKS handshake ended before CONNECT"),
            Self::Read { kind } => write!(formatter, "SOCKS handshake read failed: {kind:?}"),
            Self::Write {
                phase,
                committed,
                kind,
            } => write!(
                formatter,
                "SOCKS {phase:?} response write failed after {committed} bytes: {kind:?}"
            ),
            Self::WriteZero { phase, committed } => write!(
                formatter,
                "SOCKS {phase:?} response made zero progress after {committed} bytes"
            ),
            Self::TimeoutControl { operation, kind } => write!(
                formatter,
                "SOCKS socket timeout operation {operation:?} failed: {kind:?}"
            ),
        }
    }
}

impl Error for SocksHandshakeIoError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Machine(error) => Some(error),
            Self::Rejected(_)
            | Self::Cancelled
            | Self::DeadlineExceeded
            | Self::DeadlineOverflow
            | Self::UnexpectedEof
            | Self::Read { .. }
            | Self::Write { .. }
            | Self::WriteZero { .. }
            | Self::TimeoutControl { .. }
            | Self::SocketControl(_)
            | Self::SocketRestoreFailed { .. } => None,
        }
    }
}

impl From<SocksHandshakeError> for SocksHandshakeIoError {
    fn from(error: SocksHandshakeError) -> Self {
        Self::Machine(error)
    }
}

// =========================================================================
// 3. TCP Dispatch Error Value Type (formerly in tcp_dispatcher.rs)
// =========================================================================

/// Stable, target-redacted dispatch failure categories.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TcpDispatchError {
    /// A native route rejected the target before dialing.
    RouteRejected,
    /// A native route silently dropped the target (`reject.method = "drop"`).
    RouteDropped,
    /// A native route requested a synthetic ICMP Echo Reply (`reject.method = "reply"`).
    RouteReply,
    /// A terminal native route diverts the original flow to the DNS frontend.
    DnsIntercept,
    /// Direct egress rejected an invalid address in a configured NAT64 prefix.
    EgressNat64Format,
    /// SOCKS domain bytes could not form a routable destination.
    InvalidDestination,
    /// Routing's configured DNS operation failed.
    RouteDns,
    /// Runtime state did not contain a prepared route reference.
    UnknownOutbound,
    /// Configured DNS or final domain resolution failed.
    DnsFailure,
    /// Configured DNS returned no usable address.
    DnsNoAddress,
    /// Resolver or selector violated its typed contract.
    DnsContract,
    /// The immutable dispatcher was cancelled.
    Cancelled,
    /// The one establishment deadline expired.
    DeadlineExceeded,
    /// The instance has no slot for another application stream.
    LogicalStreamLimit,
    /// The per-instance socket boundary failed.
    Platform(PlatformNetworkError),
    /// A validated VLESS outbound was not installed before publication.
    VlessEndpointUnavailable,
    /// Reality/H2/VLESS establishment failed before the response barrier.
    VlessEstablishment,
    /// A validated Trojan outbound was not installed before publication.
    TrojanEndpointUnavailable,
    /// Trojan TCP/TLS establishment failed before the response barrier.
    TrojanEstablishment,
    /// `VMess` was selected without its native raw endpoint owner.
    VmessEndpointUnavailable,
    /// Native `VMess` establishment failed before the response barrier.
    VmessEstablishment,
    /// An impossible prepared-state branch was reached.
    Internal,
    /// Direction-local relay handles could not be prepared before success.
    SessionPreparation { kind: io::ErrorKind },
}

impl TcpDispatchError {
    /// Map this internal category to one stable RFC 1928 reply.
    #[must_use]
    pub const fn socks_reply(self) -> SocksReplyCode {
        match self {
            Self::RouteRejected
            | Self::RouteDropped
            | Self::RouteReply
            | Self::EgressNat64Format => {
                SocksReplyCode::ConnectionNotAllowed
            }
            Self::InvalidDestination | Self::DnsNoAddress | Self::DnsContract => {
                SocksReplyCode::HostUnreachable
            }
            Self::RouteDns | Self::DnsFailure => SocksReplyCode::NetworkUnreachable,
            Self::DeadlineExceeded => SocksReplyCode::TtlExpired,
            Self::Platform(error) => platform_reply(error),
            Self::UnknownOutbound
            | Self::DnsIntercept
            | Self::Cancelled
            | Self::LogicalStreamLimit
            | Self::VlessEndpointUnavailable
            | Self::VlessEstablishment
            | Self::TrojanEndpointUnavailable
            | Self::TrojanEstablishment
            | Self::VmessEndpointUnavailable
            | Self::VmessEstablishment
            | Self::Internal
            | Self::SessionPreparation { .. } => SocksReplyCode::GeneralFailure,
        }
    }
}

const fn platform_reply(error: PlatformNetworkError) -> SocksReplyCode {
    match error {
        PlatformNetworkError::PolicyDenied { .. } => SocksReplyCode::ConnectionNotAllowed,
        PlatformNetworkError::DeadlineExceeded => SocksReplyCode::TtlExpired,
        PlatformNetworkError::Create { kind }
        | PlatformNetworkError::Bind { kind }
        | PlatformNetworkError::Connect { kind }
        | PlatformNetworkError::Wait { kind }
        | PlatformNetworkError::Finalize { kind } => io_kind_reply(kind),
        PlatformNetworkError::UnsupportedPurpose { .. }
        | PlatformNetworkError::PurposeKindMismatch
        | PlatformNetworkError::SourceFamilyMismatch
        | PlatformNetworkError::SourceSelectionConflict
        | PlatformNetworkError::InvalidPollInterval
        | PlatformNetworkError::AttemptIdExhausted
        | PlatformNetworkError::NetworkAdmission(_)
        | PlatformNetworkError::Cancelled
        | PlatformNetworkError::OutboundSocketLimit
        | PlatformNetworkError::QuicMemoryLimit
        | PlatformNetworkError::PolicyPanicked => SocksReplyCode::GeneralFailure,
    }
}

const fn io_kind_reply(kind: PlatformIoErrorKind) -> SocksReplyCode {
    match kind {
        PlatformIoErrorKind::ConnectionRefused => SocksReplyCode::ConnectionRefused,
        PlatformIoErrorKind::NetworkUnreachable | PlatformIoErrorKind::NetworkDown => {
            SocksReplyCode::NetworkUnreachable
        }
        PlatformIoErrorKind::HostUnreachable
        | PlatformIoErrorKind::HostDown
        | PlatformIoErrorKind::AddressNotAvailable => SocksReplyCode::HostUnreachable,
        PlatformIoErrorKind::AddressFamilyNotSupported => SocksReplyCode::AddressTypeNotSupported,
        PlatformIoErrorKind::PermissionDenied => SocksReplyCode::ConnectionNotAllowed,
        PlatformIoErrorKind::TimedOut => SocksReplyCode::TtlExpired,
        PlatformIoErrorKind::AddressInUse | PlatformIoErrorKind::Other => {
            SocksReplyCode::GeneralFailure
        }
    }
}

impl fmt::Display for TcpDispatchError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::RouteRejected => "route rejected the target",
            Self::RouteDropped => "route silently dropped the target",
            Self::RouteReply => "route replied synthetically to ICMP echo",
            Self::DnsIntercept => "route selected DNS interception",
            Self::EgressNat64Format => "direct egress rejected noncanonical NAT64 address format",
            Self::InvalidDestination => "TCP destination is invalid",
            Self::RouteDns => "route DNS failed",
            Self::UnknownOutbound => "selected outbound is unavailable",
            Self::DnsFailure => "configured DNS failed",
            Self::DnsNoAddress => "configured DNS returned no address",
            Self::DnsContract => "resolver or selector contract failed",
            Self::Cancelled => "TCP dispatch was cancelled",
            Self::DeadlineExceeded => "TCP dispatch deadline exceeded",
            Self::LogicalStreamLimit => "the instance application stream limit is exhausted",
            Self::Platform(_) => "platform TCP establishment failed",
            Self::VlessEndpointUnavailable => "VLESS endpoint is unavailable",
            Self::VlessEstablishment => "VLESS endpoint establishment failed",
            Self::TrojanEndpointUnavailable => "Trojan endpoint is unavailable",
            Self::TrojanEstablishment => "Trojan endpoint establishment failed",
            Self::VmessEndpointUnavailable => "VMess native endpoint is unavailable",
            Self::VmessEstablishment => "VMess endpoint establishment failed",
            Self::Internal => "TCP dispatcher state is inconsistent",
            Self::SessionPreparation { .. } => "TCP session preparation failed",
        })
    }
}

impl Error for TcpDispatchError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Platform(error) => Some(error),
            Self::RouteRejected
            | Self::RouteDropped
            | Self::RouteReply
            | Self::DnsIntercept
            | Self::EgressNat64Format
            | Self::InvalidDestination
            | Self::RouteDns
            | Self::UnknownOutbound
            | Self::DnsFailure
            | Self::DnsNoAddress
            | Self::DnsContract
            | Self::Cancelled
            | Self::DeadlineExceeded
            | Self::LogicalStreamLimit
            | Self::VlessEndpointUnavailable
            | Self::VlessEstablishment
            | Self::TrojanEndpointUnavailable
            | Self::TrojanEstablishment
            | Self::VmessEndpointUnavailable
            | Self::VmessEstablishment
            | Self::Internal
            | Self::SessionPreparation { .. } => None,
        }
    }
}

// =========================================================================
// 4. SOCKS Session Value & Error Types (formerly in socks_session.rs)
// =========================================================================

/// Direction of an established SOCKS relay operation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SocksRelayDirection {
    /// Accepted SOCKS client to selected outbound.
    Uplink,
    /// Selected outbound to accepted SOCKS client.
    Downlink,
}

/// Stable relay operation category without lower free-form text.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SocksRelayOperation {
    /// Duplicate the two plain TCP handles into direction-local ownership.
    Clone,
    /// Install a bounded cancellation-poll timeout.
    SetTimeout,
    /// Read one bounded relay chunk.
    Read,
    /// Write only the not-yet-committed suffix of a relay chunk.
    Write,
    /// Apply the independent write-half close after clean EOF.
    HalfClose,
}

/// Terminal result of one admitted SOCKS TCP session.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SocksSessionTermination {
    /// Blackhole committed a connection-not-allowed response.
    Blocked,
    /// Both relay directions reached clean EOF and applied their half-closes.
    EndOfStream,
    /// The owning listener/Core cancelled the connection.
    Cancelled,
}

/// Nonrecursive CONNECT-reply cause retained if restoring socket mode fails.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SocksReplyPrimaryFailure {
    Cancelled,
    DeadlineExceeded,
    Write { kind: io::ErrorKind },
    WriteZero,
    SocketControl(SocksFrontendSocketFailure),
}

/// Stable, target- and credential-redacted session failures.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SocksSessionError {
    /// Method/authentication/CONNECT framing failed before dispatch.
    Handshake(SocksHandshakeIoError),
    /// Admission time plus the total establishment budget overflowed.
    EstablishmentDeadlineOverflow,
    /// The accepted socket could not report its listener-side address.
    LocalAddress { kind: io::ErrorKind },
    /// A CONNECT reply timeout could not be installed.
    ReplyTimeoutControl {
        code: SocksReplyCode,
        committed: usize,
        kind: io::ErrorKind,
    },
    /// A CONNECT reply failed after the recorded committed prefix.
    ReplyWrite {
        code: SocksReplyCode,
        committed: usize,
        kind: io::ErrorKind,
    },
    /// A CONNECT reply writer returned zero before completion.
    ReplyWriteZero {
        code: SocksReplyCode,
        committed: usize,
    },
    /// The absolute establishment deadline elapsed while committing a reply.
    ReplyDeadlineExceeded {
        code: SocksReplyCode,
        committed: usize,
    },
    /// Preparing the single-owner socket for a CONNECT reply failed.
    ReplySocketControl {
        code: SocksReplyCode,
        committed: usize,
        failure: SocksFrontendSocketFailure,
    },
    /// Restoring blocking mode failed; a success/cancellation handoff is forbidden.
    ReplySocketRestoreFailed {
        code: SocksReplyCode,
        committed: usize,
        primary: Option<SocksReplyPrimaryFailure>,
        failure: SocksFrontendRestoreFailure,
    },
    /// Route/outbound establishment failed after its mapped reply was sent.
    Dispatch(TcpDispatchError),
    /// Pipelined payload timeout installation failed after SOCKS success.
    InitialPayloadTimeoutControl {
        committed: usize,
        kind: io::ErrorKind,
    },
    /// Pipelined payload forwarding failed after SOCKS success.
    InitialPayloadWrite {
        committed: usize,
        kind: io::ErrorKind,
    },
    /// Pipelined payload forwarding made zero progress.
    InitialPayloadWriteZero { committed: usize },
    /// Preparing the owned Windows client socket before cloning failed.
    RelaySocketControl {
        failure: SocksFrontendSocketFailure,
    },
    /// A direction-local established relay operation failed.
    RelayIo {
        direction: SocksRelayDirection,
        operation: SocksRelayOperation,
        kind: io::ErrorKind,
    },
    /// An established relay writer returned zero.
    RelayWriteZero { direction: SocksRelayDirection },
    /// A scoped relay worker panicked; its payload was discarded.
    RelayWorkerPanicked { direction: SocksRelayDirection },
    /// One relay worker was aborted without a corresponding typed cause.
    RelayAborted,
}

impl fmt::Display for SocksSessionError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Handshake(error) => write!(formatter, "SOCKS handshake failed: {error}"),
            Self::EstablishmentDeadlineOverflow => {
                formatter.write_str("SOCKS establishment deadline overflowed")
            }
            Self::LocalAddress { kind } => {
                write!(formatter, "SOCKS listener address lookup failed: {kind:?}")
            }
            Self::ReplyTimeoutControl {
                code,
                committed,
                kind,
            } => write!(
                formatter,
                "SOCKS {code:?} reply timeout control failed after {committed} bytes: {kind:?}"
            ),
            Self::ReplyWrite {
                code,
                committed,
                kind,
            } => write!(
                formatter,
                "SOCKS {code:?} reply failed after {committed} bytes: {kind:?}"
            ),
            Self::ReplyWriteZero { code, committed } => write!(
                formatter,
                "SOCKS {code:?} reply made zero progress after {committed} bytes"
            ),
            Self::ReplyDeadlineExceeded { code, committed } => write!(
                formatter,
                "SOCKS {code:?} reply deadline elapsed after {committed} bytes"
            ),
            Self::ReplySocketControl {
                code,
                committed,
                failure,
            } => write!(
                formatter,
                "SOCKS {code:?} reply socket control failed after {committed} bytes: {failure:?}"
            ),
            Self::ReplySocketRestoreFailed {
                code,
                committed,
                primary,
                failure,
            } => write!(
                formatter,
                "SOCKS {code:?} reply blocking-mode restoration failed after {committed} bytes: {failure:?}; primary: {primary:?}"
            ),
            Self::Dispatch(error) => write!(formatter, "SOCKS dispatch failed: {error}"),
            Self::InitialPayloadTimeoutControl { committed, kind } => write!(
                formatter,
                "SOCKS initial-payload timeout control failed after {committed} bytes: {kind:?}"
            ),
            Self::InitialPayloadWrite { committed, kind } => write!(
                formatter,
                "SOCKS initial-payload write failed after {committed} bytes: {kind:?}"
            ),
            Self::InitialPayloadWriteZero { committed } => write!(
                formatter,
                "SOCKS initial-payload write made zero progress after {committed} bytes"
            ),
            Self::RelaySocketControl { failure } => {
                write!(
                    formatter,
                    "SOCKS relay socket preparation failed: {failure:?}"
                )
            }
            Self::RelayIo {
                direction,
                operation,
                kind,
            } => write!(
                formatter,
                "SOCKS {direction:?} relay {operation:?} failed: {kind:?}"
            ),
            Self::RelayWriteZero { direction } => {
                write!(
                    formatter,
                    "SOCKS {direction:?} relay write made zero progress"
                )
            }
            Self::RelayWorkerPanicked { direction } => {
                write!(formatter, "SOCKS {direction:?} relay worker panicked")
            }
            Self::RelayAborted => formatter.write_str("SOCKS relay aborted without a typed cause"),
        }
    }
}

impl Error for SocksSessionError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Handshake(error) => Some(error),
            Self::Dispatch(error) => Some(error),
            Self::EstablishmentDeadlineOverflow
            | Self::LocalAddress { .. }
            | Self::ReplyTimeoutControl { .. }
            | Self::ReplyWrite { .. }
            | Self::ReplyWriteZero { .. }
            | Self::ReplyDeadlineExceeded { .. }
            | Self::ReplySocketControl { .. }
            | Self::ReplySocketRestoreFailed { .. }
            | Self::InitialPayloadTimeoutControl { .. }
            | Self::InitialPayloadWrite { .. }
            | Self::InitialPayloadWriteZero { .. }
            | Self::RelaySocketControl { .. }
            | Self::RelayIo { .. }
            | Self::RelayWriteZero { .. }
            | Self::RelayWorkerPanicked { .. }
            | Self::RelayAborted => None,
        }
    }
}

// =========================================================================
// 5. TCP Dispatcher Counters & Report (formerly in tcp_dispatcher.rs)
// =========================================================================

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct TcpDispatcherReport {
    dispatched: usize,
    blocked: usize,
    established: usize,
    failed: usize,
}

macro_rules! dispatcher_report_getter {
    ($name:ident) => {
        #[must_use]
        pub const fn $name(self) -> usize {
            self.$name
        }
    };
}

impl TcpDispatcherReport {
    dispatcher_report_getter!(dispatched);
    dispatcher_report_getter!(blocked);
    dispatcher_report_getter!(established);
    dispatcher_report_getter!(failed);
}

#[derive(Default)]
pub struct DispatcherCounters {
    dispatched: std::sync::atomic::AtomicUsize,
    blocked: std::sync::atomic::AtomicUsize,
    established: std::sync::atomic::AtomicUsize,
    failed: std::sync::atomic::AtomicUsize,
}

impl DispatcherCounters {
    pub fn record_dispatch(&self) {
        self.dispatched
            .fetch_add(1, std::sync::atomic::Ordering::AcqRel);
    }

    pub fn record_blocked(&self) {
        self.blocked
            .fetch_add(1, std::sync::atomic::Ordering::AcqRel);
    }

    pub fn record_established(&self) {
        self.established
            .fetch_add(1, std::sync::atomic::Ordering::AcqRel);
    }

    pub fn record_failure(&self) {
        self.failed
            .fetch_add(1, std::sync::atomic::Ordering::AcqRel);
    }

    #[must_use]
    pub fn snapshot(&self) -> TcpDispatcherReport {
        TcpDispatcherReport {
            dispatched: self.dispatched.load(std::sync::atomic::Ordering::Acquire),
            blocked: self.blocked.load(std::sync::atomic::Ordering::Acquire),
            established: self.established.load(std::sync::atomic::Ordering::Acquire),
            failed: self.failed.load(std::sync::atomic::Ordering::Acquire),
        }
    }
}
