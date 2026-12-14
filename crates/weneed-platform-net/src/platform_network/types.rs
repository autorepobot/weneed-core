// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Platform network policy, socket descriptor, error, coverage, and telemetry types.

use std::fmt;
use std::error::Error;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
#[cfg(unix)]
use std::os::fd::{AsRawFd, RawFd};
#[cfg(windows)]
use std::os::windows::io::{AsRawSocket, RawSocket};
use std::sync::atomic::{AtomicUsize, Ordering};

use socket2::{Domain, Socket};

#[cfg(any(
    feature = "tun-tcp",
    feature = "transport-httpupgrade",
    feature = "transport-legacy-http",
    feature = "transport-mkcp",
    feature = "transport-quic",
    feature = "transport-xhttp"
))]
pub(super) enum ConnectedUdpPurpose {
    #[cfg(any(
        feature = "transport-httpupgrade",
        feature = "transport-legacy-http",
        feature = "transport-mkcp",
        feature = "transport-quic",
        feature = "transport-xhttp"
    ))]
    ServerApplication,
    #[cfg(any(feature = "tun-tcp", feature = "transport-mkcp", feature = "transport-quic", feature = "transport-xhttp-h3"))]
    Client(PlatformNetworkPurpose),
}

/// Physical outbound purpose used for policy coverage and audit accounting.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum PlatformNetworkPurpose {
    /// Direct/Freedom target TCP.
    FreedomTcp,
    /// Application UDP, independently covered and audited from DNS UDP.
    FreedomUdp,
    /// VLESS mKCP carrier UDP, independently covered from application UDP.
    #[cfg(feature = "transport-mkcp")]
    VlessMkcpUdp,
    /// VLESS QUIC carrier UDP, with a separate protection purpose.
    #[cfg(any(feature = "transport-quic", feature = "transport-xhttp-h3"))]
    VlessQuicUdp,
    /// Reality physical TCP.
    RealityTcp,
    /// Explicit VLESS raw physical TCP (without Reality).
    #[cfg(feature = "experimental-vless-raw-async")]
    VlessRawTcp,
    /// `AnyTLS` physical TCP, independently covered from VLESS raw TCP.
    #[cfg(feature = "transport-anytls")]
    AnyTlsTcp,
    /// `Hysteria 2` carrier UDP, independently covered from VLESS QUIC/DNS UDP.
    #[cfg(feature = "transport-hysteria2")]
    Hysteria2Udp,
    /// `TUIC v5` carrier UDP, independently covered from Hysteria 2 / VLESS QUIC / DNS UDP.
    #[cfg(feature = "transport-tuic")]
    TuicUdp,
    /// Trojan raw physical TCP carrying ordinary TLS for both TCP and UDP sessions.
    #[cfg(feature = "experimental-vless-raw-async")]
    TrojanRawTcp,
    /// Explicit `VMess` native raw physical TCP.
    #[cfg(feature = "experimental-vless-raw-async")]
    VmessRawTcp,
    /// Shadowsocks native raw physical TCP.
    #[cfg(feature = "experimental-vless-raw-async")]
    ShadowsocksRawTcp,
    /// Classic DNS UDP.
    DnsClassicUdp,
    /// Classic or configured DNS TCP.
    DnsTcp,
    /// DNS-over-HTTPS physical TCP.
    DohTcp,
    /// DNS over QUIC uses its own protected UDP socket.
    #[cfg(any(feature = "transport-quic", feature = "transport-xhttp-h3"))]
    DnsQuicUdp,
}

impl PlatformNetworkPurpose {
    pub(super) const fn socket_kind(self) -> PlatformSocketKind {
        match self {
            Self::DnsClassicUdp | Self::FreedomUdp => PlatformSocketKind::Udp,
            #[cfg(feature = "transport-mkcp")]
            Self::VlessMkcpUdp => PlatformSocketKind::Udp,
            #[cfg(any(feature = "transport-quic", feature = "transport-xhttp-h3"))]
            Self::VlessQuicUdp | Self::DnsQuicUdp => PlatformSocketKind::Udp,
            #[cfg(feature = "transport-hysteria2")]
            Self::Hysteria2Udp => PlatformSocketKind::Udp,
            #[cfg(feature = "transport-tuic")]
            Self::TuicUdp => PlatformSocketKind::Udp,
            #[cfg(feature = "experimental-vless-raw-async")]
            Self::VlessRawTcp | Self::TrojanRawTcp | Self::VmessRawTcp | Self::ShadowsocksRawTcp => {
                PlatformSocketKind::Tcp
            }
            #[cfg(feature = "transport-anytls")]
            Self::AnyTlsTcp => PlatformSocketKind::Tcp,
            Self::FreedomTcp | Self::RealityTcp | Self::DnsTcp | Self::DohTcp => {
                PlatformSocketKind::Tcp
            }
        }
    }
}

/// Transport kind visible to an injected protection policy.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum PlatformSocketKind {
    Tcp,
    Udp,
}

/// Address family visible to an injected protection policy.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum PlatformAddressFamily {
    Ipv4,
    Ipv6,
}

impl PlatformAddressFamily {
    pub(super) const fn from_address(address: SocketAddr) -> Self {
        if address.is_ipv4() {
            Self::Ipv4
        } else {
            Self::Ipv6
        }
    }

    pub(super) const fn wildcard(self) -> IpAddr {
        match self {
            Self::Ipv4 => IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            Self::Ipv6 => IpAddr::V6(Ipv6Addr::UNSPECIFIED),
        }
    }

    pub(super) const fn socket_domain(self) -> Domain {
        match self {
            Self::Ipv4 => Domain::IPV4,
            Self::Ipv6 => Domain::IPV6,
        }
    }
}

/// Immutable, non-secret identity supplied to one policy callback.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct PlatformSocketDescriptor {
    pub(super) attempt_id: u64,
    pub(super) purpose: PlatformNetworkPurpose,
    pub(super) kind: PlatformSocketKind,
    pub(super) family: PlatformAddressFamily,
}

impl PlatformSocketDescriptor {
    /// Return the instance-local monotonically increasing attempt identity.
    #[must_use]
    pub const fn attempt_id(self) -> u64 {
        self.attempt_id
    }

    /// Return the physical network purpose.
    #[must_use]
    pub const fn purpose(self) -> PlatformNetworkPurpose {
        self.purpose
    }

    /// Return TCP or UDP.
    #[must_use]
    pub const fn kind(self) -> PlatformSocketKind {
        self.kind
    }

    /// Return IPv4 or IPv6.
    #[must_use]
    pub const fn family(self) -> PlatformAddressFamily {
        self.family
    }
}

/// Safe borrowed socket handle supplied only between create and bind/connect.
#[derive(Clone, Copy)]
pub struct PlatformSocketRef<'a> {
    pub(super) socket: &'a Socket,
}

impl PlatformSocketRef<'_> {
    /// Inspect the pre-bind local address without taking ownership.
    ///
    /// # Errors
    ///
    /// Returns the platform's address-inspection failure. An unbound socket may
    /// report either `None` or an unspecified port-zero address.
    pub fn local_addr(self) -> io::Result<Option<SocketAddr>> {
        self.socket.local_addr().map(|address| address.as_socket())
    }

    /// Borrow the Windows socket identifier for a platform protect callback.
    #[cfg(windows)]
    #[must_use]
    pub fn raw_socket(self) -> RawSocket {
        self.socket.as_raw_socket()
    }

    /// Borrow the Unix file descriptor for a platform protect callback.
    #[cfg(unix)]
    #[must_use]
    pub fn raw_fd(self) -> RawFd {
        self.socket.as_raw_fd()
    }
}

impl fmt::Debug for PlatformSocketRef<'_> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("PlatformSocketRef(<borrowed>)")
    }
}

/// Stable policy refusal categories. Policy-private text is never retained.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PlatformPolicyError {
    /// Instance policy denied the socket.
    Denied,
    /// The required platform facility was unavailable.
    Unavailable,
    /// The pinned physical interface no longer has its admitted identity/state.
    InterfaceUnavailable,
    /// The configured source is no longer usable on the pinned interface.
    SourceAddressUnavailable,
}

impl fmt::Display for PlatformPolicyError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::Denied => "platform socket policy denied the attempt",
            Self::Unavailable => "platform socket policy is unavailable",
            Self::InterfaceUnavailable => "fixed outbound interface is unavailable",
            Self::SourceAddressUnavailable => "fixed outbound source address is unavailable",
        })
    }
}

impl Error for PlatformPolicyError {}

/// Per-instance platform protection policy.
///
/// `protect` is invoked exactly once for each successfully created outbound
/// socket, before any bind or connect. Implementations must not retain the
/// borrowed socket reference.
pub trait PlatformSocketPolicy: Send + Sync + 'static {
    /// Require an authority lease even for physical DNS/bootstrap sockets.
    fn requires_network_path(&self) -> bool {
        false
    }

    /// Validate the exact admitted path before creating a physical socket.
    ///
    /// # Errors
    /// Returns a stable refusal when the instance policy and lease disagree.
    fn validate_network_path(&self, _path: &crate::NetworkPath) -> Result<(), PlatformPolicyError> {
        Ok(())
    }

    /// Apply protection/policy to one newly created, still-unbound socket.
    ///
    /// # Errors
    ///
    /// Returns only a stable denial or availability category.
    fn protect(
        &self,
        descriptor: PlatformSocketDescriptor,
        socket: PlatformSocketRef<'_>,
    ) -> Result<(), PlatformPolicyError>;

    /// Protect with the exact lease admitted for this socket. Implementations
    /// which do not need path identity retain the original callback behavior.
    ///
    /// # Errors
    /// Returns the implementation's stable denial or availability category.
    fn protect_with_path(
        &self,
        descriptor: PlatformSocketDescriptor,
        socket: PlatformSocketRef<'_>,
        path: Option<&crate::NetworkPath>,
    ) -> Result<(), PlatformPolicyError> {
        let _ = path;
        self.protect(descriptor, socket)
    }
}

/// Explicit no-op policy for ordinary hosts that need no external protection.
#[derive(Clone, Copy, Debug, Default)]
pub struct AllowAllSocketPolicy;

impl PlatformSocketPolicy for AllowAllSocketPolicy {
    fn protect(
        &self,
        _descriptor: PlatformSocketDescriptor,
        _socket: PlatformSocketRef<'_>,
    ) -> Result<(), PlatformPolicyError> {
        Ok(())
    }
}

/// Immutable set of outbound purposes covered by one policy.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct PlatformNetworkCoverage {
    bits: u32,
}

impl PlatformNetworkCoverage {
    const FREEDOM_TCP: u32 = 1 << 0;
    const REALITY_TCP: u32 = 1 << 1;
    const DNS_CLASSIC_UDP: u32 = 1 << 2;
    const DNS_TCP: u32 = 1 << 3;
    const DOH_TCP: u32 = 1 << 4;
    #[cfg(feature = "experimental-vless-raw-async")]
    const RAW_TCP: u32 = 1 << 5;
    #[cfg(not(feature = "experimental-vless-raw-async"))]
    const RAW_TCP: u32 = 0;
    const FREEDOM_UDP: u32 = 1 << 6;
    #[cfg(feature = "transport-anytls")]
    const ANYTLS_TCP: u32 = 1 << 7;
    #[cfg(not(feature = "transport-anytls"))]
    const ANYTLS_TCP: u32 = 0;
    #[cfg(feature = "experimental-vless-raw-async")]
    const TROJAN_RAW_TCP: u32 = 1 << 8;
    #[cfg(not(feature = "experimental-vless-raw-async"))]
    const TROJAN_RAW_TCP: u32 = 0;
    #[cfg(feature = "experimental-vless-raw-async")]
    const VMESS_RAW_TCP: u32 = 1 << 9;
    #[cfg(not(feature = "experimental-vless-raw-async"))]
    const VMESS_RAW_TCP: u32 = 0;
    #[cfg(feature = "experimental-vless-raw-async")]
    const SHADOWSOCKS_RAW_TCP: u32 = 1 << 14;
    #[cfg(not(feature = "experimental-vless-raw-async"))]
    const SHADOWSOCKS_RAW_TCP: u32 = 0;
    #[cfg(feature = "transport-mkcp")]
    const MKCP_UDP: u32 = 1 << 10;
    #[cfg(not(feature = "transport-mkcp"))]
    const MKCP_UDP: u32 = 0;
    #[cfg(any(feature = "transport-quic", feature = "transport-xhttp-h3"))]
    const QUIC_UDP: u32 = 1 << 11;
    #[cfg(not(any(feature = "transport-quic", feature = "transport-xhttp-h3")))]
    const QUIC_UDP: u32 = 0;
    #[cfg(any(feature = "transport-quic", feature = "transport-xhttp-h3"))]
    const DNS_QUIC_UDP: u32 = 1 << 12;
    #[cfg(not(any(feature = "transport-quic", feature = "transport-xhttp-h3")))]
    const DNS_QUIC_UDP: u32 = 0;
    #[cfg(feature = "transport-hysteria2")]
    const HYSTERIA2_UDP: u32 = 1 << 13;
    #[cfg(not(feature = "transport-hysteria2"))]
    const HYSTERIA2_UDP: u32 = 0;
    #[cfg(feature = "transport-tuic")]
    const TUIC_UDP: u32 = 1 << 15;
    #[cfg(not(feature = "transport-tuic"))]
    const TUIC_UDP: u32 = 0;
    const ALL: u32 = Self::FREEDOM_TCP
        | Self::REALITY_TCP
        | Self::DNS_CLASSIC_UDP
        | Self::DNS_TCP
        | Self::DOH_TCP
        | Self::RAW_TCP
        | Self::FREEDOM_UDP
        | Self::ANYTLS_TCP
        | Self::TROJAN_RAW_TCP
        | Self::VMESS_RAW_TCP
        | Self::SHADOWSOCKS_RAW_TCP
        | Self::MKCP_UDP
        | Self::QUIC_UDP
        | Self::DNS_QUIC_UDP
        | Self::HYSTERIA2_UDP
        | Self::TUIC_UDP;

    /// Empty coverage.
    #[must_use]
    pub const fn none() -> Self {
        Self { bits: 0 }
    }

    /// Coverage for every core physical socket purpose.
    #[must_use]
    pub const fn all() -> Self {
        Self { bits: Self::ALL }
    }

    /// Return a copy additionally covering `purpose`.
    #[must_use]
    pub const fn with(mut self, purpose: PlatformNetworkPurpose) -> Self {
        self.bits |= purpose_bit(purpose);
        self
    }

    /// Test one exact purpose.
    #[must_use]
    pub const fn supports(self, purpose: PlatformNetworkPurpose) -> bool {
        self.bits & purpose_bit(purpose) != 0
    }
}

const fn purpose_bit(purpose: PlatformNetworkPurpose) -> u32 {
    match purpose {
        PlatformNetworkPurpose::FreedomTcp => PlatformNetworkCoverage::FREEDOM_TCP,
        PlatformNetworkPurpose::FreedomUdp => PlatformNetworkCoverage::FREEDOM_UDP,
        #[cfg(feature = "transport-mkcp")]
        PlatformNetworkPurpose::VlessMkcpUdp => PlatformNetworkCoverage::MKCP_UDP,
        #[cfg(any(feature = "transport-quic", feature = "transport-xhttp-h3"))]
        PlatformNetworkPurpose::VlessQuicUdp => PlatformNetworkCoverage::QUIC_UDP,
        #[cfg(any(feature = "transport-quic", feature = "transport-xhttp-h3"))]
        PlatformNetworkPurpose::DnsQuicUdp => PlatformNetworkCoverage::DNS_QUIC_UDP,
        #[cfg(feature = "transport-hysteria2")]
        PlatformNetworkPurpose::Hysteria2Udp => PlatformNetworkCoverage::HYSTERIA2_UDP,
        #[cfg(feature = "transport-tuic")]
        PlatformNetworkPurpose::TuicUdp => PlatformNetworkCoverage::TUIC_UDP,
        PlatformNetworkPurpose::RealityTcp => PlatformNetworkCoverage::REALITY_TCP,
        PlatformNetworkPurpose::DnsClassicUdp => PlatformNetworkCoverage::DNS_CLASSIC_UDP,
        PlatformNetworkPurpose::DnsTcp => PlatformNetworkCoverage::DNS_TCP,
        PlatformNetworkPurpose::DohTcp => PlatformNetworkCoverage::DOH_TCP,
        #[cfg(feature = "experimental-vless-raw-async")]
        PlatformNetworkPurpose::VlessRawTcp => PlatformNetworkCoverage::RAW_TCP,
        #[cfg(feature = "transport-anytls")]
        PlatformNetworkPurpose::AnyTlsTcp => PlatformNetworkCoverage::ANYTLS_TCP,
        #[cfg(feature = "experimental-vless-raw-async")]
        PlatformNetworkPurpose::TrojanRawTcp => PlatformNetworkCoverage::TROJAN_RAW_TCP,
        #[cfg(feature = "experimental-vless-raw-async")]
        PlatformNetworkPurpose::VmessRawTcp => PlatformNetworkCoverage::VMESS_RAW_TCP,
        #[cfg(feature = "experimental-vless-raw-async")]
        PlatformNetworkPurpose::ShadowsocksRawTcp => PlatformNetworkCoverage::SHADOWSOCKS_RAW_TCP,
    }
}

/// Stable operating-system failure categories.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PlatformIoErrorKind {
    ConnectionRefused,
    NetworkUnreachable,
    HostUnreachable,
    NetworkDown,
    HostDown,
    AddressFamilyNotSupported,
    PermissionDenied,
    AddressInUse,
    AddressNotAvailable,
    TimedOut,
    Other,
}

impl PlatformIoErrorKind {
    /// Classifies a platform raw OS error code when it maps to a stable category not
    /// distinguished by [`io::ErrorKind`] alone (e.g. `EAFNOSUPPORT`, `EHOSTDOWN`,
    /// `ENETDOWN`, and their Windows Winsock equivalents).
    #[must_use]
    pub const fn from_raw_os_error(code: i32) -> Option<Self> {
        from_raw_os_error_platform(code)
    }

    /// Classifies an [`io::ErrorKind`] into its corresponding [`PlatformIoErrorKind`].
    #[must_use]
    pub const fn from_io_error_kind(kind: io::ErrorKind) -> Self {
        match kind {
            io::ErrorKind::ConnectionRefused => Self::ConnectionRefused,
            io::ErrorKind::NetworkUnreachable => Self::NetworkUnreachable,
            io::ErrorKind::HostUnreachable => Self::HostUnreachable,
            io::ErrorKind::NetworkDown => Self::NetworkDown,
            io::ErrorKind::PermissionDenied => Self::PermissionDenied,
            io::ErrorKind::AddrInUse => Self::AddressInUse,
            io::ErrorKind::AddrNotAvailable => Self::AddressNotAvailable,
            io::ErrorKind::TimedOut => Self::TimedOut,
            _ => Self::Other,
        }
    }

    /// Classifies an [`io::Error`] using both platform raw OS error codes and
    /// [`io::ErrorKind`], preserving local address-family / host-down / network-down
    /// fidelity across Unix and Windows targets.
    #[must_use]
    pub fn from_io_error(error: &io::Error) -> Self {
        if let Some(code) = error.raw_os_error()
            && let Some(kind) = Self::from_raw_os_error(code)
        {
            return kind;
        }
        Self::from_io_error_kind(error.kind())
    }

    /// Returns `true` when this category indicates a local route, interface, bind-address,
    /// permission, or address-family unreachability failure.
    #[must_use]
    pub const fn is_local_unreachable(self) -> bool {
        matches!(
            self,
            Self::NetworkUnreachable
                | Self::HostUnreachable
                | Self::NetworkDown
                | Self::HostDown
                | Self::AddressFamilyNotSupported
                | Self::PermissionDenied
                | Self::AddressNotAvailable
        )
    }
}

#[cfg(unix)]
const fn from_raw_os_error_platform(code: i32) -> Option<PlatformIoErrorKind> {
    match code {
        libc::ENETUNREACH => Some(PlatformIoErrorKind::NetworkUnreachable),
        libc::EHOSTUNREACH => Some(PlatformIoErrorKind::HostUnreachable),
        libc::ENETDOWN => Some(PlatformIoErrorKind::NetworkDown),
        libc::EHOSTDOWN => Some(PlatformIoErrorKind::HostDown),
        libc::EAFNOSUPPORT => Some(PlatformIoErrorKind::AddressFamilyNotSupported),
        libc::EADDRNOTAVAIL => Some(PlatformIoErrorKind::AddressNotAvailable),
        libc::EACCES | libc::EPERM => Some(PlatformIoErrorKind::PermissionDenied),
        _ => None,
    }
}

#[cfg(windows)]
const fn from_raw_os_error_platform(code: i32) -> Option<PlatformIoErrorKind> {
    const ERROR_ACCESS_DENIED: i32 = 5;
    const ERROR_NETWORK_UNREACHABLE: i32 = 1231;
    const ERROR_HOST_UNREACHABLE: i32 = 1232;
    const WSAEACCES: i32 = 10013;
    const WSAEAFNOSUPPORT: i32 = 10047;
    const WSAEADDRNOTAVAIL: i32 = 10049;
    const WSAENETDOWN: i32 = 10050;
    const WSAENETUNREACH: i32 = 10051;
    const WSAEHOSTDOWN: i32 = 10064;
    const WSAEHOSTUNREACH: i32 = 10065;

    match code {
        WSAENETUNREACH | ERROR_NETWORK_UNREACHABLE => Some(PlatformIoErrorKind::NetworkUnreachable),
        WSAEHOSTUNREACH | ERROR_HOST_UNREACHABLE => Some(PlatformIoErrorKind::HostUnreachable),
        WSAENETDOWN => Some(PlatformIoErrorKind::NetworkDown),
        WSAEHOSTDOWN => Some(PlatformIoErrorKind::HostDown),
        WSAEAFNOSUPPORT => Some(PlatformIoErrorKind::AddressFamilyNotSupported),
        WSAEADDRNOTAVAIL => Some(PlatformIoErrorKind::AddressNotAvailable),
        WSAEACCES | ERROR_ACCESS_DENIED => Some(PlatformIoErrorKind::PermissionDenied),
        _ => None,
    }
}

#[cfg(not(any(unix, windows)))]
const fn from_raw_os_error_platform(_code: i32) -> Option<PlatformIoErrorKind> {
    None
}

impl From<io::ErrorKind> for PlatformIoErrorKind {
    fn from(kind: io::ErrorKind) -> Self {
        Self::from_io_error_kind(kind)
    }
}

/// Redacted platform network failure categories.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PlatformNetworkError {
    UnsupportedPurpose { purpose: PlatformNetworkPurpose },
    PurposeKindMismatch,
    SourceFamilyMismatch,
    SourceSelectionConflict,
    InvalidPollInterval,
    AttemptIdExhausted,
    NetworkAdmission(crate::NetworkAdmissionError),
    Cancelled,
    DeadlineExceeded,
    OutboundSocketLimit,
    /// The configured QUIC buffer reservation budget cannot admit this connection.
    QuicMemoryLimit,
    Create { kind: PlatformIoErrorKind },
    PolicyDenied { reason: PlatformPolicyError },
    PolicyPanicked,
    Bind { kind: PlatformIoErrorKind },
    Connect { kind: PlatformIoErrorKind },
    Wait { kind: PlatformIoErrorKind },
    Finalize { kind: PlatformIoErrorKind },
}

impl PlatformNetworkError {
    /// Local capacity limits say nothing about the remote peer's health.
    #[must_use]
    pub const fn is_local_limit(self) -> bool {
        matches!(self, Self::OutboundSocketLimit | Self::QuicMemoryLimit)
    }

    /// Returns `true` when this error indicates a local route, interface, bind source,
    /// or address-family unreachability failure where advancing to another candidate IP
    /// family may succeed immediately.
    #[must_use]
    pub const fn is_local_unreachable(self) -> bool {
        match self {
            Self::SourceFamilyMismatch
            | Self::PolicyDenied {
                reason: PlatformPolicyError::SourceAddressUnavailable,
            } => true,
            Self::Create { kind } | Self::Bind { kind } | Self::Connect { kind } => {
                kind.is_local_unreachable()
            }
            _ => false,
        }
    }
}

impl fmt::Display for PlatformNetworkError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnsupportedPurpose { purpose } => {
                write!(formatter, "platform policy does not cover {purpose:?}")
            }
            Self::PurposeKindMismatch => {
                formatter.write_str("platform network purpose has the wrong socket kind")
            }
            Self::SourceFamilyMismatch => {
                formatter.write_str("platform source and target address families differ")
            }
            Self::SourceSelectionConflict => {
                formatter.write_str("explicit sendThrough conflicts with the selected network path")
            }
            Self::InvalidPollInterval => {
                formatter.write_str("platform connect poll interval must be nonzero")
            }
            Self::AttemptIdExhausted => {
                formatter.write_str("platform network attempt identity exhausted")
            }
            Self::NetworkAdmission(reason) => reason.fmt(formatter),
            Self::Cancelled => formatter.write_str("platform network attempt was cancelled"),
            Self::DeadlineExceeded => {
                formatter.write_str("platform network attempt deadline exceeded")
            }
            Self::OutboundSocketLimit => formatter.write_str("core outbound socket limit reached"),
            Self::QuicMemoryLimit => formatter.write_str("core QUIC memory reservation limit reached"),
            Self::Create { kind } => write!(formatter, "platform socket create failed: {kind:?}"),
            Self::PolicyDenied { reason } => reason.fmt(formatter),
            Self::PolicyPanicked => formatter.write_str("platform socket policy panicked"),
            Self::Bind { kind } => write!(formatter, "platform socket bind failed: {kind:?}"),
            Self::Connect { kind } => {
                write!(formatter, "platform socket connect failed: {kind:?}")
            }
            Self::Wait { kind } => write!(formatter, "platform socket wait failed: {kind:?}"),
            Self::Finalize { kind } => {
                write!(formatter, "platform socket finalization failed: {kind:?}")
            }
        }
    }
}

impl Error for PlatformNetworkError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::PolicyDenied { reason } => Some(reason),
            Self::NetworkAdmission(reason) => Some(reason),
            Self::UnsupportedPurpose { .. }
            | Self::PurposeKindMismatch
            | Self::SourceFamilyMismatch
            | Self::SourceSelectionConflict
            | Self::InvalidPollInterval
            | Self::AttemptIdExhausted
            | Self::Cancelled
            | Self::DeadlineExceeded
            | Self::OutboundSocketLimit
            | Self::QuicMemoryLimit
            | Self::Create { .. }
            | Self::PolicyPanicked
            | Self::Bind { .. }
            | Self::Connect { .. }
            | Self::Wait { .. }
            | Self::Finalize { .. } => None,
        }
    }
}

/// Atomic per-instance socket accounting snapshot.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct PlatformNetworkReport {
    pub(super) sockets_created: usize,
    pub(super) policy_calls: usize,
    pub(super) sockets_protected: usize,
    pub(super) sockets_bound: usize,
    pub(super) connects_started: usize,
    pub(super) connects_completed: usize,
    pub(super) failures: usize,
}

macro_rules! report_getter {
    ($name:ident) => {
        #[must_use]
        pub const fn $name(self) -> usize {
            self.$name
        }
    };
}

impl PlatformNetworkReport {
    report_getter!(sockets_created);
    report_getter!(policy_calls);
    report_getter!(sockets_protected);
    report_getter!(sockets_bound);
    report_getter!(connects_started);
    report_getter!(connects_completed);
    report_getter!(failures);
}













#[derive(Clone, Copy)]
pub(super) enum FailureOrigin {
    Begin,
    BeginTcpLifetime,
    FinishSync,
    FinishTokio,
}

#[cfg(feature = "experimental-h1-async")]
impl FailureOrigin {
    pub(super) const fn label(self) -> &'static str {
        match self {
            Self::Begin | Self::BeginTcpLifetime => "begin",
            Self::FinishSync => "finish_sync",
            Self::FinishTokio => "finish_tokio",
        }
    }
}

#[cfg(feature = "experimental-h1-async")]
pub(super) fn failure_category(error: PlatformNetworkError) -> &'static str {
    macro_rules! io_category {
        ($stage:literal, $kind:expr) => {
            match $kind {
                PlatformIoErrorKind::ConnectionRefused => concat!($stage, ".connection_refused"),
                PlatformIoErrorKind::NetworkUnreachable => concat!($stage, ".network_unreachable"),
                PlatformIoErrorKind::HostUnreachable => concat!($stage, ".host_unreachable"),
                PlatformIoErrorKind::NetworkDown => concat!($stage, ".network_down"),
                PlatformIoErrorKind::HostDown => concat!($stage, ".host_down"),
                PlatformIoErrorKind::AddressFamilyNotSupported => {
                    concat!($stage, ".address_family_not_supported")
                }
                PlatformIoErrorKind::PermissionDenied => concat!($stage, ".permission_denied"),
                PlatformIoErrorKind::AddressInUse => concat!($stage, ".address_in_use"),
                PlatformIoErrorKind::AddressNotAvailable => {
                    concat!($stage, ".address_not_available")
                }
                PlatformIoErrorKind::TimedOut => concat!($stage, ".timed_out"),
                PlatformIoErrorKind::Other => concat!($stage, ".other"),
            }
        };
    }
    match error {
        PlatformNetworkError::UnsupportedPurpose { .. } => "unsupported_purpose",
        PlatformNetworkError::PurposeKindMismatch => "purpose_kind_mismatch",
        PlatformNetworkError::SourceFamilyMismatch => "source_family_mismatch",
        PlatformNetworkError::SourceSelectionConflict => "source_selection_conflict",
        PlatformNetworkError::InvalidPollInterval => "invalid_poll_interval",
        PlatformNetworkError::AttemptIdExhausted => "attempt_id_exhausted",
        PlatformNetworkError::NetworkAdmission(_) => "network_admission",
        PlatformNetworkError::Cancelled => "cancelled",
        PlatformNetworkError::DeadlineExceeded => "deadline_exceeded",
        PlatformNetworkError::OutboundSocketLimit => "outbound_socket_limit",
        PlatformNetworkError::QuicMemoryLimit => "quic_memory_limit",
        PlatformNetworkError::Create { kind } => io_category!("create", kind),
        PlatformNetworkError::PolicyDenied {
            reason: PlatformPolicyError::Denied,
        } => "policy.denied",
        PlatformNetworkError::PolicyDenied {
            reason: PlatformPolicyError::Unavailable,
        } => "policy.unavailable",
        PlatformNetworkError::PolicyDenied {
            reason: PlatformPolicyError::InterfaceUnavailable,
        } => "policy.interface_unavailable",
        PlatformNetworkError::PolicyDenied {
            reason: PlatformPolicyError::SourceAddressUnavailable,
        } => "policy.source_address_unavailable",
        PlatformNetworkError::PolicyPanicked => "policy.panicked",
        PlatformNetworkError::Bind { kind } => io_category!("bind", kind),
        PlatformNetworkError::Connect { kind } => io_category!("connect", kind),
        PlatformNetworkError::Wait { kind } => io_category!("wait", kind),
        PlatformNetworkError::Finalize { kind } => io_category!("finalize", kind),
    }
}

#[derive(Default)]
pub(super) struct PlatformCounters {
    pub(super) sockets_created: AtomicUsize,
    pub(super) policy_calls: AtomicUsize,
    pub(super) sockets_protected: AtomicUsize,
    pub(super) sockets_bound: AtomicUsize,
    pub(super) connects_started: AtomicUsize,
    pub(super) connects_completed: AtomicUsize,
    pub(super) failures: AtomicUsize,
    // At most the finite error-category/origin product, allocated only when a
    // failure occurs. No target, OS message, attempt ID, or policy text is kept.
    #[cfg(feature = "experimental-h1-async")]
    failure_details: std::sync::Mutex<Vec<(&'static str, &'static str, usize)>>,
}

impl PlatformCounters {
    pub(super) fn snapshot(&self) -> PlatformNetworkReport {
        PlatformNetworkReport {
            sockets_created: self.sockets_created.load(Ordering::Acquire),
            policy_calls: self.policy_calls.load(Ordering::Acquire),
            sockets_protected: self.sockets_protected.load(Ordering::Acquire),
            sockets_bound: self.sockets_bound.load(Ordering::Acquire),
            connects_started: self.connects_started.load(Ordering::Acquire),
            connects_completed: self.connects_completed.load(Ordering::Acquire),
            failures: self.failures.load(Ordering::Acquire),
        }
    }

    pub(super) fn fail(&self, origin: FailureOrigin, error: PlatformNetworkError) -> PlatformNetworkError {
        #[cfg(feature = "experimental-h1-async")]
        {
            let mut details = self
                .failure_details
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let stage = origin.label();
            let category = failure_category(error);
            if let Some((_, _, count)) =
                details
                    .iter_mut()
                    .find(|(observed_stage, observed_category, _)| {
                        *observed_stage == stage && *observed_category == category
                    })
            {
                *count = count.wrapping_add(1);
            } else {
                details.push((stage, category, 1));
            }
        }
        #[cfg(not(feature = "experimental-h1-async"))]
        let _ = origin;
        self.failures.fetch_add(1, Ordering::AcqRel);
        error
    }

    #[cfg(feature = "experimental-h1-async")]
    pub(super) fn failure_snapshot(&self) -> Vec<(&'static str, &'static str, usize)> {
        let mut details = self
            .failure_details
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        details.sort_unstable_by_key(|(stage, category, _)| (*stage, *category));
        details
    }
}
