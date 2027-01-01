// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Narrow UDP outbound dispatch seam decoupling protocol inbounds and outbounds in
//! `weneed-protocols` from the concrete outbound UDP multiplexer in `weneed-runtime::udp_outbound`.

use std::any::Any;
use std::fmt;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use weneed_config_adapter::{NativeTunUdpNatPlan, NativeTunUdpNatPolicy, UdpAssociationMode};
use weneed_reality_server_flight::CancellationToken;
use weneed_routing_core::{Destination, EgressFilter, Host, InboundPrincipal};
use weneed_platform_net::platform_network::UdpEgressBinding;

use weneed_platform_net::connection_budget::{
    ConnectionPermit, InboundUdpSessionPermit, StreamPermit,
};
use crate::native_socks_transport::NativeFuture;
use crate::policy_types::DirectSocketTarget;
use crate::{NetworkAuthority, PathLease, PlatformNetworkError, ResolverScope, TcpDispatchError};

/// Shared capacity reserve for packet-oriented listeners.
pub const MAX_BOUNDED_UDP_SESSIONS: usize = 1024;
const ASSOCIATION_END_LIMIT: Duration = Duration::from_secs(5);
pub(crate) mod dns;

// Adaptive NAT and these helpers share the parent udp_hooks feature gate.
pub(crate) mod destinations;
pub(crate) mod direct_send;
#[cfg(feature = "udp-relay")]
#[doc(hidden)]
pub mod icmp_work;
pub(crate) mod submission;
pub(crate) mod slots;
mod alias;
pub use alias::UdpTargetLease;
mod ingress;
mod replies;
pub use replies::{LogicalDestKey, LogicalHostKey, ProxyReplyReverseTable};
pub use ingress::{UdpIngressDecision, UdpIngressPath, UdpIngressRoute, UdpIngressTable};

#[cfg(feature = "udp-relay")]
mod relays;
#[cfg(feature = "udp-relay")]
pub(crate) use relays::{RelayOffer, RelaySet};

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum UdpDispatchError {
    Dispatch(TcpDispatchError),
    Platform(PlatformNetworkError),
    Unsupported,
    /// This payload was refused before any frame or stream state was committed.
    /// A later datagram on the same association is still safe to submit.
    DatagramTooLarge { actual: usize, maximum: usize },
    /// The selected framing reserves an empty body for stream termination.
    EmptyDatagramUnsupported,
    /// No per-request DNS capacity was acquired for this datagram.
    DnsCapacity,
    /// This destination lost its binding. Its siblings can still exchange
    /// packets. A fresh association is required to move the retired flow.
    MappingWithdrawn,
    /// An additional mapping was refused before the datagram was submitted.
    MappingCapacity,
    Wire,
    #[cfg(feature = "experimental-vless-raw-async")]
    Trojan(crate::trojan_udp::TrojanUdpError),
    Io(io::ErrorKind),
    #[cfg(feature = "transport-mkcp")]
    MkcpUploadClosed,
    #[cfg(feature = "transport-mkcp")]
    MkcpEof,
    Selected {
        index: usize,
        error: Box<Self>,
    },
}

impl UdpDispatchError {
    /// Only explicit loss of authority prohibits further close traffic.
    #[must_use]
    pub fn revoked(&self) -> bool {
        use crate::NetworkAdmissionError;
        match self {
            Self::Dispatch(TcpDispatchError::Cancelled) => true,
            Self::Dispatch(TcpDispatchError::Platform(reason)) | Self::Platform(reason) => {
                matches!(reason, PlatformNetworkError::Cancelled | PlatformNetworkError::NetworkAdmission(
                    NetworkAdmissionError::Stopped | NetworkAdmissionError::StaleCandidate
                        | NetworkAdmissionError::StaleResolverScope
                ))
            }
            Self::Selected { error, .. } => error.revoked(),
            _ => false,
        }
    }

    /// The carrier has not accepted any bytes and remains usable.
    #[must_use]
    pub fn is_packet_rejection(&self) -> bool {
        match self {
            Self::EmptyDatagramUnsupported | Self::DatagramTooLarge { .. }
            | Self::DnsCapacity | Self::MappingWithdrawn | Self::MappingCapacity => true,
            Self::Selected { error, .. } => error.is_packet_rejection(),
            _ => false,
        }
    }

    #[cfg(feature = "experimental-vless-raw-async")]
    #[must_use]
    pub fn from_carrier_failure(failure: crate::vless_raw_state::VlessRawFailure) -> Self {
        use crate::vless_raw_state::VlessRawFailureKind;
        match failure.kind {
            VlessRawFailureKind::Cancelled => Self::Dispatch(TcpDispatchError::Cancelled),
            VlessRawFailureKind::Deadline => Self::Dispatch(TcpDispatchError::DeadlineExceeded),
            VlessRawFailureKind::Platform(error) => Self::Platform(error),
            _ => Self::Wire,
        }
    }

    #[must_use]
    pub const fn outbound_index(&self) -> Option<usize> {
        match self {
            Self::Selected { index, .. } => Some(*index),
            _ => None,
        }
    }
}

impl fmt::Display for UdpDispatchError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "UDP outbound: {self:?}")
    }
}

impl std::error::Error for UdpDispatchError {}

impl From<io::Error> for UdpDispatchError {
    fn from(error: io::Error) -> Self {
        if let Some(cause) = error.get_ref().and_then(|source| source.downcast_ref::<Self>()) {
            return cause.clone();
        }
        #[cfg(feature = "transport-mkcp")]
        if crate::mkcp::is_peer_write_closed(&error) {
            return Self::MkcpUploadClosed;
        }
        Self::Io(error.kind())
    }
}

#[cfg(feature = "experimental-vless-raw-async")]
impl From<crate::trojan_udp::TrojanUdpError> for UdpDispatchError {
    fn from(error: crate::trojan_udp::TrojanUdpError) -> Self {
        Self::Trojan(error)
    }
}

/// Effective per-destination UDP NAT routing bucket resolved before NAT session
/// lookup so an existing EIM session never swallows packets matching a stricter
/// route `udpNat` override or a different outbound.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct UdpRouteBucket {
    pub outbound_index: usize,
    pub mapping: NativeTunUdpNatPolicy,
    pub filtering: NativeTunUdpNatPolicy,
}

/// Request passed to [`UdpDispatcher::plan_server_udp_route`] by [`crate::adaptive_udp_nat_pool::AdaptiveUdpNatPool`].
#[derive(Clone)]
pub struct ServerUdpRouteRequest {
    pub logical: Destination,
    pub base_mapping: NativeTunUdpNatPolicy,
    pub base_filtering: NativeTunUdpNatPolicy,
    pub deadline: Instant,
    pub scope: Option<ResolverScope>,
    pub source: Option<SocketAddr>,
    pub local_addr: Option<SocketAddr>,
    pub source_rewritten: bool,
    pub inbound: Option<Arc<weneed_routing_core::InboundIdentity>>,
    pub principal: InboundPrincipal,
    pub initial_payload: Option<Vec<u8>>,
    pub capture_domain: Option<Box<str>>,
}

/// Keep the physical choice and the route's interruption authority together.
/// The route cache can outlive the hint for a later explicit outbound open.
#[derive(Clone, Default)]
pub struct ServerDirectUdpBinding {
    pub egress: UdpEgressBinding,
    pub group_cancel: Option<Arc<crate::policy_types::GroupCancellation>>,
}

/// Outbound execution mode selected for one routed server-side UDP datagram.
#[derive(Clone)]
pub enum ServerUdpOutboundKind {
    Blackhole,
    Direct {
        real_remote: SocketAddr,
        binding: ServerDirectUdpBinding,
        route_udp_noise: Option<Arc<weneed_routing_core::UdpNoisePlan>>,
        udp_connect: bool,
    },
    Proxy {
        supports_multi_target: bool,
        assoc_mode: UdpAssociationMode,
        group_cancel: Option<Arc<crate::policy_types::GroupCancellation>>,
    },
}

/// Complete server-side UDP route plan returned by [`UdpDispatcher::plan_server_udp_route`].
#[derive(Clone)]
pub struct ServerUdpRoutePlan {
    pub bucket: UdpRouteBucket,
    /// Effective destination after any route `overrideAddress`/`overridePort` rewrites.
    pub effective_target: Destination,
    pub outbound_kind: ServerUdpOutboundKind,
    pub resolver_scope: Option<ResolverScope>,
    pub udp_timeout_secs_override: Option<u64>,
    pub udp_disable_domain_unmapping: bool,
}

tokio::task_local! {
    static UDP_INBOUND_LOCAL_ADDR: Option<SocketAddr>;
}

/// Scopes the physical inbound listening `SocketAddr` for a UDP routing/open operation so
/// `when.{localIp, localPort}` predicates match on `direct` and `tproxy` UDP inbounds.
pub async fn with_udp_inbound_local_addr<F: std::future::Future>(
    local_addr: Option<SocketAddr>,
    fut: F,
) -> F::Output {
    let normalized = local_addr.map(|addr| SocketAddr::new(addr.ip().to_canonical(), addr.port()));
    UDP_INBOUND_LOCAL_ADDR.scope(normalized, fut).await
}

/// Returns the scoped physical inbound listening `SocketAddr` for the current UDP routing task.
#[must_use]
pub fn current_udp_inbound_local_addr() -> Option<SocketAddr> {
    UDP_INBOUND_LOCAL_ADDR.try_with(|addr| *addr).ok().flatten()
}

/// Parameters for binding one Adaptive Direct egress UDP socket on the server.
pub struct ServerDirectUdpBindRequest {
    pub outbound_index: usize,
    pub real_remote: SocketAddr,
    pub binding: ServerDirectUdpBinding,
    pub source: Option<SocketAddr>,
    pub route_udp_noise: Option<Arc<weneed_routing_core::UdpNoisePlan>>,
    pub deadline: Instant,
}

/// One freshly bound non-connected Direct UDP socket owned by [`crate::adaptive_udp_nat_pool::AdaptiveUdpNatPool`].
pub struct BoundServerDirectUdpSocket {
    pub socket: Arc<tokio::net::UdpSocket>,
    pub lease: Option<PathLease>,
    pub permit: Option<ConnectionPermit>,
    pub authority: Option<NetworkAuthority>,
    pub egress_filter: Option<Arc<EgressFilter>>,
    pub udp_noise: Option<weneed_platform_net::anti_dpi::UdpNoiseSender>,
}

/// Boxed reader/writer pair for multi-target upstream UDP associations.
pub type MultiTargetUdpPair = (
    Box<dyn ProtocolMultiTargetUdpReader>,
    Box<dyn ProtocolMultiTargetUdpWriter>,
);

/// Object-safe multi-target upstream proxy UDP reader seam.
pub trait ProtocolMultiTargetUdpReader: Send {
    fn recv_with_addr(&mut self) -> NativeFuture<'_, Result<(Destination, Vec<u8>), UdpDispatchError>>;
}

/// Object-safe multi-target upstream proxy UDP writer seam.
pub trait ProtocolMultiTargetUdpWriter: Send {
    fn send_to<'a>(
        &'a mut self,
        target: &'a Destination,
        payload: &'a [u8],
    ) -> NativeFuture<'a, Result<(), UdpDispatchError>>;
    fn close(&mut self) -> NativeFuture<'_, Result<(), UdpDispatchError>>;
}

/// Metadata for opening a virtual single-destination UDP `hijackDns` channel.
pub struct UdpDnsHijackRequest<'a> {
    pub identity: Arc<weneed_routing_core::InboundIdentity>,
    pub source: Option<SocketAddr>,
    pub target_port: u16,
    pub source_rewritten: bool,
    pub principal: &'a InboundPrincipal,
    pub capture_domain: Option<Box<str>>,
}

/// Parameters for resolving an effective UDP NAT route bucket.
pub struct UdpRouteBucketRequest<'a> {
    pub logical: Destination,
    pub base_mapping: NativeTunUdpNatPolicy,
    pub base_filtering: NativeTunUdpNatPolicy,
    pub deadline: Instant,
    pub scope: Option<ResolverScope>,
    pub source: Option<SocketAddr>,
    pub inbound: Option<Arc<weneed_routing_core::InboundIdentity>>,
    pub principal: InboundPrincipal,
    pub initial_payload: Option<&'a [u8]>,
    pub dscp: Option<u8>,
}

/// Origin of a packet or logical protocol destination. A protocol stream
/// may need sniffing before it has a usable target.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum UdpDestinationOrigin {
    Packet(SocketAddr),
    Inbound { unassigned_host: bool },
}

impl UdpDestinationOrigin {
    #[must_use]
    pub const fn is_unassigned(self) -> bool {
        matches!(
            self,
            Self::Inbound {
                unassigned_host: true
            }
        )
    }
}

/// A routed single-target datagram request. The logical destination may
/// already be a domain recovered from the original packet address.
pub struct UdpDestinationOpenRequest<'a> {
    pub origin: UdpDestinationOrigin,
    pub logical: Destination,
    pub deadline: Instant,
    pub scope: Option<ResolverScope>,
    pub source: Option<SocketAddr>,
    pub inbound: Option<Arc<weneed_routing_core::InboundIdentity>>,
    pub principal: InboundPrincipal,
    pub initial_payload: Option<&'a [u8]>,
    pub dscp: Option<u8>,
}

impl UdpDestinationOpenRequest<'_> {
    #[must_use]
    pub fn packet(original: SocketAddr, deadline: Instant) -> Self {
        Self {
            origin: UdpDestinationOrigin::Packet(original),
            logical: Destination::new(
                weneed_routing_core::Network::Udp,
                Host::Ip(original.ip().to_canonical()),
                original.port(),
            ),
            deadline,
            scope: None,
            source: None,
            inbound: None,
            principal: InboundPrincipal::default(),
            initial_payload: None,
            dscp: None,
        }
    }
}

/// Resolution for an association that has already selected a direct outbound.
pub struct UdpDirectTargetsRequest {
    pub outbound_index: usize,
    pub logical: Destination,
    pub deadline: Instant,
    pub scope: Option<ResolverScope>,
    pub source: Option<SocketAddr>,
    pub inbound: Option<Arc<weneed_routing_core::InboundIdentity>>,
}

/// Parameters for opening a full-cone UDP association with explicit NAT policy, optional raw target, DNS, sniff payload, and DSCP.
pub struct UdpFullConeOpenRequest<'a> {
    pub logical: Destination,
    pub raw_target: Option<SocketAddr>,
    pub mapping: NativeTunUdpNatPolicy,
    pub filtering: NativeTunUdpNatPolicy,
    pub deadline: Instant,
    pub scope: Option<ResolverScope>,
    pub source: Option<SocketAddr>,
    pub inbound: Option<Arc<weneed_routing_core::InboundIdentity>>,
    pub principal: InboundPrincipal,
    pub dns: Option<weneed_dns::tun_dns::TunDns>,
    pub initial_payload: Option<&'a [u8]>,
    pub dscp: Option<u8>,
}

/// Open a previously selected outbound without performing a second route lookup.
pub struct UdpOutboundOpenRequest {
    pub outbound_index: usize,
    /// An already planned packet owns its exact binding, including an
    /// explicit absence of group cancellation. Bare index opens pass None.
    pub selection: Option<ServerUdpOutboundKind>,
    pub logical: Destination,
    pub allow_multi_target: bool,
    pub deadline: Instant,
    pub scope: Option<ResolverScope>,
    pub source: Option<SocketAddr>,
}

/// Upstream proxy UDP association returned by [`UdpDispatcher::open_server_proxy_udp_association`].
pub enum ServerProxyUdpAssociation {
    Blackhole,
    SingleTarget {
        reader: UdpReader,
        writer: UdpWriter,
        stream: Option<StreamPermit>,
    },
    MultiTarget {
        reader: Box<dyn ProtocolMultiTargetUdpReader>,
        writer: Box<dyn ProtocolMultiTargetUdpWriter>,
        stream: Option<StreamPermit>,
    },
}

/// Request passed to [`UdpDispatcher::try_open_unaddressed_multi_target_udp`] by multi-target
/// UDP protocol flows (such as Nowhere `Request::Udp`) whose initial setup frame precedes the
/// first addressed datagram.
pub struct UnaddressedMultiTargetUdpRequest<'a> {
    pub inbound: Arc<weneed_routing_core::InboundIdentity>,
    pub inbound_tag: &'a str,
    pub principal: InboundPrincipal,
    pub udp_nat: NativeTunUdpNatPlan,
    pub source: Option<SocketAddr>,
    pub local_addr: Option<SocketAddr>,
    pub source_rewritten: bool,
    pub capture_domain: Option<Box<str>>,
    pub deadline: Instant,
    pub scope: Option<ResolverScope>,
}

/// Resolves per-packet effective target and bucket metadata for a pre-selected
/// unaddressed multi-target UDP route without re-running outbound group selection.
pub trait PreopenedUdpRoutePlanner: Send + Sync {
    /// Plans one datagram to `logical` against the already-committed outbound route.
    ///
    /// # Errors
    ///
    /// Returns [`UdpDispatchError`] if the route was cancelled, `FakeIP` lookup failed,
    /// or the effective destination is invalid.
    fn plan_preopened_packet(
        &self,
        logical: &Destination,
        base_mapping: NativeTunUdpNatPolicy,
        base_filtering: NativeTunUdpNatPolicy,
    ) -> Result<ServerUdpRoutePlan, UdpDispatchError>;
}

/// Pre-opened multi-target upstream UDP association returned when an inbound's UDP routing
/// deterministically selects an unaddressed multi-target outbound (such as `nowhere`
/// `portal_outbound`) without per-packet target-dependent predicates.
/// Drop-cancelling guard for a per-flow pre-opened route cancellation token.
///
/// Dropping this guard cancels its inner [`CancellationToken`] so any bridged
/// outbound-group cancellation task exits promptly on both normal flow close
/// and early error paths before [`crate::adaptive_udp_nat_pool::AdaptiveUdpNatPool::new`].
#[derive(Debug)]
pub struct PreopenedRouteCancel(CancellationToken);

impl PreopenedRouteCancel {
    #[must_use]
    pub const fn new(token: CancellationToken) -> Self {
        Self(token)
    }

    #[must_use]
    pub const fn token(&self) -> &CancellationToken {
        &self.0
    }

    pub fn cancel(&self) {
        self.0.cancel();
    }
}

impl Drop for PreopenedRouteCancel {
    fn drop(&mut self) {
        self.0.cancel();
    }
}

pub struct PreopenedMultiTargetUdp {
    pub outbound_index: usize,
    pub reader: Box<dyn ProtocolMultiTargetUdpReader>,
    pub writer: Box<dyn ProtocolMultiTargetUdpWriter>,
    pub stream: Option<StreamPermit>,
    pub session_permit: Option<InboundUdpSessionPermit>,
    pub route_cancel: Option<PreopenedRouteCancel>,
    pub route_planner: Arc<dyn PreopenedUdpRoutePlanner>,
}

pub struct IcmpEchoRequest {
    pub source: Option<SocketAddr>,
    pub inbound: Option<Arc<weneed_routing_core::InboundIdentity>>,
    pub principal: InboundPrincipal,
    pub dst_ip: IpAddr,
    pub identifier: u16,
    pub sequence: u16,
    pub payload: Vec<u8>,
    pub timeout: Duration,
    pub explicit_outbound: Option<usize>,
    pub dscp: Option<u8>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct UdpFullConePacket {
    pub source: SocketAddr,
    pub payload: Vec<u8>,
}

/// Physical admission for the final local delivery of a full-cone reply.
/// A retired direct socket must never fall back to an unrelated first lease.
pub enum FullConeReplyPath {
    Association,
    Bound(PathLease),
    Withdrawn,
}

pub type FullConeDelivery = (UdpFullConePacket, FullConeReplyPath);

/// Object-safe single-target UDP datagram reader seam.
pub trait ProtocolUdpReader: Send {
    fn recv(&mut self) -> NativeFuture<'_, Result<Vec<u8>, UdpDispatchError>>;
}

/// Object-safe single-target UDP datagram writer seam.
pub trait ProtocolUdpWriter: Send {
    fn send<'a>(&'a mut self, payload: &'a [u8]) -> NativeFuture<'a, Result<(), UdpDispatchError>>;
    fn close(&mut self) -> NativeFuture<'_, Result<(), UdpDispatchError>>;
    fn finish(&mut self) -> NativeFuture<'_, Result<(), UdpDispatchError>>;

    /// Final graceful retirement. By default keep the existing upload
    /// terminal. Split transports also have a response to acknowledge.
    /// Calling close instead would abort some inbound detour adapters.
    fn finish_association(&mut self) -> NativeFuture<'_, Result<(), UdpDispatchError>> {
        self.finish()
    }
}

/// Type-erased UDP reader returned by [`UdpConnection::split`].
pub struct UdpReader {
    inner: Box<dyn ProtocolUdpReader>,
}

impl UdpReader {
    #[must_use]
    pub fn new(inner: Box<dyn ProtocolUdpReader>) -> Self {
        Self { inner }
    }

    /// Receives the next UDP datagram payload from this association.
    ///
    /// # Errors
    ///
    /// Returns [`UdpDispatchError`] if the underlying transport closes or fails to read.
    pub async fn recv(&mut self) -> Result<Vec<u8>, UdpDispatchError> {
        self.inner.recv().await
    }
}

/// Type-erased UDP writer returned by [`UdpConnection::split`].
pub struct UdpWriter {
    inner: Box<dyn ProtocolUdpWriter>,
}

impl UdpWriter {
    #[must_use]
    pub fn new(inner: Box<dyn ProtocolUdpWriter>) -> Self {
        Self { inner }
    }

    /// Sends one UDP datagram payload through this association.
    ///
    /// # Errors
    ///
    /// Returns [`UdpDispatchError`] if the underlying transport rejects or fails to transmit `payload`.
    pub async fn send(&mut self, payload: &[u8]) -> Result<(), UdpDispatchError> {
        self.inner.send(payload).await
    }

    /// Closes the UDP writer association.
    ///
    /// # Errors
    ///
    /// Returns [`UdpDispatchError`] if closing the underlying transport fails.
    pub async fn close(&mut self) -> Result<(), UdpDispatchError> {
        self.inner.close().await
    }

    /// Finishes the upload direction of the UDP writer association.
    ///
    /// # Errors
    ///
    /// Returns [`UdpDispatchError`] if finalizing the underlying transport fails.
    pub async fn finish(&mut self) -> Result<(), UdpDispatchError> {
        self.inner.finish().await
    }

    /// Finish a complete association after its owner has stopped reading.
    /// The request terminal and the final reply share one outer bound.
    ///
    /// # Errors
    /// Returns a transport error or a deadline error if retirement stalls.
    pub async fn finish_association(&mut self) -> Result<(), UdpDispatchError> {
        bounded_retirement(self.inner.finish_association()).await
    }

    /// The background pump has no caller to return an error to. Keep the
    /// diagnostic separate from datagram delivery. Stop wins over all I/O.
    #[cfg(feature = "udp-relay")]
    pub(crate) async fn retire(mut self, stop: &CancellationToken) {
        retire_in_background(stop, async { self.inner.finish_association().await }).await;
    }
}

/// Spend one deadline across transport termination and acknowledgement.
///
/// # Errors
/// Returns the original transport error or a deadline error on a stalled peer.
pub async fn bounded_retirement(
    close: impl Future<Output = Result<(), UdpDispatchError>>,
) -> Result<(), UdpDispatchError> {
    tokio::time::timeout(ASSOCIATION_END_LIMIT, close)
        .await
        .map_err(|_| UdpDispatchError::Dispatch(TcpDispatchError::DeadlineExceeded))?
}

#[cfg(feature = "udp-relay")]
pub(crate) async fn retire_in_background(
    stop: &CancellationToken,
    close: impl Future<Output = Result<(), UdpDispatchError>>,
) {
    let error = tokio::select! {
        biased;
        () = stop.cancelled() => return,
        outcome = bounded_retirement(close) => match outcome {
            Ok(()) => return,
            Err(error) => error,
        },
    };
    weneed_transport_core::diag_observe::note_lifecycle_event("udp:retirement_failed", || {
        match error {
            UdpDispatchError::Io(kind) => format!("io {kind:?}"),
            UdpDispatchError::Dispatch(TcpDispatchError::DeadlineExceeded) => "deadline".into(),
            UdpDispatchError::Dispatch(TcpDispatchError::Cancelled) => "cancelled".into(),
            _ => "transport".into(),
        }
    });
}

#[cfg(all(test, feature = "udp-relay"))]
#[path = "unit_tests/udp_retirement.rs"]
mod retirement;

/// Object-safe backend for [`UdpConnection`].
pub trait ProtocolUdpConnection: Send + 'static {
    fn lease(&self) -> Option<PathLease>;
    #[cfg(feature = "transport-mkcp")]
    fn mkcp_peer_close(&self) -> Option<CancellationToken> {
        None
    }
    fn split_boxed(self: Box<Self>) -> (UdpReader, UdpWriter);
    /// Attempts to unwrap this connection into a multi-target reader/writer pair.
    ///
    /// # Errors
    ///
    /// Returns `Err(self)` if this backend only supports single-target datagram framing.
    fn try_into_multi_target(
        self: Box<Self>,
    ) -> Result<MultiTargetUdpPair, Box<dyn ProtocolUdpConnection>>;
    fn as_any(&self) -> &(dyn Any + Send);
    fn into_any(self: Box<Self>) -> Box<dyn Any + Send>;
}

struct SplitProtocolUdpConnection {
    reader: UdpReader,
    writer: UdpWriter,
    lease: Option<PathLease>,
    #[cfg(feature = "transport-mkcp")]
    mkcp_peer_close: Option<CancellationToken>,
}

impl ProtocolUdpConnection for SplitProtocolUdpConnection {
    fn lease(&self) -> Option<PathLease> {
        self.lease.clone()
    }
    #[cfg(feature = "transport-mkcp")]
    fn mkcp_peer_close(&self) -> Option<CancellationToken> {
        self.mkcp_peer_close.clone()
    }
    fn split_boxed(self: Box<Self>) -> (UdpReader, UdpWriter) {
        (self.reader, self.writer)
    }
    fn try_into_multi_target(
        self: Box<Self>,
    ) -> Result<MultiTargetUdpPair, Box<dyn ProtocolUdpConnection>> {
        Err(self)
    }
    fn as_any(&self) -> &(dyn Any + Send) {
        self
    }
    fn into_any(self: Box<Self>) -> Box<dyn Any + Send> {
        self
    }
}

struct ChannelUdpReader(tokio::sync::mpsc::Receiver<Vec<u8>>);

impl ProtocolUdpReader for ChannelUdpReader {
    fn recv(&mut self) -> NativeFuture<'_, Result<Vec<u8>, UdpDispatchError>> {
        Box::pin(async move {
            self.0
                .recv()
                .await
                .ok_or(UdpDispatchError::Io(io::ErrorKind::UnexpectedEof))
        })
    }
}

struct ChannelUdpWriter(Option<tokio::sync::mpsc::Sender<Vec<u8>>>);

impl ProtocolUdpWriter for ChannelUdpWriter {
    fn send<'a>(&'a mut self, payload: &'a [u8]) -> NativeFuture<'a, Result<(), UdpDispatchError>> {
        let data = payload.to_vec();
        Box::pin(async move {
            let Some(tx) = self.0.as_ref() else {
                return Err(UdpDispatchError::Io(io::ErrorKind::BrokenPipe));
            };
            tx.send(data)
                .await
                .map_err(|_| UdpDispatchError::Io(io::ErrorKind::BrokenPipe))
        })
    }

    fn close(&mut self) -> NativeFuture<'_, Result<(), UdpDispatchError>> {
        self.0 = None;
        Box::pin(async { Ok(()) })
    }

    fn finish(&mut self) -> NativeFuture<'_, Result<(), UdpDispatchError>> {
        self.0 = None;
        Box::pin(async { Ok(()) })
    }
}

/// Type-erased established UDP outbound association.
pub struct UdpConnection {
    inner: Box<dyn ProtocolUdpConnection>,
}

impl UdpConnection {
    #[must_use]
    pub fn from_boxed(inner: Box<dyn ProtocolUdpConnection>) -> Self {
        Self { inner }
    }

    #[must_use]
    pub fn from_parts(
        reader: Box<dyn ProtocolUdpReader>,
        writer: Box<dyn ProtocolUdpWriter>,
        lease: Option<PathLease>,
        #[cfg(feature = "transport-mkcp")] mkcp_peer_close: Option<CancellationToken>,
    ) -> Self {
        Self {
            inner: Box::new(SplitProtocolUdpConnection {
                reader: UdpReader::new(reader),
                writer: UdpWriter::new(writer),
                lease,
                #[cfg(feature = "transport-mkcp")]
                mkcp_peer_close,
            }),
        }
    }

    #[must_use]
    pub fn from_channel(
        reader: tokio::sync::mpsc::Receiver<Vec<u8>>,
        writer: tokio::sync::mpsc::Sender<Vec<u8>>,
    ) -> Self {
        Self::from_parts(
            Box::new(ChannelUdpReader(reader)),
            Box::new(ChannelUdpWriter(Some(writer))),
            None,
            #[cfg(feature = "transport-mkcp")]
            None,
        )
    }

    /// Creates a virtual [`UdpOpen`] serving single-destination UDP `hijackDns`
    /// (`TcpDispatchError::DnsIntercept`) datagrams through Core DNS with full
    /// [`crate::tun_dns::DnsHijackContext`] metadata.
    ///
    /// # Errors
    ///
    /// Returns [`UdpDispatchError::Dispatch`] with `DnsIntercept` if Core DNS hijacking is inactive or
    /// binding the inbound identity fails.
    pub fn open_dns_hijack(
        hijack: Option<weneed_dns::tun_dns::SocketDnsHijack>,
        req: UdpDnsHijackRequest<'_>,
        cancel: CancellationToken,
    ) -> Result<UdpOpen, UdpDispatchError> {
        let UdpDnsHijackRequest {
            identity,
            source,
            target_port,
            source_rewritten,
            principal,
            capture_domain,
        } = req;
        let Some(hijack) = hijack else {
            return Err(UdpDispatchError::Dispatch(TcpDispatchError::DnsIntercept));
        };
        let dns = hijack
            .for_inbound(identity)
            .map_err(|_| UdpDispatchError::Dispatch(TcpDispatchError::DnsIntercept))?;
        let InboundPrincipal {
            user: inbound_user,
            route_id: inbound_route_id,
        } = principal.clone();
        let context = weneed_dns::tun_dns::DnsHijackContext {
            source,
            target_port: Some(target_port),
            source_rewritten,
            inbound_user,
            inbound_route_id,
            sniff_protocol: None,
            capture_domain,
        };
        Ok(UdpOpen {
            outbound_index: usize::MAX,
            connection: Some(dns::open(dns, context, cancel)),
            stream: None,
            udp_timeout_secs_override: None,
        })
    }

    #[must_use]
    pub fn lease(&self) -> Option<PathLease> {
        self.inner.lease()
    }

    #[cfg(feature = "transport-mkcp")]
    #[must_use]
    pub fn mkcp_peer_close(&self) -> Option<CancellationToken> {
        self.inner.mkcp_peer_close()
    }

    #[must_use]
    pub fn split(self) -> (UdpReader, UdpWriter) {
        self.inner.split_boxed()
    }

    /// Attempts to convert this connection into a multi-target UDP reader/writer pair.
    ///
    /// # Errors
    ///
    /// Returns `Err(self)` if the underlying transport only supports single-target framing.
    pub fn try_into_multi_target(self) -> Result<MultiTargetUdpPair, Self> {
        self.inner
            .try_into_multi_target()
            .map_err(|inner| Self { inner })
    }

    #[must_use]
    pub fn as_any(&self) -> &(dyn Any + Send) {
        self.inner.as_any()
    }

    #[must_use]
    pub fn into_any(self) -> Box<dyn Any + Send> {
        self.inner.into_any()
    }
}

pub struct UdpOpen {
    pub outbound_index: usize,
    /// Blackhole admits no socket and has no send owner.
    pub connection: Option<UdpConnection>,
    pub stream: Option<StreamPermit>,
    /// Optional route-level `udpTimeoutSecs` override (`Some(0)` disables idle expiration).
    pub udp_timeout_secs_override: Option<u64>,
}

/// Object-safe full-cone UDP reader seam.
pub trait ProtocolFullConeReader: Send {
    fn is_blackhole(&self) -> bool {
        false
    }

    /// Readers carrying a separate binding for every reply can release
    /// the opening lease after recording its initial identity.
    fn per_socket_delivery(&self) -> bool {
        false
    }

    fn recv_from(&mut self) -> NativeFuture<'_, Result<UdpFullConePacket, UdpDispatchError>>;

    fn recv_for_delivery(&mut self) -> NativeFuture<'_, Result<FullConeDelivery, UdpDispatchError>> {
        Box::pin(async move {
            self.recv_from().await.map(|packet| (packet, FullConeReplyPath::Association))
        })
    }
}

/// Object-safe full-cone UDP writer seam.
pub trait ProtocolFullConeWriter: Send + 'static {
    fn send_to<'a>(
        &'a mut self,
        payload: &'a [u8],
        dst: SocketAddr,
    ) -> NativeFuture<'a, Result<(), UdpDispatchError>>;

    fn send_routed<'a>(
        &'a mut self,
        payload: &'a [u8],
        dst: SocketAddr,
        _route: &'a UdpIngressRoute,
    ) -> NativeFuture<'a, Result<(), UdpDispatchError>> {
        self.send_to(payload, dst)
    }

    fn close(&mut self) -> NativeFuture<'_, Result<(), UdpDispatchError>>;

    fn as_any(&self) -> &dyn Any;
}

pub struct UdpFullConeReader {
    inner: Box<dyn ProtocolFullConeReader>,
}

impl UdpFullConeReader {
    #[must_use]
    pub fn new(inner: Box<dyn ProtocolFullConeReader>) -> Self {
        Self { inner }
    }

    #[must_use]
    pub fn is_blackhole(&self) -> bool {
        self.inner.is_blackhole()
    }

    #[must_use]
    pub fn per_socket_delivery(&self) -> bool {
        self.inner.per_socket_delivery()
    }

    /// Receives one full-cone UDP datagram along with its remote source address.
    ///
    /// # Errors
    ///
    /// Returns [`UdpDispatchError`] if the underlying transport closes or fails to read.
    pub async fn recv_from(&mut self) -> Result<UdpFullConePacket, UdpDispatchError> {
        self.inner.recv_from().await
    }

    /// Receive the response with the path required for its final delivery.
    ///
    /// # Errors
    /// Propagates cancellation, closure and transport errors.
    pub async fn recv_for_delivery(&mut self) -> Result<FullConeDelivery, UdpDispatchError> {
        self.inner.recv_for_delivery().await
    }
}

pub struct UdpFullConeWriter {
    inner: Box<dyn ProtocolFullConeWriter>,
}

impl UdpFullConeWriter {
    #[must_use]
    pub fn new(inner: Box<dyn ProtocolFullConeWriter>) -> Self {
        Self { inner }
    }

    /// Sends one full-cone UDP datagram to `dst`.
    ///
    /// # Errors
    ///
    /// Returns [`UdpDispatchError`] if sending fails or `dst` is unsupported.
    pub async fn send_to(&mut self, payload: &[u8], dst: SocketAddr) -> Result<(), UdpDispatchError> {
        self.inner.send_to(payload, dst).await
    }

    /// Send using the exact route chosen before admission.
    ///
    /// # Errors
    /// Propagates withdrawal, cancellation and transport errors.
    pub async fn send_routed(
        &mut self,
        payload: &[u8],
        dst: SocketAddr,
        route: Option<&UdpIngressRoute>,
    ) -> Result<(), UdpDispatchError> {
        match route {
            Some(route) if route.cancelled() => Err(UdpDispatchError::Dispatch(TcpDispatchError::Cancelled)),
            Some(route) if route.stale_alias() => Err(UdpDispatchError::MappingWithdrawn),
            Some(route) => self.inner.send_routed(payload, dst, route).await,
            None => self.inner.send_to(payload, dst).await,
        }
    }

    /// Closes the full-cone UDP writer association.
    ///
    /// # Errors
    ///
    /// Returns [`UdpDispatchError`] if closing the underlying transport fails.
    pub async fn close(&mut self) -> Result<(), UdpDispatchError> {
        self.inner.close().await
    }

    #[must_use]
    pub fn as_any(&self) -> &dyn Any {
        self.inner.as_any()
    }
}

struct BlackholeFullConeReader;
impl ProtocolFullConeReader for BlackholeFullConeReader {
    fn is_blackhole(&self) -> bool {
        true
    }
    fn recv_from(&mut self) -> NativeFuture<'_, Result<UdpFullConePacket, UdpDispatchError>> {
        Box::pin(std::future::pending())
    }
}

struct BlackholeFullConeWriter;
impl ProtocolFullConeWriter for BlackholeFullConeWriter {
    fn send_to<'a>(
        &'a mut self,
        _payload: &'a [u8],
        _dst: SocketAddr,
    ) -> NativeFuture<'a, Result<(), UdpDispatchError>> {
        Box::pin(async { Ok(()) })
    }
    fn close(&mut self) -> NativeFuture<'_, Result<(), UdpDispatchError>> {
        Box::pin(async { Ok(()) })
    }
    fn as_any(&self) -> &dyn Any {
        self
    }
}

struct SingleFullConeReader {
    target: SocketAddr,
    reader: UdpReader,
}
impl ProtocolFullConeReader for SingleFullConeReader {
    fn recv_from(&mut self) -> NativeFuture<'_, Result<UdpFullConePacket, UdpDispatchError>> {
        Box::pin(async move {
            let payload = self.reader.recv().await?;
            Ok(UdpFullConePacket {
                source: self.target,
                payload,
            })
        })
    }
}

struct SingleFullConeWriter {
    target: SocketAddr,
    writer: UdpWriter,
}
impl ProtocolFullConeWriter for SingleFullConeWriter {
    fn send_to<'a>(
        &'a mut self,
        payload: &'a [u8],
        dst: SocketAddr,
    ) -> NativeFuture<'a, Result<(), UdpDispatchError>> {
        Box::pin(async move {
            let dst = SocketAddr::new(dst.ip().to_canonical(), dst.port());
            if dst != self.target {
                return Err(UdpDispatchError::Unsupported);
            }
            self.writer.send(payload).await
        })
    }
    fn close(&mut self) -> NativeFuture<'_, Result<(), UdpDispatchError>> {
        Box::pin(self.writer.close())
    }
    fn as_any(&self) -> &dyn Any {
        self
    }
}

pub struct UdpFullConeOpen {
    pub outbound_index: usize,
    pub writer: UdpFullConeWriter,
    pub reader: UdpFullConeReader,
    pub lease: Option<PathLease>,
    /// Keeps the admitted stream alive until the association is retired.
    pub stream: Option<StreamPermit>,
    pub udp_timeout_secs_override: Option<u64>,
}

impl UdpFullConeOpen {
    #[must_use]
    pub fn blackhole(outbound_index: usize) -> Self {
        Self {
            outbound_index,
            writer: UdpFullConeWriter::new(Box::new(BlackholeFullConeWriter)),
            reader: UdpFullConeReader::new(Box::new(BlackholeFullConeReader)),
            lease: None,
            stream: None,
            udp_timeout_secs_override: None,
        }
    }

    #[must_use]
    pub fn single_connected(
        outbound_index: usize,
        target: SocketAddr,
        reader: UdpReader,
        writer: UdpWriter,
        lease: Option<PathLease>,
        stream: Option<StreamPermit>,
    ) -> Self {
        Self {
            outbound_index,
            writer: UdpFullConeWriter::new(Box::new(SingleFullConeWriter { target, writer })),
            reader: UdpFullConeReader::new(Box::new(SingleFullConeReader { target, reader })),
            lease,
            stream,
            udp_timeout_secs_override: None,
        }
    }
}

pub trait UdpDispatcher: Send + Sync {
    /// Monotonic selector epoch incremented whenever an outbound group changes
    /// its active selection (UDP route-bucket cache invalidation).
    fn group_selection_epoch(&self) -> u64 {
        0
    }

    /// Policy changes retire the association namespace. A selection-only
    /// change may leave an unrelated, unchanged route usable.
    fn udp_policy_revision(&self) -> u64 {
        0
    }

    fn udp_route_epoch(&self) -> u64 {
        self.group_selection_epoch().wrapping_add(self.udp_policy_revision())
    }

    /// # Errors
    /// An unmapped synthetic address has no permissible raw forwarding path.
    fn udp_target_lease(&self, _address: IpAddr) -> Result<Option<Arc<UdpTargetLease>>, UdpDispatchError> {
        Ok(None)
    }

    /// Optional shared DNS hijack handle for server-side UDP NAT pools whose inbound
    /// routes match `action: "hijackDns"`.
    fn dns_hijack(&self) -> Option<weneed_dns::tun_dns::SocketDnsHijack> {
        None
    }

    fn resolve_udp_route_bucket<'a>(
        &'a self,
        _req: UdpRouteBucketRequest<'a>,
        _cancel: &'a CancellationToken,
    ) -> NativeFuture<'a, Result<Option<UdpRouteBucket>, UdpDispatchError>> {
        Box::pin(async { Ok(None) })
    }

    /// Select once per client target. Dispatchers without a separate planning
    /// step continue to open from the original packet request.
    fn prepare_udp_route<'a>(
        &'a self,
        _req: &'a UdpFullConeOpenRequest<'a>,
        _cancel: &'a CancellationToken,
    ) -> NativeFuture<'a, Result<Option<UdpIngressRoute>, UdpDispatchError>> {
        Box::pin(async { Ok(None) })
    }

    fn open_routed_udp<'a>(
        &'a self,
        self_arc: Arc<dyn UdpDispatcher>,
        req: UdpFullConeOpenRequest<'a>,
        _route: Option<Arc<UdpIngressRoute>>,
        cancel: &'a CancellationToken,
    ) -> NativeFuture<'a, Result<UdpFullConeOpen, UdpDispatchError>> {
        self.open_full_cone_udp(self_arc, req, cancel)
    }

    fn open_destination<'a>(
        &'a self,
        req: UdpDestinationOpenRequest<'a>,
        cancel: &'a CancellationToken,
    ) -> NativeFuture<'a, Result<UdpOpen, UdpDispatchError>>;

    fn open_outbound_index<'a>(
        &'a self,
        _req: UdpOutboundOpenRequest,
        _cancel: &'a CancellationToken,
    ) -> NativeFuture<'a, Result<UdpOpen, UdpDispatchError>> {
        Box::pin(async { Err(UdpDispatchError::Unsupported) })
    }

    fn open_full_cone_udp<'a>(
        &'a self,
        _self_arc: Arc<dyn UdpDispatcher>,
        req: UdpFullConeOpenRequest<'a>,
        cancel: &'a CancellationToken,
    ) -> NativeFuture<'a, Result<UdpFullConeOpen, UdpDispatchError>> {
        Box::pin(async move {
            let target = match req.logical.host() {
                Host::Ip(ip) => Some(SocketAddr::new(ip.to_canonical(), req.logical.port())),
                Host::Domain(_) => None,
            };
            let origin = req.raw_target.map_or(
                UdpDestinationOrigin::Inbound {
                    unassigned_host: false,
                },
                UdpDestinationOrigin::Packet,
            );
            let open = self
                .open_destination(
                    UdpDestinationOpenRequest {
                        origin,
                        logical: req.logical,
                        deadline: req.deadline,
                        scope: req.scope,
                        source: req.source,
                        inbound: req.inbound,
                        principal: req.principal,
                        initial_payload: req.initial_payload,
                        dscp: req.dscp,
                    },
                    cancel,
                )
                .await?;
            let mut association = if let Some(conn) = open.connection {
                let target_addr = target.ok_or(UdpDispatchError::Unsupported)?;
                let lease = conn.lease();
                let (reader, writer) = conn.split();
                UdpFullConeOpen::single_connected(
                    open.outbound_index, target_addr, reader, writer, lease, open.stream,
                )
            } else {
                UdpFullConeOpen {
                    stream: open.stream,
                    ..UdpFullConeOpen::blackhole(open.outbound_index)
                }
            };
            association.udp_timeout_secs_override = open.udp_timeout_secs_override;
            Ok(association)
        })
    }

    fn resolve_direct_targets<'a>(
        &'a self,
        _req: UdpDirectTargetsRequest,
        _cancel: &'a CancellationToken,
    ) -> NativeFuture<'a, Result<Vec<DirectSocketTarget>, UdpDispatchError>> {
        Box::pin(async { Err(UdpDispatchError::Unsupported) })
    }

    fn forward_icmp_echo<'a>(
        &'a self,
        req: IcmpEchoRequest,
        cancel: &'a CancellationToken,
    ) -> NativeFuture<'a, io::Result<Option<Vec<u8>>>> {
        let _ = (req, cancel);
        Box::pin(async {
            Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "ICMP echo dispatcher unsupported",
            ))
        })
    }

    /// Resolves server-side UDP route, effective `(mapping, filtering)` bucket,
    /// and direct/proxy outbound parameters without opening a fixed socket yet.
    ///
    /// Returns `Ok(None)` on lightweight/mock dispatchers that only implement
    /// `open_destination`, allowing `AdaptiveUdpNatPool` to use that operation.
    fn plan_server_udp_route<'a>(
        &'a self,
        req: ServerUdpRouteRequest,
        cancel: &'a CancellationToken,
    ) -> NativeFuture<'a, Result<Option<ServerUdpRoutePlan>, UdpDispatchError>> {
        let _ = (req, cancel);
        Box::pin(async { Ok(None) })
    }

    /// Binds one non-connected Adaptive Direct egress UDP socket honoring the outbound's
    /// platform network, dial sources, `PathLease`, `egressFilter`, and `udpNoise`.
    fn bind_server_direct_udp_socket<'a>(
        &'a self,
        req: ServerDirectUdpBindRequest,
        cancel: &'a CancellationToken,
    ) -> NativeFuture<'a, Result<BoundServerDirectUdpSocket, UdpDispatchError>> {
        let _ = (req, cancel);
        Box::pin(async { Err(UdpDispatchError::Unsupported) })
    }

    /// Checks whether `ip` would self-loop back into an active TUN subnet for `outbound_index`.
    fn is_self_loop_for_outbound(&self, _outbound_index: usize, _ip: IpAddr) -> bool {
        false
    }

    /// Opens an upstream proxy UDP association (multi-target when supported and allowed,
    /// otherwise single-target) for chained proxy outbounds in `AdaptiveUdpNatPool`.
    fn open_server_proxy_udp_association<'a>(
        &'a self,
        mut req: UdpOutboundOpenRequest,
        cancel: &'a CancellationToken,
    ) -> NativeFuture<'a, Result<ServerProxyUdpAssociation, UdpDispatchError>> {
        // The default implementation supports only a connected association.
        req.allow_multi_target = false;
        Box::pin(async move {
            let open = self.open_outbound_index(req, cancel).await?;
            let Some(conn) = open.connection else {
                return Ok(ServerProxyUdpAssociation::Blackhole);
            };
            let (reader, writer) = conn.split();
            Ok(ServerProxyUdpAssociation::SingleTarget {
                reader,
                writer,
                stream: open.stream,
            })
        })
    }

    /// Pre-opens an unaddressed multi-target upstream UDP association before the first datagram
    /// arrives when the current routing table deterministically selects a multi-target outbound
    /// (such as `nowhere` `portal_outbound`) without inspecting per-packet destination host/port
    /// or sniffed protocol predicates, applying any matched `overrideAddress`/`overridePort` and
    /// `maxUdpSessions` / `udpNat.maxSessions` admission.
    ///
    /// Returns `Ok(None)` when per-packet destination routing via [`crate::adaptive_udp_nat_pool::AdaptiveUdpNatPool`]
    /// is required instead.
    fn try_open_unaddressed_multi_target_udp<'a>(
        &'a self,
        _req: UnaddressedMultiTargetUdpRequest<'a>,
        _cancel: &'a CancellationToken,
    ) -> NativeFuture<'a, Result<Option<PreopenedMultiTargetUdp>, UdpDispatchError>> {
        Box::pin(async { Ok(None) })
    }

    /// Returns the effective native `general.connectionPolicy.udpIdleTimeoutSecs` merged across
    /// `inbound_tag`, `user_policy`, and optional `selected_outbound` (`minNonZero`).
    ///
    /// Returns `None` for non-native configs or mock dispatchers; returns `Some(None)` when
    /// `udpIdleTimeoutSecs == 0` (unlimited).
    fn effective_udp_idle_timeout(
        &self,
        _inbound_tag: Option<&str>,
        _user_policy: Option<&str>,
        _selected_outbound: Option<usize>,
    ) -> Option<Option<std::time::Duration>> {
        None
    }

    /// Applies Level 4 outbound `minNonZero` tightening to an inbound/user/global UDP idle
    /// timeout baseline (`None` represents unlimited / `0`).
    ///
    /// Outbound `0` or omitted `udpIdleTimeoutSecs` never relaxes or zeroes a non-zero baseline.
    fn tighten_udp_idle_with_outbound(
        &self,
        base_idle: Option<std::time::Duration>,
        _selected_outbound: usize,
    ) -> Option<std::time::Duration> {
        base_idle
    }

    /// Returns `true` when the given inbound (e.g. native `tun` with `settings.udpTimeoutSecs`)
    /// configured an explicit Level 3 inbound UDP timeout that must not be tightened by Level 4
    /// outbound `connectionPolicy.udpIdleTimeoutSecs`.
    fn inbound_has_explicit_udp_timeout(&self, _inbound_tag: Option<&str>) -> bool {
        false
    }

    /// Constructs a per-session [`PolicyRateLimiter`](crate::connection_policy::PolicyRateLimiter)
    /// for an unauthenticated inbound (such as native `tun`) when its effective
    /// `general.connectionPolicy.rateLimit` is non-zero.
    fn new_unauth_inbound_udp_rate_limiter(
        &self,
        _inbound_tag: Option<&str>,
    ) -> Option<Arc<crate::connection_policy::PolicyRateLimiter>> {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct FixedDestination {
        connected: bool,
        timeout: Option<u64>,
    }

    impl UdpDispatcher for FixedDestination {
        fn open_destination<'a>(
            &'a self,
            _request: UdpDestinationOpenRequest<'a>,
            _cancel: &'a CancellationToken,
        ) -> NativeFuture<'a, Result<UdpOpen, UdpDispatchError>> {
            Box::pin(async move {
                let connection = self.connected.then(|| {
                    let (tx, rx) = tokio::sync::mpsc::channel(1);
                    UdpConnection::from_channel(rx, tx)
                });
                Ok(UdpOpen {
                    outbound_index: 3,
                    connection,
                    stream: None,
                    udp_timeout_secs_override: self.timeout,
                })
            })
        }
    }

    #[tokio::test]
    async fn default_full_cone_preserves_route_timeout_including_unlimited() {
        let target = SocketAddr::from(([127, 0, 0, 1], 53));
        for connected in [false, true] {
            for timeout in [None, Some(0), Some(47)] {
                let dispatcher: Arc<dyn UdpDispatcher> =
                    Arc::new(FixedDestination { connected, timeout });
                let request = UdpFullConeOpenRequest {
                    logical: Destination::new(
                        weneed_routing_core::Network::Udp, Host::Ip(target.ip()), target.port(),
                    ),
                    raw_target: Some(target),
                    mapping: NativeTunUdpNatPolicy::EndpointIndependent,
                    filtering: NativeTunUdpNatPolicy::EndpointIndependent,
                    deadline: Instant::now() + Duration::from_secs(30),
                    scope: None,
                    source: None,
                    inbound: None,
                    principal: InboundPrincipal::default(),
                    dns: None,
                    initial_payload: None,
                    dscp: None,
                };
                let opened = dispatcher
                    .open_full_cone_udp(Arc::clone(&dispatcher), request, &CancellationToken::new())
                    .await
                    .expect("adapt destination to a full-cone association");
                assert_eq!(opened.outbound_index, 3);
                assert_eq!(opened.reader.is_blackhole(), !connected);
                assert_eq!(opened.udp_timeout_secs_override, timeout);
            }
        }
    }
}
