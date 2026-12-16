// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Narrow UDP outbound dispatch seam decoupling protocol inbounds and outbounds in
//! `weneed-protocols` from the concrete outbound UDP multiplexer in `weneed-runtime::tun_udp_outbound`.

use std::any::Any;
use std::fmt;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use weneed_config_adapter::{NativeTunUdpNatPolicy, UdpAssociationMode};
use weneed_reality_server_flight::CancellationToken;
use weneed_routing_core::{Destination, EgressFilter, Host, InboundPrincipal, NetworkSelectionPlan};

use crate::connection_budget::{ConnectionPermit, StreamPermit};
use crate::native_socks_transport::NativeFuture;
use crate::policy_types::DirectSocketTarget;
use crate::{NetworkAuthority, PathLease, PlatformNetworkError, ResolverScope, TcpDispatchError};

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum TunUdpError {
    Dispatch(TcpDispatchError),
    Platform(PlatformNetworkError),
    Unsupported,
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

impl TunUdpError {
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

impl fmt::Display for TunUdpError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "UDP outbound: {self:?}")
    }
}

impl std::error::Error for TunUdpError {}

impl From<io::Error> for TunUdpError {
    fn from(error: io::Error) -> Self {
        #[cfg(feature = "transport-mkcp")]
        if crate::mkcp::is_peer_write_closed(&error) {
            return Self::MkcpUploadClosed;
        }
        Self::Io(error.kind())
    }
}

#[cfg(feature = "experimental-vless-raw-async")]
impl From<crate::trojan_udp::TrojanUdpError> for TunUdpError {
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

/// Request passed to [`TunUdpDispatcher::plan_server_udp_route`] by [`crate::adaptive_udp_nat_pool::AdaptiveUdpNatPool`].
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

/// Outbound execution mode selected for one routed server-side UDP datagram.
#[derive(Clone)]
pub enum ServerUdpOutboundKind {
    Blackhole,
    Direct {
        real_remote: SocketAddr,
        resolved_bind_opt: Option<IpAddr>,
        route_network_selection: Option<Arc<NetworkSelectionPlan>>,
        route_udp_noise: Option<Arc<weneed_routing_core::UdpNoisePlan>>,
        udp_connect: bool,
    },
    Proxy {
        supports_multi_target: bool,
        assoc_mode: UdpAssociationMode,
    },
}

/// Complete server-side UDP route plan returned by [`TunUdpDispatcher::plan_server_udp_route`].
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
    pub resolved_bind_opt: Option<IpAddr>,
    pub source: Option<SocketAddr>,
    pub route_network_selection: Option<Arc<NetworkSelectionPlan>>,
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
    pub udp_noise: Option<crate::anti_dpi::UdpNoiseSender>,
}

/// Boxed reader/writer pair for multi-target upstream UDP associations.
pub type MultiTargetUdpPair = (
    Box<dyn ProtocolMultiTargetUdpReader>,
    Box<dyn ProtocolMultiTargetUdpWriter>,
);

/// Object-safe multi-target upstream proxy UDP reader seam.
pub trait ProtocolMultiTargetUdpReader: Send {
    fn recv_with_addr(&mut self) -> NativeFuture<'_, Result<(Destination, Vec<u8>), TunUdpError>>;
}

/// Object-safe multi-target upstream proxy UDP writer seam.
pub trait ProtocolMultiTargetUdpWriter: Send {
    fn send_to<'a>(
        &'a mut self,
        target: &'a Destination,
        payload: &'a [u8],
    ) -> NativeFuture<'a, Result<(), TunUdpError>>;
    fn close(&mut self) -> NativeFuture<'_, Result<(), TunUdpError>>;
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
    pub dns: Option<crate::tun_dns::TunDns>,
    pub initial_payload: Option<&'a [u8]>,
    pub dscp: Option<u8>,
}

/// Open a previously selected outbound without performing a second route lookup.
pub struct UdpOutboundOpenRequest {
    pub outbound_index: usize,
    pub logical: Destination,
    pub allow_multi_target: bool,
    pub deadline: Instant,
    pub scope: Option<ResolverScope>,
    pub source: Option<SocketAddr>,
}

/// Upstream proxy UDP association returned by [`TunUdpDispatcher::open_server_proxy_udp_association`].
pub enum ServerProxyUdpAssociation {
    Blackhole,
    SingleTarget {
        reader: TunUdpReader,
        writer: TunUdpWriter,
        stream: Option<StreamPermit>,
    },
    MultiTarget {
        reader: Box<dyn ProtocolMultiTargetUdpReader>,
        writer: Box<dyn ProtocolMultiTargetUdpWriter>,
        stream: Option<StreamPermit>,
    },
}

pub struct TunIcmpEchoRequest {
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
pub struct TunUdpFullConePacket {
    pub source: SocketAddr,
    pub payload: Vec<u8>,
}

/// Object-safe single-target UDP datagram reader seam.
pub trait ProtocolUdpReader: Send {
    fn recv(&mut self) -> NativeFuture<'_, Result<Vec<u8>, TunUdpError>>;
}

/// Object-safe single-target UDP datagram writer seam.
pub trait ProtocolUdpWriter: Send {
    fn send<'a>(&'a mut self, payload: &'a [u8]) -> NativeFuture<'a, Result<(), TunUdpError>>;
    fn close(&mut self) -> NativeFuture<'_, Result<(), TunUdpError>>;
    fn finish(&mut self) -> NativeFuture<'_, Result<(), TunUdpError>>;
}

/// Type-erased UDP reader returned by [`TunUdpConnection::split`].
pub struct TunUdpReader {
    inner: Box<dyn ProtocolUdpReader>,
}

impl TunUdpReader {
    #[must_use]
    pub fn new(inner: Box<dyn ProtocolUdpReader>) -> Self {
        Self { inner }
    }

    /// Receives the next UDP datagram payload from this association.
    ///
    /// # Errors
    ///
    /// Returns [`TunUdpError`] if the underlying transport closes or fails to read.
    pub async fn recv(&mut self) -> Result<Vec<u8>, TunUdpError> {
        self.inner.recv().await
    }
}

/// Type-erased UDP writer returned by [`TunUdpConnection::split`].
pub struct TunUdpWriter {
    inner: Box<dyn ProtocolUdpWriter>,
}

impl TunUdpWriter {
    #[must_use]
    pub fn new(inner: Box<dyn ProtocolUdpWriter>) -> Self {
        Self { inner }
    }

    /// Sends one UDP datagram payload through this association.
    ///
    /// # Errors
    ///
    /// Returns [`TunUdpError`] if the underlying transport rejects or fails to transmit `payload`.
    pub async fn send(&mut self, payload: &[u8]) -> Result<(), TunUdpError> {
        self.inner.send(payload).await
    }

    /// Closes the UDP writer association.
    ///
    /// # Errors
    ///
    /// Returns [`TunUdpError`] if closing the underlying transport fails.
    pub async fn close(&mut self) -> Result<(), TunUdpError> {
        self.inner.close().await
    }

    /// Finishes the upload direction of the UDP writer association.
    ///
    /// # Errors
    ///
    /// Returns [`TunUdpError`] if finalizing the underlying transport fails.
    pub async fn finish(&mut self) -> Result<(), TunUdpError> {
        self.inner.finish().await
    }
}

/// Object-safe backend for [`TunUdpConnection`].
pub trait ProtocolUdpConnection: Send + 'static {
    fn lease(&self) -> Option<PathLease>;
    #[cfg(feature = "transport-mkcp")]
    fn mkcp_peer_close(&self) -> Option<CancellationToken> {
        None
    }
    fn split_boxed(self: Box<Self>) -> (TunUdpReader, TunUdpWriter);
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
    reader: TunUdpReader,
    writer: TunUdpWriter,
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
    fn split_boxed(self: Box<Self>) -> (TunUdpReader, TunUdpWriter) {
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
    fn recv(&mut self) -> NativeFuture<'_, Result<Vec<u8>, TunUdpError>> {
        Box::pin(async move {
            self.0
                .recv()
                .await
                .ok_or(TunUdpError::Io(io::ErrorKind::UnexpectedEof))
        })
    }
}

struct ChannelUdpWriter(Option<tokio::sync::mpsc::Sender<Vec<u8>>>);

impl ProtocolUdpWriter for ChannelUdpWriter {
    fn send<'a>(&'a mut self, payload: &'a [u8]) -> NativeFuture<'a, Result<(), TunUdpError>> {
        let data = payload.to_vec();
        Box::pin(async move {
            let Some(tx) = self.0.as_ref() else {
                return Err(TunUdpError::Io(io::ErrorKind::BrokenPipe));
            };
            tx.send(data)
                .await
                .map_err(|_| TunUdpError::Io(io::ErrorKind::BrokenPipe))
        })
    }

    fn close(&mut self) -> NativeFuture<'_, Result<(), TunUdpError>> {
        self.0 = None;
        Box::pin(async { Ok(()) })
    }

    fn finish(&mut self) -> NativeFuture<'_, Result<(), TunUdpError>> {
        self.0 = None;
        Box::pin(async { Ok(()) })
    }
}

/// Type-erased established UDP outbound association.
pub struct TunUdpConnection {
    inner: Box<dyn ProtocolUdpConnection>,
}

impl TunUdpConnection {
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
                reader: TunUdpReader::new(reader),
                writer: TunUdpWriter::new(writer),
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

    /// Creates a virtual [`TunUdpOpen`] serving single-destination UDP `hijackDns`
    /// (`TcpDispatchError::DnsIntercept`) datagrams through Core DNS with full
    /// [`crate::tun_dns::DnsHijackContext`] metadata.
    ///
    /// # Errors
    ///
    /// Returns [`TunUdpError::Dispatch`] with `DnsIntercept` if Core DNS hijacking is inactive or
    /// binding the inbound identity fails.
    pub fn open_dns_hijack(
        hijack: Option<crate::tun_dns::SocketDnsHijack>,
        req: UdpDnsHijackRequest<'_>,
        cancel: CancellationToken,
    ) -> Result<TunUdpOpen, TunUdpError> {
        let UdpDnsHijackRequest {
            identity,
            source,
            target_port,
            source_rewritten,
            principal,
            capture_domain,
        } = req;
        let Some(hijack) = hijack else {
            return Err(TunUdpError::Dispatch(TcpDispatchError::DnsIntercept));
        };
        let dns = hijack
            .for_inbound(identity)
            .map_err(|_| TunUdpError::Dispatch(TcpDispatchError::DnsIntercept))?;
        let InboundPrincipal {
            user: inbound_user,
            route_id: inbound_route_id,
        } = principal.clone();
        let (up_tx, mut up_rx) = tokio::sync::mpsc::channel::<Vec<u8>>(32);
        let (dn_tx, dn_rx) = tokio::sync::mpsc::channel::<Vec<u8>>(32);
        tokio::spawn(async move {
            let mut tasks = tokio::task::JoinSet::new();
            loop {
                let pkt = tokio::select! {
                    biased;
                    () = cancel.cancelled() => break,
                    maybe = up_rx.recv() => match maybe {
                        Some(p) => p,
                        None => break,
                    }
                };
                while tasks.try_join_next().is_some() {}
                if tasks.len() >= dns.max_requests() {
                    dns.capacity_drop();
                    continue;
                }
                let dns_c = dns.clone();
                let downlink_tx = dn_tx.clone();
                let cancel_c = cancel.clone();
                let sniff_protocol = weneed_routing_core::sniff_udp_datagram(
                    &pkt,
                    weneed_routing_core::SniffProtocolMask::ALL,
                )
                .filter(|m| m.protocol == weneed_routing_core::SniffProtocol::Dns)
                .map(|m| m.protocol);
                let ctx = crate::tun_dns::DnsHijackContext {
                    source,
                    target_port: Some(target_port),
                    source_rewritten,
                    inbound_user: inbound_user.clone(),
                    inbound_route_id,
                    sniff_protocol,
                    capture_domain: capture_domain.clone(),
                };
                tasks.spawn(async move {
                    if let Some(reply) = dns_c.query_datagram_with_context(ctx, &pkt, &cancel_c).await {
                        let _ = downlink_tx.send(reply).await;
                    }
                });
            }
            tasks.abort_all();
        });
        Ok(TunUdpOpen {
            outbound_index: usize::MAX,
            connection: Some(Self::from_channel(dn_rx, up_tx)),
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
    pub fn split(self) -> (TunUdpReader, TunUdpWriter) {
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

pub struct TunUdpOpen {
    pub outbound_index: usize,
    /// Blackhole admits no socket and has no send owner.
    pub connection: Option<TunUdpConnection>,
    pub stream: Option<StreamPermit>,
    /// Optional route-level `udpTimeoutSecs` override (`Some(0)` disables idle expiration).
    pub udp_timeout_secs_override: Option<u64>,
}

/// Object-safe full-cone UDP reader seam.
pub trait ProtocolFullConeReader: Send {
    fn is_blackhole(&self) -> bool {
        false
    }
    fn recv_from(&mut self) -> NativeFuture<'_, Result<TunUdpFullConePacket, TunUdpError>>;
}

/// Object-safe full-cone UDP writer seam.
pub trait ProtocolFullConeWriter: Send + 'static {
    fn send_to<'a>(
        &'a mut self,
        payload: &'a [u8],
        dst: SocketAddr,
    ) -> NativeFuture<'a, Result<(), TunUdpError>>;

    fn close(&mut self) -> NativeFuture<'_, Result<(), TunUdpError>>;

    fn as_any(&self) -> &dyn Any;
}

pub struct TunUdpFullConeReader {
    inner: Box<dyn ProtocolFullConeReader>,
}

impl TunUdpFullConeReader {
    #[must_use]
    pub fn new(inner: Box<dyn ProtocolFullConeReader>) -> Self {
        Self { inner }
    }

    #[must_use]
    pub fn is_blackhole(&self) -> bool {
        self.inner.is_blackhole()
    }

    /// Receives one full-cone UDP datagram along with its remote source address.
    ///
    /// # Errors
    ///
    /// Returns [`TunUdpError`] if the underlying transport closes or fails to read.
    pub async fn recv_from(&mut self) -> Result<TunUdpFullConePacket, TunUdpError> {
        self.inner.recv_from().await
    }
}

pub struct TunUdpFullConeWriter {
    inner: Box<dyn ProtocolFullConeWriter>,
}

impl TunUdpFullConeWriter {
    #[must_use]
    pub fn new(inner: Box<dyn ProtocolFullConeWriter>) -> Self {
        Self { inner }
    }

    /// Sends one full-cone UDP datagram to `dst`.
    ///
    /// # Errors
    ///
    /// Returns [`TunUdpError`] if sending fails or `dst` is unsupported.
    pub async fn send_to(&mut self, payload: &[u8], dst: SocketAddr) -> Result<(), TunUdpError> {
        self.inner.send_to(payload, dst).await
    }

    /// Closes the full-cone UDP writer association.
    ///
    /// # Errors
    ///
    /// Returns [`TunUdpError`] if closing the underlying transport fails.
    pub async fn close(&mut self) -> Result<(), TunUdpError> {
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
    fn recv_from(&mut self) -> NativeFuture<'_, Result<TunUdpFullConePacket, TunUdpError>> {
        Box::pin(std::future::pending())
    }
}

struct BlackholeFullConeWriter;
impl ProtocolFullConeWriter for BlackholeFullConeWriter {
    fn send_to<'a>(
        &'a mut self,
        _payload: &'a [u8],
        _dst: SocketAddr,
    ) -> NativeFuture<'a, Result<(), TunUdpError>> {
        Box::pin(async { Ok(()) })
    }
    fn close(&mut self) -> NativeFuture<'_, Result<(), TunUdpError>> {
        Box::pin(async { Ok(()) })
    }
    fn as_any(&self) -> &dyn Any {
        self
    }
}

struct SingleFullConeReader {
    target: SocketAddr,
    reader: TunUdpReader,
}
impl ProtocolFullConeReader for SingleFullConeReader {
    fn recv_from(&mut self) -> NativeFuture<'_, Result<TunUdpFullConePacket, TunUdpError>> {
        Box::pin(async move {
            let payload = self.reader.recv().await?;
            Ok(TunUdpFullConePacket {
                source: self.target,
                payload,
            })
        })
    }
}

struct SingleFullConeWriter {
    target: SocketAddr,
    writer: TunUdpWriter,
}
impl ProtocolFullConeWriter for SingleFullConeWriter {
    fn send_to<'a>(
        &'a mut self,
        payload: &'a [u8],
        dst: SocketAddr,
    ) -> NativeFuture<'a, Result<(), TunUdpError>> {
        Box::pin(async move {
            let dst = SocketAddr::new(dst.ip().to_canonical(), dst.port());
            if dst != self.target {
                return Err(TunUdpError::Unsupported);
            }
            self.writer.send(payload).await
        })
    }
    fn close(&mut self) -> NativeFuture<'_, Result<(), TunUdpError>> {
        Box::pin(self.writer.close())
    }
    fn as_any(&self) -> &dyn Any {
        self
    }
}

pub struct TunUdpFullConeOpen {
    pub outbound_index: usize,
    pub writer: TunUdpFullConeWriter,
    pub reader: TunUdpFullConeReader,
    pub lease: Option<PathLease>,
    #[allow(
        clippy::pub_underscore_fields,
        reason = "Public RAII drop guard retains existing TunUdpFullConeOpen field layout"
    )]
    pub _stream: Option<StreamPermit>,
    pub udp_timeout_secs_override: Option<u64>,
}

impl TunUdpFullConeOpen {
    #[must_use]
    pub fn blackhole(outbound_index: usize) -> Self {
        Self {
            outbound_index,
            writer: TunUdpFullConeWriter::new(Box::new(BlackholeFullConeWriter)),
            reader: TunUdpFullConeReader::new(Box::new(BlackholeFullConeReader)),
            lease: None,
            _stream: None,
            udp_timeout_secs_override: None,
        }
    }

    #[must_use]
    pub fn single_connected(
        outbound_index: usize,
        target: SocketAddr,
        reader: TunUdpReader,
        writer: TunUdpWriter,
        lease: Option<PathLease>,
        stream: Option<StreamPermit>,
    ) -> Self {
        Self {
            outbound_index,
            writer: TunUdpFullConeWriter::new(Box::new(SingleFullConeWriter { target, writer })),
            reader: TunUdpFullConeReader::new(Box::new(SingleFullConeReader { target, reader })),
            lease,
            _stream: stream,
            udp_timeout_secs_override: None,
        }
    }
}

pub trait TunUdpDispatcher: Send + Sync {
    /// Monotonic selector epoch incremented whenever an outbound group changes
    /// its active selection (UDP route-bucket cache invalidation).
    fn group_selection_epoch(&self) -> u64 {
        0
    }

    /// Optional shared DNS hijack handle for server-side UDP NAT pools whose inbound
    /// routes match `action: "hijackDns"`.
    fn dns_hijack(&self) -> Option<crate::tun_dns::SocketDnsHijack> {
        None
    }

    fn resolve_udp_route_bucket<'a>(
        &'a self,
        _req: UdpRouteBucketRequest<'a>,
        _cancel: &'a CancellationToken,
    ) -> NativeFuture<'a, Result<Option<UdpRouteBucket>, TunUdpError>> {
        Box::pin(async { Ok(None) })
    }

    fn open_destination<'a>(
        &'a self,
        req: UdpDestinationOpenRequest<'a>,
        cancel: &'a CancellationToken,
    ) -> NativeFuture<'a, Result<TunUdpOpen, TunUdpError>>;

    fn open_outbound_index<'a>(
        &'a self,
        _req: UdpOutboundOpenRequest,
        _cancel: &'a CancellationToken,
    ) -> NativeFuture<'a, Result<TunUdpOpen, TunUdpError>> {
        Box::pin(async { Err(TunUdpError::Unsupported) })
    }

    fn open_full_cone_udp<'a>(
        &'a self,
        _self_arc: Arc<dyn TunUdpDispatcher>,
        req: UdpFullConeOpenRequest<'a>,
        cancel: &'a CancellationToken,
    ) -> NativeFuture<'a, Result<TunUdpFullConeOpen, TunUdpError>> {
        Box::pin(async move {
            let logical_clone = req.logical.clone();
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
            let outbound_index = open.outbound_index;
            let Some(conn) = open.connection else {
                return Ok(TunUdpFullConeOpen::blackhole(outbound_index));
            };
            let target_addr = match logical_clone.host() {
                Host::Ip(ip) => SocketAddr::new(ip.to_canonical(), logical_clone.port()),
                Host::Domain(_) => return Err(TunUdpError::Unsupported),
            };
            let lease = conn.lease();
            let (reader, writer) = conn.split();
            Ok(TunUdpFullConeOpen::single_connected(
                outbound_index,
                target_addr,
                reader,
                writer,
                lease,
                open.stream,
            ))
        })
    }

    fn resolve_direct_targets<'a>(
        &'a self,
        _req: UdpDirectTargetsRequest,
        _cancel: &'a CancellationToken,
    ) -> NativeFuture<'a, Result<Vec<DirectSocketTarget>, TunUdpError>> {
        Box::pin(async { Err(TunUdpError::Unsupported) })
    }

    fn forward_icmp_echo<'a>(
        &'a self,
        req: TunIcmpEchoRequest,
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
    ) -> NativeFuture<'a, Result<Option<ServerUdpRoutePlan>, TunUdpError>> {
        let _ = (req, cancel);
        Box::pin(async { Ok(None) })
    }

    /// Binds one non-connected Adaptive Direct egress UDP socket honoring the outbound's
    /// platform network, dial sources, `PathLease`, `egressFilter`, and `udpNoise`.
    fn bind_server_direct_udp_socket<'a>(
        &'a self,
        req: ServerDirectUdpBindRequest,
        cancel: &'a CancellationToken,
    ) -> NativeFuture<'a, Result<BoundServerDirectUdpSocket, TunUdpError>> {
        let _ = (req, cancel);
        Box::pin(async { Err(TunUdpError::Unsupported) })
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
    ) -> NativeFuture<'a, Result<ServerProxyUdpAssociation, TunUdpError>> {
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
