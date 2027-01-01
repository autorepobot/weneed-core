// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use weneed_config_adapter::{InboundAccessControl, NativeTunUdpNatPolicy};
use weneed_platform_net::platform_network::UdpEgressBinding;
use weneed_protocols::udp_hooks::{
    UdpConnection, UdpDispatcher, UdpDispatchError, UdpFullConeOpen, UdpFullConeReader,
    UdpFullConeWriter, UdpOpen, UdpDestinationOpenRequest, UdpFullConeOpenRequest,
    ServerUdpOutboundKind, UdpIngressPath, UdpIngressRoute, UdpOutboundOpenRequest,
};
use weneed_reality_server_flight::CancellationToken;
use weneed_routing_core::{
    AddressSelector, Destination, EgressDecision, Host, Resolver,
};
use weneed_protocols::udp_association::{
    AdaptiveDirectTable, AdaptiveSocketPool, BoundDirectSocket, DIRECT_RECV_CHANNEL_CAPACITY,
    DirectFullConeWriterState, ProxyFullConeWriterState, RuntimeFullConeReader,
    DirectSocket, RuntimeFullConeWriter, sleep_bounded_delay,
};
use weneed_vless_wire::{Address, Destination as WireDestination};
use weneed_vmess_wire::{
    Address as VmessAddress, Destination as VmessDestination, PACKET_ADDR_MAGIC_DOMAIN,
};

use super::connections::PacketAddrResolver;
use super::connections::{
    RuntimeUdpConnection, link_group_cancellation, wrap_full_cone_open_with_cancel,
    wrap_full_cone_open_with_group_cancel, wrap_udp_connection_with_group_cancel,
};
#[cfg(feature = "transport-ws")]
use super::vmess_ws::VmessWebSocket;
use super::{Dispatcher, Endpoint};
use crate::native_socks_transport::NativeFuture;
use crate::routing_resolution::{IngressRequest, NativeRoutePlan};
use crate::tcp_dispatcher::{DirectSocketTarget, check_dispatch_lifetime};
use crate::{PlatformNetworkError, TcpDispatchError};

#[cfg(test)]
tokio::task_local! {
    pub(super) static REJECT_DELAY_STARTED: tokio::sync::watch::Sender<Duration>;
}

struct DirectFullConeContext<'a> {
    self_arc: Arc<dyn UdpDispatcher>,
    index: usize,
    logical: Destination,
    raw_target: Option<SocketAddr>,
    filtering: NativeTunUdpNatPolicy,
    deadline: Instant,
    cancel: &'a CancellationToken,
    source: Option<SocketAddr>,
    inbound: Option<Arc<weneed_routing_core::InboundIdentity>>,
    dns: Option<crate::tun_dns::TunDns>,
    plan: Arc<UdpIngressRoute>,
}

struct BoundAdaptivePrimary {
    socket: tokio::net::UdpSocket,
    lease: Option<crate::PathLease>,
    permit: Option<crate::connection_budget::ConnectionPermit>,
}

struct AdaptiveDirectSetup {
    initial_addr: SocketAddr,
    binding: UdpEgressBinding,
    inbound_ctx: crate::platform_network::InboundSourceContext,
    outbound_platform: crate::PlatformNetwork,
    selected_udp_platform: crate::PlatformNetwork,
    dial_sources: weneed_config_adapter::DirectDialSources,
    egress_filter: Option<Arc<weneed_routing_core::EgressFilter>>,
    outbound_netns: Option<Box<str>>,
}

struct ProxyFullConeContext<'a> {
    self_arc: Arc<dyn UdpDispatcher>,
    index: usize,
    first: Option<(SocketAddr, Destination)>,
    effective_mapping: NativeTunUdpNatPolicy,
    filtering: NativeTunUdpNatPolicy,
    cancel: &'a CancellationToken,
    group_cancel: Option<crate::outbound_group::GroupCancellation>,
    scope: Option<crate::ResolverScope>,
    source: Option<SocketAddr>,
    dns: Option<crate::tun_dns::TunDns>,
    disable_domain_unmapping: bool,
    assoc_mode: weneed_config_adapter::UdpAssociationMode,
    supports_multi_target: bool,
    udp_timeout_secs: Option<u64>,
}

pub(super) enum UdpOpenRequest<'a> {
    Routed(UdpDestinationOpenRequest<'a>),
    Selected(UdpOutboundOpenRequest),
}

struct UdpEndpointOpenCtx<'a> {
    index: usize,
    binding: Option<UdpEgressBinding>,
    logical: &'a Destination,
    plan: &'a mut NativeRoutePlan,
    deadline: Instant,
    cancel: &'a CancellationToken,
    source: Option<SocketAddr>,
    allow_multi_target: bool,
}

fn is_tun_like_inbound(inbound: Option<&weneed_routing_core::InboundIdentity>) -> bool {
    inbound.is_some_and(|id| {
        matches!(
            id.protocol(),
            weneed_routing_core::InboundProtocol::Tun
                | weneed_routing_core::InboundProtocol::Tproxy
                | weneed_routing_core::InboundProtocol::Redirect
        )
    })
}

impl<R, S> Dispatcher<R, S>
where
    R: Resolver + Send + Sync + 'static,
    S: AddressSelector + Send + Sync + 'static,
{
    pub(super) async fn plan_full_cone_route(
        &self,
        req: &UdpFullConeOpenRequest<'_>,
        cancel: &CancellationToken,
    ) -> Result<NativeRoutePlan, UdpDispatchError> {
        let is_tun_like = is_tun_like_inbound(req.inbound.as_deref());
        let udp_datagrams: [&[u8]; 1];
        let udp_slice: &[&[u8]] = match req.initial_payload {
            Some(bytes) if !bytes.is_empty() => {
                udp_datagrams = [bytes];
                &udp_datagrams
            }
            _ => &[],
        };
        let weneed_routing_core::InboundPrincipal { user, route_id } = req.principal.clone();
        match self
            .routes
            .plan_scoped_with_sniff(
                &req.logical,
                req.deadline,
                cancel,
                req.scope,
                IngressRequest {
                    source: req.source,
                    local_addr: weneed_protocols::udp_hooks::current_udp_inbound_local_addr(),
                    inbound: req.inbound.clone(),
                    user,
                    route_id,
                    inbound_domain: is_tun_like.then_some(false),
                    high_trust_domain: is_tun_like
                        .then(|| matches!(req.logical.host(), Host::Domain(_))),
                    capture_domain: self.inbound_capture_domain(req.inbound.as_deref()),
                    dscp: req.dscp,
                    ..Default::default()
                },
                crate::routing_resolution::InitialSniffInput::Udp(udp_slice),
            )
            .await
        {
            Ok(plan) => Ok(plan),
            Err(TcpDispatchError::RouteDropped) => {
                Err(UdpDispatchError::Dispatch(TcpDispatchError::RouteDropped))
            }
            Err(TcpDispatchError::RouteRejected) => {
                self.apply_egress_reject_delay(&req.logical, None, req.deadline, cancel)
                    .await;
                Err(UdpDispatchError::Dispatch(TcpDispatchError::RouteRejected))
            }
            Err(e) => Err(UdpDispatchError::Dispatch(e)),
        }
    }

    pub(super) fn open_full_cone_inner<'a>(
        &'a self,
        self_arc: Arc<dyn UdpDispatcher>,
        req: UdpFullConeOpenRequest<'a>,
        cancel: &'a CancellationToken,
    ) -> NativeFuture<'a, Result<UdpFullConeOpen, UdpDispatchError>> {
        Box::pin(async move {
            let route = self.select_ingress_route(&req, cancel, false).await?;
            self.open_selected_ingress(self_arc, req, Arc::new(route), cancel).await
        })
    }

    pub(super) async fn open_selected_ingress(
        &self,
        self_arc: Arc<dyn UdpDispatcher>,
        req: UdpFullConeOpenRequest<'_>,
        route: Arc<UdpIngressRoute>,
        cancel: &CancellationToken,
    ) -> Result<UdpFullConeOpen, UdpDispatchError> {
        check_dispatch_lifetime(req.deadline, cancel).map_err(UdpDispatchError::Dispatch)?;
        if route.cancelled() {
            return Err(UdpDispatchError::Dispatch(TcpDispatchError::Cancelled));
        }
        if route.stale_alias() {
            return Err(UdpDispatchError::Dispatch(TcpDispatchError::RouteRejected));
        }
        let index = route.bucket.outbound_index;
        let filtering = route.bucket.filtering;
        match &route.path {
            UdpIngressPath::Blackhole => {
                let mut open = UdpFullConeOpen::blackhole(index);
                open.udp_timeout_secs_override = route.options.udp_timeout_secs;
                if let Some(gc) = route.group.clone() {
                    open = wrap_full_cone_open_with_group_cancel(open, gc);
                }
                Ok(open)
            }
            UdpIngressPath::Direct { remote, binding } => {
                self.open_full_cone_direct(DirectFullConeContext {
                    self_arc,
                    index,
                    logical: req.logical,
                    raw_target: req.raw_target,
                    filtering,
                    deadline: req.deadline,
                    cancel,
                    source: req.source,
                    inbound: req.inbound,
                    dns: req.dns,
                    plan: Arc::clone(&route),
                }, *remote, binding.clone()).await
            }
            UdpIngressPath::Proxy { mode, multiple } => {
                let original = req.raw_target.or_else(|| match req.logical.host() {
                    Host::Ip(ip) => Some(SocketAddr::new(*ip, req.logical.port())),
                    Host::Domain(_) => None,
                });
                Ok(self.open_full_cone_proxy(ProxyFullConeContext {
                    self_arc,
                    index,
                    first: original.map(|raw| (
                        SocketAddr::new(raw.ip().to_canonical(), raw.port()), route.target.clone(),
                    )),
                    effective_mapping: route.bucket.mapping,
                    filtering,
                    cancel,
                    group_cancel: route.group.clone(),
                    scope: route.scope,
                    source: req.source,
                    dns: req.dns,
                    disable_domain_unmapping: route.options.udp_disable_domain_unmapping == Some(true)
                        && route.options.address.is_none(),
                    assoc_mode: *mode,
                    supports_multi_target: *multiple,
                    udp_timeout_secs: route.options.udp_timeout_secs,
                }))
            }
        }
    }

    async fn open_full_cone_direct(
        &self,
        ctx: DirectFullConeContext<'_>,
        initial_addr: SocketAddr,
        binding: UdpEgressBinding,
    ) -> Result<UdpFullConeOpen, UdpDispatchError> {
        let outbound_platform = self.outbound_platform(ctx.index).clone();
        let outbound_netns = self
            .outbound_netns
            .get(ctx.index)
            .and_then(Option::as_deref)
            .map(Box::from);
        let egress_filter = self.egress_filters.get(ctx.index).and_then(Clone::clone);
        let dial_sources = self.dial_sources.get(ctx.index).copied().unwrap_or_default();
        let inbound_ctx = crate::platform_network::InboundSourceContext {
            client_peer_ip: ctx.source.map(|s| s.ip().to_canonical()),
            inbound_local_ip: None,
        };
        let selected_udp_platform = binding.platform(&outbound_platform).into_owned();
        let setup = AdaptiveDirectSetup {
            initial_addr,
            binding,
            inbound_ctx,
            outbound_platform,
            selected_udp_platform,
            dial_sources,
            egress_filter,
            outbound_netns,
        };
        if ctx.plan.options.udp_connect == Some(true) {
            return self.open_full_cone_direct_connected(&ctx, setup).await;
        }
        self.open_full_cone_direct_adaptive(ctx, setup).await
    }

    async fn open_full_cone_direct_connected(
        &self,
        ctx: &DirectFullConeContext<'_>,
        setup: AdaptiveDirectSetup,
    ) -> Result<UdpFullConeOpen, UdpDispatchError> {
        let socket = crate::platform_network::with_inbound_source_context(setup.inbound_ctx, async {
            setup.selected_udp_platform.connect_udp_with_lease(
                crate::PlatformNetworkPurpose::FreedomUdp,
                setup.initial_addr,
                setup.binding.source(),
                ctx.deadline,
                ctx.cancel,
                ctx.plan.scope,
            )
        })
        .await
        .map_err(UdpDispatchError::Platform)?
        .with_udp_noise(
            setup
                .outbound_platform
                .effective_udp_noise(true, ctx.plan.options.udp_noise.as_deref()),
            setup.initial_addr.ip(),
        );
        let conn = RuntimeUdpConnection::DirectGuarded {
            socket: Arc::new(socket),
            peer: setup.initial_addr,
            egress_filter: setup.egress_filter,
            active_tun_subnets: self.active_tun_subnets.clone(),
            netns: setup.outbound_netns,
        };
        let lease = conn.lease();
        let conn: UdpConnection = conn.into();
        let conn = if let Some(gc) = ctx.plan.group.clone() {
            wrap_udp_connection_with_group_cancel(conn, gc)
        } else {
            conn
        };
        let (reader, writer) = conn.split();
        let virtual_target = ctx.raw_target.map_or(setup.initial_addr, |r| {
            SocketAddr::new(r.ip().to_canonical(), r.port())
        });
        let mut open = UdpFullConeOpen::single_connected(
            ctx.index,
            virtual_target,
            reader,
            writer,
            lease,
            None,
        );
        open.udp_timeout_secs_override = ctx.plan.options.udp_timeout_secs;
        Ok(open)
    }

    async fn bind_adaptive_direct_primary(
        setup: &AdaptiveDirectSetup,
        deadline: Instant,
        cancel: &CancellationToken,
    ) -> Result<BoundAdaptivePrimary, UdpDispatchError> {
        let permit = setup
            .outbound_platform
            .reserve_outbound_socket()
            .map_err(UdpDispatchError::Platform)?;
        let bind_ip = setup.binding.source().unwrap_or_else(|| {
            if setup.initial_addr.is_ipv6() {
                IpAddr::V6(Ipv6Addr::UNSPECIFIED)
            } else {
                IpAddr::V4(Ipv4Addr::UNSPECIFIED)
            }
        });
        let (std_sock, lease) =
            crate::platform_network::with_inbound_source_context(setup.inbound_ctx, async {
                setup
                    .selected_udp_platform
                    .create_bound_udp_with_options_for_target(
                        crate::PlatformNetworkPurpose::FreedomUdp,
                        SocketAddr::new(bind_ip, 0),
                        setup.initial_addr.is_ipv6().then_some(true),
                        false,
                        None,
                        None,
                        deadline,
                        cancel,
                        Some(setup.initial_addr.ip()),
                    )
            })
            .await
            .map_err(UdpDispatchError::Platform)?;
        std_sock.set_nonblocking(true)?;
        let socket = tokio::net::UdpSocket::from_std(std_sock)?;
        Ok(BoundAdaptivePrimary {
            socket,
            lease,
            permit,
        })
    }

    async fn open_full_cone_direct_adaptive(
        &self,
        ctx: DirectFullConeContext<'_>,
        setup: AdaptiveDirectSetup,
    ) -> Result<UdpFullConeOpen, UdpDispatchError> {
        let BoundAdaptivePrimary {
            socket: tokio_sock,
            lease,
            permit,
        } = Self::bind_adaptive_direct_primary(&setup, ctx.deadline, ctx.cancel).await?;
        let has_group_cancel = ctx.plan.group.is_some();
        let child_cancel = link_group_cancellation(ctx.cancel, ctx.plan.group.clone());
        let (recv_tx, recv_rx) = tokio::sync::mpsc::channel(DIRECT_RECV_CHANNEL_CAPACITY);
        let primary_id = 0u64;
        let original = ctx.raw_target
            .map(|raw| SocketAddr::new(raw.ip().to_canonical(), raw.port()))
            .or_else(|| matches!(ctx.logical.host(), Host::Ip(_)).then_some(setup.initial_addr));
        let table = Arc::new(Mutex::new(AdaptiveDirectTable::initial(
            ctx.filtering, primary_id, setup.initial_addr, original,
        )));
        let bound_primary = BoundDirectSocket::register(
            primary_id,
            setup.binding,
            DirectSocket::new(tokio_sock, lease.clone(), permit),
            &table,
            setup.outbound_platform.network_authority().clone(),
            recv_tx.clone(),
            child_cancel.clone(),
        );
        let mut pool = AdaptiveSocketPool {
            next_id: 1,
            v4_primary: None,
            v6_primary: None,
            v4_isolated: Vec::new(),
            v6_isolated: Vec::new(),
        };
        if setup.initial_addr.is_ipv6() {
            pool.v6_primary = Some(bound_primary);
        } else {
            pool.v4_primary = Some(bound_primary);
        }
        let udp_noise = setup
            .outbound_platform
            .effective_udp_noise(true, ctx.plan.options.udp_noise.as_deref())
            .map(|p| tokio::sync::Mutex::new(crate::anti_dpi::UdpNoiseSender::new(p)));
        let open = UdpFullConeOpen {
            outbound_index: ctx.index,
            writer: UdpFullConeWriter::new(Box::new(RuntimeFullConeWriter::Direct(Arc::new(
                DirectFullConeWriterState {
                    dispatcher: ctx.self_arc,
                    outbound_index: ctx.index,
                    dns: ctx.dns,
                    fallback_fake_ip: self.routes.fake_ip_registry(),
                    source: ctx.source,
                    inbound: ctx.inbound,
                    platform: setup.outbound_platform,
                    dial_sources: setup.dial_sources,
                    inbound_source: setup.inbound_ctx,
                    route_network_selection: ctx.plan.options.network_selection.clone(),
                    udp_noise,
                    active_tun_subnets: self.active_tun_subnets.clone(),
                    netns: setup.outbound_netns.clone(),
                    egress_filter: setup.egress_filter.clone(),
                    table,
                    pool: tokio::sync::Mutex::new(pool),
                    recv_tx,
                    cancel: child_cancel.clone(),
                },
            )))),
            reader: UdpFullConeReader::new(Box::new(RuntimeFullConeReader::Direct {
                rx: recv_rx,
                egress_filter: setup.egress_filter,
                active_tun_subnets: self.active_tun_subnets.clone(),
                netns: setup.outbound_netns,
                cancel: child_cancel.clone(),
            })),
            lease,
            stream: None,
            udp_timeout_secs_override: ctx.plan.options.udp_timeout_secs,
        };
        if has_group_cancel {
            Ok(wrap_full_cone_open_with_cancel(open, child_cancel))
        } else {
            Ok(open)
        }
    }

    fn open_full_cone_proxy(&self, ctx: ProxyFullConeContext<'_>) -> UdpFullConeOpen {
        let (reply_tx, reply_rx) = tokio::sync::mpsc::channel(256);
        let has_group_cancel = ctx.group_cancel.is_some();
        let group = ctx.group_cancel.clone().map(Arc::new);
        let child_cancel = link_group_cancellation(ctx.cancel, ctx.group_cancel);
        let open = UdpFullConeOpen {
            outbound_index: ctx.index,
            writer: UdpFullConeWriter::new(Box::new(RuntimeFullConeWriter::Proxy(Box::new(
                ProxyFullConeWriterState {
                    dispatcher: ctx.self_arc,
                    outbound_index: ctx.index,
                    initial_target: ctx.first,
                    group,
                    assoc_mode: ctx.assoc_mode,
                    effective_mapping: ctx.effective_mapping,
                    effective_filtering: ctx.filtering,
                    supports_multi_target: ctx.supports_multi_target,
                    dns: ctx.dns,
                    fallback_fake_ip: self.routes.fake_ip_registry(),
                    source: ctx.source,
                    scope: ctx.scope,
                    disable_domain_unmapping: ctx.disable_domain_unmapping,
                    next_gen: 0,
                    assoc_txs: HashMap::new(),
                    reply_tx,
                    tasks: tokio::task::JoinSet::new(),
                    cancel: child_cancel.clone(),
                },
            )))),
            reader: UdpFullConeReader::new(Box::new(RuntimeFullConeReader::Proxy {
                rx: reply_rx,
            })),
            lease: None,
            stream: None,
            udp_timeout_secs_override: ctx.udp_timeout_secs,
        };
        if has_group_cancel {
            wrap_full_cone_open_with_cancel(open, child_cancel)
        } else {
            open
        }
    }
}

impl<R: Resolver + 'static, S: AddressSelector + 'static> Dispatcher<R, S> {
    pub(super) fn is_fake_ip_for_dns(&self, dns: Option<&crate::tun_dns::TunDns>, ip: IpAddr) -> bool {
        if let Some(d) = dns {
            d.contains_fake_ip(ip)
        } else {
            self.routes
                .fake_ip_registry()
                .as_ref()
                .is_some_and(|reg| reg.contains_fake_ip(ip))
        }
    }

    pub(super) async fn select_direct_udp_target(
        &self,
        index: usize,
        targets: Vec<DirectSocketTarget>,
        dns: Option<&crate::tun_dns::TunDns>,
        options: &weneed_routing_core::RouteOptions,
        deadline: Instant,
        cancel: &CancellationToken,
    ) -> Result<(SocketAddr, UdpEgressBinding), UdpDispatchError> {
        let outbound_netns = self.outbound_netns.get(index).and_then(Option::as_deref);
        let egress_filter = self.egress_filters.get(index).and_then(Clone::clone);
        let mut selector = self.outbound_platform(index)
            .udp_egress_selector(options.network_selection.as_deref());
        if options.udp_connect == Some(true) {
            selector = selector.connected();
        }
        let sources = self.dial_sources.get(index).copied().unwrap_or_default();
        let mut rejected = None;
        let mut max_delay = Duration::ZERO;
        let mut nat64_invalid = false;
        let mut self_loop = false;
        for target in targets {
            let addr = SocketAddr::new(
                target.address.ip().to_canonical(),
                target.address.port(),
            );
            if self.is_fake_ip_for_dns(dns, addr.ip()) {
                continue;
            }
            if self.active_tun_subnets.is_self_loop(outbound_netns, addr.ip()) {
                self_loop = true;
                continue;
            }
            if let Some(filter) = egress_filter.as_ref() {
                let (dec, delay) =
                    InboundAccessControl::evaluate_egress_udp(filter, addr.ip(), addr.port());
                match dec {
                    EgressDecision::Allow => {}
                    EgressDecision::InvalidNat64Format => {
                        nat64_invalid = true;
                        continue;
                    }
                    EgressDecision::Denied => {
                        max_delay = max_delay.max(delay);
                        continue;
                    }
                }
            }
            let source = sources.for_address(addr.ip()).or(target.source);
            match selector.select(addr.ip(), source) {
                Ok(binding) => return Ok((addr, binding)),
                Err(error) => rejected = Some(error),
            }
        }
        if nat64_invalid {
            return Err(UdpDispatchError::Dispatch(TcpDispatchError::EgressNat64Format));
        }
        if self_loop {
            return Err(UdpDispatchError::Platform(PlatformNetworkError::Connect {
                kind: io::ErrorKind::AddrNotAvailable.into(),
            }));
        }
        sleep_bounded_delay(max_delay, Some(deadline), cancel).await;
        Err(rejected.map_or(
            UdpDispatchError::Dispatch(TcpDispatchError::RouteRejected),
            UdpDispatchError::Platform,
        ))
    }

    pub(super) async fn apply_egress_reject_delay(
        &self,
        logical: &Destination,
        explicit_outbound: Option<usize>,
        deadline: Instant,
        cancel: &CancellationToken,
    ) {
        let Host::Ip(ip) = logical.host() else {
            return;
        };
        let ip = ip.to_canonical();
        let delay = if let Some(idx) = explicit_outbound {
            self.egress_filters
                .get(idx)
                .and_then(Option::as_ref)
                .map_or(Duration::ZERO, |f| {
                    let (dec, d) = if logical.port() == 0 {
                        InboundAccessControl::evaluate_egress_icmp(f, ip)
                    } else {
                        InboundAccessControl::evaluate_egress_udp(f, ip, logical.port())
                    };
                    if dec == EgressDecision::Denied {
                        d
                    } else {
                        Duration::ZERO
                    }
                })
        } else {
            let mut filters = self.egress_filters.iter().filter_map(Option::as_ref);
            match (filters.next(), filters.next()) {
                (Some(f), None) => {
                    let (dec, d) = if logical.port() == 0 {
                        InboundAccessControl::evaluate_egress_icmp(f, ip)
                    } else {
                        InboundAccessControl::evaluate_egress_udp(f, ip, logical.port())
                    };
                    if dec == EgressDecision::Denied {
                        d
                    } else {
                        Duration::ZERO
                    }
                }
                _ => Duration::ZERO,
            }
        };
        #[cfg(test)]
        if let Ok(entered) = REJECT_DELAY_STARTED.try_get() {
            entered.send_replace(delay);
        }
        sleep_bounded_delay(delay, Some(deadline), cancel).await;
    }

    pub(super) fn find_icmp_override_direct(
        &self,
        dst_ip: IpAddr,
        explicit_outbound: Option<usize>,
    ) -> Option<usize> {
        if let Some(idx) = explicit_outbound {
            let f = self.egress_filters.get(idx)?.as_ref()?;
            let udp_dec = InboundAccessControl::evaluate_egress_udp(f, dst_ip, 0).0;
            let icmp_dec = InboundAccessControl::evaluate_egress_icmp(f, dst_ip).0;
            return (udp_dec == EgressDecision::Denied && icmp_dec == EgressDecision::Allow)
                .then_some(idx);
        }
        let mut matches = self.egress_filters.iter().enumerate().filter_map(|(i, opt)| {
            let f = opt.as_ref()?;
            if !matches!(self.endpoints.get(i), Some(Endpoint::Direct)) {
                return None;
            }
            let udp_dec = InboundAccessControl::evaluate_egress_udp(f, dst_ip, 0).0;
            let icmp_dec = InboundAccessControl::evaluate_egress_icmp(f, dst_ip).0;
            (udp_dec == EgressDecision::Denied && icmp_dec == EgressDecision::Allow).then_some(i)
        });
        match (matches.next(), matches.next()) {
            (Some(idx), None) => Some(idx),
            _ => None,
        }
    }

    pub(super) fn open_inner<'a>(
        &'a self,
        req: UdpOpenRequest<'a>,
        cancel: &'a CancellationToken,
    ) -> NativeFuture<'a, Result<UdpOpen, UdpDispatchError>> {
        Box::pin(async move {
            let (deadline, source, allow_multi_target, is_explicit_outbound) = match &req {
                UdpOpenRequest::Routed(r) => (r.deadline, r.source, false, false),
                UdpOpenRequest::Selected(r) => (r.deadline, r.source, r.allow_multi_target, r.selection.is_none()),
            };
            check_dispatch_lifetime(deadline, cancel).map_err(UdpDispatchError::Dispatch)?;
            let mut selected_binding = None;
            let mut plan = match req {
                UdpOpenRequest::Routed(r) => self.plan_routed_udp(r, cancel).await?,
                UdpOpenRequest::Selected(mut r) => {
                    let selection = r.selection.take();
                    if let Some(ServerUdpOutboundKind::Direct { real_remote, .. }) = &selection {
                        r.logical = Destination::new(
                            weneed_routing_core::Network::Udp, Host::Ip(real_remote.ip()), real_remote.port(),
                        );
                    }
                    let mut plan = self.plan_selected_udp(r, cancel).await?;
                    match selection {
                        Some(ServerUdpOutboundKind::Direct { binding, route_udp_noise, .. }) => {
                            selected_binding = Some(binding.egress);
                            plan.group_cancel = binding.group_cancel.as_deref().cloned();
                            plan.options.udp_noise = route_udp_noise;
                        }
                        Some(ServerUdpOutboundKind::Proxy { group_cancel, .. }) => {
                            plan.group_cancel = group_cancel.as_deref().cloned();
                        }
                        Some(ServerUdpOutboundKind::Blackhole) => {
                            return Err(UdpDispatchError::Dispatch(TcpDispatchError::RouteRejected));
                        }
                        None => {}
                    }
                    plan
                }
            };
            let index = plan.outbound_index;
            let logical = plan.target.clone();
            let udp_timeout_secs_override = plan.options.udp_timeout_secs;
            let group_cancel = plan.group_cancel.take().or_else(|| {
                if is_explicit_outbound {
                    self.lookup_recent_server_group_cancel(index, source)
                } else {
                    None
                }
            });
            if group_cancel
                .as_ref()
                .is_some_and(crate::outbound_group::GroupCancellation::is_cancelled)
            {
                return Err(UdpDispatchError::Dispatch(TcpDispatchError::Cancelled));
            }
            let inbound_local_ip = weneed_protocols::udp_hooks::current_udp_inbound_local_addr()
                .map(|addr| addr.ip().to_canonical());
            let inbound_ctx = crate::platform_network::InboundSourceContext {
                client_peer_ip: source.map(|s| s.ip().to_canonical()),
                inbound_local_ip,
            };
            let outcome = Box::pin(crate::platform_network::with_inbound_source_context(
                inbound_ctx,
                async {
                    let endpoint = self.udp_endpoint(index)?;
                    let stream = if matches!(endpoint, Endpoint::Direct | Endpoint::Blackhole) {
                        None
                    } else {
                        self.streams
                            .reserve()
                            .map_err(|_| UdpDispatchError::Dispatch(TcpDispatchError::LogicalStreamLimit))?
                    };
                    let mut ctx = UdpEndpointOpenCtx {
                        index,
                        binding: selected_binding,
                        logical: &logical,
                        plan: &mut plan,
                        deadline,
                        cancel,
                        source,
                        allow_multi_target,
                    };
                    let connection = self.open_udp_endpoint(endpoint, &mut ctx).await?;
                    Ok::<_, UdpDispatchError>((connection, stream))
                },
            ))
            .await;
            self.record_outbound_udp_outcome(index, &outcome);
            let (connection, stream) = outcome.map_err(|error| UdpDispatchError::Selected {
                index,
                error: Box::new(error),
            })?;
            let connection = match (connection, group_cancel) {
                (Some(conn), Some(gc)) => Some(wrap_udp_connection_with_group_cancel(conn, gc)),
                (conn, _) => conn,
            };
            Ok(UdpOpen {
                outbound_index: index,
                connection,
                stream,
                udp_timeout_secs_override,
            })
        })
    }

    async fn plan_selected_udp(
        &self,
        req: UdpOutboundOpenRequest,
        cancel: &CancellationToken,
    ) -> Result<NativeRoutePlan, UdpDispatchError> {
        let plan = self
            .routes
            .plan_explicit_outbound(
                req.outbound_index,
                &req.logical,
                req.deadline,
                cancel,
                req.scope,
            )
            .await;
        match plan {
            Ok(plan) if plan.target.port() == 0 => Err(UdpDispatchError::Dispatch(TcpDispatchError::InvalidDestination)),
            Ok(plan) => Ok(plan),
            Err(TcpDispatchError::RouteRejected) => {
                self.apply_egress_reject_delay(
                    &req.logical,
                    Some(req.outbound_index),
                    req.deadline,
                    cancel,
                )
                .await;
                Err(UdpDispatchError::Dispatch(TcpDispatchError::RouteRejected))
            }
            Err(err) => Err(UdpDispatchError::Dispatch(err)),
        }
    }

    async fn plan_routed_udp(
        &self,
        req: UdpDestinationOpenRequest<'_>,
        cancel: &CancellationToken,
    ) -> Result<NativeRoutePlan, UdpDispatchError> {
        let is_tun_like = is_tun_like_inbound(req.inbound.as_deref());
        let unassigned = req.origin.is_unassigned();
        let weneed_routing_core::InboundPrincipal { user, route_id } = req.principal;
        let ingress = IngressRequest {
            source: req.source,
            local_addr: weneed_protocols::udp_hooks::current_udp_inbound_local_addr(),
            inbound: req.inbound.clone(),
            user,
            route_id,
            inbound_domain: is_tun_like.then_some(false),
            inbound_target_unknown: unassigned,
            high_trust_domain: if unassigned {
                Some(false)
            } else {
                is_tun_like.then(|| matches!(req.logical.host(), Host::Domain(_)))
            },
            capture_domain: self.inbound_capture_domain(req.inbound.as_deref()),
            dscp: req.dscp,
            ..Default::default()
        };
        let payload = req.initial_payload.filter(|bytes| !bytes.is_empty());
        let plan_res = self
            .routes
            .plan_scoped_with_sniff(
                &req.logical,
                req.deadline,
                cancel,
                req.scope,
                ingress,
                crate::routing_resolution::InitialSniffInput::Udp(payload.as_slice()),
            )
            .await;
        let inbound_tag = req
            .inbound
            .as_deref()
            .map_or("", weneed_routing_core::InboundIdentity::tag);
        let plan = match plan_res {
            Ok(plan) => plan,
            Err(err) => {
                self.emit_udp_route_error_log(inbound_tag, req.source, &req.logical, err);
                if matches!(err, TcpDispatchError::RouteRejected) {
                    self.apply_egress_reject_delay(&req.logical, None, req.deadline, cancel)
                        .await;
                }
                return Err(UdpDispatchError::Dispatch(err));
            }
        };
        if (unassigned
            && matches!(plan.target.host(), Host::Ip(IpAddr::V4(ip)) if *ip == Ipv4Addr::UNSPECIFIED))
            || plan.target.port() == 0
        {
            return Err(UdpDispatchError::Dispatch(TcpDispatchError::InvalidDestination));
        }
        self.emit_udp_route_accepted_log(
            inbound_tag,
            plan.outbound_index,
            req.source,
            &plan.target,
            &plan.audit_tags,
            plan.matched_asn.as_deref(),
        );
        Ok(plan)
    }

    async fn open_udp_endpoint(
        &self,
        endpoint: &Endpoint,
        ctx: &mut UdpEndpointOpenCtx<'_>,
    ) -> Result<Option<UdpConnection>, UdpDispatchError> {
        let use_multi = ctx.allow_multi_target && ctx.plan.options.udp_connect != Some(true);
        let connection = match endpoint {
            Endpoint::Blackhole => return Ok(None),
            Endpoint::Unsupported => return Err(UdpDispatchError::Unsupported),
            Endpoint::Direct => self.open_direct_udp_endpoint(ctx).await,
            Endpoint::Trojan { endpoint, tag } => {
                Box::pin(open_native_trojan(
                    endpoint,
                    tag,
                    ctx.logical,
                    ctx.deadline,
                    ctx.cancel,
                    ctx.plan.resolver_scope,
                    &self.log_runtime,
                ))
                .await
            }
            Endpoint::Shadowsocks { endpoint } => {
                let ready = Box::pin(endpoint.open_shadowsocks_udp_session_with_mode(
                    ctx.logical,
                    use_multi,
                    ctx.deadline,
                    ctx.cancel,
                    ctx.plan.resolver_scope,
                ))
                .await?;
                Ok(RuntimeUdpConnection::Shadowsocks {
                    reader: Box::new(ready.reader),
                    writer: Box::new(ready.writer),
                    lease: ready.lease,
                    #[cfg(feature = "transport-mkcp")]
                    mkcp_peer_close: ready.mkcp_peer_close,
                }
                .into())
            }
            Endpoint::Relay(adapter) => {
                adapter
                    .associate(
                        crate::raw_native::RelayRequest {
                            target: ctx.logical,
                            deadline: ctx.deadline,
                            cancel: ctx.cancel,
                            scope: ctx.plan.resolver_scope,
                            source: ctx.source,
                            local: None,
                        },
                        use_multi && adapter.supports_multiple_targets(),
                    )
                    .await
            }
            Endpoint::Vmess {
                endpoint,
                packet_addr,
            } => {
                self.open_native_vmess_udp_endpoint(endpoint, *packet_addr, use_multi, ctx)
                    .await
            }
            Endpoint::Vless {
                endpoint,
                packet_addr,
            } => {
                self.open_native_vless_udp_endpoint(endpoint, *packet_addr, use_multi, ctx)
                    .await
            }
            Endpoint::Mux(pool) => {
                Box::pin(pool.open_udp_with_mode(
                    ctx.logical,
                    use_multi,
                    ctx.deadline,
                    ctx.cancel,
                    ctx.plan.resolver_scope,
                ))
                .await
            }
            Endpoint::Wireguard { endpoint, .. } => {
                Box::pin(endpoint.open_outbound_udp_with_mode(
                    ctx.logical,
                    use_multi,
                    ctx.deadline,
                    ctx.cancel,
                ))
                .await
            }
        }?;
        Ok(Some(connection))
    }

    async fn open_direct_udp_endpoint(
        &self,
        ctx: &mut UdpEndpointOpenCtx<'_>,
    ) -> Result<UdpConnection, UdpDispatchError> {
        let targets = ctx.plan.direct_targets.take().ok_or(UdpDispatchError::Unsupported)?;
        let outbound_platform = self.outbound_platform(ctx.index);
        let outbound_netns = self.outbound_netns.get(ctx.index).and_then(Option::as_deref);
        let egress_filter = self.egress_filters.get(ctx.index).and_then(Clone::clone);
        let count = targets.len();
        let mut connected = None;
        let mut max_egress_delay = Duration::ZERO;
        let mut saw_nat64_err = false;
        let mut saw_egress_deny = false;
        let mut selector = outbound_platform
            .udp_egress_selector(ctx.plan.options.network_selection.as_deref())
            .connected();
        let mut rejected = None;
        for (idx, target) in targets.into_iter().enumerate() {
            let peer = SocketAddr::new(target.address.ip().to_canonical(), target.address.port());
            if self.active_tun_subnets.is_self_loop(outbound_netns, peer.ip()) {
                let err = PlatformNetworkError::Connect {
                    kind: io::ErrorKind::AddrNotAvailable.into(),
                };
                if idx + 1 < count {
                    continue;
                }
                return Err(UdpDispatchError::Platform(err));
            }
            if let Some(filter) = egress_filter.as_ref() {
                let (dec, delay) =
                    InboundAccessControl::evaluate_egress_udp(filter, peer.ip(), peer.port());
                match dec {
                    EgressDecision::Allow => {}
                    EgressDecision::InvalidNat64Format => {
                        saw_nat64_err = true;
                        continue;
                    }
                    EgressDecision::Denied => {
                        saw_egress_deny = true;
                        max_egress_delay = max_egress_delay.max(delay);
                        continue;
                    }
                }
            }
            let binding = match ctx.binding.clone().map_or_else(|| selector.select(peer.ip(), target.source), Ok) {
                Ok(binding) => binding,
                Err(error) => {
                    rejected = Some(error);
                    continue;
                }
            };
            let selected_udp_platform = binding.platform(outbound_platform);
            let socket = selected_udp_platform.connect_udp_with_lease(
                crate::PlatformNetworkPurpose::FreedomUdp,
                target.address,
                binding.source(),
                crate::tcp_dispatcher::address_attempt_deadline(ctx.deadline, count - idx),
                ctx.cancel,
                ctx.plan.resolver_scope,
            );
            match socket {
                Ok(socket) => {
                    let socket = socket.with_udp_noise(
                        outbound_platform
                            .effective_udp_noise(true, ctx.plan.options.udp_noise.as_deref()),
                        peer.ip(),
                    );
                    connected = Some(
                        RuntimeUdpConnection::DirectGuarded {
                            socket: Arc::new(socket),
                            peer,
                            egress_filter: egress_filter.clone(),
                            active_tun_subnets: self.active_tun_subnets.clone(),
                            netns: outbound_netns.map(Box::from),
                        }
                        .into(),
                    );
                    break;
                }
                Err(
                    PlatformNetworkError::Connect { .. }
                    | PlatformNetworkError::SourceFamilyMismatch
                    | PlatformNetworkError::DeadlineExceeded,
                ) if idx + 1 < count => {}
                Err(error) => return Err(UdpDispatchError::Platform(error)),
            }
        }
        if let Some(conn) = connected {
            Ok(conn)
        } else if saw_nat64_err && !saw_egress_deny {
            Err(UdpDispatchError::Dispatch(TcpDispatchError::EgressNat64Format))
        } else if saw_egress_deny {
            sleep_bounded_delay(max_egress_delay, Some(ctx.deadline), ctx.cancel).await;
            Err(UdpDispatchError::Dispatch(TcpDispatchError::RouteRejected))
        } else if let Some(error) = rejected {
            Err(UdpDispatchError::Platform(error))
        } else {
            Err(UdpDispatchError::Unsupported)
        }
    }

    pub(super) async fn resolve_packet_addr_target(
        &self,
        logical: &Destination,
        deadline: Instant,
        cancel: &CancellationToken,
    ) -> Result<SocketAddr, UdpDispatchError> {
        match logical.host() {
            Host::Ip(ip) => Ok(SocketAddr::new(ip.to_canonical(), logical.port())),
            Host::Domain(domain) => {
                let ips = self
                    .routes
                    .resolve_bind_domain(domain, deadline, cancel)
                    .await
                    .map_err(UdpDispatchError::Dispatch)?;
                let first_ip = ips
                    .into_iter()
                    .next()
                    .ok_or(UdpDispatchError::Dispatch(TcpDispatchError::DnsNoAddress))?;
                Ok(SocketAddr::new(first_ip.to_canonical(), logical.port()))
            }
        }
    }

    fn build_packet_addr_multi(
        &self,
        use_multi: bool,
        packet_addr_target: Option<SocketAddr>,
        resolver_scope: Option<crate::ResolverScope>,
        cancel: &CancellationToken,
        logical: &Destination,
    ) -> Option<PacketAddrResolver> {
        if !use_multi {
            return None;
        }
        packet_addr_target.map(|initial_addr| {
            PacketAddrResolver::new(
                self.resolution_backend.clone(),
                resolver_scope,
                cancel.clone(),
                logical,
                initial_addr,
            )
        })
    }

    async fn open_native_vmess_udp_endpoint(
        &self,
        endpoint: &crate::vless_raw_native::RawEndpoint,
        packet_addr: bool,
        use_multi: bool,
        ctx: &UdpEndpointOpenCtx<'_>,
    ) -> Result<UdpConnection, UdpDispatchError> {
        let (wire_dest, packet_addr_target) = if packet_addr {
            let target_addr = self
                .resolve_packet_addr_target(ctx.logical, ctx.deadline, ctx.cancel)
                .await?;
            (
                VmessDestination::new(
                    VmessAddress::Domain(PACKET_ADDR_MAGIC_DOMAIN.to_owned()),
                    0,
                ),
                Some(target_addr),
            )
        } else {
            let addr = match ctx.logical.host() {
                Host::Ip(ip) => match ip.to_canonical() {
                    IpAddr::V4(v4) => VmessAddress::Ipv4(v4),
                    IpAddr::V6(v6) => VmessAddress::Ipv6(v6),
                },
                Host::Domain(domain) => VmessAddress::Domain(domain.as_str().to_owned()),
            };
            (VmessDestination::new(addr, ctx.logical.port()), None)
        };
        let ready = Box::pin(endpoint.open_vmess_udp_io(
            &wire_dest,
            ctx.deadline,
            ctx.cancel,
            ctx.plan.resolver_scope,
        ))
        .await
        .map_err(map_carrier_failure)?;
        let packet_addr_multi = self.build_packet_addr_multi(
            packet_addr && use_multi,
            packet_addr_target,
            ctx.plan.resolver_scope,
            ctx.cancel,
            ctx.logical,
        );
        Ok(RuntimeUdpConnection::NativeVmess {
            session: Box::new(super::connections::VmessUdpSession {
                io: ready.io,
                encoder: ready.encoder,
                response: ready.response,
            }),
            packet_addr_target,
            packet_addr_multi,
            #[cfg(feature = "transport-ws")]
            maintenance: ready.maintenance.map(VmessWebSocket::start),
        }
        .into())
    }

    async fn open_native_vless_udp_endpoint(
        &self,
        endpoint: &crate::vless_raw_native::RawEndpoint,
        packet_addr: bool,
        use_multi: bool,
        ctx: &UdpEndpointOpenCtx<'_>,
    ) -> Result<UdpConnection, UdpDispatchError> {
        let (wire_dest, packet_addr_target) = if packet_addr {
            let target_addr = self
                .resolve_packet_addr_target(ctx.logical, ctx.deadline, ctx.cancel)
                .await?;
            (
                WireDestination {
                    address: Address::Domain(PACKET_ADDR_MAGIC_DOMAIN.to_owned()),
                    port: 0,
                },
                Some(target_addr),
            )
        } else {
            let addr = match ctx.logical.host() {
                Host::Ip(ip) => match ip.to_canonical() {
                    IpAddr::V4(v4) => Address::Ipv4(v4),
                    IpAddr::V6(v6) => Address::Ipv6(v6),
                },
                Host::Domain(domain) => Address::Domain(domain.as_str().to_owned()),
            };
            (
                WireDestination {
                    address: addr,
                    port: ctx.logical.port(),
                },
                None,
            )
        };
        let out = Box::pin(endpoint.open_vless_udp_io(
            &wire_dest,
            ctx.deadline,
            ctx.cancel,
            ctx.plan.resolver_scope,
        ))
        .await
        .map_err(map_carrier_failure)?;
        let packet_addr_multi = self.build_packet_addr_multi(
            packet_addr && use_multi,
            packet_addr_target,
            ctx.plan.resolver_scope,
            ctx.cancel,
            ctx.logical,
        );
        Ok(RuntimeUdpConnection::NativeVless {
            ready: Box::new(out.ready),
            lease: out.lease,
            packet_addr_target,
            packet_addr_multi,
            #[cfg(feature = "transport-mkcp")]
            mkcp_peer_close: out.mkcp_peer_close,
        }
        .into())
    }
}

pub(super) fn map_carrier_failure(failure: crate::vless_raw_state::VlessRawFailure) -> UdpDispatchError {
    UdpDispatchError::from_carrier_failure(failure)
}

pub(super) async fn open_native_trojan(
    endpoint: &crate::vless_raw_native::RawEndpoint,
    outbound_tag: &str,
    logical: &Destination,
    deadline: Instant,
    cancel: &CancellationToken,
    scope: Option<crate::ResolverScope>,
    log_runtime: &Arc<crate::LogRuntime>,
) -> Result<UdpConnection, UdpDispatchError> {
    let facts = Arc::new(crate::vless_raw_state::RawSessionFacts::new());
    let ready = endpoint
        .open_trojan_udp_carrier(deadline, cancel, facts, scope)
        .await
        .map_err(map_carrier_failure)?;
    let authentication =
        crate::trojan_protocol::PasswordHash::from_wire_bytes(ready.authentication)
            .map_err(|_| UdpDispatchError::Wire)?;
    let association =
        crate::trojan_udp::wire_destination(logical).map_err(|_| UdpDispatchError::Wire)?;
    Ok(RuntimeUdpConnection::NativeTrojan {
        io: Box::new(ready.io),
        authentication,
        association,
        #[cfg(feature = "transport-ws")]
        ws_maintenance: ready.maintenance,
        outbound_tag: outbound_tag.into(),
        log_runtime: Arc::clone(log_runtime),
    }
    .into())
}
