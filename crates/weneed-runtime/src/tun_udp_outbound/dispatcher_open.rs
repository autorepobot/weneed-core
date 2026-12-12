// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use tokio::io::AsyncWriteExt;
use weneed_config_adapter::{InboundAccessControl, NativeTunUdpNatPolicy};
use weneed_protocols::udp_hooks::{
    TunUdpConnection, TunUdpDispatcher, TunUdpError, TunUdpFullConeOpen, TunUdpFullConeReader,
    TunUdpFullConeWriter, TunUdpOpen,
};
use weneed_reality_server_flight::CancellationToken;
use weneed_routing_core::{
    AddressSelector, Destination, EgressDecision, Host, Network, Resolver,
};
use weneed_tun_platform::tun_udp_adaptive::{
    AdaptiveDirectTable, AdaptiveSocketPool, BoundDirectSocket, DIRECT_RECV_CHANNEL_CAPACITY,
    DirectFullConeWriterState, ProxyFullConeWriterState, RuntimeFullConeReader,
    RuntimeFullConeWriter, sleep_bounded_delay, spawn_direct_reader_pump,
};
use weneed_vless_session::{Account, OutboundRequestSent, OutboundSession, RequestMetadata};
use weneed_vless_wire::{Address, Command, Destination as WireDestination, HeaderAddons};
#[cfg(feature = "experimental-vless-raw-async")]
use weneed_vmess_wire::PACKET_ADDR_MAGIC_DOMAIN;
use weneed_vmess_wire::{
    Address as VmessAddress, BodyEncoder, ClientResponse, ClientSession, Command as VmessCommand,
    Destination as VmessDestination, Security as VmessWireSecurity,
};

#[cfg(feature = "experimental-vless-raw-async")]
use super::connections::PacketAddrResolver;
use super::connections::{
    RuntimeUdpConnection, link_group_cancellation, wrap_full_cone_open_with_cancel,
    wrap_full_cone_open_with_group_cancel, wrap_udp_connection_with_group_cancel,
};
#[cfg(all(feature = "experimental-vless-raw-async", feature = "transport-ws"))]
use super::connections::WsMaintAbortGuard;
use super::io_codecs::GatedRawIo;
use super::{Dispatcher, Endpoint, VmessServer};
use crate::native_socks_transport::NativeFuture;
use crate::routing_resolution::{IngressRequest, NativeRoutePlan};
use crate::tcp_dispatcher::{DirectSocketTarget, check_dispatch_lifetime};
use crate::trojan_raw_native::TrojanEndpoint;
use crate::vless_raw_io::RawIo;
use crate::{NetworkAuthority, PlatformNetworkError, TcpDispatchError};

pub(super) struct FullConeOpenRequest<'a> {
    pub(super) self_arc: Arc<dyn TunUdpDispatcher>,
    pub(super) logical: Destination,
    pub(super) raw_target: Option<SocketAddr>,
    pub(super) base_mapping: NativeTunUdpNatPolicy,
    pub(super) base_filtering: NativeTunUdpNatPolicy,
    pub(super) deadline: Instant,
    pub(super) cancel: &'a CancellationToken,
    pub(super) scope: Option<crate::ResolverScope>,
    pub(super) source: Option<SocketAddr>,
    pub(super) inbound: Option<Arc<weneed_routing_core::InboundIdentity>>,
    pub(super) wireguard_user: Option<(Box<str>, Box<str>)>,
    pub(super) dns: Option<crate::tun_dns::TunDns>,
    pub(super) initial_payload: Option<&'a [u8]>,
    pub(super) dscp: Option<u8>,
}

struct DirectFullConeContext<'a> {
    self_arc: Arc<dyn TunUdpDispatcher>,
    index: usize,
    logical: Destination,
    raw_target: Option<SocketAddr>,
    filtering: NativeTunUdpNatPolicy,
    deadline: Instant,
    cancel: &'a CancellationToken,
    source: Option<SocketAddr>,
    inbound: Option<Arc<weneed_routing_core::InboundIdentity>>,
    dns: Option<crate::tun_dns::TunDns>,
    plan: NativeRoutePlan,
}

struct BoundAdaptivePrimary {
    socket: Arc<tokio::net::UdpSocket>,
    lease: Option<crate::PathLease>,
    permit: Option<crate::connection_budget::ConnectionPermit>,
}

struct AdaptiveDirectSetup {
    initial_addr: SocketAddr,
    resolved_bind_opt: Option<IpAddr>,
    inbound_ctx: crate::platform_network::InboundSourceContext,
    outbound_platform: crate::PlatformNetwork,
    selected_udp_platform: crate::PlatformNetwork,
    dial_sources: weneed_config_adapter::DirectDialSources,
    egress_filter: Option<Arc<weneed_routing_core::EgressFilter>>,
    outbound_netns: Option<Box<str>>,
}

struct ProxyFullConeContext<'a> {
    self_arc: Arc<dyn TunUdpDispatcher>,
    index: usize,
    effective_mapping: NativeTunUdpNatPolicy,
    filtering: NativeTunUdpNatPolicy,
    cancel: &'a CancellationToken,
    group_cancel: Option<crate::outbound_group::GroupCancellation>,
    scope: Option<crate::ResolverScope>,
    source: Option<SocketAddr>,
    dns: Option<crate::tun_dns::TunDns>,
    disable_domain_unmapping: bool,
    udp_connect: Option<bool>,
    udp_timeout_secs: Option<u64>,
}

pub(super) struct UdpOpenRequest<'a> {
    pub(super) logical: Destination,
    pub(super) deadline: Instant,
    pub(super) cancel: &'a CancellationToken,
    pub(super) scope: Option<crate::ResolverScope>,
    pub(super) source: Option<SocketAddr>,
    pub(super) inbound: Option<Arc<weneed_routing_core::InboundIdentity>>,
    pub(super) unassigned_host: bool,
    pub(super) explicit_outbound: Option<usize>,
    pub(super) inbound_user: Option<InboundUdpUser>,
    pub(super) allow_multi_target: bool,
    pub(super) initial_payload: Option<&'a [u8]>,
    pub(super) dscp: Option<u8>,
}

impl<'a> UdpOpenRequest<'a> {
    pub(super) fn new(
        logical: Destination,
        deadline: Instant,
        cancel: &'a CancellationToken,
    ) -> Self {
        Self {
            logical,
            deadline,
            cancel,
            scope: None,
            source: None,
            inbound: None,
            unassigned_host: false,
            explicit_outbound: None,
            inbound_user: None,
            allow_multi_target: false,
            initial_payload: None,
            dscp: None,
        }
    }
}

struct UdpEndpointOpenCtx<'a> {
    index: usize,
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

fn apply_inbound_udp_user(ingress: &mut IngressRequest, inbound_user: Option<InboundUdpUser>) {
    match inbound_user {
        Some(InboundUdpUser::AnyTls(a, n)) => ingress.anytls_user = Some((a, n)),
        Some(InboundUdpUser::Trojan(a, n)) => ingress.trojan_user = Some((a, n)),
        Some(InboundUdpUser::Vless(u, n, r)) => {
            ingress.vless_user = Some((u, n));
            ingress.route_id = r;
        }
        Some(InboundUdpUser::Vmess(u, n)) => ingress.vmess_user = Some((u, n)),
        Some(InboundUdpUser::Shadowsocks(a, n)) => ingress.shadowsocks_user = Some((a, n)),
        #[cfg(feature = "transport-tuic")]
        Some(InboundUdpUser::Tuic(u, n)) => ingress.tuic_user = Some((u, n)),
        Some(InboundUdpUser::Wireguard(a, n)) => ingress.wireguard_user = Some((a, n)),
        None => {}
    }
}

impl<R, S> Dispatcher<R, S>
where
    R: Resolver + Send + Sync + 'static,
    S: AddressSelector + Send + Sync + 'static,
{
    async fn plan_full_cone_route(
        &self,
        req: &FullConeOpenRequest<'_>,
    ) -> Result<NativeRoutePlan, TunUdpError> {
        let is_tun_like = is_tun_like_inbound(req.inbound.as_deref());
        let udp_datagrams: [&[u8]; 1];
        let udp_slice: &[&[u8]] = match req.initial_payload {
            Some(bytes) if !bytes.is_empty() => {
                udp_datagrams = [bytes];
                &udp_datagrams
            }
            _ => &[],
        };
        match self
            .routes
            .plan_scoped_with_sniff(
                &req.logical,
                req.deadline,
                req.cancel,
                req.scope,
                IngressRequest {
                    source: req.source,
                    inbound: req.inbound.clone(),
                    wireguard_user: req.wireguard_user.clone(),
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
                Err(TunUdpError::Dispatch(TcpDispatchError::RouteDropped))
            }
            Err(TcpDispatchError::RouteRejected) => {
                self.apply_egress_reject_delay(&req.logical, None, req.deadline, req.cancel)
                    .await;
                Err(TunUdpError::Dispatch(TcpDispatchError::RouteRejected))
            }
            Err(e) => Err(TunUdpError::Dispatch(e)),
        }
    }

    pub(super) fn open_full_cone_inner<'a>(
        &'a self,
        req: FullConeOpenRequest<'a>,
    ) -> NativeFuture<'a, Result<TunUdpFullConeOpen, TunUdpError>> {
        Box::pin(async move {
            check_dispatch_lifetime(req.deadline, req.cancel).map_err(TunUdpError::Dispatch)?;
            let mut plan = self.plan_full_cone_route(&req).await?;
            let mut logical = req.logical;
            let (effective_mapping, filtering) = plan
                .options
                .udp_nat
                .unwrap_or_default()
                .resolve(req.base_mapping, req.base_filtering);
            let index = plan.outbound_index;
            let disable_domain_unmapping = plan.options.udp_disable_domain_unmapping == Some(true)
                && plan.options.address.is_none();
            if disable_domain_unmapping
                && matches!(logical.host(), Host::Domain(_))
                && let Some(raw) = req.raw_target
                && !self.is_fake_ip_for_dns(req.dns.as_ref(), raw.ip())
            {
                let raw_canon = SocketAddr::new(raw.ip().to_canonical(), raw.port());
                let dial_sources = self.dial_sources.get(index).copied().unwrap_or_default();
                let egress_present = self
                    .egress_filters
                    .get(index)
                    .and_then(Option::as_ref)
                    .is_some();
                logical = Destination::new(Network::Udp, Host::Ip(raw_canon.ip()), raw_canon.port());
                plan.target = logical.clone();
                plan.direct_targets = Some(vec![DirectSocketTarget {
                    address: raw_canon,
                    source: dial_sources.for_address(raw_canon.ip()),
                    verify_connected_peer: egress_present,
                }]);
            }
            let endpoint = self.endpoints.get(index).ok_or(TunUdpError::Unsupported)?;
            match endpoint {
                Endpoint::Blackhole => {
                    let mut open = TunUdpFullConeOpen::blackhole(index);
                    open.udp_timeout_secs_override = plan.options.udp_timeout_secs;
                    if let Some(gc) = plan.group_cancel.take() {
                        open = wrap_full_cone_open_with_group_cancel(open, gc);
                    }
                    Ok(open)
                }
                Endpoint::Unsupported => Err(TunUdpError::Unsupported),
                Endpoint::Direct => {
                    self.open_full_cone_direct(DirectFullConeContext {
                        self_arc: req.self_arc,
                        index,
                        logical,
                        raw_target: req.raw_target,
                        filtering,
                        deadline: req.deadline,
                        cancel: req.cancel,
                        source: req.source,
                        inbound: req.inbound,
                        dns: req.dns,
                        plan,
                    })
                    .await
                }
                _ => Ok(self.open_full_cone_proxy(ProxyFullConeContext {
                    self_arc: req.self_arc,
                    index,
                    effective_mapping,
                    filtering,
                    cancel: req.cancel,
                    group_cancel: plan.group_cancel.take(),
                    scope: req.scope,
                    source: req.source,
                    dns: req.dns,
                    disable_domain_unmapping,
                    udp_connect: plan.options.udp_connect,
                    udp_timeout_secs: plan.options.udp_timeout_secs,
                })),
            }
        })
    }

    async fn open_full_cone_direct(
        &self,
        mut ctx: DirectFullConeContext<'_>,
    ) -> Result<TunUdpFullConeOpen, TunUdpError> {
        let targets = ctx.plan.direct_targets.take().ok_or(TunUdpError::Unsupported)?;
        let (initial_addr, resolved_src) = self
            .select_direct_udp_target(
                ctx.index,
                targets,
                ctx.dns.as_ref(),
                ctx.deadline,
                ctx.cancel,
            )
            .await?;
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
        let resolved_bind_opt = dial_sources
            .for_address(initial_addr.ip())
            .or(resolved_src);
        let selected_udp_platform = outbound_platform
            .select_udp_outbound_platform(
                ctx.plan.options.network_selection.as_deref(),
                initial_addr.ip(),
            )
            .into_owned();
        let setup = AdaptiveDirectSetup {
            initial_addr,
            resolved_bind_opt,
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
    ) -> Result<TunUdpFullConeOpen, TunUdpError> {
        let socket = crate::platform_network::with_inbound_source_context(setup.inbound_ctx, async {
            setup.selected_udp_platform.connect_udp_with_lease(
                crate::PlatformNetworkPurpose::FreedomUdp,
                setup.initial_addr,
                setup.resolved_bind_opt,
                ctx.deadline,
                ctx.cancel,
                ctx.plan.resolver_scope,
            )
        })
        .await
        .map_err(TunUdpError::Platform)?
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
        let conn: TunUdpConnection = conn.into();
        let conn = if let Some(gc) = ctx.plan.group_cancel.clone() {
            wrap_udp_connection_with_group_cancel(conn, gc)
        } else {
            conn
        };
        let (reader, writer) = conn.split();
        let virtual_target = ctx.raw_target.map_or(setup.initial_addr, |r| {
            SocketAddr::new(r.ip().to_canonical(), r.port())
        });
        let mut open = TunUdpFullConeOpen::single_connected(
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
    ) -> Result<BoundAdaptivePrimary, TunUdpError> {
        let permit = setup
            .outbound_platform
            .reserve_outbound_socket()
            .map_err(TunUdpError::Platform)?;
        let bind_ip = setup.resolved_bind_opt.unwrap_or_else(|| {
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
            .map_err(TunUdpError::Platform)?;
        std_sock.set_nonblocking(true)?;
        let socket = Arc::new(tokio::net::UdpSocket::from_std(std_sock)?);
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
    ) -> Result<TunUdpFullConeOpen, TunUdpError> {
        let BoundAdaptivePrimary {
            socket: tokio_sock,
            lease,
            permit,
        } = Self::bind_adaptive_direct_primary(&setup, ctx.deadline, ctx.cancel).await?;
        let has_group_cancel = ctx.plan.group_cancel.is_some();
        let child_cancel = link_group_cancellation(ctx.cancel, ctx.plan.group_cancel.clone());
        let (recv_tx, recv_rx) = tokio::sync::mpsc::channel(DIRECT_RECV_CHANNEL_CAPACITY);
        let primary_id = 0u64;
        let reader_task = spawn_direct_reader_pump(
            primary_id,
            Arc::clone(&tokio_sock),
            lease.clone(),
            setup.outbound_platform.network_authority().clone(),
            recv_tx.clone(),
            child_cancel.clone(),
        );
        let mut sockets_by_id = HashMap::new();
        sockets_by_id.insert(primary_id, (Arc::clone(&tokio_sock), lease.clone()));
        let bound_primary = BoundDirectSocket {
            id: primary_id,
            socket: tokio_sock,
            lease: lease.clone(),
            _permit: permit,
            reader_task,
        };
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
        let table = Arc::new(Mutex::new(build_initial_direct_table(
            primary_id,
            setup.initial_addr,
            ctx.raw_target,
            &ctx.logical,
        )));
        let udp_noise = setup
            .outbound_platform
            .effective_udp_noise(true, ctx.plan.options.udp_noise.as_deref())
            .map(|p| tokio::sync::Mutex::new(crate::anti_dpi::UdpNoiseSender::new(p)));
        let open = TunUdpFullConeOpen {
            outbound_index: ctx.index,
            writer: TunUdpFullConeWriter::new(Box::new(RuntimeFullConeWriter::Direct(Arc::new(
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
                    table: Arc::clone(&table),
                    sockets_by_id: Mutex::new(sockets_by_id),
                    pool: tokio::sync::Mutex::new(pool),
                    recv_tx,
                    cancel: child_cancel.clone(),
                },
            )))),
            reader: TunUdpFullConeReader::new(Box::new(RuntimeFullConeReader::Direct {
                rx: recv_rx,
                filtering: ctx.filtering,
                table,
                egress_filter: setup.egress_filter,
                active_tun_subnets: self.active_tun_subnets.clone(),
                netns: setup.outbound_netns,
                cancel: child_cancel.clone(),
            })),
            lease,
            _stream: None,
            udp_timeout_secs_override: ctx.plan.options.udp_timeout_secs,
        };
        if has_group_cancel {
            Ok(wrap_full_cone_open_with_cancel(open, child_cancel))
        } else {
            Ok(open)
        }
    }

    fn open_full_cone_proxy(&self, ctx: ProxyFullConeContext<'_>) -> TunUdpFullConeOpen {
        let (reply_tx, reply_rx) = tokio::sync::mpsc::channel(256);
        let assoc_mode = self
            .outbound_udp_association_modes
            .get(ctx.index)
            .copied()
            .unwrap_or_default();
        let supports_multi_target = ctx.udp_connect != Some(true)
            && self
                .outbound_supports_multi_target_udp
                .get(ctx.index)
                .copied()
                .unwrap_or(false);
        let has_group_cancel = ctx.group_cancel.is_some();
        let child_cancel = link_group_cancellation(ctx.cancel, ctx.group_cancel);
        let open = TunUdpFullConeOpen {
            outbound_index: ctx.index,
            writer: TunUdpFullConeWriter::new(Box::new(RuntimeFullConeWriter::Proxy(Box::new(
                ProxyFullConeWriterState {
                    dispatcher: ctx.self_arc,
                    outbound_index: ctx.index,
                    assoc_mode,
                    effective_mapping: ctx.effective_mapping,
                    effective_filtering: ctx.filtering,
                    supports_multi_target,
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
            reader: TunUdpFullConeReader::new(Box::new(RuntimeFullConeReader::Proxy {
                rx: reply_rx,
            })),
            lease: None,
            _stream: None,
            udp_timeout_secs_override: ctx.udp_timeout_secs,
        };
        if has_group_cancel {
            wrap_full_cone_open_with_cancel(open, child_cancel)
        } else {
            open
        }
    }
}

fn build_initial_direct_table(
    primary_id: u64,
    initial_addr: SocketAddr,
    raw_target: Option<SocketAddr>,
    logical: &Destination,
) -> AdaptiveDirectTable {
    let mut initial_table = AdaptiveDirectTable::default();
    if let Some(raw) = raw_target {
        let virtual_dst = SocketAddr::new(raw.ip().to_canonical(), raw.port());
        initial_table
            .flows
            .insert(virtual_dst, (primary_id, initial_addr));
        initial_table
            .reverse
            .insert((primary_id, initial_addr), virtual_dst);
        initial_table.allowed.insert((primary_id, initial_addr));
    } else if matches!(logical.host(), Host::Ip(_)) {
        initial_table
            .flows
            .insert(initial_addr, (primary_id, initial_addr));
        initial_table
            .reverse
            .insert((primary_id, initial_addr), initial_addr);
        initial_table.allowed.insert((primary_id, initial_addr));
    } else {
        initial_table.allowed.insert((primary_id, initial_addr));
    }
    initial_table
}

pub(super) enum InboundUdpUser {
    AnyTls(Box<str>, Box<str>),
    Trojan(Box<str>, Box<str>),
    Vless([u8; 16], Box<str>, Option<u16>),
    Vmess([u8; 16], Box<str>),
    Shadowsocks(Box<str>, Box<str>),
    #[cfg(feature = "transport-tuic")]
    Tuic([u8; 16], Box<str>),
    Wireguard(Box<str>, Box<str>),
}

impl<R: Resolver + 'static, S: AddressSelector + 'static> Dispatcher<R, S> {
    fn is_fake_ip_for_dns(&self, dns: Option<&crate::tun_dns::TunDns>, ip: IpAddr) -> bool {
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
        deadline: Instant,
        cancel: &CancellationToken,
    ) -> Result<(SocketAddr, Option<IpAddr>), TunUdpError> {
        let outbound_netns = self.outbound_netns.get(index).and_then(Option::as_deref);
        let egress_filter = self.egress_filters.get(index).and_then(Clone::clone);
        let mut chosen = None;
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
            chosen = Some((addr, target.source));
            break;
        }
        if let Some(found) = chosen {
            return Ok(found);
        }
        if nat64_invalid {
            return Err(TunUdpError::Dispatch(TcpDispatchError::EgressNat64Format));
        }
        if self_loop {
            return Err(TunUdpError::Platform(PlatformNetworkError::Connect {
                kind: io::ErrorKind::AddrNotAvailable.into(),
            }));
        }
        sleep_bounded_delay(max_delay, Some(deadline), cancel).await;
        Err(TunUdpError::Dispatch(TcpDispatchError::RouteRejected))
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
    ) -> NativeFuture<'a, Result<TunUdpOpen, TunUdpError>> {
        Box::pin(async move {
            check_dispatch_lifetime(req.deadline, req.cancel).map_err(TunUdpError::Dispatch)?;
            let deadline = req.deadline;
            let cancel = req.cancel;
            let source = req.source;
            let allow_multi_target = req.allow_multi_target;
            let is_explicit_outbound = req.explicit_outbound.is_some();
            let mut plan = self.plan_udp_open(req).await?;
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
                return Err(TunUdpError::Dispatch(TcpDispatchError::Cancelled));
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
                    let endpoint = self.endpoints.get(index).ok_or(TunUdpError::Unsupported)?;
                    let stream = if matches!(
                        endpoint,
                        Endpoint::Direct | Endpoint::Blackhole | Endpoint::Unsupported
                    ) {
                        None
                    } else {
                        self.streams
                            .reserve()
                            .map_err(|_| TunUdpError::Dispatch(TcpDispatchError::LogicalStreamLimit))?
                    };
                    let mut ctx = UdpEndpointOpenCtx {
                        index,
                        logical: &logical,
                        plan: &mut plan,
                        deadline,
                        cancel,
                        source,
                        allow_multi_target,
                    };
                    let connection = self.open_udp_endpoint(endpoint, &mut ctx).await?;
                    Ok::<_, TunUdpError>((connection, stream))
                },
            ))
            .await;
            self.record_outbound_udp_outcome(index, &outcome);
            let (connection, stream) = outcome.map_err(|error| TunUdpError::Selected {
                index,
                error: Box::new(error),
            })?;
            let connection = match (connection, group_cancel) {
                (Some(conn), Some(gc)) => Some(wrap_udp_connection_with_group_cancel(conn, gc)),
                (conn, _) => conn,
            };
            Ok(TunUdpOpen {
                outbound_index: index,
                connection,
                stream,
                udp_timeout_secs_override,
            })
        })
    }

    async fn plan_udp_open(&self, req: UdpOpenRequest<'_>) -> Result<NativeRoutePlan, TunUdpError> {
        let is_tun_like = is_tun_like_inbound(req.inbound.as_deref());
        let udp_datagrams: [&[u8]; 1];
        let udp_slice: &[&[u8]] = match req.initial_payload {
            Some(bytes) if !bytes.is_empty() => {
                udp_datagrams = [bytes];
                &udp_datagrams
            }
            _ => &[],
        };
        let plan_res = if let Some(outbound_index) = req.explicit_outbound {
            self.routes
                .plan_explicit_outbound(outbound_index, &req.logical, req.deadline, req.cancel)
                .await
        } else {
            let mut ingress = IngressRequest {
                source: req.source,
                local_addr: weneed_protocols::udp_hooks::current_udp_inbound_local_addr(),
                inbound: req.inbound.clone(),
                inbound_domain: is_tun_like.then_some(false),
                inbound_target_unknown: req.unassigned_host,
                high_trust_domain: if req.unassigned_host {
                    Some(false)
                } else {
                    is_tun_like.then(|| matches!(req.logical.host(), Host::Domain(_)))
                },
                capture_domain: self.inbound_capture_domain(req.inbound.as_deref()),
                dscp: req.dscp,
                ..Default::default()
            };
            apply_inbound_udp_user(&mut ingress, req.inbound_user);
            self.routes
                .plan_scoped_with_sniff(
                    &req.logical,
                    req.deadline,
                    req.cancel,
                    req.scope,
                    ingress,
                    crate::routing_resolution::InitialSniffInput::Udp(udp_slice),
                )
                .await
        };
        let inbound_tag = req
            .inbound
            .as_deref()
            .map_or("", weneed_routing_core::InboundIdentity::tag);
        let plan = match plan_res {
            Ok(plan) => plan,
            Err(TcpDispatchError::RouteRejected) => {
                if req.explicit_outbound.is_none() {
                    self.emit_udp_route_error_log(
                        inbound_tag,
                        req.source,
                        &req.logical,
                        TcpDispatchError::RouteRejected,
                    );
                }
                self.apply_egress_reject_delay(
                    &req.logical,
                    req.explicit_outbound,
                    req.deadline,
                    req.cancel,
                )
                .await;
                return Err(TunUdpError::Dispatch(TcpDispatchError::RouteRejected));
            }
            Err(e) => {
                if req.explicit_outbound.is_none() {
                    self.emit_udp_route_error_log(inbound_tag, req.source, &req.logical, e);
                }
                return Err(TunUdpError::Dispatch(e));
            }
        };
        if (req.unassigned_host
            && matches!(plan.target.host(), Host::Ip(IpAddr::V4(ip)) if *ip == Ipv4Addr::UNSPECIFIED))
            || plan.target.port() == 0
        {
            return Err(TunUdpError::Dispatch(TcpDispatchError::InvalidDestination));
        }
        if req.explicit_outbound.is_none() {
            self.emit_udp_route_accepted_log(
                inbound_tag,
                plan.outbound_index,
                req.source,
                &plan.target,
                &plan.audit_tags,
                plan.matched_asn.as_deref(),
            );
        }
        Ok(plan)
    }

    async fn open_udp_endpoint(
        &self,
        endpoint: &Endpoint,
        ctx: &mut UdpEndpointOpenCtx<'_>,
    ) -> Result<Option<TunUdpConnection>, TunUdpError> {
        let use_multi = ctx.allow_multi_target && ctx.plan.options.udp_connect != Some(true);
        match endpoint {
            Endpoint::Blackhole => Ok(None),
            Endpoint::Unsupported => Err(TunUdpError::Unsupported),
            Endpoint::Direct => self.open_direct_udp_endpoint(ctx).await.map(Some),
            Endpoint::Trojan(endpoint) => Ok(Some(
                Box::pin(open_trojan(
                    endpoint,
                    ctx.logical,
                    ctx.deadline,
                    ctx.cancel,
                    ctx.plan.resolver_scope,
                    self.platform.network_authority().clone(),
                ))
                .await?,
            )),
            #[cfg(any(
                feature = "transport-mkcp",
                feature = "transport-quic",
                feature = "transport-xhttp-h3"
            ))]
            Endpoint::VlessStream { endpoint, account } => {
                self.open_vless_stream_udp_endpoint(endpoint, account, ctx)
                    .await
                    .map(Some)
            }
            Endpoint::Raw {
                server,
                source,
                account,
            } => self
                .open_raw_vless_udp_endpoint(*server, *source, account, ctx)
                .await
                .map(Some),
            #[cfg(feature = "transport-legacy-http")]
            Endpoint::LegacyHttp { carrier, account } => {
                let facts = Arc::new(crate::vless_raw_state::RawSessionFacts::new());
                let io = Box::pin(carrier.connect_transport(
                    ctx.deadline,
                    ctx.cancel,
                    &facts,
                    ctx.plan.resolver_scope,
                ))
                .await
                .map_err(map_carrier_failure)?;
                Ok(Some(
                    Box::pin(open_vless(
                        io,
                        account,
                        ctx.logical,
                        ctx.deadline,
                        ctx.cancel,
                        ctx.plan.resolver_scope,
                        self.platform.network_authority().clone(),
                    ))
                    .await?,
                ))
            }
            #[cfg(feature = "transport-httpupgrade")]
            Endpoint::HttpUpgrade { endpoint, account } => Ok(Some(
                Box::pin(open_http_upgrade(
                    endpoint,
                    account,
                    ctx.logical,
                    ctx.deadline,
                    ctx.cancel,
                    ctx.plan.resolver_scope,
                    self.platform.network_authority().clone(),
                ))
                .await?,
            )),
            Endpoint::Vmess {
                server,
                source,
                uuid,
                security,
            } => self
                .open_vmess_udp_endpoint(server, *source, *uuid, *security, ctx)
                .await
                .map(Some),
            other => self.open_native_udp_endpoint(other, use_multi, ctx).await.map(Some),
        }
    }

    async fn open_native_udp_endpoint(
        &self,
        endpoint: &Endpoint,
        use_multi: bool,
        ctx: &UdpEndpointOpenCtx<'_>,
    ) -> Result<TunUdpConnection, TunUdpError> {
        match endpoint {
            #[cfg(feature = "experimental-vless-raw-async")]
            Endpoint::NativeTrojan { endpoint, tag } => {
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
            #[cfg(feature = "experimental-vless-raw-async")]
            Endpoint::NativeShadowsocks { endpoint } => {
                let ready = Box::pin(endpoint.open_shadowsocks_udp_session_with_mode(
                    ctx.logical,
                    use_multi,
                    ctx.deadline,
                    ctx.cancel,
                    ctx.plan.resolver_scope,
                ))
                .await?;
                Ok(RuntimeUdpConnection::Shadowsocks {
                    reader: ready.reader,
                    writer: ready.writer,
                    lease: ready.lease,
                    #[cfg(feature = "transport-mkcp")]
                    mkcp_peer_close: ready.mkcp_peer_close,
                }
                .into())
            }
            #[cfg(feature = "experimental-vless-raw-async")]
            Endpoint::Socks(endpoint) => {
                Box::pin(endpoint.open_udp_with_mode(
                    ctx.logical,
                    use_multi,
                    ctx.deadline,
                    ctx.cancel,
                    ctx.plan.resolver_scope,
                ))
                .await
            }
            #[cfg(feature = "experimental-vless-raw-async")]
            Endpoint::NativeVmess {
                endpoint,
                packet_addr,
            } => {
                self.open_native_vmess_udp_endpoint(endpoint, *packet_addr, use_multi, ctx)
                    .await
            }
            #[cfg(feature = "experimental-vless-raw-async")]
            Endpoint::NativeVless {
                endpoint,
                packet_addr,
            } => {
                self.open_native_vless_udp_endpoint(endpoint, *packet_addr, use_multi, ctx)
                    .await
            }
            other => Self::open_protocol_udp_endpoint(other, use_multi, ctx).await,
        }
    }

    async fn open_protocol_udp_endpoint(
        endpoint: &Endpoint,
        use_multi: bool,
        ctx: &UdpEndpointOpenCtx<'_>,
    ) -> Result<TunUdpConnection, TunUdpError> {
        match endpoint {
            #[cfg(feature = "transport-anytls")]
            Endpoint::AnyTls(endpoint) => {
                Box::pin(endpoint.open_udp_with_mode(
                    ctx.logical,
                    use_multi,
                    ctx.deadline,
                    ctx.cancel,
                    ctx.plan.resolver_scope,
                ))
                .await
            }
            #[cfg(feature = "transport-hysteria2")]
            Endpoint::Hysteria2(endpoint) => {
                Box::pin(endpoint.open_udp(
                    ctx.logical,
                    ctx.deadline,
                    ctx.cancel,
                    ctx.plan.resolver_scope,
                ))
                .await
            }
            #[cfg(feature = "transport-tuic")]
            Endpoint::Tuic(endpoint) => {
                Box::pin(endpoint.open_udp_with_mode(
                    ctx.logical,
                    use_multi,
                    ctx.deadline,
                    ctx.cancel,
                    ctx.plan.resolver_scope,
                ))
                .await
            }
            #[cfg(feature = "experimental-vless-raw-async")]
            Endpoint::VlessReverse(endpoint) => {
                Box::pin(endpoint.open_udp(ctx.logical, ctx.deadline, ctx.cancel, ctx.source, None))
                    .await
            }
            #[cfg(feature = "experimental-vless-raw-async")]
            Endpoint::VlessMux(pool) => {
                Box::pin(pool.open_udp_with_mode(
                    ctx.logical,
                    use_multi,
                    ctx.deadline,
                    ctx.cancel,
                    ctx.plan.resolver_scope,
                ))
                .await
            }
            #[cfg(feature = "experimental-vless-raw-async")]
            Endpoint::Wireguard(endpoint) => {
                Box::pin(endpoint.open_outbound_udp_with_mode(
                    ctx.logical,
                    use_multi,
                    ctx.deadline,
                    ctx.cancel,
                ))
                .await
            }
            _ => Err(TunUdpError::Unsupported),
        }
    }

    async fn open_direct_udp_endpoint(
        &self,
        ctx: &mut UdpEndpointOpenCtx<'_>,
    ) -> Result<TunUdpConnection, TunUdpError> {
        let targets = ctx.plan.direct_targets.take().ok_or(TunUdpError::Unsupported)?;
        let outbound_platform = self.outbound_platform(ctx.index);
        let outbound_netns = self.outbound_netns.get(ctx.index).and_then(Option::as_deref);
        let egress_filter = self.egress_filters.get(ctx.index).and_then(Clone::clone);
        let count = targets.len();
        let mut connected = None;
        let mut max_egress_delay = Duration::ZERO;
        let mut saw_nat64_err = false;
        let mut saw_egress_deny = false;
        for (idx, target) in targets.into_iter().enumerate() {
            let peer = SocketAddr::new(target.address.ip().to_canonical(), target.address.port());
            if self.active_tun_subnets.is_self_loop(outbound_netns, peer.ip()) {
                let err = PlatformNetworkError::Connect {
                    kind: io::ErrorKind::AddrNotAvailable.into(),
                };
                if idx + 1 < count {
                    continue;
                }
                return Err(TunUdpError::Platform(err));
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
            let selected_udp_platform = outbound_platform.select_udp_outbound_platform(
                ctx.plan.options.network_selection.as_deref(),
                peer.ip(),
            );
            let socket = selected_udp_platform.connect_udp_with_lease(
                crate::PlatformNetworkPurpose::FreedomUdp,
                target.address,
                target.source,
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
                    PlatformNetworkError::Connect { .. } | PlatformNetworkError::DeadlineExceeded,
                ) if idx + 1 < count => {}
                Err(error) => return Err(TunUdpError::Platform(error)),
            }
        }
        if let Some(conn) = connected {
            Ok(conn)
        } else if saw_nat64_err && !saw_egress_deny {
            Err(TunUdpError::Dispatch(TcpDispatchError::EgressNat64Format))
        } else if saw_egress_deny {
            sleep_bounded_delay(max_egress_delay, Some(ctx.deadline), ctx.cancel).await;
            Err(TunUdpError::Dispatch(TcpDispatchError::RouteRejected))
        } else {
            Err(TunUdpError::Unsupported)
        }
    }

    #[cfg(any(
        feature = "transport-mkcp",
        feature = "transport-quic",
        feature = "transport-xhttp-h3"
    ))]
    async fn open_vless_stream_udp_endpoint(
        &self,
        endpoint: &crate::vless_raw_native::RawEndpoint,
        account: &Arc<Account>,
        ctx: &UdpEndpointOpenCtx<'_>,
    ) -> Result<TunUdpConnection, TunUdpError> {
        let facts = Arc::new(crate::vless_raw_state::RawSessionFacts::new());
        let io = Box::pin(endpoint.connect(
            ctx.deadline,
            ctx.cancel,
            &facts,
            ctx.plan.resolver_scope,
        ))
        .await
        .map_err(|error| match error.kind {
            crate::VlessRawFailureKind::Cancelled => TcpDispatchError::Cancelled,
            crate::VlessRawFailureKind::Deadline => TcpDispatchError::DeadlineExceeded,
            crate::VlessRawFailureKind::Platform(error) => TcpDispatchError::Platform(error),
            _ => TcpDispatchError::VlessEstablishment,
        })
        .map_err(TunUdpError::Dispatch)?;
        Box::pin(open_vless(
            io,
            account,
            ctx.logical,
            ctx.deadline,
            ctx.cancel,
            ctx.plan.resolver_scope,
            self.platform.network_authority().clone(),
        ))
        .await
    }

    async fn open_raw_vless_udp_endpoint(
        &self,
        server: SocketAddr,
        source: Option<IpAddr>,
        account: &Arc<Account>,
        ctx: &UdpEndpointOpenCtx<'_>,
    ) -> Result<TunUdpConnection, TunUdpError> {
        let outbound_platform = self.outbound_platform(ctx.index);
        let reservation = outbound_platform
            .reserve_outbound_socket()
            .map_err(TunUdpError::Platform)?;
        let (socket, lease) = outbound_platform
            .connect_tcp_tokio_event_with_lease_scoped(
                crate::PlatformNetworkPurpose::VlessRawTcp,
                server,
                source,
                ctx.deadline,
                || {
                    if ctx.cancel.is_cancelled() {
                        Err(PlatformNetworkError::Cancelled)
                    } else if Instant::now() >= ctx.deadline {
                        Err(PlatformNetworkError::DeadlineExceeded)
                    } else {
                        Ok(())
                    }
                },
                ctx.cancel.cancelled(),
                ctx.plan.resolver_scope,
            )
            .await
            .map_err(TunUdpError::Platform)?;
        Box::pin(open_vless(
            RawIo::with_tcp_socket(
                RawIo::plain_or_anti_dpi(
                    socket,
                    outbound_platform.effective_tcp_anti_dpi(false, None, None),
                ),
                lease,
                reservation,
            ),
            account,
            ctx.logical,
            ctx.deadline,
            ctx.cancel,
            ctx.plan.resolver_scope,
            self.platform.network_authority().clone(),
        ))
        .await
    }

    async fn open_vmess_udp_endpoint(
        &self,
        server: &VmessServer,
        source: Option<IpAddr>,
        uuid: [u8; 16],
        security: VmessWireSecurity,
        ctx: &UdpEndpointOpenCtx<'_>,
    ) -> Result<TunUdpConnection, TunUdpError> {
        let (server, scope) = match server {
            VmessServer::Literal(server) => (*server, ctx.plan.resolver_scope),
            VmessServer::Scoped(resolver) => {
                let resolution = resolver
                    .resolve_async_scoped(ctx.deadline, ctx.cancel, ctx.plan.resolver_scope)
                    .await
                    .map_err(TunUdpError::Dispatch)?;
                (resolution.address(), Some(resolution.scope()))
            }
        };
        let outbound_platform = self.outbound_platform(ctx.index);
        let reservation = outbound_platform
            .reserve_outbound_socket()
            .map_err(TunUdpError::Platform)?;
        let (socket, lease) = outbound_platform
            .connect_tcp_tokio_event_with_lease_scoped(
                crate::PlatformNetworkPurpose::VmessRawTcp,
                server,
                source,
                ctx.deadline,
                || {
                    if ctx.cancel.is_cancelled() {
                        Err(PlatformNetworkError::Cancelled)
                    } else if Instant::now() >= ctx.deadline {
                        Err(PlatformNetworkError::DeadlineExceeded)
                    } else {
                        Ok(())
                    }
                },
                ctx.cancel.cancelled(),
                scope,
            )
            .await
            .map_err(TunUdpError::Platform)?;
        let (header, encoder, response) =
            vmess_request(uuid, security, ctx.logical, self.ntp_clock.as_deref())?;
        let authority = self.platform.network_authority().clone();
        let mut io = GatedRawIo {
            inner: RawIo::with_tcp_socket(
                RawIo::plain_or_anti_dpi(
                    socket,
                    outbound_platform.effective_tcp_anti_dpi(false, None, None),
                ),
                lease.clone(),
                reservation,
            ),
            authority,
            lease,
            establishing: true,
            scope,
            #[cfg(feature = "transport-httpupgrade")]
            http_upgrade_prefix: bytes::Bytes::new(),
        };
        tokio::select! { biased;
            () = ctx.cancel.cancelled() => return Err(TunUdpError::Platform(PlatformNetworkError::Cancelled)),
            () = tokio::time::sleep_until(ctx.deadline.into()) => return Err(TunUdpError::Platform(PlatformNetworkError::DeadlineExceeded)),
            result = io.write_all(&header) => result?,
        }
        self.platform
            .network_authority()
            .publish_candidate(&io.lease)
            .map_err(|error| {
                TunUdpError::Platform(PlatformNetworkError::NetworkAdmission(error))
            })?;
        io.establishing = false;
        Ok(RuntimeUdpConnection::Vmess {
            io: Box::new(io),
            encoder,
            response,
        }
        .into())
    }

    #[cfg(feature = "experimental-vless-raw-async")]
    async fn resolve_packet_addr_target(
        &self,
        logical: &Destination,
        deadline: Instant,
        cancel: &CancellationToken,
    ) -> Result<SocketAddr, TunUdpError> {
        match logical.host() {
            Host::Ip(ip) => Ok(SocketAddr::new(ip.to_canonical(), logical.port())),
            Host::Domain(domain) => {
                let ips = self
                    .routes
                    .resolve_bind_domain(domain, deadline, cancel)
                    .await
                    .map_err(TunUdpError::Dispatch)?;
                let first_ip = ips
                    .into_iter()
                    .next()
                    .ok_or(TunUdpError::Dispatch(TcpDispatchError::DnsNoAddress))?;
                Ok(SocketAddr::new(first_ip.to_canonical(), logical.port()))
            }
        }
    }

    #[cfg(feature = "experimental-vless-raw-async")]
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

    #[cfg(feature = "experimental-vless-raw-async")]
    async fn open_native_vmess_udp_endpoint(
        &self,
        endpoint: &crate::vless_raw_native::RawEndpoint,
        packet_addr: bool,
        use_multi: bool,
        ctx: &UdpEndpointOpenCtx<'_>,
    ) -> Result<TunUdpConnection, TunUdpError> {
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
            io: Box::new(ready.io),
            encoder: ready.encoder,
            response: ready.response,
            packet_addr_target,
            packet_addr_multi,
            #[cfg(feature = "transport-ws")]
            maintenance: ready
                .maintenance
                .map(|m| Arc::new(WsMaintAbortGuard(tokio::spawn(m)))),
        }
        .into())
    }

    #[cfg(feature = "experimental-vless-raw-async")]
    async fn open_native_vless_udp_endpoint(
        &self,
        endpoint: &crate::vless_raw_native::RawEndpoint,
        packet_addr: bool,
        use_multi: bool,
        ctx: &UdpEndpointOpenCtx<'_>,
    ) -> Result<TunUdpConnection, TunUdpError> {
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

pub(super) fn request_header(
    account: &Arc<Account>,
    target: &Destination,
) -> Result<(Vec<u8>, OutboundSession<OutboundRequestSent>), TunUdpError> {
    let request = RequestMetadata::new(
        Command::Udp,
        Some(WireDestination {
            address: match target.host() {
                Host::Ip(IpAddr::V4(address)) => Address::Ipv4(*address),
                Host::Ip(IpAddr::V6(address)) => Address::Ipv6(*address),
                Host::Domain(domain) => Address::Domain(domain.as_str().to_owned()),
            },
            port: target.port(),
        }),
        HeaderAddons::default(),
    );
    let mut header = Vec::new();
    let response = OutboundSession::new(account.clone(), request)
        .send_request(&mut header)
        .map_err(|_| TunUdpError::Wire)?;
    Ok((header, response))
}

pub(super) async fn open_vless(
    inner: RawIo,
    account: &Arc<Account>,
    target: &Destination,
    deadline: Instant,
    cancel: &CancellationToken,
    scope: Option<crate::ResolverScope>,
    authority: NetworkAuthority,
) -> Result<TunUdpConnection, TunUdpError> {
    let lease = inner
        .network_lease()
        .cloned()
        .ok_or(TunUdpError::Unsupported)?;
    let (header, response) = request_header(account, target)?;
    let mut io = GatedRawIo {
        inner,
        authority,
        lease,
        establishing: true,
        scope,
        #[cfg(feature = "transport-httpupgrade")]
        http_upgrade_prefix: bytes::Bytes::new(),
    };
    tokio::select! { biased;
        () = cancel.cancelled() => return Err(TunUdpError::Platform(PlatformNetworkError::Cancelled)),
        () = tokio::time::sleep_until(deadline.into()) => return Err(TunUdpError::Platform(PlatformNetworkError::DeadlineExceeded)),
        result = async { io.write_all(&header).await?; io.flush().await } => result?,
    }
    io.authority
        .publish_candidate(&io.lease)
        .map_err(|error| TunUdpError::Platform(PlatformNetworkError::NetworkAdmission(error)))?;
    io.establishing = false;
    Ok(RuntimeUdpConnection::Raw {
        io: Box::new(io),
        response,
    }
    .into())
}

pub(super) fn map_carrier_failure(failure: crate::vless_raw_state::VlessRawFailure) -> TunUdpError {
    match failure.kind {
        crate::VlessRawFailureKind::Cancelled => TunUdpError::Dispatch(TcpDispatchError::Cancelled),
        crate::VlessRawFailureKind::Deadline => {
            TunUdpError::Dispatch(TcpDispatchError::DeadlineExceeded)
        }
        crate::VlessRawFailureKind::Platform(error) => TunUdpError::Platform(error),
        _ => TunUdpError::Wire,
    }
}

pub(super) async fn open_trojan(
    endpoint: &TrojanEndpoint,
    logical: &Destination,
    deadline: Instant,
    cancel: &CancellationToken,
    scope: Option<crate::ResolverScope>,
    authority: NetworkAuthority,
) -> Result<TunUdpConnection, TunUdpError> {
    let facts = Arc::new(crate::vless_raw_state::RawSessionFacts::new());
    facts.update(|state| {
        state.security = Some(crate::VlessRawSecurity::Tls);
        state.body_mode = Some(crate::VlessRawBodyMode::Plain);
    });
    let io = endpoint
        .connect(deadline, cancel, &facts, scope)
        .await
        .map_err(map_carrier_failure)?;
    let lease = io
        .network_lease()
        .cloned()
        .ok_or(TunUdpError::Unsupported)?;
    let authentication =
        crate::trojan_protocol::PasswordHash::from_wire_bytes(*endpoint.authentication())
            .map_err(|_| TunUdpError::Wire)?;
    let association =
        crate::trojan_udp::wire_destination(logical).map_err(|_| TunUdpError::Wire)?;
    Ok(RuntimeUdpConnection::Trojan {
        io: Box::new(GatedRawIo {
            inner: io,
            authority,
            lease,
            establishing: false,
            scope,
            #[cfg(feature = "transport-httpupgrade")]
            http_upgrade_prefix: bytes::Bytes::new(),
        }),
        authentication,
        association,
    }
    .into())
}

#[cfg(feature = "experimental-vless-raw-async")]
pub(super) async fn open_native_trojan(
    endpoint: &crate::vless_raw_native::RawEndpoint,
    outbound_tag: &str,
    logical: &Destination,
    deadline: Instant,
    cancel: &CancellationToken,
    scope: Option<crate::ResolverScope>,
    log_runtime: &Arc<crate::LogRuntime>,
) -> Result<TunUdpConnection, TunUdpError> {
    let facts = Arc::new(crate::vless_raw_state::RawSessionFacts::new());
    let ready = endpoint
        .open_trojan_udp_carrier(deadline, cancel, facts, scope)
        .await
        .map_err(map_carrier_failure)?;
    let authentication =
        crate::trojan_protocol::PasswordHash::from_wire_bytes(ready.authentication)
            .map_err(|_| TunUdpError::Wire)?;
    let association =
        crate::trojan_udp::wire_destination(logical).map_err(|_| TunUdpError::Wire)?;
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

#[cfg(feature = "transport-httpupgrade")]
pub(super) async fn open_http_upgrade(
    endpoint: &crate::vless_raw_native::RawEndpoint,
    account: &Arc<Account>,
    target: &Destination,
    deadline: Instant,
    cancellation: &CancellationToken,
    scope: Option<crate::ResolverScope>,
    authority: NetworkAuthority,
) -> Result<TunUdpConnection, TunUdpError> {
    let facts = Arc::new(crate::vless_raw_state::RawSessionFacts::new());
    let inner = endpoint
        .connect(deadline, cancellation, &facts, scope)
        .await
        .map_err(|error| match error.kind {
            crate::VlessRawFailureKind::Cancelled => {
                TunUdpError::Dispatch(TcpDispatchError::Cancelled)
            }
            crate::VlessRawFailureKind::Deadline => {
                TunUdpError::Dispatch(TcpDispatchError::DeadlineExceeded)
            }
            crate::VlessRawFailureKind::Platform(error) => TunUdpError::Platform(error),
            _ => TunUdpError::Wire,
        })?;
    let lease = inner
        .network_lease()
        .cloned()
        .ok_or(TunUdpError::Unsupported)?;
    let mut io = GatedRawIo {
        inner,
        authority,
        lease,
        scope,
        establishing: true,
        http_upgrade_prefix: bytes::Bytes::new(),
    };
    let client = endpoint
        .http_upgrade_client()
        .ok_or(TunUdpError::Unsupported)?;
    let (header, response) = request_header(account, target)?;
    let upgrade = async {
        let (sent, prefix) = client.exchange(&mut io, &header).await?;
        io.http_upgrade_prefix = prefix;
        let remainder = header.get(sent..).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "HTTPUpgrade header offset out of bounds",
            )
        })?;
        io.write_all(remainder).await?;
        io.flush().await
    };
    tokio::select! {
        biased;
        () = cancellation.cancelled() => return Err(TunUdpError::Dispatch(TcpDispatchError::Cancelled)),
        () = tokio::time::sleep_until(deadline.into()) => return Err(TunUdpError::Dispatch(TcpDispatchError::DeadlineExceeded)),
        result = upgrade => result?,
    }
    io.authority
        .publish_candidate(&io.lease)
        .map_err(|error| TunUdpError::Platform(PlatformNetworkError::NetworkAdmission(error)))?;
    io.establishing = false;
    Ok(RuntimeUdpConnection::Raw {
        io: Box::new(io),
        response,
    }
    .into())
}

pub(super) fn vmess_request(
    uuid: [u8; 16],
    security: VmessWireSecurity,
    target: &Destination,
    ntp_clock: Option<&crate::ntp_sync::NtpClock>,
) -> Result<(Vec<u8>, BodyEncoder, ClientResponse), TunUdpError> {
    let destination = VmessDestination::new(
        match target.host() {
            Host::Ip(IpAddr::V4(address)) => VmessAddress::Ipv4(*address),
            Host::Ip(IpAddr::V6(address)) => VmessAddress::Ipv6(*address),
            Host::Domain(domain) => VmessAddress::Domain(domain.as_str().to_owned()),
        },
        target.port(),
    );
    let resolved = security.resolve();
    let timestamp_unix_secs = ntp_clock.map(|clock| clock.now_unix_ms().div_euclid(1000));
    ClientSession::new_configured(
        uuid,
        weneed_vmess_wire::ClientSessionConfig {
            security: resolved,
            command: VmessCommand::Udp,
            global_padding: resolved.is_aead(),
            auth_len: weneed_vmess_wire::VmessAuthLengthMode::Off,
            timestamp_unix_secs,
        },
        Some(&destination),
    )
    .map(ClientSession::into_parts)
    .map_err(|_| TunUdpError::Wire)
}

#[cfg(test)]
mod vmess_ntp_tests {
    use super::*;

    #[test]
    fn tun_udp_vmess_request_honors_ntp_clock_offset() {
        use weneed_vmess_wire::{AuthIdDecipher, AuthIdDecodeOutcome, cmd_key};

        let uuid = [0x42u8; 16];
        let target = Destination::new(
            weneed_routing_core::Network::Udp,
            Host::Ip(IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)),
            53,
        );
        let clock = crate::ntp_sync::NtpClock::new(true);
        let host_ms = crate::ntp_sync::system_now_unix_ms();
        clock.apply_sample(7_200_000, host_ms, 5);

        let (header, _, _) =
            vmess_request(uuid, VmessWireSecurity::Aes128Gcm, &target, Some(&clock))
                .expect("vmess_request with NTP clock must succeed");
        let auth_id: [u8; 16] = header[..16].try_into().expect("auth_id prefix");
        let decipher = AuthIdDecipher::from_cmd_key(&cmd_key(&uuid));

        let shifted_now = clock.now_unix_ms().div_euclid(1000);
        let unshifted_now = host_ms.div_euclid(1000);

        assert!(matches!(
            decipher.decode(&auth_id, shifted_now, 120),
            AuthIdDecodeOutcome::Matched { timestamp, .. } if timestamp.abs_diff(shifted_now) <= 5
        ));
        assert!(matches!(
            decipher.decode(&auth_id, unshifted_now, 120),
            AuthIdDecodeOutcome::TimestampOutOfWindow { .. }
        ));

        // Fallback when no NtpClock is provided uses host wall-clock timestamp.
        let (fallback_header, _, _) =
            vmess_request(uuid, VmessWireSecurity::Aes128Gcm, &target, None)
                .expect("vmess_request without NTP clock must succeed");
        let fallback_auth_id: [u8; 16] = fallback_header[..16].try_into().expect("auth_id prefix");
        assert!(matches!(
            decipher.decode(&fallback_auth_id, unshifted_now, 120),
            AuthIdDecodeOutcome::Matched { timestamp, .. } if timestamp.abs_diff(unshifted_now) <= 5
        ));
    }
}
