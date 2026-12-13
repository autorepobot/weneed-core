// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use weneed_config_adapter::InboundAccessControl;
use weneed_protocols::udp_hooks::{
    BoundServerDirectUdpSocket, InboundUdpOpenRequest, InboundUdpUser as ProtocolInboundUdpUser,
    ServerDirectUdpBindRequest, ServerProxyUdpAssociation, ServerProxyUdpOpenRequest,
    ServerUdpOutboundKind, ServerUdpRoutePlan, ServerUdpRouteRequest, TunIcmpEchoRequest,
    TunUdpDispatcher, TunUdpError, TunUdpFullConeOpen, TunUdpOpen, UdpDestinationOpenRequest,
    UdpFullConeOpenRequest, UdpRouteBucket, UdpRouteBucketRequest,
};
use weneed_reality_server_flight::CancellationToken;
use weneed_routing_core::{
    AddressSelector, Destination, EgressDecision, Host, Network, NetworkSelectionPlan, Resolver,
};
use weneed_tun_platform::tun_udp_adaptive::sleep_bounded_delay;

use super::dispatcher_open::{FullConeOpenRequest, InboundUdpUser, UdpOpenRequest};
use super::{Dispatcher, Endpoint};
use crate::TcpDispatchError;
use crate::native_socks_transport::NativeFuture;
use crate::routing_resolution::IngressRequest;
use crate::tcp_dispatcher::check_dispatch_lifetime;

enum IcmpEchoRouteAction {
    Proceed {
        outbound_index: usize,
        effective_dst_ip: IpAddr,
        network_selection: Option<Arc<NetworkSelectionPlan>>,
    },
    Reply(Option<Vec<u8>>),
    Drop,
}

struct DirectIcmpEchoTarget {
    idx: usize,
    dst_ip: IpAddr,
    route_network_selection: Option<Arc<NetworkSelectionPlan>>,
    timeout: Duration,
    deadline: Instant,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct ResolvedDirectIcmpDialParams {
    pub(crate) source_ip: Option<IpAddr>,
    pub(crate) bind_interface: Option<String>,
    pub(crate) routing_mark: Option<u32>,
    pub(crate) routing_table: Option<u32>,
}

pub(crate) fn resolve_direct_icmp_dial_params(
    outbound_platform: &crate::PlatformNetwork,
    route_network_selection: Option<&NetworkSelectionPlan>,
    explicit_source: Option<IpAddr>,
    dst_ip: IpAddr,
) -> io::Result<ResolvedDirectIcmpDialParams> {
    let dst_ip = dst_ip.to_canonical();
    let (resolved_source, _needs_freebind) =
        outbound_platform.resolve_outbound_bind_source(explicit_source, dst_ip.is_ipv4());
    let (bind_interface, source_ip) = outbound_platform.resolve_icmp_bind_target(
        route_network_selection,
        resolved_source,
        dst_ip,
    )?;
    #[cfg(target_os = "linux")]
    let linux_mark = outbound_platform
        .linux_dial()
        .and_then(|l| (l.routing_mark != 0).then_some(l.routing_mark));
    #[cfg(not(target_os = "linux"))]
    let linux_mark: Option<u32> = None;
    let routing_mark = linux_mark.or_else(|| {
        outbound_platform
            .outbound_dial()
            .and_then(|d| (d.routing_mark != 0).then_some(d.routing_mark))
    });
    let routing_table = outbound_platform
        .outbound_dial()
        .and_then(|d| d.routing_table)
        .and_then(|t| u32::try_from(t).ok());
    Ok(ResolvedDirectIcmpDialParams {
        source_ip,
        bind_interface,
        routing_mark,
        routing_table,
    })
}

fn create_group_cancelled_direct_lease(
    orig_lease: Option<crate::PathLease>,
    group_cancel: crate::outbound_group::GroupCancellation,
    bucket_cancel: CancellationToken,
) -> Option<(crate::NetworkAuthority, crate::PathLease)> {
    let snapshot = crate::network_authority::NetworkSourceSnapshot {
        source_epoch: 1,
        accepted_sequence: 1,
        default_ipv4: Some(crate::network_authority::PathId(1)),
        paths: vec![crate::network_authority::NetworkPath::new(
            crate::network_authority::PathId(1),
            None,
        )],
        resolver_view: 1,
    };
    let auth = crate::NetworkAuthority::from_snapshot(snapshot).ok()?;
    let candidate = auth.begin_candidate().ok()?;
    let lease = auth.commit_candidate(candidate).ok()?;
    if group_cancel.is_cancelled()
        || orig_lease
            .as_ref()
            .is_some_and(crate::PathLease::is_cancelled)
    {
        auth.stop();
        return Some((auth, lease));
    }
    let watch_auth = auth.clone();
    tokio::spawn(async move {
        let orig_tok = orig_lease
            .as_ref()
            .map(crate::PathLease::cancellation_token);
        tokio::select! {
            () = bucket_cancel.cancelled() => watch_auth.stop(),
            () = group_cancel.cancelled() => watch_auth.stop(),
            () = async {
                if let Some(tok) = orig_tok.as_ref() {
                    tok.cancelled().await;
                } else {
                    std::future::pending::<()>().await;
                }
            } => watch_auth.stop(),
        }
        drop(orig_lease);
    });
    Some((auth, lease))
}

fn build_server_udp_ingress(
    request: &mut ServerUdpRouteRequest,
    capture_domain: Option<Box<str>>,
) -> IngressRequest {
    let mut ingress = IngressRequest {
        source: request.source,
        local_addr: request.local_addr,
        source_rewritten: request.source_rewritten,
        inbound: request.inbound.take(),
        capture_domain,
        ..Default::default()
    };
    match std::mem::replace(&mut request.user, ProtocolInboundUdpUser::None) {
        ProtocolInboundUdpUser::None => {}
        ProtocolInboundUdpUser::SocksOrHttp(name) => ingress.username = Some(name),
        ProtocolInboundUdpUser::AnyTls { account_id, name }
        | ProtocolInboundUdpUser::Hysteria2 { account_id, name } => {
            ingress.anytls_user = Some((account_id, name));
        }
        ProtocolInboundUdpUser::Trojan { account_id, name } => {
            ingress.trojan_user = Some((account_id, name));
        }
        ProtocolInboundUdpUser::Shadowsocks { account_id, name } => {
            ingress.shadowsocks_user = Some((account_id, name));
        }
        ProtocolInboundUdpUser::Vless {
            uuid,
            name,
            route_id,
        } => {
            ingress.vless_user = Some((uuid, name));
            ingress.route_id = route_id;
        }
        ProtocolInboundUdpUser::Vmess { uuid, name } => {
            ingress.vmess_user = Some((uuid, name));
        }
        ProtocolInboundUdpUser::Tuic { uuid, name } => {
            ingress.tuic_user = Some((uuid, name));
        }
        ProtocolInboundUdpUser::Wireguard { account_id, name } => {
            ingress.wireguard_user = Some((account_id, name));
        }
    }
    ingress
}

impl<R, S> Dispatcher<R, S>
where
    R: Resolver + Send + Sync + 'static,
    S: AddressSelector + Send + Sync + 'static,
{
    pub(super) fn emit_udp_route_accepted_log(
        &self,
        inbound_tag: &str,
        outbound_index: usize,
        source: Option<SocketAddr>,
        target: &Destination,
        audit_tags: &[Box<str>],
        matched_asn: Option<&str>,
    ) {
        if !self.log_runtime.access_enabled() || self.routes.has_log_runtime() {
            return;
        }
        let _ = self
            .routes
            .take_udp_access_meta(Some(outbound_index), source, inbound_tag);
        self.log_runtime.emit_access(&crate::AccessLogRecord {
            inbound_tag,
            outbound_tag: self.routes.outbound_tag_at(outbound_index),
            network: Network::Udp,
            source,
            target,
            action: "route",
            audit_tags,
            matched_asn,
            result: "accepted",
        });
    }

    pub(super) fn emit_udp_route_error_log(
        &self,
        inbound_tag: &str,
        source: Option<SocketAddr>,
        fallback_target: &Destination,
        err: TcpDispatchError,
    ) {
        if !self.log_runtime.access_enabled() || self.routes.has_log_runtime() {
            return;
        }
        let (action, result) = match err {
            TcpDispatchError::RouteRejected | TcpDispatchError::RouteDropped => {
                ("reject", "rejected")
            }
            TcpDispatchError::DnsIntercept => ("hijackDns", "hijacked"),
            _ => return,
        };
        let meta = self.routes.take_udp_access_meta(None, source, inbound_tag);
        let target = meta.as_ref().map_or(fallback_target, |m| &m.target);
        let audit_tags: &[Box<str>] = meta.as_ref().map_or(&[], |m| &m.audit_tags);
        let matched_asn = meta.as_ref().and_then(|m| m.matched_asn.as_deref());
        self.log_runtime.emit_access(&crate::AccessLogRecord {
            inbound_tag,
            outbound_tag: "",
            network: Network::Udp,
            source,
            target,
            action,
            audit_tags,
            matched_asn,
            result,
        });
    }

    fn open_full_cone_with_access_log<'a>(
        &'a self,
        req: FullConeOpenRequest<'a>,
    ) -> NativeFuture<'a, Result<TunUdpFullConeOpen, TunUdpError>> {
        let inbound_tag: Box<str> = req
            .inbound
            .as_deref()
            .map_or("", weneed_routing_core::InboundIdentity::tag)
            .into();
        let source = req.source;
        let logical_fallback = req.logical.clone();
        Box::pin(async move {
            let res = self.open_full_cone_inner(req).await;
            if self.log_runtime.access_enabled() && !self.routes.has_log_runtime() {
                match &res {
                    Ok(open) => {
                        let meta = self.routes.take_udp_access_meta(
                            Some(open.outbound_index),
                            source,
                            &inbound_tag,
                        );
                        let target = meta.as_ref().map_or(&logical_fallback, |m| &m.target);
                        let audit_tags: &[Box<str>] =
                            meta.as_ref().map_or(&[], |m| &m.audit_tags);
                        let matched_asn = meta.as_ref().and_then(|m| m.matched_asn.as_deref());
                        self.log_runtime.emit_access(&crate::AccessLogRecord {
                            inbound_tag: &inbound_tag,
                            outbound_tag: self.routes.outbound_tag_at(open.outbound_index),
                            network: Network::Udp,
                            source,
                            target,
                            action: "route",
                            audit_tags,
                            matched_asn,
                            result: "accepted",
                        });
                    }
                    Err(TunUdpError::Dispatch(err)) => {
                        self.emit_udp_route_error_log(
                            &inbound_tag,
                            source,
                            &logical_fallback,
                            *err,
                        );
                    }
                    Err(_) => {}
                }
            }
            res
        })
    }

    fn resolve_explicit_icmp_outbound_index(
        &self,
        idx: usize,
        req: &TunIcmpEchoRequest,
        logical: &Destination,
    ) -> Result<usize, TcpDispatchError> {
        match self.lookup_outbound_groups() {
            Some(groups) if groups.is_group(idx) => {
                let icmp_ingress = weneed_routing_core::IngressContext {
                    source: req.source,
                    inbound: req.inbound.as_deref(),
                    route_network: Some(weneed_routing_core::RouteNetwork::Icmp),
                    dscp: req.dscp,
                    ..weneed_routing_core::IngressContext::default()
                };
                groups
                    .resolve_outbound(idx, logical, &icmp_ingress)
                    .map(|(leaf_idx, _)| leaf_idx)
            }
            _ => Ok(idx),
        }
    }

    async fn plan_icmp_echo_route(
        &self,
        req: &mut TunIcmpEchoRequest,
        dst_ip: IpAddr,
        deadline: Instant,
        cancel: &CancellationToken,
    ) -> io::Result<IcmpEchoRouteAction> {
        let logical = Destination::new(Network::Udp, Host::Ip(dst_ip), 0);
        let plan_res = if let Some(idx) = req.explicit_outbound {
            match self.resolve_explicit_icmp_outbound_index(idx, req, &logical) {
                Ok(leaf_idx) => {
                    self.routes
                        .plan_explicit_outbound(leaf_idx, &logical, deadline, cancel)
                        .await
                }
                Err(err) => Err(err),
            }
        } else {
            self.routes
                .plan_scoped(
                    &logical,
                    deadline,
                    cancel,
                    None,
                    IngressRequest {
                        source: req.source,
                        inbound: req.inbound.take(),
                        wireguard_user: req.wireguard_user.take(),
                        route_network: Some(weneed_routing_core::RouteNetwork::Icmp),
                        dscp: req.dscp,
                        ..Default::default()
                    },
                )
                .await
        };
        match plan_res {
            Ok(plan) => {
                let effective_dst_ip = match plan.target.host() {
                    Host::Ip(ip) => ip.to_canonical(),
                    Host::Domain(_) => plan
                        .direct_targets
                        .as_ref()
                        .and_then(|targets| targets.first())
                        .map_or(dst_ip, |target| target.address.ip().to_canonical()),
                };
                Ok(IcmpEchoRouteAction::Proceed {
                    outbound_index: plan.outbound_index,
                    effective_dst_ip,
                    network_selection: plan.options.network_selection,
                })
            }
            Err(TcpDispatchError::RouteReply) => {
                let default_src = match dst_ip {
                    IpAddr::V4(_) => IpAddr::V4(Ipv4Addr::LOCALHOST),
                    IpAddr::V6(_) => IpAddr::V6(Ipv6Addr::LOCALHOST),
                };
                let src_ip = req
                    .source
                    .map(|addr| addr.ip().to_canonical())
                    .filter(|ip| ip.is_ipv4() == dst_ip.is_ipv4())
                    .unwrap_or(default_src);
                Ok(IcmpEchoRouteAction::Reply(
                    crate::routing_resolution::synthesize_icmp_echo_reply_payload(
                        src_ip,
                        dst_ip,
                        req.identifier,
                        req.sequence,
                        &req.payload,
                    ),
                ))
            }
            Err(TcpDispatchError::RouteRejected) => {
                if let Some(idx) = self.find_icmp_override_direct(dst_ip, req.explicit_outbound) {
                    Ok(IcmpEchoRouteAction::Proceed {
                        outbound_index: idx,
                        effective_dst_ip: dst_ip,
                        network_selection: None,
                    })
                } else {
                    self.apply_egress_reject_delay(
                        &logical,
                        req.explicit_outbound,
                        deadline,
                        cancel,
                    )
                    .await;
                    Ok(IcmpEchoRouteAction::Drop)
                }
            }
            Err(TcpDispatchError::EgressNat64Format) => Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "ICMP blocked by invalid NAT64 format",
            )),
            Err(TcpDispatchError::Cancelled) => {
                Err(io::Error::new(io::ErrorKind::Interrupted, "ICMP cancelled"))
            }
            // RouteDropped and any other non-actionable routing failure drop the ICMP echo.
            Err(_) => Ok(IcmpEchoRouteAction::Drop),
        }
    }

    async fn forward_direct_icmp_echo(
        &self,
        target: DirectIcmpEchoTarget,
        req: TunIcmpEchoRequest,
        cancel: &CancellationToken,
    ) -> io::Result<Option<Vec<u8>>> {
        let DirectIcmpEchoTarget {
            idx,
            dst_ip,
            route_network_selection,
            timeout,
            deadline,
        } = target;
        let outbound_netns = self.outbound_netns.get(idx).and_then(Option::as_deref);
        if self.active_tun_subnets.is_self_loop(outbound_netns, dst_ip) {
            return Err(io::Error::new(
                io::ErrorKind::AddrNotAvailable,
                "direct ICMP target blocked by active TUN self-loop guard",
            ));
        }
        if let Some(filter) = self.egress_filters.get(idx).and_then(Option::as_ref) {
            let (dec, delay) = InboundAccessControl::evaluate_egress_icmp(filter, dst_ip);
            match dec {
                EgressDecision::Allow => {}
                EgressDecision::InvalidNat64Format => {
                    return Err(io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        "direct ICMP target failed NAT64 format check",
                    ));
                }
                EgressDecision::Denied => {
                    sleep_bounded_delay(delay, Some(deadline), cancel).await;
                    return Ok(None);
                }
            }
        }
        let outbound_platform = self.outbound_platform(idx).clone();
        let explicit_source = self.dial_sources.get(idx).and_then(|s| s.for_address(dst_ip));
        let inbound_local_ip = weneed_protocols::udp_hooks::current_udp_inbound_local_addr()
            .map(|addr| addr.ip().to_canonical());
        let inbound_ctx = crate::platform_network::InboundSourceContext {
            client_peer_ip: req.source.map(|s| s.ip().to_canonical()),
            inbound_local_ip,
        };
        let dial_params = crate::platform_network::with_inbound_source_context(inbound_ctx, async {
            resolve_direct_icmp_dial_params(
                &outbound_platform,
                route_network_selection.as_deref(),
                explicit_source,
                dst_ip,
            )
        })
        .await?;
        #[cfg(target_os = "linux")]
        let linux_netns = outbound_platform.linux_dial().and_then(|l| l.netns.clone());
        let has_protect = outbound_platform.effective_protect_path().is_some();
        let id = req.identifier;
        let seq = req.sequence;
        let payload = req.payload;
        let join = tokio::task::spawn_blocking(move || {
            let op = move || {
                let protect_platform = outbound_platform.clone();
                let protect_cb =
                    has_protect.then_some(move |fd: i32| protect_platform.protect_unix_fd(fd));
                weneed_tun_tcp::send_icmp_echo_with_options(
                    dst_ip,
                    id,
                    seq,
                    &payload,
                    timeout,
                    weneed_tun_tcp::IcmpEchoDialOptions {
                        source_ip: dial_params.source_ip,
                        bind_interface: dial_params.bind_interface.as_deref(),
                        routing_mark: dial_params.routing_mark,
                        routing_table: dial_params.routing_table,
                    },
                    protect_cb,
                )
            };
            #[cfg(target_os = "linux")]
            if let Some(ns) = linux_netns.as_ref() {
                return ns.run(op);
            }
            op()
        });
        tokio::select! {
            biased;
            () = cancel.cancelled() => Err(io::Error::new(io::ErrorKind::Interrupted, "ICMP cancelled")),
            res = join => res.map_err(io::Error::other)?,
        }
    }

    async fn resolve_server_udp_outbound_kind(
        &self,
        index: usize,
        plan: &mut crate::routing_resolution::NativeRoutePlan,
        deadline: Instant,
        cancel: &CancellationToken,
    ) -> Result<ServerUdpOutboundKind, TunUdpError> {
        let endpoint = self.endpoints.get(index).ok_or(TunUdpError::Unsupported)?;
        match endpoint {
            Endpoint::Blackhole => Ok(ServerUdpOutboundKind::Blackhole),
            Endpoint::Unsupported => Err(TunUdpError::Unsupported),
            Endpoint::Direct => {
                let targets = plan.direct_targets.take().ok_or(TunUdpError::Unsupported)?;
                let dial_sources = self.dial_sources.get(index).copied().unwrap_or_default();
                let (real_remote, resolved_src) = self
                    .select_direct_udp_target(index, targets, None, deadline, cancel)
                    .await?;
                let resolved_bind_opt = dial_sources
                    .for_address(real_remote.ip())
                    .or(resolved_src);
                Ok(ServerUdpOutboundKind::Direct {
                    real_remote,
                    resolved_bind_opt,
                    route_network_selection: plan.options.network_selection.take(),
                    route_udp_noise: plan.options.udp_noise.take(),
                    udp_connect: plan.options.udp_connect == Some(true),
                })
            }
            _ => Ok(ServerUdpOutboundKind::Proxy {
                supports_multi_target: plan.options.udp_connect != Some(true)
                    && self
                        .outbound_supports_multi_target_udp
                        .get(index)
                        .copied()
                        .unwrap_or(false),
                assoc_mode: self
                    .outbound_udp_association_modes
                    .get(index)
                    .copied()
                    .unwrap_or_default(),
            }),
        }
    }
}

impl<R, S> TunUdpDispatcher for Dispatcher<R, S>
where
    R: Resolver + Send + Sync + 'static,
    S: AddressSelector + Send + Sync + 'static,
{
    fn group_selection_epoch(&self) -> u64 {
        self.lookup_outbound_groups()
            .map_or(0, |registry| registry.selection_epoch())
    }

    fn dns_hijack(&self) -> Option<crate::tun_dns::SocketDnsHijack> {
        self.routes.dns_hijack()
    }

    fn resolve_udp_route_bucket_req<'a>(
        &'a self,
        req: UdpRouteBucketRequest<'a>,
        cancel: &'a CancellationToken,
    ) -> NativeFuture<'a, Result<Option<UdpRouteBucket>, TunUdpError>> {
        let UdpRouteBucketRequest {
            logical,
            base_mapping,
            base_filtering,
            deadline,
            scope,
            source,
            inbound,
            wireguard_user,
            initial_payload,
            dscp,
        } = req;
        Box::pin(async move {
            let is_tun_like = inbound.as_ref().is_some_and(|id| {
                matches!(
                    id.protocol(),
                    weneed_routing_core::InboundProtocol::Tun
                        | weneed_routing_core::InboundProtocol::Tproxy
                        | weneed_routing_core::InboundProtocol::Redirect
                )
            });
            let udp_datagrams: [&[u8]; 1];
            let udp_slice: &[&[u8]] = match initial_payload {
                Some(bytes) if !bytes.is_empty() => {
                    udp_datagrams = [bytes];
                    &udp_datagrams
                }
                _ => &[],
            };
            let inbound_tag: Box<str> = inbound
                .as_deref()
                .map_or("", weneed_routing_core::InboundIdentity::tag)
                .into();
            let is_tproxy = inbound.as_deref().is_some_and(|id| {
                id.protocol() == weneed_routing_core::InboundProtocol::Tproxy
            });
            let plan = match self
                .routes
                .plan_route_only_with_udp_payload(
                    &logical,
                    deadline,
                    cancel,
                    scope,
                    IngressRequest {
                        source,
                        local_addr: weneed_protocols::udp_hooks::current_udp_inbound_local_addr(),
                        inbound,
                        wireguard_user,
                        inbound_domain: is_tun_like.then_some(false),
                        high_trust_domain: is_tun_like
                            .then(|| matches!(logical.host(), Host::Domain(_))),
                        dscp,
                        ..Default::default()
                    },
                    udp_slice,
                )
                .await
            {
                Ok(plan) => {
                    let _ = self.routes.take_udp_access_meta(
                        Some(plan.outbound_index),
                        source,
                        &inbound_tag,
                    );
                    plan
                }
                Err(err) => {
                    if matches!(
                        err,
                        TcpDispatchError::RouteRejected | TcpDispatchError::RouteDropped
                    ) || (matches!(err, TcpDispatchError::DnsIntercept) && !is_tproxy)
                    {
                        self.emit_udp_route_error_log(&inbound_tag, source, &logical, err);
                    }
                    return Err(TunUdpError::Dispatch(err));
                }
            };
            let (mapping, filtering) = plan
                .options
                .udp_nat
                .unwrap_or_default()
                .resolve(base_mapping, base_filtering);
            Ok(Some(UdpRouteBucket {
                outbound_index: plan.outbound_index,
                mapping,
                filtering,
            }))
        })
    }

    fn open<'a>(
        &'a self,
        target: SocketAddr,
        deadline: Instant,
        cancel: &'a CancellationToken,
    ) -> NativeFuture<'a, Result<TunUdpOpen, TunUdpError>> {
        self.open_destination(
            target,
            Destination::new(Network::Udp, Host::Ip(target.ip().to_canonical()), target.port()),
            deadline,
            cancel,
            None,
            None,
        )
    }

    fn open_destination<'a>(
        &'a self,
        _original: SocketAddr,
        logical: Destination,
        deadline: Instant,
        cancel: &'a CancellationToken,
        scope: Option<crate::ResolverScope>,
        source: Option<SocketAddr>,
    ) -> NativeFuture<'a, Result<TunUdpOpen, TunUdpError>> {
        let mut req = UdpOpenRequest::new(logical, deadline, cancel);
        req.scope = scope;
        req.source = source;
        self.open_inner(req)
    }

    fn open_destination_req<'a>(
        &'a self,
        req: UdpDestinationOpenRequest<'a>,
        cancel: &'a CancellationToken,
    ) -> NativeFuture<'a, Result<TunUdpOpen, TunUdpError>> {
        let mut open = UdpOpenRequest::new(req.logical, req.deadline, cancel);
        open.scope = req.scope;
        open.source = req.source;
        open.inbound = req.inbound;
        open.initial_payload = req.initial_payload;
        open.dscp = req.dscp;
        self.open_inner(open)
    }

    fn open_inbound_udp<'a>(
        &'a self,
        req: InboundUdpOpenRequest<'a>,
        cancel: &'a CancellationToken,
    ) -> NativeFuture<'a, Result<TunUdpOpen, TunUdpError>> {
        let mut open = UdpOpenRequest::new(req.logical, req.deadline, cancel);
        open.scope = req.scope;
        open.source = req.source;
        open.inbound = req.inbound;
        open.unassigned_host = req.unassigned_host;
        open.initial_payload = req.initial_payload;
        open.dscp = req.dscp;
        open.inbound_user = match req.user {
            ProtocolInboundUdpUser::None | ProtocolInboundUdpUser::SocksOrHttp(_) => None,
            ProtocolInboundUdpUser::AnyTls { account_id, name }
            | ProtocolInboundUdpUser::Hysteria2 { account_id, name } => {
                Some(InboundUdpUser::AnyTls(account_id, name))
            }
            ProtocolInboundUdpUser::Trojan { account_id, name } => {
                Some(InboundUdpUser::Trojan(account_id, name))
            }
            ProtocolInboundUdpUser::Shadowsocks { account_id, name } => {
                Some(InboundUdpUser::Shadowsocks(account_id, name))
            }
            ProtocolInboundUdpUser::Vless {
                uuid,
                name,
                route_id,
            } => Some(InboundUdpUser::Vless(uuid, name, route_id)),
            ProtocolInboundUdpUser::Vmess { uuid, name } => {
                Some(InboundUdpUser::Vmess(uuid, name))
            }
            #[cfg(feature = "transport-tuic")]
            ProtocolInboundUdpUser::Tuic { uuid, name } => Some(InboundUdpUser::Tuic(uuid, name)),
            #[cfg(not(feature = "transport-tuic"))]
            ProtocolInboundUdpUser::Tuic { .. } => None,
            ProtocolInboundUdpUser::Wireguard { account_id, name } => {
                Some(InboundUdpUser::Wireguard(account_id, name))
            }
        };
        self.open_inner(open)
    }

    fn open_outbound_index<'a>(
        &'a self,
        outbound_index: usize,
        logical: Destination,
        deadline: Instant,
        cancel: &'a CancellationToken,
    ) -> NativeFuture<'a, Result<TunUdpOpen, TunUdpError>> {
        let mut req = UdpOpenRequest::new(logical, deadline, cancel);
        req.explicit_outbound = Some(outbound_index);
        self.open_inner(req)
    }

    fn open_outbound_index_scoped<'a>(
        &'a self,
        outbound_index: usize,
        logical: Destination,
        deadline: Instant,
        cancel: &'a CancellationToken,
        scope: Option<crate::ResolverScope>,
        source: Option<SocketAddr>,
    ) -> NativeFuture<'a, Result<TunUdpOpen, TunUdpError>> {
        let mut req = UdpOpenRequest::new(logical, deadline, cancel);
        req.scope = scope;
        req.source = source;
        req.explicit_outbound = Some(outbound_index);
        self.open_inner(req)
    }

    fn open_outbound_index_scoped_multi<'a>(
        &'a self,
        outbound_index: usize,
        logical: Destination,
        allow_multi_target: bool,
        deadline: Instant,
        cancel: &'a CancellationToken,
        scope: Option<crate::ResolverScope>,
        source: Option<SocketAddr>,
    ) -> NativeFuture<'a, Result<TunUdpOpen, TunUdpError>> {
        let mut req = UdpOpenRequest::new(logical, deadline, cancel);
        req.scope = scope;
        req.source = source;
        req.explicit_outbound = Some(outbound_index);
        req.allow_multi_target = allow_multi_target;
        self.open_inner(req)
    }

    fn open_full_cone_udp<'a>(
        &'a self,
        self_arc: Arc<dyn TunUdpDispatcher>,
        req: UdpFullConeOpenRequest<'a>,
        cancel: &'a CancellationToken,
    ) -> NativeFuture<'a, Result<TunUdpFullConeOpen, TunUdpError>> {
        self.open_full_cone_with_access_log(FullConeOpenRequest {
            self_arc,
            logical: req.logical,
            raw_target: req.raw_target,
            base_mapping: req.mapping,
            base_filtering: req.filtering,
            deadline: req.deadline,
            cancel,
            scope: req.scope,
            source: req.source,
            inbound: req.inbound,
            wireguard_user: req.wireguard_user,
            dns: req.dns,
            initial_payload: req.initial_payload,
            dscp: req.dscp,
        })
    }

    fn resolve_direct_targets<'a>(
        &'a self,
        outbound_index: usize,
        logical: Destination,
        deadline: Instant,
        cancel: &'a CancellationToken,
        scope: Option<crate::ResolverScope>,
        source: Option<SocketAddr>,
        inbound: Option<Arc<weneed_routing_core::InboundIdentity>>,
    ) -> NativeFuture<'a, Result<Vec<crate::tcp_dispatcher::DirectSocketTarget>, TunUdpError>> {
        Box::pin(async move {
            check_dispatch_lifetime(deadline, cancel).map_err(TunUdpError::Dispatch)?;
            match self
                .routes
                .plan_scoped(
                    &logical,
                    deadline,
                    cancel,
                    scope,
                    IngressRequest {
                        source,
                        inbound,
                        ..Default::default()
                    },
                )
                .await
            {
                Ok(plan) => {
                    if let Some(targets) = plan.direct_targets {
                        return Ok(targets);
                    }
                    if matches!(self.endpoints.get(plan.outbound_index), Some(Endpoint::Blackhole)) {
                        return Err(TunUdpError::Dispatch(TcpDispatchError::RouteRejected));
                    }
                }
                Err(TcpDispatchError::RouteRejected) => {
                    self.apply_egress_reject_delay(&logical, None, deadline, cancel)
                        .await;
                    return Err(TunUdpError::Dispatch(TcpDispatchError::RouteRejected));
                }
                Err(err) => return Err(TunUdpError::Dispatch(err)),
            }
            let plan = self
                .routes
                .plan_explicit_outbound(outbound_index, &logical, deadline, cancel)
                .await
                .map_err(TunUdpError::Dispatch)?;
            plan.direct_targets
                .ok_or(TunUdpError::Dispatch(TcpDispatchError::DnsNoAddress))
        })
    }

    fn forward_icmp_echo<'a>(
        &'a self,
        mut req: TunIcmpEchoRequest,
        cancel: &'a CancellationToken,
    ) -> NativeFuture<'a, io::Result<Option<Vec<u8>>>> {
        Box::pin(async move {
            let dst_ip = req.dst_ip.to_canonical();
            let timeout = req.timeout.max(Duration::from_millis(1));
            let deadline = Instant::now() + timeout;
            let (idx, effective_dst_ip, route_network_selection) = match self
                .plan_icmp_echo_route(&mut req, dst_ip, deadline, cancel)
                .await?
            {
                IcmpEchoRouteAction::Proceed {
                    outbound_index,
                    effective_dst_ip,
                    network_selection,
                } => (outbound_index, effective_dst_ip, network_selection),
                IcmpEchoRouteAction::Reply(payload) => return Ok(payload),
                IcmpEchoRouteAction::Drop => return Ok(None),
            };
            let endpoint = self
                .endpoints
                .get(idx)
                .ok_or_else(|| io::Error::new(io::ErrorKind::Unsupported, "unknown outbound"))?;
            let res = match endpoint {
                Endpoint::Blackhole => return Ok(None),
                #[cfg(feature = "experimental-vless-raw-async")]
                Endpoint::Wireguard(ep) => ep
                    .ping(
                        effective_dst_ip,
                        req.identifier,
                        req.sequence,
                        req.payload.clone(),
                        timeout,
                    )
                    .await
                    .map(|_| Some(req.payload)),
                Endpoint::Direct => {
                    self.forward_direct_icmp_echo(
                        DirectIcmpEchoTarget {
                            idx,
                            dst_ip: effective_dst_ip,
                            route_network_selection,
                            timeout,
                            deadline,
                        },
                        req,
                        cancel,
                    )
                    .await
                }
                _ => {
                    return Err(io::Error::new(
                        io::ErrorKind::Unsupported,
                        "ICMP echo forwarding is only supported on direct, wireguard, or blackhole outbounds",
                    ));
                }
            };
            if let Some(groups) = self.lookup_outbound_groups() {
                match &res {
                    Ok(Some(_)) => groups.record_icmp_result(idx, true),
                    Err(err)
                        if !matches!(
                            err.kind(),
                            io::ErrorKind::Interrupted | io::ErrorKind::PermissionDenied
                        ) =>
                    {
                        groups.record_icmp_result(idx, false);
                    }
                    _ => {}
                }
            }
            res
        })
    }

    fn plan_server_udp_route<'a>(
        &'a self,
        mut request: ServerUdpRouteRequest,
        cancel: &'a CancellationToken,
    ) -> NativeFuture<'a, Result<Option<ServerUdpRoutePlan>, TunUdpError>> {
        Box::pin(async move {
            check_dispatch_lifetime(request.deadline, cancel).map_err(TunUdpError::Dispatch)?;
            let inbound_tag: Box<str> = request
                .inbound
                .as_deref()
                .map_or("", weneed_routing_core::InboundIdentity::tag)
                .into();
            let capture_domain = request
                .capture_domain
                .take()
                .or_else(|| self.inbound_capture_domain(request.inbound.as_deref()));
            let ingress = build_server_udp_ingress(&mut request, capture_domain);
            let udp_datagrams: [&[u8]; 1];
            let udp_slice: &[&[u8]] = match request.initial_payload.as_deref() {
                Some(bytes) if !bytes.is_empty() => {
                    udp_datagrams = [bytes];
                    &udp_datagrams
                }
                _ => &[],
            };
            let mut plan = match self
                .routes
                .plan_scoped_with_sniff(
                    &request.logical,
                    request.deadline,
                    cancel,
                    request.scope,
                    ingress,
                    crate::routing_resolution::InitialSniffInput::Udp(udp_slice),
                )
                .await
            {
                Ok(plan) => plan,
                Err(TcpDispatchError::RouteDropped) => {
                    self.emit_udp_route_error_log(
                        &inbound_tag,
                        request.source,
                        &request.logical,
                        TcpDispatchError::RouteDropped,
                    );
                    return Err(TunUdpError::Dispatch(TcpDispatchError::RouteDropped));
                }
                Err(TcpDispatchError::RouteRejected) => {
                    self.emit_udp_route_error_log(
                        &inbound_tag,
                        request.source,
                        &request.logical,
                        TcpDispatchError::RouteRejected,
                    );
                    self.apply_egress_reject_delay(
                        &request.logical,
                        None,
                        request.deadline,
                        cancel,
                    )
                    .await;
                    return Err(TunUdpError::Dispatch(TcpDispatchError::RouteRejected));
                }
                Err(e) => {
                    self.emit_udp_route_error_log(&inbound_tag, request.source, &request.logical, e);
                    return Err(TunUdpError::Dispatch(e));
                }
            };
            if plan.target.port() == 0 {
                return Err(TunUdpError::Dispatch(TcpDispatchError::InvalidDestination));
            }
            self.emit_udp_route_accepted_log(
                &inbound_tag,
                plan.outbound_index,
                request.source,
                &plan.target,
                &plan.audit_tags,
                plan.matched_asn.as_deref(),
            );
            let (mapping, filtering) = plan
                .options
                .udp_nat
                .unwrap_or_default()
                .resolve(request.base_mapping, request.base_filtering);
            let index = plan.outbound_index;
            self.record_server_group_cancel(index, request.source, plan.group_cancel.take());
            let bucket = UdpRouteBucket {
                outbound_index: index,
                mapping,
                filtering,
            };
            let outbound_kind = self
                .resolve_server_udp_outbound_kind(index, &mut plan, request.deadline, cancel)
                .await?;
            Ok(Some(ServerUdpRoutePlan {
                bucket,
                effective_target: plan.target,
                outbound_kind,
                resolver_scope: plan.resolver_scope,
                udp_timeout_secs_override: plan.options.udp_timeout_secs,
                udp_disable_domain_unmapping: plan.options.udp_disable_domain_unmapping
                    == Some(true),
            }))
        })
    }

    fn bind_server_direct_udp_socket<'a>(
        &'a self,
        request: ServerDirectUdpBindRequest,
        cancel: &'a CancellationToken,
    ) -> NativeFuture<'a, Result<BoundServerDirectUdpSocket, TunUdpError>> {
        Box::pin(async move {
            let group_cancel =
                self.lookup_recent_server_group_cancel(request.outbound_index, request.source);
            if group_cancel
                .as_ref()
                .is_some_and(crate::outbound_group::GroupCancellation::is_cancelled)
            {
                return Err(TunUdpError::Dispatch(TcpDispatchError::Cancelled));
            }
            let outbound_platform = self.outbound_platform(request.outbound_index).clone();
            let egress_filter = self
                .egress_filters
                .get(request.outbound_index)
                .and_then(Clone::clone);
            let permit = outbound_platform
                .reserve_outbound_socket()
                .map_err(TunUdpError::Platform)?;
            let bind_ip = request.resolved_bind_opt.unwrap_or_else(|| {
                if request.real_remote.is_ipv6() {
                    IpAddr::V6(Ipv6Addr::UNSPECIFIED)
                } else {
                    IpAddr::V4(Ipv4Addr::UNSPECIFIED)
                }
            });
            let selected_udp_platform = outbound_platform.select_udp_outbound_platform(
                request.route_network_selection.as_deref(),
                request.real_remote.ip(),
            );
            let inbound_ctx = crate::platform_network::InboundSourceContext {
                client_peer_ip: request.source.map(|s| s.ip().to_canonical()),
                inbound_local_ip: None,
            };
            let (std_sock, lease) = crate::platform_network::with_inbound_source_context(
                inbound_ctx,
                async {
                    selected_udp_platform.create_bound_udp_with_options_for_target(
                        crate::PlatformNetworkPurpose::FreedomUdp,
                        SocketAddr::new(bind_ip, 0),
                        request.real_remote.is_ipv6().then_some(true),
                        false,
                        None,
                        None,
                        request.deadline,
                        cancel,
                        Some(request.real_remote.ip()),
                    )
                },
            )
            .await
            .map_err(TunUdpError::Platform)?;
            std_sock.set_nonblocking(true)?;
            let socket = Arc::new(tokio::net::UdpSocket::from_std(std_sock)?);
            let udp_noise = outbound_platform
                .effective_udp_noise(true, request.route_udp_noise.as_deref())
                .map(crate::anti_dpi::UdpNoiseSender::new);
            let (authority, lease) = if let Some(gc) = group_cancel {
                if let Some((auth, gc_lease)) =
                    create_group_cancelled_direct_lease(lease, gc, cancel.clone())
                {
                    (Some(auth), Some(gc_lease))
                } else {
                    (Some(outbound_platform.network_authority().clone()), None)
                }
            } else {
                (Some(outbound_platform.network_authority().clone()), lease)
            };
            Ok(BoundServerDirectUdpSocket {
                socket,
                lease,
                permit,
                authority,
                egress_filter,
                udp_noise,
            })
        })
    }

    fn is_self_loop_for_outbound(&self, outbound_index: usize, ip: IpAddr) -> bool {
        let outbound_netns = self
            .outbound_netns
            .get(outbound_index)
            .and_then(Option::as_deref);
        self.active_tun_subnets.is_self_loop(outbound_netns, ip)
    }

    fn open_server_proxy_udp_association<'a>(
        &'a self,
        req: ServerProxyUdpOpenRequest,
        cancel: &'a CancellationToken,
    ) -> NativeFuture<'a, Result<ServerProxyUdpAssociation, TunUdpError>> {
        let ServerProxyUdpOpenRequest {
            outbound_index,
            logical: target,
            allow_multi_target,
            deadline,
            scope,
            source,
        } = req;
        Box::pin(async move {
            let supports_mt = allow_multi_target
                && self
                    .outbound_supports_multi_target_udp
                    .get(outbound_index)
                    .copied()
                    .unwrap_or(false);
            let open = self
                .open_outbound_index_scoped_multi(
                    outbound_index,
                    target,
                    supports_mt,
                    deadline,
                    cancel,
                    scope,
                    source,
                )
                .await?;
            let Some(conn) = open.connection else {
                return Ok(ServerProxyUdpAssociation::Blackhole);
            };
            if supports_mt {
                match conn.try_into_multi_target() {
                    Ok((reader, writer)) => Ok(ServerProxyUdpAssociation::MultiTarget {
                        reader,
                        writer,
                        stream: open.stream,
                    }),
                    Err(single) => {
                        let (reader, writer) = single.split();
                        Ok(ServerProxyUdpAssociation::SingleTarget {
                            reader,
                            writer,
                            stream: open.stream,
                        })
                    }
                }
            } else {
                let (reader, writer) = conn.split();
                Ok(ServerProxyUdpAssociation::SingleTarget {
                    reader,
                    writer,
                    stream: open.stream,
                })
            }
        })
    }

    fn effective_udp_idle_timeout(
        &self,
        inbound_tag: Option<&str>,
        user_policy: Option<&str>,
        selected_outbound: Option<usize>,
    ) -> Option<Option<std::time::Duration>> {
        if !self.is_native {
            return None;
        }
        let inbound_policy = inbound_tag
            .and_then(|tag| self.inbound_policies.get(tag))
            .map(Box::as_ref);
        let outbound_policy = selected_outbound
            .and_then(|idx| self.outbound_policies.get(idx))
            .and_then(Option::as_deref);
        let merged = self.connection_policy.merge_session_policy(
            inbound_policy,
            user_policy,
            outbound_policy,
        );
        Some(
            (merged.udp_idle_timeout_secs > 0)
                .then(|| std::time::Duration::from_secs(merged.udp_idle_timeout_secs)),
        )
    }

    fn tighten_udp_idle_with_outbound(
        &self,
        base_idle: Option<std::time::Duration>,
        selected_outbound: usize,
    ) -> Option<std::time::Duration> {
        if !self.is_native {
            return base_idle;
        }
        let Some(out_name) = self
            .outbound_policies
            .get(selected_outbound)
            .and_then(Option::as_deref)
        else {
            return base_idle;
        };
        let Some(explicit_out) = self
            .connection_policy
            .profiles
            .get(out_name)
            .and_then(|p| p.explicit_udp_idle_secs)
        else {
            return base_idle;
        };
        let out_dur = std::time::Duration::from_secs(explicit_out.get());
        match base_idle {
            None => Some(out_dur),
            Some(base) => Some(base.min(out_dur)),
        }
    }

    fn inbound_has_explicit_udp_timeout(&self, inbound_tag: Option<&str>) -> bool {
        inbound_tag.is_some_and(|tag| self.inbound_explicit_udp_timeout.contains_key(tag))
    }

    fn new_unauth_inbound_udp_rate_limiter(
        &self,
        inbound_tag: Option<&str>,
    ) -> Option<Arc<weneed_protocols::connection_policy::PolicyRateLimiter>> {
        if !self.is_native {
            return None;
        }
        let inbound_policy = inbound_tag
            .and_then(|tag| self.inbound_policies.get(tag))
            .map(Box::as_ref);
        let values = self.connection_policy.inbound_values(inbound_policy, None);
        (values.rate_limit.upload_bytes_per_sec > 0
            || values.rate_limit.download_bytes_per_sec > 0)
            .then(|| {
                Arc::new(weneed_protocols::connection_policy::PolicyRateLimiter::new(
                    values.rate_limit,
                ))
            })
    }
}


#[cfg(test)]
#[path = "../unit_tests/inline/tun_udp_dispatcher_trait_tests.rs"]
mod udp_and_icmp_dispatch_tests;
