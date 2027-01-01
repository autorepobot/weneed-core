// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use weneed_config_adapter::InboundAccessControl;
use weneed_protocols::udp_hooks::{
    BoundServerDirectUdpSocket, PreopenedMultiTargetUdp, ServerDirectUdpBinding, ServerDirectUdpBindRequest,
    ServerProxyUdpAssociation, ServerUdpOutboundKind, ServerUdpRoutePlan, ServerUdpRouteRequest,
    IcmpEchoRequest, UdpDispatcher, UdpDispatchError, UdpFullConeOpen, UdpOpen,
    UdpDestinationOpenRequest, UdpDirectTargetsRequest, UdpFullConeOpenRequest,
    UdpIngressRoute, UdpOutboundOpenRequest, UdpRouteBucket, UdpRouteBucketRequest,
    UnaddressedMultiTargetUdpRequest,
};
use weneed_reality_server_flight::CancellationToken;
use weneed_routing_core::{
    AddressSelector, Destination, EgressDecision, Host, Network, NetworkSelectionPlan, Resolver,
};
use weneed_protocols::udp_association::sleep_bounded_delay;

use super::dispatcher_open::UdpOpenRequest;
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
    physical: Option<(crate::NetworkAuthority, crate::PathLease)>,
    group_cancel: crate::outbound_group::GroupCancellation,
    socket_cancel: CancellationToken,
) -> Result<(crate::NetworkAuthority, crate::PathLease), crate::NetworkAdmissionError> {
    // Preserve the actual binding for admission of later destinations.
    // Only a socket with no physical lease needs a cancellation-only owner.
    let (auth, lease) = if let Some(binding) = physical {
        binding
    } else {
        let auth = crate::NetworkAuthority::default();
        let lease = auth.commit_candidate(auth.begin_candidate()?)?;
        (auth, lease)
    };
    // Revocation can precede the owner's cancellation signal. Reject the
    // binding without racing that owner to publish the first cause.
    if lease.is_revoked() {
        return Ok((auth, lease));
    }
    let token = lease.cancellation_token();
    if socket_cancel.is_cancelled() || group_cancel.is_cancelled() {
        token.cancel();
        return Ok((auth, lease));
    }
    tokio::spawn(async move {
        tokio::select! {
            () = token.cancelled() => {}
            () = socket_cancel.cancelled() => token.cancel(),
            () = group_cancel.cancelled() => token.cancel(),
        }
    });
    Ok((auth, lease))
}

#[cfg(test)]
mod direct_lease_tests {
    use super::*;

    #[tokio::test]
    async fn a_revoked_origin_or_cancelled_bucket_cannot_publish_an_active_lease() {
        let authority = crate::NetworkAuthority::default();
        let original = authority
            .commit_candidate(authority.begin_candidate().expect("initial selection"))
            .expect("initial lease");
        let (entered, release) = original.arm_cancellation_probe_for_test();
        let owner = authority.clone();
        let worker = std::thread::spawn(move || authority.stop());
        entered.recv_timeout(std::time::Duration::from_secs(15)).expect("stop");
        assert!(!original.is_cancelled());
        let (physical, derived) = create_group_cancelled_direct_lease(
            Some((owner, original)), crate::outbound_group::GroupCancellation::default(), CancellationToken::new(),
        ).expect("derived lease");
        let rejected = derived.is_revoked();
        let early_signal = derived.is_cancelled();
        release.send(()).expect("signal lease");
        worker.join().expect("join stop");
        assert!(rejected);
        let history = physical.network_causal_events(0, crate::NETWORK_CAUSAL_EXPORT_LIMIT);
        let signal = history.events.iter().find(|event| {
            event.lease_id == Some(derived.id())
                && event.kind == crate::NetworkCausalEventKind::CancellationSignalled
        }).expect("authority cancellation event");
        assert_eq!(signal.cause, Some(crate::NetworkCancellationCause::ScopeStop));
        assert_eq!(
            (early_signal, signal.first_effective, derived.is_cancelled()),
            (false, Some(true), true),
            "group attachment must not signal a revoked lease ahead of its owner"
        );

        let bucket = CancellationToken::new();
        bucket.cancel();
        let (_auth, derived) = create_group_cancelled_direct_lease(
            None, crate::outbound_group::GroupCancellation::default(), bucket,
        ).expect("bucket lease");
        assert!(derived.is_revoked());
    }
}

fn build_server_udp_ingress(
    request: &mut ServerUdpRouteRequest,
    capture_domain: Option<Box<str>>,
) -> IngressRequest {
    let weneed_routing_core::InboundPrincipal { user, route_id } =
        std::mem::take(&mut request.principal);
    IngressRequest {
        source: request.source,
        local_addr: request.local_addr,
        source_rewritten: request.source_rewritten,
        inbound: request.inbound.take(),
        user,
        route_id,
        capture_domain,
        ..Default::default()
    }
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
        self_arc: Arc<dyn UdpDispatcher>,
        req: UdpFullConeOpenRequest<'a>,
        cancel: &'a CancellationToken,
    ) -> NativeFuture<'a, Result<UdpFullConeOpen, UdpDispatchError>> {
        let inbound_tag: Box<str> = req
            .inbound
            .as_deref()
            .map_or("", weneed_routing_core::InboundIdentity::tag)
            .into();
        let source = req.source;
        let logical_fallback = req.logical.clone();
        Box::pin(async move {
            let res = self.open_full_cone_inner(self_arc, req, cancel).await;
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
                    Err(UdpDispatchError::Dispatch(err)) => {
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
        req: &IcmpEchoRequest,
        logical: &Destination,
    ) -> Result<usize, TcpDispatchError> {
        match self.routes.outbound_groups() {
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
        req: &mut IcmpEchoRequest,
        dst_ip: IpAddr,
        deadline: Instant,
        cancel: &CancellationToken,
    ) -> io::Result<IcmpEchoRouteAction> {
        let logical = Destination::new(Network::Udp, Host::Ip(dst_ip), 0);
        let plan_res = if let Some(idx) = req.explicit_outbound {
            match self.resolve_explicit_icmp_outbound_index(idx, req, &logical) {
                Ok(leaf_idx) => {
                    self.routes
                        .plan_explicit_outbound(leaf_idx, &logical, deadline, cancel, None)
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
                        user: req.principal.user.take(),
                        route_id: req.principal.route_id,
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
        req: IcmpEchoRequest,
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
        weneed_protocols::udp_hooks::icmp_work::blocking_echo(cancel, deadline, move |window| {
            let op = || {
                // A namespace handoff and time spent in the blocking queue
                // cannot grant the packet a fresh timeout or a new authority.
                let timeout = match window {
                    Some(window) => match window.remaining()? {
                        Some(remaining) => remaining.min(timeout),
                        None => return Ok(None),
                    },
                    None => timeout,
                };
                let protect_platform = outbound_platform.clone();
                let protect_cb = has_protect.then_some(move |fd: i32| {
                    protect_platform.protect_unix_fd(fd)?;
                    if let Some(window) = window
                        && window.remaining()?.is_none()
                    {
                        return Err(io::Error::new(io::ErrorKind::TimedOut, "ICMP deadline elapsed"));
                    }
                    Ok(())
                });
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
        }).await
    }

    async fn resolve_server_udp_outbound_kind(
        &self,
        index: usize,
        plan: &mut crate::routing_resolution::NativeRoutePlan,
        deadline: Instant,
        cancel: &CancellationToken,
    ) -> Result<ServerUdpOutboundKind, UdpDispatchError> {
        let endpoint = self.udp_endpoint(index)?;
        match endpoint {
            Endpoint::Blackhole => Ok(ServerUdpOutboundKind::Blackhole),
            Endpoint::Direct => {
                let targets = plan.direct_targets.take().ok_or(UdpDispatchError::Unsupported)?;
                let (real_remote, binding) = self
                    .select_direct_udp_target(
                        index, targets, None, &plan.options, deadline, cancel,
                    )
                    .await?;
                Ok(ServerUdpOutboundKind::Direct {
                    real_remote,
                    binding: ServerDirectUdpBinding {
                        egress: binding,
                        group_cancel: plan.group_cancel.take().map(Arc::new),
                    },
                    route_udp_noise: plan.options.udp_noise.take(),
                    udp_connect: plan.options.udp_connect == Some(true),
                })
            }
            _ => Ok(ServerUdpOutboundKind::Proxy {
                group_cancel: plan.group_cancel.take().map(Arc::new),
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

impl<R, S> UdpDispatcher for Dispatcher<R, S>
where
    R: Resolver + Send + Sync + 'static,
    S: AddressSelector + Send + Sync + 'static,
{
    fn group_selection_epoch(&self) -> u64 {
        self.routes
            .outbound_groups()
            .map_or(0, crate::OutboundGroupRegistry::selection_epoch)
    }

    fn udp_policy_revision(&self) -> u64 {
        // Each source advances independently and never decreases within this
        // dispatcher. Addition retains changes even for a switch back to A.
        let mode = self.route_modes.as_deref().map_or(0, weneed_routing_core::RouteModeState::revision);
        self.live_routes.iter().fold(mode, |version, set| version.wrapping_add(set.version()))
    }

    fn udp_target_lease(
        &self,
        address: IpAddr,
    ) -> Result<Option<Arc<weneed_protocols::udp_hooks::UdpTargetLease>>, UdpDispatchError> {
        self.routes.fake_ip_registry().map_or(Ok(None), |registry| {
            weneed_protocols::udp_hooks::UdpTargetLease::observe(&registry, address)
        })
    }

    fn dns_hijack(&self) -> Option<crate::tun_dns::SocketDnsHijack> {
        self.routes.dns_hijack()
    }

    fn resolve_udp_route_bucket<'a>(
        &'a self,
        req: UdpRouteBucketRequest<'a>,
        cancel: &'a CancellationToken,
    ) -> NativeFuture<'a, Result<Option<UdpRouteBucket>, UdpDispatchError>> {
        let UdpRouteBucketRequest {
            logical,
            base_mapping,
            base_filtering,
            deadline,
            scope,
            source,
            inbound,
            principal,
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
            let weneed_routing_core::InboundPrincipal { user, route_id } = principal;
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
                        user,
                        route_id,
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
                    return Err(UdpDispatchError::Dispatch(err));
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

    fn open_destination<'a>(
        &'a self,
        req: UdpDestinationOpenRequest<'a>,
        cancel: &'a CancellationToken,
    ) -> NativeFuture<'a, Result<UdpOpen, UdpDispatchError>> {
        self.open_inner(UdpOpenRequest::Routed(req), cancel)
    }

    fn open_outbound_index<'a>(
        &'a self,
        req: UdpOutboundOpenRequest,
        cancel: &'a CancellationToken,
    ) -> NativeFuture<'a, Result<UdpOpen, UdpDispatchError>> {
        self.open_inner(UdpOpenRequest::Selected(req), cancel)
    }

    fn prepare_udp_route<'a>(
        &'a self,
        req: &'a UdpFullConeOpenRequest<'a>,
        cancel: &'a CancellationToken,
    ) -> NativeFuture<'a, Result<Option<UdpIngressRoute>, UdpDispatchError>> {
        Box::pin(async move { self.select_ingress_route(req, cancel, true).await.map(Some) })
    }

    fn open_routed_udp<'a>(
        &'a self,
        self_arc: Arc<dyn UdpDispatcher>,
        req: UdpFullConeOpenRequest<'a>,
        route: Option<Arc<UdpIngressRoute>>,
        cancel: &'a CancellationToken,
    ) -> NativeFuture<'a, Result<UdpFullConeOpen, UdpDispatchError>> {
        match route {
            Some(route) => Box::pin(self.open_selected_ingress(self_arc, req, route, cancel)),
            None => self.open_full_cone_udp(self_arc, req, cancel),
        }
    }

    fn open_full_cone_udp<'a>(
        &'a self,
        self_arc: Arc<dyn UdpDispatcher>,
        req: UdpFullConeOpenRequest<'a>,
        cancel: &'a CancellationToken,
    ) -> NativeFuture<'a, Result<UdpFullConeOpen, UdpDispatchError>> {
        self.open_full_cone_with_access_log(self_arc, req, cancel)
    }

    fn resolve_direct_targets<'a>(
        &'a self,
        req: UdpDirectTargetsRequest,
        cancel: &'a CancellationToken,
    ) -> NativeFuture<'a, Result<Vec<crate::tcp_dispatcher::DirectSocketTarget>, UdpDispatchError>> {
        let UdpDirectTargetsRequest {
            outbound_index,
            logical,
            deadline,
            scope,
            source,
            inbound,
        } = req;
        Box::pin(async move {
            check_dispatch_lifetime(deadline, cancel).map_err(UdpDispatchError::Dispatch)?;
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
                        return Err(UdpDispatchError::Dispatch(TcpDispatchError::RouteRejected));
                    }
                }
                Err(TcpDispatchError::RouteRejected) => {
                    self.apply_egress_reject_delay(&logical, None, deadline, cancel)
                        .await;
                    return Err(UdpDispatchError::Dispatch(TcpDispatchError::RouteRejected));
                }
                Err(err) => return Err(UdpDispatchError::Dispatch(err)),
            }
            let plan = self
                .routes
                .plan_explicit_outbound(outbound_index, &logical, deadline, cancel, scope)
                .await
                .map_err(UdpDispatchError::Dispatch)?;
            plan.direct_targets
                .ok_or(UdpDispatchError::Dispatch(TcpDispatchError::DnsNoAddress))
        })
    }

    fn forward_icmp_echo<'a>(
        &'a self,
        mut req: IcmpEchoRequest,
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
                Endpoint::Wireguard { endpoint: ep, .. } => ep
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
            if let Some(groups) = self.routes.outbound_groups() {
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
    ) -> NativeFuture<'a, Result<Option<ServerUdpRoutePlan>, UdpDispatchError>> {
        Box::pin(async move {
            check_dispatch_lifetime(request.deadline, cancel).map_err(UdpDispatchError::Dispatch)?;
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
                    return Err(UdpDispatchError::Dispatch(TcpDispatchError::RouteDropped));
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
                    return Err(UdpDispatchError::Dispatch(TcpDispatchError::RouteRejected));
                }
                Err(e) => {
                    self.emit_udp_route_error_log(&inbound_tag, request.source, &request.logical, e);
                    return Err(UdpDispatchError::Dispatch(e));
                }
            };
            if plan.target.port() == 0 {
                return Err(UdpDispatchError::Dispatch(TcpDispatchError::InvalidDestination));
            }
            self.project_packet_address(&mut plan, request.deadline, cancel).await?;
            if matches!(plan.target.host(), Host::Ip(ip) if self.is_fake_ip_for_dns(None, *ip)) {
                return Err(UdpDispatchError::Dispatch(TcpDispatchError::RouteRejected));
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
            // Explicit outbound opens still use their short-lived lookup.
            // A routed direct binding keeps the exact owner in its plan.
            self.record_server_group_cancel(index, request.source, plan.group_cancel.clone());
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
    ) -> NativeFuture<'a, Result<BoundServerDirectUdpSocket, UdpDispatchError>> {
        Box::pin(async move {
            let group_cancel = request.binding.group_cancel.as_deref();
            if group_cancel
                .is_some_and(crate::outbound_group::GroupCancellation::is_cancelled)
            {
                return Err(UdpDispatchError::Dispatch(TcpDispatchError::Cancelled));
            }
            let outbound_platform = self.outbound_platform(request.outbound_index).clone();
            let egress_filter = self
                .egress_filters
                .get(request.outbound_index)
                .and_then(Clone::clone);
            let permit = outbound_platform
                .reserve_outbound_socket()
                .map_err(UdpDispatchError::Platform)?;
            let bind_ip = request.binding.egress.source().unwrap_or_else(|| {
                if request.real_remote.is_ipv6() {
                    IpAddr::V6(Ipv6Addr::UNSPECIFIED)
                } else {
                    IpAddr::V4(Ipv4Addr::UNSPECIFIED)
                }
            });
            let selected_udp_platform = request.binding.egress.platform(&outbound_platform);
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
            .map_err(UdpDispatchError::Platform)?;
            std_sock.set_nonblocking(true)?;
            let socket = Arc::new(tokio::net::UdpSocket::from_std(std_sock)?);
            let udp_noise = outbound_platform
                .effective_udp_noise(true, request.route_udp_noise.as_deref())
                .map(crate::anti_dpi::UdpNoiseSender::new);
            let (authority, lease) = if let Some(gc) = group_cancel {
                let physical = lease.map(|lease| (outbound_platform.network_authority().clone(), lease));
                let (auth, linked) = create_group_cancelled_direct_lease(physical, gc.clone(), cancel.clone())
                    .map_err(|e| UdpDispatchError::Platform(crate::PlatformNetworkError::NetworkAdmission(e)))?;
                (Some(auth), Some(linked))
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
        mut req: UdpOutboundOpenRequest,
        cancel: &'a CancellationToken,
    ) -> NativeFuture<'a, Result<ServerProxyUdpAssociation, UdpDispatchError>> {
        Box::pin(async move {
            req.allow_multi_target &= self
                .outbound_supports_multi_target_udp
                .get(req.outbound_index)
                .copied()
                .unwrap_or(false);
            let supports_mt = req.allow_multi_target;
            let open = self.open_outbound_index(req, cancel).await?;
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

    fn try_open_unaddressed_multi_target_udp<'a>(
        &'a self,
        req: UnaddressedMultiTargetUdpRequest<'a>,
        cancel: &'a CancellationToken,
    ) -> NativeFuture<'a, Result<Option<PreopenedMultiTargetUdp>, UdpDispatchError>> {
        self.try_open_unaddressed_inner(req, cancel)
    }

    fn effective_udp_idle_timeout(
        &self,
        inbound_tag: Option<&str>,
        user_policy: Option<&str>,
        selected_outbound: Option<usize>,
    ) -> Option<Option<std::time::Duration>> {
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
#[path = "../unit_tests/inline/udp_dispatcher_trait_tests.rs"]
mod udp_and_icmp_dispatch_tests;
