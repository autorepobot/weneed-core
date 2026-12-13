// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! One scoped, bounded route/Freedom preparation transaction per native request.
//!
//! The pure router retains its ordered matching and original logical target.
//! Only DNS work establishes a resolver dependency; the physical owner consumes
//! that dependency at connect/publication or the final gRPC HEADERS gate.

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Instant;

#[cfg(test)]
use tokio::io::{AsyncRead, AsyncWrite};
use weneed_reality_server_flight::CancellationToken;
use weneed_routing_core::{
    AddressSelector, Destination, DnsQueryOptions, DnsResolverId, DomainName, Host,
    HostNetworkSnapshot, InboundIdentity, InboundUser, IngressContext, MatchTarget,
    NativeRouteRule, NeighborEntry, Network, RejectMethod, ResolveError, ResolveQuery, Resolver,
    RouteNetwork, RouteOptions, RouteResolution, RouteStepDriver, RouteStepOutcome, SharedRouteEnv,
    SniffOutcome, SniffRulePlan,
};

pub(crate) use weneed_protocols::sniffer;

use crate::config_driven_dns::reverse_mapping::ReverseMappingView;
#[cfg(test)]
use crate::prefixed_io::PrefixedIo;
use crate::server_resolution::ServerResolutionBackend;
use crate::tcp_dispatcher::{DirectSocketTarget, RoutedTcpTarget, check_dispatch_lifetime};
use crate::ws_resolution::ResolutionBlockingBridge;
use crate::{
    NetworkAuthority, PlatformNetworkError, ResolverScope, TcpDispatchError, TcpDispatcher,
};

pub(crate) struct NativeRoutePlan {
    pub(crate) outbound_index: usize,
    pub(crate) target: Destination,
    pub(crate) direct_targets: Option<Vec<DirectSocketTarget>>,
    pub(crate) resolver_scope: Option<ResolverScope>,
    pub(crate) dns_us: Option<u64>,
    pub(crate) matched_asn: Option<Box<str>>,
    pub(crate) group_cancel: Option<crate::GroupCancellation>,
    pub(crate) options: RouteOptions,
    #[cfg(feature = "tun-tcp")]
    pub(crate) audit_tags: Box<[Box<str>]>,
}

#[derive(Default)]
pub(crate) struct IngressRequest {
    pub(crate) source: Option<SocketAddr>,
    pub(crate) local_addr: Option<SocketAddr>,
    pub(crate) inbound: Option<Arc<InboundIdentity>>,
    pub(crate) username: Option<Box<str>>,
    pub(crate) anytls_user: Option<(Box<str>, Box<str>)>,
    pub(crate) trojan_user: Option<(Box<str>, Box<str>)>,
    pub(crate) vless_user: Option<([u8; 16], Box<str>)>,
    pub(crate) vmess_user: Option<([u8; 16], Box<str>)>,
    pub(crate) shadowsocks_user: Option<(Box<str>, Box<str>)>,
    pub(crate) tuic_user: Option<([u8; 16], Box<str>)>,
    pub(crate) wireguard_user: Option<(Box<str>, Box<str>)>,
    pub(crate) route_id: Option<u16>,
    pub(crate) inbound_domain: Option<bool>,
    pub(crate) inbound_target_unknown: bool,
    pub(crate) high_trust_domain: Option<bool>,
    pub(crate) source_rewritten: bool,
    pub(crate) route_network: Option<RouteNetwork>,
    pub(crate) http_attrs: Option<weneed_routing_core::HttpRequestAttrs>,
    pub(crate) capture_domain: Option<Box<str>>,
    pub(crate) dscp: Option<u8>,
}

fn build_inbound_user(ingress: &IngressRequest) -> Option<InboundUser<'_>> {
    ingress
        .anytls_user
        .as_ref()
        .map(|(account_id, name)| {
            if ingress.inbound.as_ref().is_some_and(|id| {
                id.protocol() == weneed_routing_core::InboundProtocol::Hysteria2
            }) {
                InboundUser::Hysteria2 {
                    account_id: account_id.as_ref(),
                    name: name.as_ref(),
                }
            } else {
                InboundUser::AnyTls {
                    account_id: account_id.as_ref(),
                    name: name.as_ref(),
                }
            }
        })
        .or_else(|| {
            ingress.trojan_user.as_ref().map(|(account_id, name)| {
                InboundUser::Trojan {
                    account_id: account_id.as_ref(),
                    name: name.as_ref(),
                }
            })
        })
        .or_else(|| {
            ingress
                .vless_user
                .as_ref()
                .map(|(uuid, name)| InboundUser::Vless {
                    uuid: *uuid,
                    name: name.as_ref(),
                })
        })
        .or_else(|| {
            ingress
                .vmess_user
                .as_ref()
                .map(|(uuid, name)| InboundUser::Vmess {
                    uuid: *uuid,
                    name: name.as_ref(),
                })
        })
        .or_else(|| {
            ingress
                .shadowsocks_user
                .as_ref()
                .map(|(account_id, name)| InboundUser::Shadowsocks {
                    account_id: account_id.as_ref(),
                    name: name.as_ref(),
                })
        })
        .or_else(|| {
            ingress
                .tuic_user
                .as_ref()
                .map(|(uuid, name)| InboundUser::Tuic {
                    uuid: *uuid,
                    name: name.as_ref(),
                })
        })
        .or_else(|| {
            ingress
                .wireguard_user
                .as_ref()
                .map(|(account_id, name)| InboundUser::Wireguard {
                    account_id: account_id.as_ref(),
                    name: name.as_ref(),
                })
        })
        .or_else(|| ingress.username.as_deref().map(InboundUser::Username))
}

pub(crate) enum InitialSniffInput<'a> {
    None,
    Tcp(&'a mut (dyn weneed_protocols::native_socks_transport::TcpSniffSource + 'a)),
    #[cfg(feature = "tun-tcp")]
    Udp(&'a [&'a [u8]]),
}

pub(crate) struct NativeRoutePlanner<R, S> {
    routes: Arc<TcpDispatcher<R, S>>,
    backend: ServerResolutionBackend,
    authority: NetworkAuthority,
    bridge: ResolutionBlockingBridge,
    allow_ipv6_direct: bool,
    dns_hijack: Option<crate::tun_dns::SocketDnsHijack>,
}

impl<R, S> NativeRoutePlanner<R, S>
where
    R: Resolver + 'static,
    S: AddressSelector + 'static,
{
    pub(crate) fn new(
        routes: impl Into<Arc<TcpDispatcher<R, S>>>,
        backend: ServerResolutionBackend,
        authority: NetworkAuthority,
        allow_ipv6_direct: bool,
    ) -> Self {
        let routes = routes.into();
        wire_shared_route_env(&backend, routes.ntp_clock());
        Self {
            routes,
            backend,
            authority,
            bridge: ResolutionBlockingBridge::default(),
            allow_ipv6_direct,
            dns_hijack: None,
        }
    }

    pub(crate) fn with_dns_hijack(
        mut self,
        dns_hijack: Option<crate::tun_dns::SocketDnsHijack>,
    ) -> Self {
        self.dns_hijack = dns_hijack;
        self
    }

    pub(crate) fn dns_hijack(&self) -> Option<crate::tun_dns::SocketDnsHijack> {
        self.dns_hijack.clone()
    }

    pub(crate) fn is_http_attrs_enabled(&self) -> bool {
        self.routes
            .native_router_rules()
            .and_then(|(rules, _)| NativeRouteRule::find_shared_route_env(rules))
            .is_some_and(|env| env.is_http_attrs_enabled())
    }

    pub(crate) async fn plan_scoped(
        &self,
        target: &Destination,
        deadline: Instant,
        cancellation: &CancellationToken,
        identity_scope: Option<ResolverScope>,
        ingress: IngressRequest,
    ) -> Result<NativeRoutePlan, TcpDispatchError> {
        self.plan_scoped_with_sniff(
            target,
            deadline,
            cancellation,
            identity_scope,
            ingress,
            InitialSniffInput::None,
        )
        .await
    }

    pub(crate) async fn plan_scoped_with_sniff<'a>(
        &self,
        target: &Destination,
        deadline: Instant,
        cancellation: &CancellationToken,
        identity_scope: Option<ResolverScope>,
        ingress: IngressRequest,
        sniff_input: InitialSniffInput<'a>,
    ) -> Result<NativeRoutePlan, TcpDispatchError> {
        let (tcp_sniff, udp_initial_datagrams): (
            Option<&'a mut (dyn weneed_protocols::native_socks_transport::TcpSniffSource + 'a)>,
            &[&[u8]],
        ) = match sniff_input {
            InitialSniffInput::None => (None, &[]),
            InitialSniffInput::Tcp(src) => (Some(src), &[]),
            #[cfg(feature = "tun-tcp")]
            InitialSniffInput::Udp(datagrams) => (None, datagrams),
        };
        self.plan_internal(
            PlanRequest {
                target,
                deadline,
                cancellation,
                identity_scope,
                ingress,
                udp_initial_datagrams,
                route_only: false,
            },
            tcp_sniff,
        )
        .await
    }

    /// Evaluates routing rules and outbound group selection without performing
    /// `direct` dial DNS resolution. Used for per-destination UDP NAT bucket
    /// classification so an existing EIM session never swallows packets matching
    /// a stricter route `udpNat` override or a different outbound.
    pub(crate) async fn plan_route_only_with_udp_payload(
        &self,
        target: &Destination,
        deadline: Instant,
        cancellation: &CancellationToken,
        identity_scope: Option<ResolverScope>,
        ingress: IngressRequest,
        udp_initial_datagrams: &[&[u8]],
    ) -> Result<NativeRoutePlan, TcpDispatchError> {
        self.plan_internal(
            PlanRequest {
                target,
                deadline,
                cancellation,
                identity_scope,
                ingress,
                udp_initial_datagrams,
                route_only: true,
            },
            None,
        )
        .await
    }

    async fn plan_internal<'a>(
        &self,
        request: PlanRequest<'_>,
        tcp_sniff: Option<&'a mut (dyn weneed_protocols::native_socks_transport::TcpSniffSource + 'a)>,
    ) -> Result<NativeRoutePlan, TcpDispatchError> {
        check_dispatch_lifetime(request.deadline, request.cancellation)?;
        wire_shared_route_env(&self.backend, self.routes.ntp_clock());
        if let Some(scope) = request.identity_scope {
            self.authority
                .publish_resolution(scope, ())
                .map_err(admission_error)?;
        }

        if let Some((rules, final_outbound)) = self.routes.native_router_rules() {
            return self
                .plan_with_native_rules(rules, final_outbound, request, tcp_sniff)
                .await;
        }
        self.plan_with_legacy_router(request).await
    }

    #[allow(
        clippy::too_many_lines,
        reason = "native rule evaluation coordinates ingress context, sniff/resolve steps, egress selection, and direct target resolution"
    )]
    async fn plan_with_native_rules<'a>(
        &self,
        rules: &[NativeRouteRule],
        final_outbound: Option<&str>,
        request: PlanRequest<'_>,
        tcp_sniff: Option<&'a mut (dyn weneed_protocols::native_socks_transport::TcpSniffSource + 'a)>,
    ) -> Result<NativeRoutePlan, TcpDispatchError> {
        let PlanRequest {
            target,
            deadline,
            cancellation,
            identity_scope,
            ingress,
            udp_initial_datagrams,
            route_only,
        } = request;
        let effective_scope = identity_scope.unwrap_or_else(|| self.authority.resolver_scope());
        let mut ingress_ctx = IngressContext {
            source: ingress.source,
            local_addr: ingress.local_addr,
            source_rewritten: ingress.source_rewritten,
            inbound: ingress.inbound.as_deref().or_else(|| self.routes.default_inbound()),
            inbound_domain: ingress.inbound_domain,
            inbound_target_unknown: ingress.inbound_target_unknown,
            user: build_inbound_user(&ingress),
            route_id: ingress.route_id,
            route_network: ingress.route_network,
            http_attrs: ingress.http_attrs.as_ref(),
            dscp: ingress.dscp,
            ..IngressContext::default()
        };
        let (resolved_target, fake_ip_restored) = self
            .routes
            .resolve_fake_ip_target_with_flag(target, &mut ingress_ctx)?;
        let mapped_domain = lookup_reverse_mapped_domain(
            &self.backend,
            resolved_target.as_ref(),
            ingress_ctx.source.map(|addr| addr.ip()),
            Some(effective_scope),
            ingress.capture_domain.as_deref(),
            ingress.inbound.as_deref(),
            ingress_ctx.user,
        );
        if mapped_domain.is_some() && ingress_ctx.inbound_domain.is_none() {
            ingress_ctx.inbound_domain = Some(false);
        }
        ingress_ctx.mapped_domain = mapped_domain.as_ref();
        let resolved_owner = self
            .routes
            .lookup_process_owner(resolved_target.network(), &ingress_ctx);
        crate::process_info::enrich_ingress(&mut ingress_ctx, resolved_owner.as_ref());
        let normalized = resolved_target
            .normalize_native()
            .map_err(|_| TcpDispatchError::InvalidDestination)?;
        let has_high_trust_domain = ingress
            .high_trust_domain
            .unwrap_or(matches!(target.host(), Host::Domain(_)) || fake_ip_restored);

        let base_dns_ingress = build_route_dns_ingress(
            &ingress_ctx,
            &normalized,
            resolved_owner.as_ref(),
            ingress.capture_domain.as_deref(),
            None,
        );
        let step_dns_started = Instant::now();
        let drive_ctx = RouteStepDriveCtx {
            backend: Some(&self.backend),
            deadline,
            cancellation,
            scope: Some(effective_scope),
            has_high_trust_domain,
            ntp_clock: self.routes.ntp_clock(),
        };
        let (step_outcome, used_step_dns) = ROUTE_STEP_DNS_INGRESS
            .scope(
                base_dns_ingress.clone(),
                drive_native_route_steps_borrowed(
                    rules,
                    final_outbound,
                    normalized,
                    tcp_sniff,
                    udp_initial_datagrams,
                    &ingress_ctx,
                    &drive_ctx,
                ),
            )
            .await?;
        let step_dns_us = used_step_dns
            .then(|| u64::try_from(step_dns_started.elapsed().as_micros()).unwrap_or(u64::MAX));

        self.finalize_native_route_plan(
            step_outcome,
            resolved_target.as_ref(),
            &ingress_ctx,
            base_dns_ingress,
            NativeFinalizeCtx {
                deadline,
                cancellation,
                effective_scope,
                route_only,
                used_step_dns,
                step_dns_us,
            },
        )
        .await
    }

    async fn finalize_native_route_plan(
        &self,
        step_outcome: NativeStepOutcome,
        resolved_target: &Destination,
        ingress_ctx: &IngressContext<'_>,
        mut direct_dns_ingress: crate::config_driven_dns::DnsIngress,
        ctx: NativeFinalizeCtx<'_>,
    ) -> Result<NativeRoutePlan, TcpDispatchError> {
        let step_sniff_protocol = match &step_outcome {
            NativeStepOutcome::Outbound { sniff_meta, .. }
            | NativeStepOutcome::Miss { sniff_meta, .. } => sniff_meta.protocol,
            _ => None,
        };
        let selected = self.extract_step_outbound(step_outcome, resolved_target, ingress_ctx)?;
        let dial_target = selected
            .dial_addresses
            .first()
            .map(|ip| {
                Destination::new(
                    selected.step_target.network(),
                    Host::Ip(*ip),
                    selected.options.port.unwrap_or(selected.step_target.port()),
                )
            })
            .or_else(|| selected.options.destination(&selected.step_target))
            .unwrap_or(selected.step_target);

        let routed = self.routes.finalize_native_step_route(
            crate::tcp_dispatcher::NativeStepRouteOutcome {
                outbound_tag: selected.outbound_tag.as_deref(),
                dial_target,
                dial_addresses: selected.dial_addresses,
                matched_asn: selected.matched_asn,
                audit_tags: &selected.audit_tags,
                options: selected.options,
            },
            ingress_ctx,
        )?;

        let (routed, direct_targets, direct_scope, direct_dns_us) =
            if !ctx.route_only && self.routes.is_freedom_outbound(routed.outbound_index) {
                direct_dns_ingress.target_port = Some(routed.target.port());
                direct_dns_ingress.network = routed.target.network();
                if let Some(proto) = step_sniff_protocol {
                    direct_dns_ingress.sniff_protocol = Some(proto);
                }
                self.resolve_native_direct_targets(
                    routed,
                    Some(direct_dns_ingress),
                    ctx.deadline,
                    ctx.cancellation,
                    ctx.effective_scope,
                )
                .await?
            } else {
                (routed, None, None, None)
            };

        let dns_us = match (ctx.step_dns_us, direct_dns_us) {
            (Some(a), Some(b)) => Some(a.saturating_add(b)),
            (Some(a), None) => Some(a),
            (None, Some(b)) => Some(b),
            (None, None) => None,
        };
        let resolver_scope = direct_scope.or(ctx.used_step_dns.then_some(ctx.effective_scope));
        if let Some(scope) = resolver_scope {
            self.authority
                .publish_resolution(scope, ())
                .map_err(admission_error)?;
        }
        Ok(NativeRoutePlan {
            outbound_index: routed.outbound_index,
            target: routed.target,
            direct_targets,
            resolver_scope,
            dns_us,
            matched_asn: routed.matched_asn,
            group_cancel: routed.group_cancel,
            options: routed.options,
            #[cfg(feature = "tun-tcp")]
            audit_tags: selected.audit_tags,
        })
    }

    pub(crate) fn take_egress_reject_delay(
        &self,
        cancellation: &CancellationToken,
    ) -> std::time::Duration {
        self.routes.take_egress_reject_delay(cancellation)
    }

    pub(crate) fn outbound_tag_at(&self, index: usize) -> &str {
        self.routes.outbound_tag_at(index)
    }

    pub(crate) fn has_log_runtime(&self) -> bool {
        self.routes.has_log_runtime()
    }

    pub(crate) fn take_udp_access_meta(
        &self,
        outbound_index: Option<usize>,
        source: Option<SocketAddr>,
        inbound_tag: &str,
    ) -> Option<crate::tcp_dispatcher::UdpAccessMeta> {
        self.routes
            .take_udp_access_meta(outbound_index, source, inbound_tag)
    }

    fn extract_step_outbound(
        &self,
        step_outcome: NativeStepOutcome,
        resolved_target: &Destination,
        ingress_ctx: &IngressContext<'_>,
    ) -> Result<NativeStepSelection, TcpDispatchError> {
        match step_outcome {
            NativeStepOutcome::HijackDns { audit_tags } => {
                if ingress_ctx.route_network == Some(RouteNetwork::Icmp) {
                    self.routes
                        .emit_rejected_access_log(resolved_target, ingress_ctx, &audit_tags);
                    Err(TcpDispatchError::RouteRejected)
                } else {
                    self.routes
                        .emit_hijack_dns_access_log(resolved_target, ingress_ctx, &audit_tags);
                    Err(TcpDispatchError::DnsIntercept)
                }
            }
            NativeStepOutcome::Rejected { method, audit_tags } => {
                self.routes
                    .emit_rejected_access_log(resolved_target, ingress_ctx, &audit_tags);
                Err(match method {
                    RejectMethod::Drop => TcpDispatchError::RouteDropped,
                    RejectMethod::Reply
                        if ingress_ctx.route_network == Some(RouteNetwork::Icmp) =>
                    {
                        TcpDispatchError::RouteReply
                    }
                    RejectMethod::Reply | RejectMethod::Default => TcpDispatchError::RouteRejected,
                })
            }
            NativeStepOutcome::Outbound {
                tag,
                target: step_target,
                options,
                dial_addresses,
                matched_asn,
                audit_tags,
                ..
            } => Ok(NativeStepSelection {
                outbound_tag: Some(tag),
                step_target,
                options,
                dial_addresses,
                matched_asn,
                audit_tags,
            }),
            NativeStepOutcome::Miss {
                final_outbound,
                target: step_target,
                options,
                dial_addresses,
                matched_asn,
                audit_tags,
                ..
            } => Ok(NativeStepSelection {
                outbound_tag: final_outbound,
                step_target,
                options,
                dial_addresses,
                matched_asn,
                audit_tags,
            }),
        }
    }

    async fn resolve_native_direct_targets(
        &self,
        routed: RoutedTcpTarget,
        dns_ingress: Option<crate::config_driven_dns::DnsIngress>,
        deadline: Instant,
        cancellation: &CancellationToken,
        effective_scope: ResolverScope,
    ) -> Result<
        (
            RoutedTcpTarget,
            Option<Vec<DirectSocketTarget>>,
            Option<ResolverScope>,
            Option<u64>,
        ),
        TcpDispatchError,
    > {
        let dispatcher = Arc::clone(&self.routes);
        let allow_ipv6_direct = self.allow_ipv6_direct;
        let resolver = RequestResolver::new(
            self.backend.clone(),
            self.authority.clone(),
            deadline,
            cancellation,
            Some(effective_scope),
        )
        .with_ingress(dns_ingress);
        let res = self
            .bridge
            .run(deadline, cancellation, move || {
                let direct = dispatcher.direct_targets_with_resolver(
                    &routed,
                    &resolver,
                    &resolver.cancellation,
                    allow_ipv6_direct,
                );
                let scope = resolver.used_scope();
                let dns_us = resolver.dns_elapsed_us();
                Ok::<_, ResolveError>(resolver.finish(direct.map(|t| (routed, t, scope, dns_us))))
            })
            .await;
        check_dispatch_lifetime(deadline, cancellation)?;
        res.map_err(|error| classify_bridge_error(&error))?
    }

    #[allow(
        clippy::too_many_lines,
        reason = "legacy router bridge preserves blocking DNS resolution, ingress context propagation, and direct outbound target construction"
    )]
    async fn plan_with_legacy_router(
        &self,
        request: PlanRequest<'_>,
    ) -> Result<NativeRoutePlan, TcpDispatchError> {
        let PlanRequest {
            target,
            deadline,
            cancellation,
            identity_scope,
            ingress,
            route_only,
            ..
        } = request;
        let dispatcher = Arc::clone(&self.routes);
        let target = target.clone();
        let allow_ipv6_direct = self.allow_ipv6_direct;
        let legacy_owner = dispatcher.lookup_process_owner(
            target.network(),
            &IngressContext {
                source: ingress.source,
                local_addr: ingress.local_addr,
                source_rewritten: ingress.source_rewritten,
                inbound: ingress.inbound.as_deref().or_else(|| dispatcher.default_inbound()),
                ..IngressContext::default()
            },
        );
        let legacy_owner_cell = Arc::new(std::sync::OnceLock::new());
        if let Some(owner) = legacy_owner {
            let _ = legacy_owner_cell.set(Some(owner));
        }
        let legacy_dns_ingress = crate::config_driven_dns::DnsIngress {
            source: ingress.source,
            target_port: Some(target.port()),
            network: target.network(),
            inbound: ingress
                .inbound
                .clone()
                .or_else(|| dispatcher.default_inbound().map(|id| Arc::new(id.clone()))),
            client_subnet: None,
            dnssec_requested: false,
            record: None,
            source_rewritten: ingress.source_rewritten,
            process_owner: legacy_owner_cell,
            inbound_user: build_inbound_user(&ingress)
                .map(weneed_routing_core::OwnedInboundUser::from_borrowed),
            inbound_route_id: ingress.route_id,
            sniff_protocol: None,
            capture_domain: ingress.capture_domain.clone(),
        };
        let resolver = RequestResolver::new(
            self.backend.clone(),
            self.authority.clone(),
            deadline,
            cancellation,
            identity_scope,
        )
        .with_ingress(Some(legacy_dns_ingress));
        let result = self
            .bridge
            .run(deadline, cancellation, move || {
                let result = (|| {
                    let mapped_domain = lookup_reverse_mapped_domain(
                        &resolver.backend,
                        &target,
                        ingress.source.map(|addr| addr.ip()),
                        Some(resolver.scope),
                        ingress.capture_domain.as_deref(),
                        ingress.inbound.as_deref(),
                        build_inbound_user(&ingress),
                    );
                    let routed = dispatcher.route_target_with_resolver(
                        &target,
                        &resolver,
                        &resolver.cancellation,
                        &IngressContext {
                            source: ingress.source,
                            local_addr: ingress.local_addr,
                            source_rewritten: ingress.source_rewritten,
                            inbound: ingress.inbound.as_deref(),
                            inbound_domain: ingress
                                .inbound_domain
                                .or_else(|| mapped_domain.as_ref().map(|_| false)),
                            inbound_target_unknown: ingress.inbound_target_unknown,
                            mapped_domain: mapped_domain.as_ref(),
                            user: build_inbound_user(&ingress),
                            route_id: ingress.route_id,
                            route_network: ingress.route_network,
                            http_attrs: ingress.http_attrs.as_ref(),
                            dscp: ingress.dscp,
                            ..IngressContext::default()
                        },
                    )?;
                    let direct_targets = if route_only {
                        None
                    } else {
                        dispatcher.direct_targets_with_resolver(
                            &routed,
                            &resolver,
                            &resolver.cancellation,
                            allow_ipv6_direct,
                        )?
                    };
                    Ok(NativeRoutePlan {
                        outbound_index: routed.outbound_index,
                        target: routed.target,
                        direct_targets,
                        resolver_scope: resolver.used_scope(),
                        dns_us: resolver.dns_elapsed_us(),
                        matched_asn: routed.matched_asn,
                        group_cancel: routed.group_cancel,
                        options: routed.options,
                        #[cfg(feature = "tun-tcp")]
                        audit_tags: Box::default(),
                    })
                })();
                Ok::<_, ResolveError>(resolver.finish(result))
            })
            .await;
        check_dispatch_lifetime(deadline, cancellation)?;
        let plan = result.map_err(|error| classify_bridge_error(&error))??;
        if let Some(scope) = plan.resolver_scope {
            self.authority
                .publish_resolution(scope, ())
                .map_err(admission_error)?;
        }
        Ok(plan)
    }

    pub(crate) async fn plan_explicit_outbound(
        &self,
        outbound_index: usize,
        target: &Destination,
        deadline: Instant,
        cancellation: &CancellationToken,
    ) -> Result<NativeRoutePlan, TcpDispatchError> {
        check_dispatch_lifetime(deadline, cancellation)?;
        let dispatcher = Arc::clone(&self.routes);
        let target = target.clone();
        let allow_ipv6_direct = self.allow_ipv6_direct;
        let resolver = RequestResolver::new(
            self.backend.clone(),
            self.authority.clone(),
            deadline,
            cancellation,
            None,
        );
        let result = self
            .bridge
            .run(deadline, cancellation, move || {
                let result = (|| {
                    let routed = dispatcher.explicit_outbound_target(outbound_index, &target)?;
                    let direct_targets = dispatcher.direct_targets_with_resolver(
                        &routed,
                        &resolver,
                        &resolver.cancellation,
                        allow_ipv6_direct,
                    )?;
                    Ok(NativeRoutePlan {
                        outbound_index: routed.outbound_index,
                        target: routed.target,
                        direct_targets,
                        resolver_scope: resolver.used_scope(),
                        dns_us: resolver.dns_elapsed_us(),
                        matched_asn: routed.matched_asn,
                        group_cancel: routed.group_cancel,
                        options: routed.options,
                        #[cfg(feature = "tun-tcp")]
                        audit_tags: Box::default(),
                    })
                })();
                Ok::<_, ResolveError>(resolver.finish(result))
            })
            .await;
        check_dispatch_lifetime(deadline, cancellation)?;
        let plan = result.map_err(|error| classify_bridge_error(&error))??;
        if let Some(scope) = plan.resolver_scope {
            self.authority
                .publish_resolution(scope, ())
                .map_err(admission_error)?;
        }
        Ok(plan)
    }

    pub(crate) fn fake_ip_registry(
        &self,
    ) -> Option<Arc<crate::config_driven_dns::fake_ip::FakeIpRegistry>> {
        self.backend.fake_ip_registry()
    }

    pub(crate) fn precheck_static(
        &self,
        target: &Destination,
        ingress: &IngressContext<'_>,
    ) -> Result<Option<usize>, TcpDispatchError> {
        self.routes.precheck_static_route_index(target, ingress)
    }

    pub(crate) async fn resolve_bind_domain(
        &self,
        domain: &DomainName,
        deadline: Instant,
        cancellation: &CancellationToken,
    ) -> Result<Vec<IpAddr>, TcpDispatchError> {
        check_dispatch_lifetime(deadline, cancellation)?;
        let backend = self.backend.clone();
        let domain = domain.clone();
        let cancel_clone = cancellation.clone();
        let fake_ip = backend.fake_ip_registry();
        let result = self
            .bridge
            .run(deadline, cancellation, move || {
                backend.lookup_with_context_scoped(
                    &domain,
                    ResolveQuery::BOTH,
                    deadline,
                    &cancel_clone,
                    None,
                )
            })
            .await;
        check_dispatch_lifetime(deadline, cancellation)?;
        let mut ips = result.map_err(|error| classify_bridge_error(&error))?;
        if let Some(reg) = fake_ip {
            ips.retain(|ip| !reg.contains_fake_ip(*ip));
        }
        Ok(ips)
    }
}

pub(crate) use weneed_protocols::server_resolution::RequestResolver;

fn admission_error(error: crate::NetworkAdmissionError) -> TcpDispatchError {
    TcpDispatchError::Platform(PlatformNetworkError::NetworkAdmission(error))
}

fn classify_bridge_error(error: &ResolveError) -> TcpDispatchError {
    match error {
        ResolveError::Cancelled => TcpDispatchError::Cancelled,
        ResolveError::EmptyResponse => TcpDispatchError::DnsNoAddress,
        ResolveError::UnexpectedFamily { .. } => TcpDispatchError::DnsContract,
        ResolveError::Failed(_) => TcpDispatchError::DnsFailure,
    }
}

fn wire_shared_route_env(
    backend: &ServerResolutionBackend,
    ntp_clock: Option<&Arc<crate::ntp_sync::NtpClock>>,
) {
    if let Some(slot) = backend.configured_slot()
        && let Some(resolver) = slot.get()
        && let Some(env) = resolver.shared_route_env()
    {
        crate::process_info::ensure_shared_route_env_wired(env, ntp_clock);
    }
}

/// Non-destructive `dns.reverseMapping` IP -> domain lookup for non-FakeIP IP targets.
pub(crate) fn lookup_reverse_mapped_domain(
    backend: &ServerResolutionBackend,
    target: &Destination,
    client_ip: Option<IpAddr>,
    scope: Option<ResolverScope>,
    explicit_capture_domain: Option<&str>,
    inbound: Option<&InboundIdentity>,
    user: Option<InboundUser<'_>>,
) -> Option<DomainName> {
    let Host::Ip(ip) = target.host() else {
        return None;
    };
    let fake_reg = backend.fake_ip_registry()?;
    if fake_reg.contains_fake_ip(*ip) {
        return None;
    }
    let rm = fake_reg.reverse_mapping()?;
    let configured = backend.configured_slot().and_then(|s| s.get().cloned());
    let inferred_dom = if explicit_capture_domain.is_some() {
        None
    } else {
        inbound
            .zip(configured.as_ref())
            .and_then(|(id, resolver)| resolver.capture_domain_for_inbound(id.tag()))
    };
    let capture_domain = crate::config_driven_dns::reverse_mapping::derive_capture_domain(
        explicit_capture_domain.or(inferred_dom.as_deref()),
        inbound,
        user,
    );
    let view = ReverseMappingView {
        capture_domain,
        client_ip,
        resolver_scope: scope,
        leaf_tag: None,
        leaf_digest: None,
        leaf_gen: 0,
    };
    rm.lookup_unambiguous(*ip, &view, Instant::now(), |tag, digest, leaf_gen| {
        configured
            .as_ref()
            .is_none_or(|resolver| resolver.is_reverse_leaf_active(tag, digest, leaf_gen, scope))
    })
}

/// Terminal outcome produced by [`drive_native_route_steps_borrowed`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) enum NativeStepOutcome {
    Outbound {
        tag: Box<str>,
        is_bypass_outbound: bool,
        target: Destination,
        options: RouteOptions,
        dial_addresses: Vec<IpAddr>,
        resolution: RouteResolution,
        matched_asn: Option<Box<str>>,
        audit_tags: Box<[Box<str>]>,
        sniff_meta: sniffer::AppliedSniffMetadata,
    },
    HijackDns {
        audit_tags: Box<[Box<str>]>,
    },
    Rejected {
        method: RejectMethod,
        audit_tags: Box<[Box<str>]>,
    },
    Miss {
        final_outbound: Option<Box<str>>,
        target: Destination,
        options: RouteOptions,
        dial_addresses: Vec<IpAddr>,
        resolution: RouteResolution,
        matched_asn: Option<Box<str>>,
        audit_tags: Box<[Box<str>]>,
        sniff_meta: sniffer::AppliedSniffMetadata,
    },
}

struct PlanRequest<'a> {
    target: &'a Destination,
    deadline: Instant,
    cancellation: &'a CancellationToken,
    identity_scope: Option<ResolverScope>,
    ingress: IngressRequest,
    udp_initial_datagrams: &'a [&'a [u8]],
    route_only: bool,
}

struct NativeFinalizeCtx<'a> {
    deadline: Instant,
    cancellation: &'a CancellationToken,
    effective_scope: ResolverScope,
    route_only: bool,
    used_step_dns: bool,
    step_dns_us: Option<u64>,
}

struct NativeStepSelection {
    outbound_tag: Option<Box<str>>,
    step_target: Destination,
    options: RouteOptions,
    dial_addresses: Vec<IpAddr>,
    matched_asn: Option<Box<str>>,
    audit_tags: Box<[Box<str>]>,
}

tokio::task_local! {
    static ROUTE_STEP_DNS_INGRESS: crate::config_driven_dns::DnsIngress;
}

struct RouteStepDriveCtx<'a> {
    backend: Option<&'a ServerResolutionBackend>,
    deadline: Instant,
    cancellation: &'a CancellationToken,
    scope: Option<ResolverScope>,
    has_high_trust_domain: bool,
    ntp_clock: Option<&'a Arc<crate::ntp_sync::NtpClock>>,
}

fn build_route_dns_ingress(
    ingress_ctx: &IngressContext<'_>,
    target: &Destination,
    resolved_owner: Option<&weneed_network_source::SocketProcessOwner>,
    capture_domain: Option<&str>,
    sniff_protocol: Option<weneed_routing_core::SniffProtocol>,
) -> crate::config_driven_dns::DnsIngress {
    let process_owner = Arc::new(std::sync::OnceLock::new());
    if let Some(owner) = resolved_owner {
        let _ = process_owner.set(Some(owner.clone()));
    }
    crate::config_driven_dns::DnsIngress {
        source: ingress_ctx.source,
        target_port: Some(target.port()),
        network: target.network(),
        inbound: ingress_ctx.inbound.map(|id| Arc::new(id.clone())),
        client_subnet: None,
        dnssec_requested: false,
        record: None,
        source_rewritten: ingress_ctx.source_rewritten,
        process_owner,
        inbound_user: ingress_ctx
            .user
            .map(weneed_routing_core::OwnedInboundUser::from_borrowed),
        inbound_route_id: ingress_ctx.route_id,
        sniff_protocol: sniff_protocol.or(ingress_ctx.sniff_protocol),
        capture_domain: capture_domain.map(Box::from),
    }
}

struct SniffStepState<'a> {
    effective_route_network: RouteNetwork,
    initial_udp_datagrams: &'a [&'a [u8]],
    capture_http_attrs: bool,
    has_high_trust_domain: bool,
    already_sniffed: bool,
    sniff_meta: sniffer::AppliedSniffMetadata,
}

fn build_step_ingress<'a>(
    ingress: &IngressContext<'a>,
    shared_env: Option<&'a Arc<SharedRouteEnv>>,
    host_env_owned: Option<&'a HostNetworkSnapshot>,
    neighbor_owned: Option<&'a NeighborEntry>,
    sniff_meta: &'a sniffer::AppliedSniffMetadata,
) -> IngressContext<'a> {
    let effective_mapped_domain = if sniff_meta.sniffed_domain.is_some() && !sniff_meta.overridden {
        sniff_meta.sniffed_domain.as_ref()
    } else {
        ingress.mapped_domain
    };
    IngressContext {
        now_unix_ms: ingress
            .now_unix_ms
            .or_else(|| shared_env.map(|env| env.current_unix_ms())),
        host_env: ingress.host_env.or(host_env_owned),
        source_mac: if ingress.source_rewritten {
            None
        } else {
            ingress
                .source_mac
                .or_else(|| neighbor_owned.and_then(|n| n.mac))
        },
        source_hostname: if ingress.source_rewritten {
            None
        } else {
            ingress
                .source_hostname
                .or_else(|| neighbor_owned.and_then(|n| n.hostname.as_deref()))
        },
        sniff_protocol: sniff_meta.protocol.or(ingress.sniff_protocol),
        sniff_client: sniff_meta.client.as_deref().or(ingress.sniff_client),
        http_attrs: sniff_meta.http_attrs.as_ref().or(ingress.http_attrs),
        mapped_domain: effective_mapped_domain,
        ..*ingress
    }
}

async fn run_step_sniff<'a>(
    state: &mut SniffStepState<'_>,
    plan: &SniffRulePlan,
    current_target: &mut Destination,
    tcp_sniff_source: &mut Option<
        &'a mut (dyn weneed_protocols::native_socks_transport::TcpSniffSource + 'a),
    >,
    cancellation: &CancellationToken,
    driver: &mut RouteStepDriver<'_>,
) -> Result<(), TcpDispatchError> {
    let res = if state.effective_route_network == RouteNetwork::Udp
        || (state.effective_route_network != RouteNetwork::Icmp
            && current_target.network() == Network::Udp)
    {
        if state.already_sniffed {
            None
        } else {
            let mut quic = sniffer::QuicUdpSniffer::default();
            let mut found = None;
            for pkt in state.initial_udp_datagrams {
                match quic.feed(pkt, plan.protocols) {
                    SniffOutcome::Matched(matched) => {
                        found = Some(matched);
                        break;
                    }
                    SniffOutcome::NotMatched => break,
                    SniffOutcome::NeedMoreData => {}
                }
            }
            state.already_sniffed = true;
            found
        }
    } else if state.effective_route_network == RouteNetwork::Tcp
        && let Some(source) = tcp_sniff_source.as_deref_mut()
    {
        let matched = source
            .sniff_initial_bytes(
                current_target.port(),
                plan,
                state.capture_http_attrs,
                state.already_sniffed,
                cancellation,
            )
            .await?;
        state.already_sniffed = true;
        matched
    } else {
        state.already_sniffed = true;
        None
    };

    if let Some(matched) = res {
        let applied = sniffer::apply_sniff_result(
            matched,
            plan,
            current_target,
            state.has_high_trust_domain,
            driver,
        );
        if applied.protocol.is_some() {
            state.sniff_meta.protocol = applied.protocol;
            driver.record_sniff_protocol(applied.protocol);
        }
        if applied.client.is_some() {
            state.sniff_meta.client = applied.client;
        }
        if applied.http_attrs.is_some() {
            state.sniff_meta.http_attrs = applied.http_attrs;
        }
        if applied.sniffed_domain.is_some() {
            state.sniff_meta.sniffed_domain = applied.sniffed_domain;
            state.sniff_meta.overridden = applied.overridden;
        }
    }
    Ok(())
}

async fn run_step_resolve(
    bridge: &ResolutionBlockingBridge,
    ctx: &RouteStepDriveCtx<'_>,
    current_target: &Destination,
    resolver: Option<DnsResolverId>,
    options: DnsQueryOptions,
    override_destination: bool,
    driver: &mut RouteStepDriver<'_>,
) -> Result<bool, TcpDispatchError> {
    let Host::Domain(domain) = current_target.host().clone() else {
        return Ok(false);
    };
    let query = options.address_families();
    let dns_ingress = ROUTE_STEP_DNS_INGRESS
        .try_with(Clone::clone)
        .ok()
        .map(|mut ing| {
            ing.target_port = Some(current_target.port());
            ing.network = current_target.network();
            if let Some(proto) = driver.sniff_protocol() {
                ing.sniff_protocol = Some(proto);
            }
            ing
        });
    let answer = match ctx.backend {
        Some(backend) => {
            let backend = backend.clone();
            let cancel = ctx.cancellation.clone();
            let deadline = ctx.deadline;
            let scope = ctx.scope;
            bridge
                .run(deadline, ctx.cancellation, move || {
                    backend.lookup_with_query_options_and_ingress(
                        &domain,
                        query,
                        resolver,
                        options,
                        dns_ingress,
                        deadline,
                        &cancel,
                        scope,
                    )
                })
                .await
        }
        None => Err(ResolveError::failed("no DNS backend for route resolve")),
    };
    if let Err(ResolveError::Cancelled) =
        driver.record_resolve_result(answer, override_destination, query)
    {
        return Err(TcpDispatchError::Cancelled);
    }
    Ok(true)
}

fn finish_terminal_step_outcome(
    outcome: RouteStepOutcome<'_>,
    effective_route_network: RouteNetwork,
    current_target: Destination,
    sniff_meta: sniffer::AppliedSniffMetadata,
    used_dns: bool,
) -> Result<(NativeStepOutcome, bool), TcpDispatchError> {
    match outcome {
        RouteStepOutcome::Outbound {
            tag,
            is_bypass_outbound,
            options,
            dial_addresses,
            resolution,
            matched_asn,
            audit_tags,
        } => Ok((
            NativeStepOutcome::Outbound {
                tag: Box::from(tag),
                is_bypass_outbound,
                target: current_target,
                options,
                dial_addresses,
                resolution,
                matched_asn,
                audit_tags,
                sniff_meta,
            },
            used_dns,
        )),
        RouteStepOutcome::HijackDns { audit_tags } => {
            if effective_route_network == RouteNetwork::Icmp {
                // Preserve audit_tags so extract_step_outbound emits the rejected access log
                // and audit event instead of short-circuiting before logging.
                return Ok((
                    NativeStepOutcome::Rejected {
                        method: RejectMethod::Default,
                        audit_tags,
                    },
                    used_dns,
                ));
            }
            Ok((NativeStepOutcome::HijackDns { audit_tags }, used_dns))
        }
        RouteStepOutcome::Rejected { method, audit_tags } => {
            let effective_method =
                if method == RejectMethod::Reply && effective_route_network != RouteNetwork::Icmp {
                    // Non-ICMP reject(reply) degrades to standard reject AFTER audit logging.
                    RejectMethod::Default
                } else {
                    method
                };
            Ok((
                NativeStepOutcome::Rejected {
                    method: effective_method,
                    audit_tags,
                },
                used_dns,
            ))
        }
        RouteStepOutcome::Miss {
            final_outbound,
            options,
            dial_addresses,
            resolution,
            matched_asn,
            audit_tags,
        } => Ok((
            NativeStepOutcome::Miss {
                final_outbound: final_outbound.map(Box::from),
                target: current_target,
                options,
                dial_addresses,
                resolution,
                matched_asn,
                audit_tags,
                sniff_meta,
            },
            used_dns,
        )),
        RouteStepOutcome::NeedSniff(_) | RouteStepOutcome::NeedResolve { .. } => {
            Err(TcpDispatchError::RouteRejected)
        }
    }
}

async fn drive_native_route_steps_borrowed<'a>(
    rules: &[NativeRouteRule],
    final_outbound: Option<&str>,
    initial_target: Destination,
    mut tcp_sniff_source: Option<
        &'a mut (dyn weneed_protocols::native_socks_transport::TcpSniffSource + 'a),
    >,
    initial_udp_datagrams: &[&[u8]],
    ingress: &IngressContext<'_>,
    ctx: &RouteStepDriveCtx<'_>,
) -> Result<(NativeStepOutcome, bool), TcpDispatchError> {
    check_dispatch_lifetime(ctx.deadline, ctx.cancellation)?;
    let shared_env = NativeRouteRule::find_shared_route_env(rules);
    if let Some(env) = shared_env {
        crate::process_info::ensure_shared_route_env_wired(env, ctx.ntp_clock);
    }
    let host_env_owned = shared_env.and_then(|env| {
        ingress
            .host_env
            .is_none()
            .then(|| env.host_network_snapshot())
            .flatten()
    });
    let neighbor_owned = shared_env.and_then(|env| {
        (!ingress.source_rewritten
            && env.is_neighbor_collection_active()
            && (ingress.source_mac.is_none() || ingress.source_hostname.is_none()))
        .then(|| ingress.source.map(|src| env.neighbor_resolver().lookup_ip(src.ip())))
        .flatten()
    });

    let effective_route_network = ingress
        .route_network
        .unwrap_or_else(|| RouteNetwork::from(initial_target.network()));
    let mut current_target = initial_target;
    let mut driver = RouteStepDriver::new(rules, final_outbound);
    let mut sniff_state = SniffStepState {
        effective_route_network,
        initial_udp_datagrams,
        capture_http_attrs: shared_env.is_some_and(|env| env.is_http_attrs_enabled()),
        has_high_trust_domain: ctx.has_high_trust_domain,
        already_sniffed: false,
        sniff_meta: sniffer::AppliedSniffMetadata::default(),
    };
    let mut used_dns = false;
    let bridge = ResolutionBlockingBridge::default();

    loop {
        check_dispatch_lifetime(ctx.deadline, ctx.cancellation)?;
        let step_ingress = build_step_ingress(
            ingress,
            shared_env,
            host_env_owned.as_ref(),
            neighbor_owned.as_ref(),
            &sniff_state.sniff_meta,
        );
        let resolved_snapshot = if driver.resolved_ips().is_empty() {
            Vec::new()
        } else {
            driver.resolved_ips().to_vec()
        };
        let target_view = MatchTarget::flow(&current_target)
            .with_ingress(step_ingress)
            .with_resolved(&resolved_snapshot);

        match driver.step(&target_view) {
            RouteStepOutcome::NeedSniff(plan) => {
                run_step_sniff(
                    &mut sniff_state,
                    &plan,
                    &mut current_target,
                    &mut tcp_sniff_source,
                    ctx.cancellation,
                    &mut driver,
                )
                .await?;
            }
            RouteStepOutcome::NeedResolve {
                resolver,
                options,
                override_destination,
            } => {
                used_dns |= run_step_resolve(
                    &bridge,
                    ctx,
                    &current_target,
                    resolver,
                    options,
                    override_destination,
                    &mut driver,
                )
                .await?;
            }
            terminal => {
                return finish_terminal_step_outcome(
                    terminal,
                    effective_route_network,
                    current_target,
                    sniff_state.sniff_meta,
                    used_dns,
                );
            }
        }
    }
}

#[cfg(test)]
struct OwnedIoSniffSource<'a, IO> {
    io: &'a mut IO,
    prefix: &'a mut Vec<u8>,
}

#[cfg(test)]
impl<IO: AsyncRead + Unpin + Send> weneed_protocols::native_socks_transport::TcpSniffSource
    for OwnedIoSniffSource<'_, IO>
{
    fn sniff_initial_bytes<'a>(
        &'a mut self,
        dst_port: u16,
        plan: &'a weneed_routing_core::SniffRulePlan,
        capture_http_attrs: bool,
        already_sniffed: bool,
        cancellation: &'a CancellationToken,
    ) -> weneed_protocols::native_socks_transport::NativeFuture<
        'a,
        Result<Option<weneed_routing_core::SniffResult>, TcpDispatchError>,
    > {
        Box::pin(async move {
            let (bytes, res) = sniffer::sniff_tcp_stream_ref(
                self.io,
                dst_port,
                plan,
                capture_http_attrs,
                already_sniffed,
                cancellation,
            )
            .await;
            if !bytes.is_empty() {
                self.prefix.extend_from_slice(&bytes);
            }
            if cancellation.is_cancelled() {
                return Err(TcpDispatchError::Cancelled);
            }
            Ok(res)
        })
    }
}

/// Async native route evaluation loop handling `sniff`, `resolve`, `setOptions`, `subRules`,
/// `hijackDns`, `bypass`, and `reject` (including `reply` on ICMP only).
#[cfg(test)]
async fn drive_native_route_steps<IO>(
    rules: &[NativeRouteRule],
    final_outbound: Option<&str>,
    initial_target: Destination,
    mut tcp_io: Option<IO>,
    initial_udp_datagrams: &[&[u8]],
    ingress: &IngressContext<'_>,
    drive_ctx: &RouteStepDriveCtx<'_>,
) -> Result<(Option<PrefixedIo<IO>>, NativeStepOutcome), TcpDispatchError>
where
    IO: AsyncRead + AsyncWrite + Unpin + Send,
{
    let mut sniff_prefix = Vec::new();
    let outcome = match tcp_io.as_mut() {
        Some(io) => {
            let mut src = OwnedIoSniffSource {
                io,
                prefix: &mut sniff_prefix,
            };
            drive_native_route_steps_borrowed(
                rules,
                final_outbound,
                initial_target,
                Some(&mut src),
                initial_udp_datagrams,
                ingress,
                drive_ctx,
            )
            .await?
            .0
        }
        None => {
            drive_native_route_steps_borrowed(
                rules,
                final_outbound,
                initial_target,
                None,
                initial_udp_datagrams,
                ingress,
                drive_ctx,
            )
            .await?
            .0
        }
    };
    let prefixed_io = tcp_io.map(|io| PrefixedIo {
        io,
        prefix: bytes::Bytes::from(sniff_prefix),
    });
    Ok((prefixed_io, outcome))
}

#[cfg(any(test, feature = "tun-tcp"))]
fn rfc1071_checksum_sum(acc: &mut u32, bytes: &[u8]) {
    let (chunks, remainder) = bytes.as_chunks::<2>();
    for &pair in chunks {
        *acc += u32::from(u16::from_be_bytes(pair));
    }
    if let Some(&rem) = remainder.first() {
        *acc += u32::from(u16::from_be_bytes([rem, 0]));
    }
}

#[cfg(any(test, feature = "tun-tcp"))]
fn finish_rfc1071_checksum(mut acc: u32) -> [u8; 2] {
    while (acc >> 16) != 0 {
        acc = (acc & 0xffff) + (acc >> 16);
    }
    let folded = u16::try_from(acc).unwrap_or(u16::MAX);
    (!folded).to_be_bytes()
}

/// Synthesizes an `ICMPv4` Echo Reply (`type 8 -> 0`) or `ICMPv6` Echo Reply (`type 128 -> 129`) from
/// a raw TUN IP packet when `route.rules[].action` selects `{ "type": "reject", "method": "reply" }`.
#[cfg(any(test, feature = "tun-tcp"))]
#[must_use]
pub(crate) fn build_icmp_echo_reply(packet: &[u8]) -> Option<Vec<u8>> {
    let first = *packet.first()?;
    let version = first >> 4;
    match version {
        4 => {
            let ihl = usize::from(first & 0x0f) * 4;
            if ihl < 20 || *packet.get(9)? != 1 {
                return None;
            }
            let total_len = usize::from(u16::from_be_bytes([*packet.get(2)?, *packet.get(3)?]));
            let pkt_len = total_len.min(packet.len());
            if pkt_len < ihl.checked_add(8)? {
                return None;
            }
            // ICMPv4 Echo Request: type=8, code=0
            if *packet.get(ihl)? != 8 || *packet.get(ihl + 1)? != 0 {
                return None;
            }
            let mut out = packet.get(..pkt_len)?.to_vec();
            let (ip_hdr, icmp) = out.split_at_mut_checked(ihl)?;
            let src: [u8; 4] = ip_hdr.get(12..16)?.try_into().ok()?;
            let dst: [u8; 4] = ip_hdr.get(16..20)?.try_into().ok()?;
            ip_hdr.get_mut(12..16)?.copy_from_slice(&dst);
            ip_hdr.get_mut(16..20)?.copy_from_slice(&src);
            *ip_hdr.get_mut(8)? = 64;
            ip_hdr.get_mut(10..12)?.fill(0);
            let mut ip_acc = 0_u32;
            rfc1071_checksum_sum(&mut ip_acc, ip_hdr);
            let ip_sum = finish_rfc1071_checksum(ip_acc);
            ip_hdr.get_mut(10..12)?.copy_from_slice(&ip_sum);

            icmp.get_mut(..4)?.fill(0); // Echo Reply (type=0, code=0, checksum=0)
            let mut icmp_acc = 0_u32;
            rfc1071_checksum_sum(&mut icmp_acc, icmp);
            let icmp_sum = finish_rfc1071_checksum(icmp_acc);
            icmp.get_mut(2..4)?.copy_from_slice(&icmp_sum);
            Some(out)
        }
        6 => {
            if *packet.get(6)? != 58 {
                return None;
            }
            let payload_len = usize::from(u16::from_be_bytes([*packet.get(4)?, *packet.get(5)?]));
            let total_len = 40_usize.checked_add(payload_len)?;
            if payload_len < 8 || total_len > packet.len() {
                return None;
            }
            // ICMPv6 Echo Request: type=128, code=0
            if *packet.get(40)? != 128 || *packet.get(41)? != 0 {
                return None;
            }
            let mut out = packet.get(..total_len)?.to_vec();
            let (ip_hdr, icmp) = out.split_at_mut_checked(40)?;
            let src: [u8; 16] = ip_hdr.get(8..24)?.try_into().ok()?;
            let dst: [u8; 16] = ip_hdr.get(24..40)?.try_into().ok()?;
            ip_hdr.get_mut(8..24)?.copy_from_slice(&dst);
            ip_hdr.get_mut(24..40)?.copy_from_slice(&src);
            *ip_hdr.get_mut(7)? = 64;
            icmp.get_mut(..4)?.copy_from_slice(&[129, 0, 0, 0]); // Echo Reply

            let mut acc = 0_u32;
            rfc1071_checksum_sum(&mut acc, &dst);
            rfc1071_checksum_sum(&mut acc, &src);
            let upper_len = u32::try_from(payload_len).ok()?.to_be_bytes();
            rfc1071_checksum_sum(&mut acc, &upper_len);
            rfc1071_checksum_sum(&mut acc, &[0, 0, 0, 58]);
            rfc1071_checksum_sum(&mut acc, icmp);
            let csum = finish_rfc1071_checksum(acc);
            icmp.get_mut(2..4)?.copy_from_slice(&csum);
            Some(out)
        }
        _ => None,
    }
}

/// Constructs an `ICMPv4`/`ICMPv6` Echo Request from parsed echo fields, transforms it via
/// [`build_icmp_echo_reply`], and returns the synthesized Echo Reply payload bytes.
#[cfg(any(test, feature = "tun-tcp"))]
#[must_use]
pub(crate) fn synthesize_icmp_echo_reply_payload(
    src_ip: IpAddr,
    dst_ip: IpAddr,
    identifier: u16,
    sequence: u16,
    payload: &[u8],
) -> Option<Vec<u8>> {
    match (src_ip.to_canonical(), dst_ip.to_canonical()) {
        (IpAddr::V4(src4), IpAddr::V4(dst4)) => {
            let total_len = u16::try_from(28_usize.checked_add(payload.len())?).ok()?;
            let mut req = Vec::with_capacity(usize::from(total_len));
            let [tl0, tl1] = total_len.to_be_bytes();
            let [id0, id1] = identifier.to_be_bytes();
            let [sq0, sq1] = sequence.to_be_bytes();
            req.extend_from_slice(&[0x45, 0, tl0, tl1, 0, 0, 0, 0, 64, 1, 0, 0]);
            req.extend_from_slice(&src4.octets());
            req.extend_from_slice(&dst4.octets());
            req.extend_from_slice(&[8, 0, 0, 0, id0, id1, sq0, sq1]);
            req.extend_from_slice(payload);
            let reply = build_icmp_echo_reply(&req)?;
            if reply.get(20) == Some(&0) {
                reply.get(28..).map(<[u8]>::to_vec)
            } else {
                None
            }
        }
        (IpAddr::V6(src6), IpAddr::V6(dst6)) => {
            let icmp_len = u16::try_from(8_usize.checked_add(payload.len())?).ok()?;
            let mut req = Vec::with_capacity(40 + usize::from(icmp_len));
            let [pl0, pl1] = icmp_len.to_be_bytes();
            let [id0, id1] = identifier.to_be_bytes();
            let [sq0, sq1] = sequence.to_be_bytes();
            req.extend_from_slice(&[0x60, 0, 0, 0, pl0, pl1, 58, 64]);
            req.extend_from_slice(&src6.octets());
            req.extend_from_slice(&dst6.octets());
            req.extend_from_slice(&[128, 0, 0, 0, id0, id1, sq0, sq1]);
            req.extend_from_slice(payload);
            let reply = build_icmp_echo_reply(&req)?;
            if reply.get(40) == Some(&129) {
                reply.get(48..).map(<[u8]>::to_vec)
            } else {
                None
            }
        }
        _ => None,
    }
}

#[cfg(test)]
#[path = "unit_tests/inline/routing_resolution_tests.rs"]
mod tests;
