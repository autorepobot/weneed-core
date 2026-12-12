// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use weneed_reality_server_flight::CancellationToken;
use weneed_routing_core::{
    AddressSelector, Destination, DnsResolverId, EgressDecision, Host, InboundIdentity,
    IngressContext, Network, OutboundPreparation, ResolveQuery, Resolver, prepare_outbound,
};

#[cfg(feature = "experimental-vless-raw-async")]
use super::{NativeStepRouteOutcome, UdpAccessMeta};
use super::{
    DirectSocketTarget, PreparedTcpOutboundKind, RoutedTcpTarget, TcpDispatchError, TcpDispatcher,
    classify_outbound_error, classify_resolve_error, classify_route_error,
};

impl<R, S> TcpDispatcher<R, S>
where
    R: Resolver,
    S: AddressSelector,
{

    #[cfg(feature = "experimental-vless-raw-async")]
    pub(crate) fn native_router_rules(
        &self,
    ) -> Option<(&[weneed_routing_core::NativeRouteRule], Option<&str>)> {
        self.router
            .as_ref()
            .and_then(|router| router.native_rules().map(|rules| (rules, router.final_outbound())))
    }

    #[cfg(feature = "experimental-vless-raw-async")]
    pub(crate) fn default_inbound(&self) -> Option<&InboundIdentity> {
        self.inbound.as_deref()
    }

    #[cfg(feature = "experimental-vless-raw-async")]
    pub(crate) fn is_freedom_outbound(&self, outbound_index: usize) -> bool {
        matches!(
            self.outbounds.get(outbound_index).map(|o| &o.kind),
            Some(PreparedTcpOutboundKind::Freedom { .. })
        )
    }

    #[cfg(feature = "experimental-vless-raw-async")]
    pub(crate) fn lookup_process_owner(
        &self,
        network: weneed_routing_core::Network,
        source: Option<SocketAddr>,
        source_rewritten: bool,
    ) -> Option<crate::process_info::SocketProcessOwner> {
        self.process_lookup.lookup(network, source, source_rewritten)
    }

    pub(crate) fn emit_audit_event(
        &self,
        outbound_tag: &str,
        target: &Destination,
        ingress: &IngressContext<'_>,
        audit_tags: &[Box<str>],
    ) {
        if !audit_tags.is_empty()
            && let Some(bus) = &self.event_bus
        {
            let ip_mask = self
                .log_runtime
                .as_ref()
                .map_or(weneed_config_adapter::NativeIpMask::Partial, |l| l.access_ip_mask());
            let masked_source = ingress.source.map_or_else(
                || "-".to_owned(),
                |addr| crate::log_runtime::mask_socket_addr(addr, ip_mask),
            );
            let masked_target = crate::log_runtime::mask_destination(target, ip_mask);
            let network = match ingress
                .route_network
                .unwrap_or_else(|| weneed_routing_core::RouteNetwork::from(target.network()))
            {
                weneed_routing_core::RouteNetwork::Tcp => "tcp",
                weneed_routing_core::RouteNetwork::Udp => "udp",
                weneed_routing_core::RouteNetwork::Icmp => "icmp",
            };
            bus.publish_audit(
                ingress.inbound.map_or("", InboundIdentity::tag),
                outbound_tag,
                network,
                &masked_source,
                &masked_target,
                audit_tags,
            );
        }
    }

    pub(crate) fn emit_rejected_access_log(
        &self,
        target: &Destination,
        ingress: &IngressContext<'_>,
        audit_tags: &[Box<str>],
    ) {
        if let Some(log) = &self.log_runtime
            && log.access_enabled()
        {
            log.emit_access(&crate::AccessLogRecord {
                inbound_tag: ingress.inbound.map_or("", InboundIdentity::tag),
                outbound_tag: "",
                network: target.network(),
                source: ingress.source,
                target,
                action: "reject",
                audit_tags,
                matched_asn: None,
                result: "rejected",
            });
        } else {
            #[cfg(feature = "experimental-vless-raw-async")]
            if self.log_runtime.is_none()
                && target.network() == Network::Udp
                && ingress.route_network != Some(weneed_routing_core::RouteNetwork::Icmp)
            {
                self.record_udp_access_meta(UdpAccessMeta {
                    outbound_index: None,
                    source: ingress.source,
                    inbound_tag: ingress.inbound.map_or("", InboundIdentity::tag).into(),
                    target: target.clone(),
                    matched_asn: None,
                    audit_tags: audit_tags.into(),
                });
            }
        }
        self.emit_audit_event("reject", target, ingress, audit_tags);
    }

    #[cfg(feature = "experimental-vless-raw-async")]
    pub(crate) fn emit_hijack_dns_access_log(
        &self,
        target: &Destination,
        ingress: &IngressContext<'_>,
        audit_tags: &[Box<str>],
    ) {
        if let Some(log) = &self.log_runtime
            && log.access_enabled()
        {
            log.emit_access(&crate::AccessLogRecord {
                inbound_tag: ingress.inbound.map_or("", InboundIdentity::tag),
                outbound_tag: "",
                network: target.network(),
                source: ingress.source,
                target,
                action: "hijackDns",
                audit_tags,
                matched_asn: None,
                result: "hijacked",
            });
        } else if self.log_runtime.is_none()
            && target.network() == Network::Udp
            && ingress.route_network != Some(weneed_routing_core::RouteNetwork::Icmp)
        {
            self.record_udp_access_meta(UdpAccessMeta {
                outbound_index: None,
                source: ingress.source,
                inbound_tag: ingress.inbound.map_or("", InboundIdentity::tag).into(),
                target: target.clone(),
                matched_asn: None,
                audit_tags: audit_tags.into(),
            });
        }
        self.emit_audit_event("hijackDns", target, ingress, audit_tags);
    }

    fn resolve_group_or_leaf_index(
        &self,
        initial_index: usize,
        dial_target: &Destination,
        ingress: &IngressContext<'_>,
        audit_tags: &[Box<str>],
    ) -> Result<(usize, Option<crate::GroupCancellation>), TcpDispatchError> {
        if matches!(
            self.outbounds.get(initial_index).map(|o| &o.kind),
            Some(PreparedTcpOutboundKind::Group)
        ) {
            let groups = self.groups.as_ref().ok_or(TcpDispatchError::UnknownOutbound)?;
            match groups.resolve_outbound(initial_index, dial_target, ingress) {
                Ok(selected) => Ok(selected),
                Err(err) => {
                    if err == TcpDispatchError::RouteRejected {
                        self.emit_rejected_access_log(dial_target, ingress, audit_tags);
                    }
                    Err(err)
                }
            }
        } else {
            Ok((initial_index, None))
        }
    }

    #[cfg(feature = "experimental-vless-raw-async")]
    pub(crate) fn finalize_native_step_route(
        &self,
        outcome: NativeStepRouteOutcome<'_>,
        ingress: &IngressContext<'_>,
    ) -> Result<RoutedTcpTarget, TcpDispatchError> {
        let NativeStepRouteOutcome {
            outbound_tag,
            dial_target,
            dial_addresses,
            matched_asn,
            audit_tags,
            options,
        } = outcome;
        let initial_index = match outbound_tag {
            None => 0,
            Some(tag) => self
                .outbounds
                .iter()
                .position(|outbound| outbound.tag.as_ref() == tag)
                .ok_or(TcpDispatchError::UnknownOutbound)?,
        };
        let (outbound_index, group_cancel) =
            self.resolve_group_or_leaf_index(initial_index, &dial_target, ingress, audit_tags)?;
        if let Some(log) = &self.log_runtime
            && log.access_enabled()
        {
            let outbound_tag = self
                .outbounds
                .get(outbound_index)
                .map_or("", |o| o.tag.as_ref());
            log.emit_access(&crate::AccessLogRecord {
                inbound_tag: ingress.inbound.map_or("", InboundIdentity::tag),
                outbound_tag,
                network: dial_target.network(),
                source: ingress.source,
                target: &dial_target,
                action: "route",
                audit_tags,
                matched_asn: matched_asn.as_deref(),
                result: "accepted",
            });
        } else if self.log_runtime.is_none()
            && dial_target.network() == Network::Udp
            && ingress.route_network != Some(weneed_routing_core::RouteNetwork::Icmp)
        {
            self.record_udp_access_meta(UdpAccessMeta {
                outbound_index: Some(outbound_index),
                source: ingress.source,
                inbound_tag: ingress.inbound.map_or("", InboundIdentity::tag).into(),
                target: dial_target.clone(),
                matched_asn: matched_asn.clone(),
                audit_tags: audit_tags.into(),
            });
        }
        let outbound_tag = self
            .outbounds
            .get(outbound_index)
            .map_or("", |o| o.tag.as_ref());
        self.emit_audit_event(outbound_tag, &dial_target, ingress, audit_tags);
        Ok(RoutedTcpTarget {
            outbound_index,
            target: dial_target,
            dial_addresses,
            matched_asn,
            group_cancel,
            options,
        })
    }

    pub(crate) fn resolve_fake_ip_target_with_flag<'a>(
        &self,
        target: &'a Destination,
        ingress: &mut IngressContext<'_>,
    ) -> Result<(std::borrow::Cow<'a, Destination>, bool), TcpDispatchError> {
        let Host::Ip(ip) = target.host() else {
            return Ok((std::borrow::Cow::Borrowed(target), false));
        };
        match self.fake_ip.lookup(*ip, Instant::now()) {
            crate::config_driven_dns::fake_ip::FakeIpReverseLookup::Mapped(domain) => {
                ingress.inbound_domain = Some(ingress.inbound_domain.unwrap_or(false));
                Ok((
                    std::borrow::Cow::Owned(Destination::new(
                        target.network(),
                        Host::Domain(domain),
                        target.port(),
                    )),
                    true,
                ))
            }
            crate::config_driven_dns::fake_ip::FakeIpReverseLookup::UnmappedInFakeRange => {
                Err(TcpDispatchError::RouteRejected)
            }
            crate::config_driven_dns::fake_ip::FakeIpReverseLookup::NotFakeIp => {
                Ok((std::borrow::Cow::Borrowed(target), false))
            }
        }
    }

    fn resolve_fake_ip_target<'a>(
        &self,
        target: &'a Destination,
        ingress: &mut IngressContext<'_>,
    ) -> Result<std::borrow::Cow<'a, Destination>, TcpDispatchError> {
        self.resolve_fake_ip_target_with_flag(target, ingress)
            .map(|(resolved, _)| resolved)
    }

    #[cfg(feature = "experimental-vless-raw-async")]
    fn precheck_native_static_route(
        &self,
        rules: &[weneed_routing_core::NativeRouteRule],
        final_outbound: Option<&str>,
        target: &Destination,
        ingress: &IngressContext<'_>,
    ) -> Result<Option<usize>, TcpDispatchError> {
        let normalized = target
            .normalize_native()
            .map_err(|_| TcpDispatchError::InvalidDestination)?;
        let shared_env = weneed_routing_core::NativeRouteRule::find_shared_route_env(rules);
        if let Some(env) = shared_env {
            crate::process_info::ensure_shared_route_env_wired(env, self.ntp_clock.as_ref());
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
        let step_ingress = build_precheck_step_ingress(
            ingress,
            shared_env,
            host_env_owned.as_ref(),
            neighbor_owned.as_ref(),
        );
        let target_view =
            weneed_routing_core::MatchTarget::flow(&normalized).with_ingress(step_ingress);
        let mut driver = weneed_routing_core::RouteStepDriver::new(rules, final_outbound);
        let (initial_index, dial_target, audit_tags) = match driver.step(&target_view) {
            weneed_routing_core::RouteStepOutcome::NeedSniff(_)
            | weneed_routing_core::RouteStepOutcome::NeedResolve { .. } => {
                return Ok(None);
            }
            weneed_routing_core::RouteStepOutcome::HijackDns { audit_tags } => {
                self.emit_hijack_dns_access_log(&normalized, &step_ingress, &audit_tags);
                return Err(TcpDispatchError::DnsIntercept);
            }
            weneed_routing_core::RouteStepOutcome::Rejected { method, audit_tags } => {
                self.emit_rejected_access_log(&normalized, &step_ingress, &audit_tags);
                return Err(match method {
                    weneed_routing_core::RejectMethod::Drop => TcpDispatchError::RouteDropped,
                    weneed_routing_core::RejectMethod::Reply
                        if step_ingress.route_network
                            == Some(weneed_routing_core::RouteNetwork::Icmp) =>
                    {
                        TcpDispatchError::RouteReply
                    }
                    weneed_routing_core::RejectMethod::Reply
                    | weneed_routing_core::RejectMethod::Default => TcpDispatchError::RouteRejected,
                });
            }
            weneed_routing_core::RouteStepOutcome::Outbound {
                tag,
                options,
                dial_addresses,
                audit_tags,
                ..
            } => (
                self.find_outbound_index(tag)?,
                resolve_step_dial_target(normalized, &dial_addresses, &options),
                audit_tags,
            ),
            weneed_routing_core::RouteStepOutcome::Miss {
                final_outbound,
                options,
                dial_addresses,
                audit_tags,
                ..
            } => (
                match final_outbound {
                    None => 0,
                    Some(tag) => self.find_outbound_index(tag)?,
                },
                resolve_step_dial_target(normalized, &dial_addresses, &options),
                audit_tags,
            ),
        };
        let (outbound_index, _) =
            self.resolve_group_or_leaf_index(initial_index, &dial_target, &step_ingress, &audit_tags)?;
        Ok(Some(outbound_index))
    }

    fn find_outbound_index(&self, tag: &str) -> Result<usize, TcpDispatchError> {
        self.outbounds
            .iter()
            .position(|outbound| outbound.tag.as_ref() == tag)
            .ok_or(TcpDispatchError::UnknownOutbound)
    }

    #[cfg(feature = "experimental-vless-raw-async")]
    pub(crate) fn precheck_static_route_index(
        &self,
        target: &Destination,
        ingress: &IngressContext<'_>,
    ) -> Result<Option<usize>, TcpDispatchError> {
        struct StaticOnlyResolver(std::sync::atomic::AtomicBool);
        impl Resolver for StaticOnlyResolver {
            fn lookup(
                &self,
                _domain: &weneed_routing_core::DomainName,
                _query: weneed_routing_core::ResolveQuery,
            ) -> Result<Vec<IpAddr>, weneed_routing_core::ResolveError> {
                self.0.store(true, std::sync::atomic::Ordering::Release);
                Err(weneed_routing_core::ResolveError::Failed(
                    "static route precheck".into(),
                ))
            }
        }

        let mut ingress = IngressContext {
            inbound: ingress.inbound.or(self.inbound.as_deref()),
            ..*ingress
        };
        let target = self.resolve_fake_ip_target(target, &mut ingress)?;
        let target = target.as_ref();
        let resolved_owner = self.process_lookup.lookup(
            target.network(),
            ingress.source,
            ingress.source_rewritten,
        );
        crate::process_info::enrich_ingress(&mut ingress, resolved_owner.as_ref());
        let Some(router) = &self.router else {
            return Ok(Some(0));
        };
        if let Some(rules) = router.native_rules() {
            return self.precheck_native_static_route(rules, router.final_outbound(), target, &ingress);
        }
        let static_res = StaticOnlyResolver(std::sync::atomic::AtomicBool::new(false));
        let decision = match router.pick_route_without_resolution_with_ingress(
            target,
            &static_res,
            ingress,
        ) {
            Ok(decision) => {
                if static_res.0.load(std::sync::atomic::Ordering::Acquire) {
                    return Ok(None);
                }
                decision
            }
            Err(error) => {
                if static_res.0.load(std::sync::atomic::Ordering::Acquire) {
                    return Ok(None);
                }
                let mapped = classify_route_error(&error);
                if mapped == TcpDispatchError::RouteRejected
                    && let Some(log) = &self.log_runtime
                    && log.access_enabled()
                {
                    log.emit_access(&crate::AccessLogRecord {
                        inbound_tag: ingress.inbound.map_or("", InboundIdentity::tag),
                        outbound_tag: "",
                        network: target.network(),
                        source: ingress.source,
                        target,
                        action: "reject",
                        audit_tags: &[],
                        matched_asn: None,
                        result: "rejected",
                    });
                }
                return Err(mapped);
            }
        };
        let (initial_index, dial_target, audit_tags): (usize, Destination, Box<[Box<str>]>) =
            match decision {
                None => (0, target.clone(), Box::new([])),
                Some(decision) => (
                    self.find_outbound_index(decision.outbound_tag())?,
                    decision.dial_target().clone(),
                    decision.audit_tags().into(),
                ),
            };
        let (outbound_index, _) =
            self.resolve_group_or_leaf_index(initial_index, &dial_target, &ingress, &audit_tags)?;
        Ok(Some(outbound_index))
    }

    fn select_route_with_resolver<Q: Resolver>(
        &self,
        target: &Destination,
        resolver: &Q,
        cancellation: &CancellationToken,
        ingress: &mut IngressContext<'_>,
    ) -> Result<SelectedRouteTarget, TcpDispatchError> {
        let Some(router) = &self.router else {
            return Ok(SelectedRouteTarget {
                initial_index: 0,
                dial_target: target.clone(),
                dial_addresses: Vec::new(),
                matched_asn: None,
                audit_tags: Box::new([]),
                #[cfg(feature = "experimental-vless-raw-async")]
                options: weneed_routing_core::RouteOptions::default(),
            });
        };
        if let Some(rules) = router.native_rules()
            && let Some(env) = weneed_routing_core::NativeRouteRule::find_shared_route_env(rules)
        {
            crate::process_info::ensure_shared_route_env_wired(env, self.ntp_clock.as_ref());
            if ingress.now_unix_ms.is_none() {
                ingress.now_unix_ms = Some(env.current_unix_ms());
            }
        }
        let decision = match router.pick_route_with_ingress(target, resolver, *ingress) {
            Ok(decision) => decision,
            Err(error) => {
                let mapped = if cancellation.is_cancelled() {
                    TcpDispatchError::Cancelled
                } else {
                    classify_route_error(&error)
                };
                if mapped == TcpDispatchError::RouteRejected
                    && let Some(log) = &self.log_runtime
                    && log.access_enabled()
                {
                    log.emit_access(&crate::AccessLogRecord {
                        inbound_tag: ingress.inbound.map_or("", InboundIdentity::tag),
                        outbound_tag: "",
                        network: target.network(),
                        source: ingress.source,
                        target,
                        action: "reject",
                        audit_tags: &[],
                        matched_asn: None,
                        result: "rejected",
                    });
                }
                return Err(mapped);
            }
        };
        match decision {
            None => Ok(SelectedRouteTarget {
                initial_index: 0,
                dial_target: target.clone(),
                dial_addresses: Vec::new(),
                matched_asn: None,
                audit_tags: Box::new([]),
                #[cfg(feature = "experimental-vless-raw-async")]
                options: weneed_routing_core::RouteOptions::default(),
            }),
            Some(decision) => Ok(SelectedRouteTarget {
                initial_index: self.find_outbound_index(decision.outbound_tag())?,
                dial_target: decision.dial_target().clone(),
                dial_addresses: decision.dial_addresses().to_vec(),
                matched_asn: decision.matched_asn().map(Into::into),
                audit_tags: decision.audit_tags().into(),
                #[cfg(feature = "experimental-vless-raw-async")]
                options: decision.options().clone(),
            }),
        }
    }

    pub(crate) fn route_target_with_resolver<Q: Resolver>(
        &self,
        target: &Destination,
        resolver: &Q,
        cancellation: &CancellationToken,
        ingress: &IngressContext<'_>,
    ) -> Result<RoutedTcpTarget, TcpDispatchError> {
        let mut ingress = IngressContext {
            inbound: ingress.inbound.or(self.inbound.as_deref()),
            ..*ingress
        };
        let target = self.resolve_fake_ip_target(target, &mut ingress)?;
        let target = target.as_ref();
        let resolved_owner = self.process_lookup.lookup(
            target.network(),
            ingress.source,
            ingress.source_rewritten,
        );
        crate::process_info::enrich_ingress(&mut ingress, resolved_owner.as_ref());
        let selected =
            self.select_route_with_resolver(target, resolver, cancellation, &mut ingress)?;
        let (outbound_index, group_cancel) = self.resolve_group_or_leaf_index(
            selected.initial_index,
            &selected.dial_target,
            &ingress,
            &selected.audit_tags,
        )?;
        if let Some(log) = &self.log_runtime
            && log.access_enabled()
        {
            let outbound_tag = self
                .outbounds
                .get(outbound_index)
                .map_or("", |o| o.tag.as_ref());
            log.emit_access(&crate::AccessLogRecord {
                inbound_tag: ingress.inbound.map_or("", InboundIdentity::tag),
                outbound_tag,
                network: selected.dial_target.network(),
                source: ingress.source,
                target: &selected.dial_target,
                action: "route",
                audit_tags: &selected.audit_tags,
                matched_asn: selected.matched_asn.as_deref(),
                result: "accepted",
            });
        } else {
            #[cfg(feature = "experimental-vless-raw-async")]
            if self.log_runtime.is_none()
                && selected.dial_target.network() == Network::Udp
                && ingress.route_network != Some(weneed_routing_core::RouteNetwork::Icmp)
            {
                self.record_udp_access_meta(UdpAccessMeta {
                    outbound_index: Some(outbound_index),
                    source: ingress.source,
                    inbound_tag: ingress.inbound.map_or("", InboundIdentity::tag).into(),
                    target: selected.dial_target.clone(),
                    matched_asn: selected.matched_asn.clone(),
                    audit_tags: selected.audit_tags.clone(),
                });
            }
        }
        let outbound_tag = self
            .outbounds
            .get(outbound_index)
            .map_or("", |o| o.tag.as_ref());
        self.emit_audit_event(outbound_tag, &selected.dial_target, &ingress, &selected.audit_tags);
        Ok(RoutedTcpTarget {
            outbound_index,
            target: selected.dial_target,
            dial_addresses: selected.dial_addresses,
            matched_asn: selected.matched_asn,
            group_cancel,
            #[cfg(feature = "experimental-vless-raw-async")]
            options: selected.options,
        })
    }

    /// Resolves an explicit outbound index (for example `hysteria2.settings.realm.detour`),
    /// walking any nested `outbound[].group` down to a concrete leaf outbound.
    #[cfg(feature = "experimental-vless-raw-async")]
    pub(crate) fn explicit_outbound_target(
        &self,
        initial_index: usize,
        target: &Destination,
    ) -> Result<RoutedTcpTarget, TcpDispatchError> {
        if initial_index >= self.outbounds.len() {
            return Err(TcpDispatchError::UnknownOutbound);
        }
        let (outbound_index, group_cancel) = if matches!(
            self.outbounds.get(initial_index).map(|o| &o.kind),
            Some(PreparedTcpOutboundKind::Group)
        ) {
            let groups = self.groups.as_ref().ok_or(TcpDispatchError::UnknownOutbound)?;
            groups.resolve_outbound(initial_index, target, &IngressContext::default())?
        } else {
            (initial_index, None)
        };
        Ok(RoutedTcpTarget {
            outbound_index,
            target: target.clone(),
            dial_addresses: Vec::new(),
            matched_asn: None,
            group_cancel,
            options: weneed_routing_core::RouteOptions::default(),
        })
    }

    #[cfg(feature = "experimental-vless-raw-async")]
    fn record_egress_reject_delay(&self, cancellation: &CancellationToken, delay: Duration) {
        if delay.is_zero() {
            return;
        }
        let now = Instant::now();
        let mut guard = self
            .egress_reject_delays
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.retain(|(_, ts, _)| now.saturating_duration_since(*ts) < Duration::from_secs(30));
        if guard.len() >= 256 {
            let excess = guard.len().saturating_sub(255);
            guard.drain(..excess);
        }
        if let Some(entry) = guard
            .iter_mut()
            .find(|(tok, _, _)| tok.same_authority(cancellation))
        {
            entry.1 = now;
            entry.2 = entry.2.max(delay);
        } else {
            guard.push((cancellation.clone(), now, delay));
        }
    }

    #[cfg(feature = "experimental-vless-raw-async")]
    pub(crate) fn take_egress_reject_delay(&self, cancellation: &CancellationToken) -> Duration {
        let now = Instant::now();
        let mut guard = self
            .egress_reject_delays
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.retain(|(_, ts, _)| now.saturating_duration_since(*ts) < Duration::from_secs(30));
        if let Some(pos) = guard
            .iter()
            .position(|(tok, _, _)| tok.same_authority(cancellation))
        {
            guard.swap_remove(pos).2
        } else {
            Duration::ZERO
        }
    }

    #[cfg(feature = "experimental-vless-raw-async")]
    pub(crate) fn outbound_tag_at(&self, index: usize) -> &str {
        self.outbounds
            .get(index)
            .map_or("", |outbound| outbound.tag.as_ref())
    }

    #[cfg(feature = "experimental-vless-raw-async")]
    pub(crate) const fn has_log_runtime(&self) -> bool {
        self.log_runtime.is_some()
    }

    #[cfg(feature = "experimental-vless-raw-async")]
    fn record_udp_access_meta(&self, meta: UdpAccessMeta) {
        let now = Instant::now();
        let mut guard = self
            .udp_access_meta
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        while guard
            .front()
            .is_some_and(|(ts, _)| now.saturating_duration_since(*ts) >= Duration::from_secs(30))
        {
            guard.pop_front();
        }
        while guard.len() >= 64 {
            guard.pop_front();
        }
        guard.push_back((now, meta));
    }

    #[cfg(feature = "experimental-vless-raw-async")]
    pub(crate) fn take_udp_access_meta(
        &self,
        outbound_index: Option<usize>,
        source: Option<SocketAddr>,
        inbound_tag: &str,
    ) -> Option<UdpAccessMeta> {
        let now = Instant::now();
        let mut guard = self
            .udp_access_meta
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        while guard
            .front()
            .is_some_and(|(ts, _)| now.saturating_duration_since(*ts) >= Duration::from_secs(30))
        {
            guard.pop_front();
        }
        let pos = guard.iter().rposition(|(_, meta)| {
            meta.outbound_index == outbound_index
                && meta.source == source
                && meta.inbound_tag.as_ref() == inbound_tag
        })?;
        guard.remove(pos).map(|(_, meta)| meta)
    }

    pub(super) fn sleep_sync_egress_reject_delay(
        delay: Duration,
        deadline: Instant,
        cancellation: &CancellationToken,
        poll_interval: Duration,
    ) -> Result<(), TcpDispatchError> {
        let until = Instant::now()
            .checked_add(delay)
            .map_or(deadline, |target| target.min(deadline));
        let step = poll_interval.clamp(Duration::from_millis(1), Duration::from_millis(25));
        loop {
            if cancellation.is_cancelled() {
                return Err(TcpDispatchError::Cancelled);
            }
            let now = Instant::now();
            if now >= until {
                return Ok(());
            }
            std::thread::sleep(until.saturating_duration_since(now).min(step));
        }
    }

    /// Applies the selected direct outbound's policy to each eligible address.
    #[cfg(any(test, feature = "experimental-vless-raw-async"))]
    pub(crate) fn direct_targets_with_resolver<Q: Resolver>(
        &self,
        routed: &RoutedTcpTarget,
        resolver: &Q,
        cancellation: &CancellationToken,
        allow_ipv6: bool,
    ) -> Result<Option<Vec<DirectSocketTarget>>, TcpDispatchError> {
        match self.direct_targets_with_resolver_and_delay(
            routed,
            resolver,
            cancellation,
            allow_ipv6,
        ) {
            Ok(targets) => Ok(targets),
            Err((TcpDispatchError::RouteRejected, delay)) => {
                #[cfg(feature = "experimental-vless-raw-async")]
                self.record_egress_reject_delay(cancellation, delay);
                #[cfg(not(feature = "experimental-vless-raw-async"))]
                let _ = delay;
                Err(TcpDispatchError::RouteRejected)
            }
            Err((err, _)) => Err(err),
        }
    }

    pub(super) fn direct_targets_with_resolver_and_delay<Q: Resolver>(
        &self,
        routed: &RoutedTcpTarget,
        resolver: &Q,
        cancellation: &CancellationToken,
        allow_ipv6: bool,
    ) -> Result<Option<Vec<DirectSocketTarget>>, (TcpDispatchError, Duration)> {
        let outbound = self
            .outbounds
            .get(routed.outbound_index)
            .ok_or((TcpDispatchError::UnknownOutbound, Duration::ZERO))?;
        let PreparedTcpOutboundKind::Freedom {
            handler,
            source,
            dial_sources,
            domain_resolver,
            egress,
            ip_strategy,
            interleave,
        } = &outbound.kind
        else {
            return Ok(None);
        };
        let prepare_list = |target: &Destination|
         -> Result<Vec<DirectSocketTarget>, (TcpDispatchError, Duration)> {
            let prepared =
                prepare_outbound(*handler, target, resolver, &self.selector).map_err(|error| {
                    let err = if cancellation.is_cancelled() {
                        TcpDispatchError::Cancelled
                    } else {
                        classify_outbound_error(error)
                    };
                    (err, Duration::ZERO)
                })?;
            let OutboundPreparation::Dial { dialed, .. } = prepared else {
                return Err((TcpDispatchError::Internal, Duration::ZERO));
            };
            let sockets = self.resolve_sockets_with_resolver(
                &dialed,
                resolver,
                FreedomResolvePolicy {
                    selected: *domain_resolver,
                    ip_strategy: *ip_strategy,
                    interleave: *interleave,
                    egress: egress.as_ref(),
                },
                cancellation,
            )?;
            let mut valid = Vec::with_capacity(sockets.len());
            for socket in sockets {
                let resolved_source = dial_sources.for_address(socket.ip()).or(*source);
                if (!allow_ipv6 && !socket.is_ipv4())
                    || resolved_source.is_some_and(|src| src.is_ipv4() != socket.is_ipv4())
                {
                    continue;
                }
                valid.push(DirectSocketTarget {
                    address: socket,
                    source: resolved_source,
                    verify_connected_peer: egress.is_some(),
                });
            }
            if valid.is_empty() {
                return Err((TcpDispatchError::DnsContract, Duration::ZERO));
            }
            Ok(valid)
        };
        if routed.dial_addresses.is_empty() {
            return prepare_list(&routed.target).map(Some);
        }
        let port = routed.target.port();
        let initial_sockets: Vec<SocketAddr> = routed
            .dial_addresses
            .iter()
            .map(|&ip| SocketAddr::new(ip, port))
            .collect();
        let ordered_sockets =
            crate::happy_eyeballs::order_candidates(&initial_sockets, *ip_strategy, *interleave);
        let mut candidates = Vec::with_capacity(ordered_sockets.len());
        let mut rejected = TcpDispatchError::DnsNoAddress;
        let mut max_reject_delay = Duration::ZERO;
        for sock in ordered_sockets {
            let target = Destination::new(routed.target.network(), Host::Ip(sock.ip()), port);
            match prepare_list(&target) {
                Ok(mut list) => candidates.append(&mut list),
                Err((
                    error @ (TcpDispatchError::RouteRejected
                    | TcpDispatchError::DnsContract
                    | TcpDispatchError::DnsNoAddress
                    | TcpDispatchError::EgressNat64Format),
                    delay,
                )) => {
                    rejected = error;
                    max_reject_delay = max_reject_delay.max(delay);
                }
                Err(error) => return Err(error),
            }
        }
        if candidates.is_empty() {
            return Err((rejected, max_reject_delay));
        }
        Ok(Some(candidates))
    }

    fn evaluate_freedom_egress(
        egress: Option<&Arc<weneed_routing_core::EgressFilter>>,
        network: Network,
        address: IpAddr,
        port: u16,
    ) -> (EgressDecision, Duration) {
        egress.map_or((EgressDecision::Allow, Duration::ZERO), |filter| match network {
            Network::Tcp => {
                weneed_config_adapter::InboundAccessControl::evaluate_egress_tcp(filter, address, port)
            }
            Network::Udp => {
                weneed_config_adapter::InboundAccessControl::evaluate_egress_udp(filter, address, port)
            }
        })
    }

    fn resolve_sockets_with_resolver<Q: Resolver>(
        &self,
        target: &Destination,
        resolver: &Q,
        policy: FreedomResolvePolicy<'_>,
        cancellation: &CancellationToken,
    ) -> Result<Vec<SocketAddr>, (TcpDispatchError, Duration)> {
        let FreedomResolvePolicy {
            selected,
            ip_strategy,
            interleave,
            egress,
        } = policy;
        let mut invalid_nat64 = false;
        let mut max_reject_delay = Duration::ZERO;
        let mut allows = |address: IpAddr| {
            let (decision, delay) =
                Self::evaluate_freedom_egress(egress, target.network(), address, target.port());
            match decision {
                EgressDecision::Allow => true,
                EgressDecision::InvalidNat64Format => {
                    invalid_nat64 = true;
                    false
                }
                EgressDecision::Denied => {
                    max_reject_delay = max_reject_delay.max(delay);
                    false
                }
            }
        };
        let allow_family = |ip: IpAddr| match ip_strategy {
            Some(weneed_routing_core::DnsIpStrategy::Ipv4Only) => ip.to_canonical().is_ipv4(),
            Some(weneed_routing_core::DnsIpStrategy::Ipv6Only) => ip.to_canonical().is_ipv6(),
            _ => true,
        };
        match target.host() {
            Host::Ip(address) => {
                if !allow_family(*address) {
                    return Err((TcpDispatchError::DnsNoAddress, Duration::ZERO));
                }
                if !allows(*address) {
                    return Err(if invalid_nat64 {
                        (TcpDispatchError::EgressNat64Format, Duration::ZERO)
                    } else {
                        (TcpDispatchError::RouteRejected, max_reject_delay)
                    });
                }
                Ok(vec![SocketAddr::new(*address, target.port())])
            }
            Host::Domain(domain) => {
                let query = match ip_strategy {
                    Some(weneed_routing_core::DnsIpStrategy::Ipv4Only) => ResolveQuery::IPV4,
                    Some(weneed_routing_core::DnsIpStrategy::Ipv6Only) => ResolveQuery::IPV6,
                    _ => ResolveQuery::BOTH,
                };
                let answer = match selected {
                    Some(selected) => resolver.lookup_named(selected, domain, query),
                    None => resolver.lookup(domain, query),
                };
                let mut addresses = answer.map_err(|error| {
                    let err = if cancellation.is_cancelled() {
                        TcpDispatchError::Cancelled
                    } else {
                        classify_resolve_error(&error)
                    };
                    (err, Duration::ZERO)
                })?;
                addresses.dedup();
                // Spec L11-03: hard intersection between resolved pool and outbound effective family.
                addresses.retain(|address| allow_family(*address));
                if addresses.is_empty() {
                    return Err((TcpDispatchError::DnsNoAddress, Duration::ZERO));
                }
                addresses.retain(|address| allows(*address));
                if addresses.is_empty() {
                    return Err(if invalid_nat64 {
                        (TcpDispatchError::EgressNat64Format, Duration::ZERO)
                    } else {
                        (TcpDispatchError::RouteRejected, max_reject_delay)
                    });
                }
                if ip_strategy.is_none() && addresses.len() > 1 {
                    let index = self.selector.select(&addresses);
                    if index > 0 && index < addresses.len() {
                        addresses.swap(0, index);
                    }
                }
                let sockets: Vec<SocketAddr> = addresses
                    .into_iter()
                    .map(|ip| SocketAddr::new(ip, target.port()))
                    .collect();
                Ok(crate::happy_eyeballs::order_candidates(
                    &sockets,
                    ip_strategy,
                    interleave,
                ))
            }
        }
    }
}

struct SelectedRouteTarget {
    initial_index: usize,
    dial_target: Destination,
    dial_addresses: Vec<IpAddr>,
    matched_asn: Option<Box<str>>,
    audit_tags: Box<[Box<str>]>,
    #[cfg(feature = "experimental-vless-raw-async")]
    options: weneed_routing_core::RouteOptions,
}

#[derive(Clone, Copy)]
struct FreedomResolvePolicy<'a> {
    selected: Option<DnsResolverId>,
    ip_strategy: Option<weneed_routing_core::DnsIpStrategy>,
    interleave: usize,
    egress: Option<&'a Arc<weneed_routing_core::EgressFilter>>,
}

#[cfg(feature = "experimental-vless-raw-async")]
fn resolve_step_dial_target(
    normalized: Destination,
    dial_addresses: &[IpAddr],
    options: &weneed_routing_core::RouteOptions,
) -> Destination {
    dial_addresses
        .first()
        .map(|ip| {
            Destination::new(
                normalized.network(),
                Host::Ip(*ip),
                options.port.unwrap_or(normalized.port()),
            )
        })
        .or_else(|| options.destination(&normalized))
        .unwrap_or(normalized)
}

#[cfg(feature = "experimental-vless-raw-async")]
fn build_precheck_step_ingress<'a>(
    ingress: &IngressContext<'a>,
    shared_env: Option<&'a Arc<weneed_routing_core::SharedRouteEnv>>,
    host_env_owned: Option<&'a weneed_routing_core::HostNetworkSnapshot>,
    neighbor_owned: Option<&'a weneed_routing_core::NeighborEntry>,
) -> IngressContext<'a> {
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
        ..*ingress
    }
}
