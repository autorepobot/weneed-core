// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use tokio::io::AsyncWriteExt;
use weneed_reality_server_flight::CancellationToken;
use weneed_routing_core::{
    AddressSelector, Destination, Host, InboundIdentity, Network, Resolver,
};

use crate::dial_detour::PlatformNetworkDetourExt as _;
use crate::native_socks_transport::{NativeDispatch, NativeFuture, NativeSocksDispatcher};
use crate::raw_native::RawNativeEndpoint;
use crate::routing_resolution::{IngressRequest, NativeRoutePlanner};
use crate::socks_raw_async_session::{RawUploadReady, VlessRawUploadReady};
use crate::tcp_dispatcher::{
    DirectSocketTarget, DispatcherCounters, canonical_socket, check_dispatch_lifetime, destination,
};
use crate::vless_raw_state::{RawCounters, RawRegistry, VlessRawFailureKind};
use crate::{PendingSocksConnect, PlatformNetwork, SocksConnectHost, TcpDispatchError};

#[cfg(feature = "tun-tcp")]
use super::ActiveTunSubnets;
use super::{InboundPolicyMeta, OutboundPolicyMeta};

#[derive(Clone, Copy)]
pub(super) struct RawDispatcherCapabilities {
    pub(super) accepts_ipv6: bool,
    pub(super) native_vless_ipv6: bool,
    pub(super) is_native: bool,
}

pub(super) struct DirectConnectedContext<'a> {
    pub(super) proxy_protocol: u8,
    pub(super) verified_source: Option<SocketAddr>,
    pub(super) route_options: &'a weneed_routing_core::RouteOptions,
}

pub(super) struct RawDispatcher<R, S> {
    pub(super) routes: NativeRoutePlanner<R, S>,
    pub(super) endpoints: BTreeMap<usize, RawNativeEndpoint>,
    pub(super) direct: BTreeMap<usize, u8>,
    pub(super) blackholes: BTreeSet<usize>,
    pub(super) platform: PlatformNetwork,
    pub(super) outbound_platforms: Arc<[PlatformNetwork]>,
    pub(super) io_counters: Arc<RawCounters>,
    pub(super) counters: Arc<DispatcherCounters>,
    pub(super) registry: Arc<RawRegistry>,
    pub(super) outbound_tags: Arc<[Box<str>]>,
    pub(super) tun_inbound_tag: Option<Box<str>>,
    pub(super) stats: Arc<crate::stats_runtime::StatsCollector>,
    pub(super) log_runtime: Arc<crate::LogRuntime>,
    pub(super) capabilities: RawDispatcherCapabilities,
    pub(super) policy_enforcer: Arc<crate::PolicyEnforcer>,
    pub(super) inbound_policy_meta: BTreeMap<Box<str>, InboundPolicyMeta>,
    pub(super) outbound_policy_meta: Box<[OutboundPolicyMeta]>,
    #[cfg(feature = "tun-tcp")]
    pub(super) active_tun_subnets: ActiveTunSubnets,
    #[cfg(feature = "tun-tcp")]
    pub(super) udp_dispatcher: Option<Arc<dyn crate::tun_udp_outbound::TunUdpDispatcher>>,
    pub(super) dns_hijack: Option<crate::tun_dns::SocketDnsHijack>,
    pub(super) resource_budgets: Arc<crate::connection_budget::CoreResourceBudgets>,
    pub(super) outbound_netns: Arc<[Option<Box<str>>]>,
}
impl<R, S> NativeSocksDispatcher for RawDispatcher<R, S>
where
    R: Resolver + Send + Sync + 'static,
    S: AddressSelector + Send + Sync + 'static,
{
    type Session = RawUploadReady;
    fn accepts_target(&self, host: &SocksConnectHost) -> bool {
        matches!(
            host,
            SocksConnectHost::Ip(IpAddr::V4(_)) | SocksConnectHost::Domain(_)
        ) || self.capabilities.accepts_ipv6 && matches!(host, SocksConnectHost::Ip(IpAddr::V6(_)))
    }
    fn dispatch_socks<'a>(
        &'a self,
        pending: &'a PendingSocksConnect,
        id: Option<usize>,
        deadline: Instant,
        cancel: &'a CancellationToken,
    ) -> NativeFuture<'a, Result<NativeDispatch<Self::Session>, TcpDispatchError>> {
        self.dispatch_socks_scoped(pending, id, deadline, cancel, None, None)
    }

    fn dispatch_socks_with_peer<'a>(
        &'a self,
        pending: &'a PendingSocksConnect,
        id: Option<usize>,
        deadline: Instant,
        cancel: &'a CancellationToken,
        source: Option<SocketAddr>,
    ) -> NativeFuture<'a, Result<NativeDispatch<Self::Session>, TcpDispatchError>> {
        self.dispatch_socks_scoped(pending, id, deadline, cancel, None, source)
    }

    fn dispatch_socks_scoped<'a>(
        &'a self,
        pending: &'a PendingSocksConnect,
        id: Option<usize>,
        deadline: Instant,
        cancel: &'a CancellationToken,
        scope: Option<crate::ResolverScope>,
        source: Option<SocketAddr>,
    ) -> NativeFuture<'a, Result<NativeDispatch<Self::Session>, TcpDispatchError>> {
        Box::pin(async move {
            self.counters.record_dispatch();
            let req = RawDispatchRequest {
                pending,
                id,
                deadline,
                cancel,
                scope,
                source,
            };
            let result = match Box::pin(self.dispatch_with_sniff(req, None)).await {
                Err(TcpDispatchError::RouteDropped) => Ok(NativeDispatch::Blocked),
                other => other,
            };
            match &result {
                Ok(NativeDispatch::Blocked) => self.counters.record_blocked(),
                Ok(NativeDispatch::UploadReady(_)) => self.counters.record_established(),
                Err(_) => self.counters.record_failure(),
            }
            result
        })
    }

    fn dispatch_socks_with_sniff<'a>(
        &'a self,
        pending: &'a PendingSocksConnect,
        id: Option<usize>,
        deadline: Instant,
        cancel: &'a CancellationToken,
        scope: Option<crate::ResolverScope>,
        source: Option<SocketAddr>,
        sniff_source: Option<&'a mut (dyn weneed_protocols::native_socks_transport::TcpSniffSource + 'a)>,
    ) -> NativeFuture<'a, Result<NativeDispatch<Self::Session>, TcpDispatchError>> {
        Box::pin(async move {
            self.counters.record_dispatch();
            let req = RawDispatchRequest {
                pending,
                id,
                deadline,
                cancel,
                scope,
                source,
            };
            let result = Box::pin(self.dispatch_with_sniff(req, sniff_source)).await;
            match &result {
                Ok(NativeDispatch::Blocked) | Err(TcpDispatchError::RouteDropped) => {
                    self.counters.record_blocked();
                }
                Ok(NativeDispatch::UploadReady(_)) => self.counters.record_established(),
                Err(_) => self.counters.record_failure(),
            }
            result
        })
    }

    fn dns_hijack(&self) -> Option<crate::tun_dns::SocketDnsHijack> {
        self.dns_hijack.clone()
    }

    fn ntp_clock(&self) -> Option<Arc<crate::ntp_sync::NtpClock>> {
        Some(Arc::clone(self.policy_enforcer.clock()))
    }

    fn inbound_handshake_timeout(&self, inbound_tag: Option<&str>) -> Option<Duration> {
        if !self.capabilities.is_native {
            return None;
        }
        let (inbound_policy, security_secs) = inbound_tag
            .and_then(|tag| self.inbound_policy_meta.get(tag))
            .map_or((None, None), |(p, hs)| (p.as_deref(), *hs));
        Some(
            self.policy_enforcer
                .plan()
                .inbound_handshake_timeout(inbound_policy, security_secs),
        )
    }

    fn admit_socks_policy(
        &self,
        inbound_tag: Option<&str>,
        account: Option<(&str, &weneed_config_adapter::NativeAccountControl)>,
        client_ip: Option<IpAddr>,
    ) -> Result<Option<crate::AdmittedPolicySession>, crate::PolicyRejectReason> {
        if !self.capabilities.is_native {
            return Ok(None);
        }
        let (inbound_policy, _) = inbound_tag
            .and_then(|tag| self.inbound_policy_meta.get(tag))
            .map_or((None, None), |(p, hs)| (p.as_deref(), *hs));
        let admitted = self
            .policy_enforcer
            .admit_session(inbound_tag.unwrap_or(""), inbound_policy, account, client_ip)?;
        if !crate::connection_policy::check_ip_limit_client_ip(client_ip, Some(&admitted)) {
            return Err(crate::PolicyRejectReason::IpLimitExceeded);
        }
        Ok(Some(admitted))
    }

    fn admit_mux_carrier_policy(
        &self,
        inbound_tag: Option<&str>,
        account: Option<(&str, &weneed_config_adapter::NativeAccountControl)>,
        client_ip: Option<IpAddr>,
    ) -> Result<Option<crate::AdmittedPolicySession>, crate::PolicyRejectReason> {
        if !self.capabilities.is_native {
            return Ok(None);
        }
        let (inbound_policy, _) = inbound_tag
            .and_then(|tag| self.inbound_policy_meta.get(tag))
            .map_or((None, None), |(p, hs)| (p.as_deref(), *hs));
        let admitted = self.policy_enforcer.admit_carrier_session(
            inbound_tag.unwrap_or(""),
            inbound_policy,
            account,
            client_ip,
        )?;
        if !crate::connection_policy::check_ip_limit_client_ip(client_ip, Some(&admitted)) {
            return Err(crate::PolicyRejectReason::IpLimitExceeded);
        }
        Ok(Some(admitted))
    }

    fn effective_stream_timeouts(
        &self,
        inbound_tag: Option<&str>,
        user_policy: Option<&str>,
        selected_outbound: Option<usize>,
    ) -> Option<crate::connection_policy::EffectiveStreamTimeouts> {
        if !self.capabilities.is_native {
            return None;
        }
        let (inbound_policy, _) = inbound_tag
            .and_then(|tag| self.inbound_policy_meta.get(tag))
            .map_or((None, None), |(p, hs)| (p.as_deref(), *hs));
        let outbound_policy = selected_outbound
            .and_then(|idx| self.outbound_policy_meta.get(idx))
            .and_then(|(p, _, _)| p.as_deref());
        let merged = self
            .policy_enforcer
            .merge_session_policy(inbound_policy, user_policy, outbound_policy);
        Some(crate::connection_policy::EffectiveStreamTimeouts::from_merged(merged))
    }

    fn live_conn_counters(
        &self,
        session_id: Option<usize>,
    ) -> Option<crate::stats_runtime::ActiveConnectionCounters> {
        let facts = self.registry.get(session_id?)?;
        let guard = facts
            .active_stats
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard
            .as_deref()
            .and_then(|any| any.downcast_ref::<crate::stats_runtime::ActiveConnectionGuard>())
            .map(crate::stats_runtime::ActiveConnectionGuard::live_counters)
    }

    fn stats_collector(&self) -> Option<crate::stats_runtime::DynStatsCollector> {
        Some(Arc::clone(&self.stats) as crate::stats_runtime::DynStatsCollector)
    }

    fn outbound_tag(&self, outbound_index: usize) -> Option<&str> {
        self.outbound_tags.get(outbound_index).map(Box::as_ref)
    }

    fn capture_http_attrs(&self) -> bool {
        self.routes.is_http_attrs_enabled()
    }

    fn precheck_static_route(
        &self,
        pending: &PendingSocksConnect,
        source: Option<SocketAddr>,
        _cancellation: &CancellationToken,
    ) -> Result<(), TcpDispatchError> {
        let target = destination(pending.host().clone(), pending.port())?;
        let ingress = weneed_routing_core::IngressContext {
            source,
            local_addr: pending
                .endpoint_context()
                .map(crate::proxy_protocol::InboundEndpointContext::socket_local),
            source_rewritten: pending
                .endpoint_context()
                .is_some_and(crate::proxy_protocol::InboundEndpointContext::is_source_rewritten),
            inbound: pending.inbound().map(Arc::as_ref),
            inbound_domain: pending.inbound_domain(),
            inbound_target_unknown: pending.has_unassigned_host(),
            user: pending.routing_user(),
            http_attrs: pending.http_attrs(),
            dscp: pending.dscp(),
            ..weneed_routing_core::IngressContext::default()
        };
        match self.routes.precheck_static(&target, &ingress)? {
            Some(selected) if self.blackholes.contains(&selected) => {
                Err(TcpDispatchError::RouteRejected)
            }
            _ => Ok(()),
        }
    }

    fn bind_wait_timeout(&self, inbound_tag: Option<&str>, user_policy: Option<&str>) -> Duration {
        let inbound_policy = inbound_tag
            .and_then(|tag| self.inbound_policy_meta.get(tag))
            .and_then(|(p, _)| p.as_deref());
        let secs = self
            .policy_enforcer
            .plan()
            .inbound_values(inbound_policy, user_policy)
            .bind_wait_timeout_secs;
        Duration::from_secs(secs)
    }

    fn resolve_bind_domain<'a>(
        &'a self,
        domain: &'a weneed_routing_core::DomainName,
        deadline: Instant,
        cancel: &'a CancellationToken,
    ) -> NativeFuture<'a, Result<Vec<IpAddr>, TcpDispatchError>> {
        Box::pin(self.routes.resolve_bind_domain(domain, deadline, cancel))
    }

    fn raw_registry(&self) -> Option<Arc<RawRegistry>> {
        Some(Arc::clone(&self.registry))
    }

    #[cfg(any(feature = "tun-tcp", feature = "experimental-vless-raw-async"))]
    fn udp_dispatcher(&self) -> Option<Arc<dyn weneed_protocols::udp_hooks::TunUdpDispatcher>> {
        #[cfg(feature = "tun-tcp")]
        {
            self.udp_dispatcher.clone()
        }
        #[cfg(not(feature = "tun-tcp"))]
        {
            None
        }
    }

    fn resource_budgets(
        &self,
    ) -> Option<Arc<crate::connection_budget::CoreResourceBudgets>> {
        Some(Arc::clone(&self.resource_budgets))
    }

    fn dispatch_outbound_index<'a>(
        &'a self,
        outbound_index: usize,
        target: &'a Destination,
        core_session: Option<usize>,
        deadline: Instant,
        cancellation: &'a CancellationToken,
    ) -> NativeFuture<'a, Result<NativeDispatch<Self::Session>, TcpDispatchError>> {
        Box::pin(async move {
            self.dispatch_explicit_outbound(
                outbound_index,
                target,
                core_session,
                deadline,
                cancellation,
            )
            .await
            .map(|(dispatch, _)| dispatch)
        })
    }

    fn dispatch_outbound_index_with_member<'a>(
        &'a self,
        outbound_index: usize,
        target: &'a Destination,
        core_session: Option<usize>,
        deadline: Instant,
        cancellation: &'a CancellationToken,
    ) -> NativeFuture<'a, Result<(NativeDispatch<Self::Session>, usize), TcpDispatchError>> {
        Box::pin(self.dispatch_explicit_outbound(
            outbound_index,
            target,
            core_session,
            deadline,
            cancellation,
        ))
    }
}
struct RawDispatchRequest<'a> {
    pending: &'a PendingSocksConnect,
    id: Option<usize>,
    deadline: Instant,
    cancel: &'a CancellationToken,
    scope: Option<crate::ResolverScope>,
    source: Option<SocketAddr>,
}

struct SelectedOutboundDial<'a> {
    selected: usize,
    target: Destination,
    direct_targets: Option<Vec<DirectSocketTarget>>,
    route_options: &'a weneed_routing_core::RouteOptions,
    resolver_scope: Option<crate::ResolverScope>,
    group_cancel: Option<crate::GroupCancellation>,
    kick_cancel: Option<CancellationToken>,
    source: Option<SocketAddr>,
    local: Option<SocketAddr>,
    deadline: Instant,
    cancel: &'a CancellationToken,
    facts: Arc<crate::vless_raw_state::RawSessionFacts>,
}

struct RawDispatchStatsArgs<'a> {
    pending: &'a PendingSocksConnect,
    inbound_tag: Option<Box<str>>,
    outbound_tag: &'a str,
    source: Option<SocketAddr>,
    target: &'a Destination,
    matched_asn: Option<Box<str>>,
    prepare_us: u128,
    routing_us: u128,
    dns_us: Option<u64>,
}

fn build_raw_ingress_request(
    pending: &PendingSocksConnect,
    source: Option<SocketAddr>,
) -> IngressRequest {
    IngressRequest {
        source,
        local_addr: pending
            .endpoint_context()
            .map(crate::proxy_protocol::InboundEndpointContext::socket_local),
        inbound: pending.inbound().cloned(),
        username: pending.authenticated_username().map(Into::into),
        anytls_user: pending
            .anytls_user()
            .map(|(account_id, name)| (Box::from(account_id), Box::from(name))),
        trojan_user: pending
            .trojan_user()
            .map(|(account_id, name)| (Box::from(account_id), Box::from(name))),
        vless_user: pending
            .vless_user()
            .map(|(uuid, name)| (uuid, Box::from(name))),
        vmess_user: pending
            .vmess_user()
            .map(|(uuid, name)| (uuid, Box::from(name))),
        shadowsocks_user: pending
            .shadowsocks_user()
            .map(|(account_id, name)| (Box::from(account_id), Box::from(name))),
        tuic_user: pending
            .tuic_user()
            .map(|(uuid, name)| (uuid, Box::from(name))),
        wireguard_user: pending
            .wireguard_user()
            .map(|(account_id, name)| (Box::from(account_id), Box::from(name))),
        route_id: pending.route_id(),
        inbound_domain: pending.inbound_domain(),
        inbound_target_unknown: pending.has_unassigned_host(),
        high_trust_domain: pending.high_trust_domain(),
        source_rewritten: pending
            .endpoint_context()
            .is_some_and(crate::proxy_protocol::InboundEndpointContext::is_source_rewritten),
        route_network: None,
        http_attrs: pending.http_attrs().cloned(),
        capture_domain: pending
            .endpoint_context()
            .and_then(crate::proxy_protocol::InboundEndpointContext::netns_capture_domain),
        dscp: pending.dscp(),
    }
}

fn build_inbound_source_context(
    pending: &PendingSocksConnect,
    source: Option<SocketAddr>,
) -> crate::platform_network::InboundSourceContext {
    crate::platform_network::InboundSourceContext {
        client_peer_ip: pending
            .endpoint_context()
            .and_then(crate::proxy_protocol::InboundEndpointContext::verified_client_ip)
            .or_else(|| source.map(|s| s.ip().to_canonical())),
        inbound_local_ip: pending
            .endpoint_context()
            .map(|ep| ep.socket_local().ip().to_canonical())
            .filter(|ip| !ip.is_unspecified()),
    }
}

fn wrap_dispatched_upload_ready(
    ready: RawUploadReady,
    selected: usize,
    group_cancel: Option<crate::GroupCancellation>,
    kick_cancel: Option<CancellationToken>,
) -> RawUploadReady {
    let wrapped = RawUploadReady::WithOutbound {
        inner: Box::new(ready),
        outbound_index: selected,
    };
    let combined_cancel = match (group_cancel, kick_cancel) {
        (Some(mut gc), Some(kick)) => {
            gc.push(kick);
            Some(gc)
        }
        (Some(gc), None) => Some(gc),
        (None, Some(kick)) => crate::GroupCancellation::from_tokens(vec![kick]),
        (None, None) => None,
    };
    match combined_cancel {
        Some(group_cancel) => RawUploadReady::GroupCancelled {
            inner: Box::new(wrapped),
            group_cancel,
        },
        None => wrapped,
    }
}

fn validate_routed_target(
    pending: &PendingSocksConnect,
    target: &Destination,
) -> Result<(), TcpDispatchError> {
    if (pending.has_unassigned_host()
        && matches!(
            target.host(),
            Host::Ip(IpAddr::V4(ip)) if *ip == Ipv4Addr::UNSPECIFIED
        ))
        || target.port() == 0
    {
        return Err(TcpDispatchError::InvalidDestination);
    }
    Ok(())
}

fn note_dial_stage_stats(
    facts: &crate::vless_raw_state::RawSessionFacts,
    outbound_tag: &str,
    dial_us: u128,
) {
    if let Some(guard) = facts
        .active_stats
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .as_deref()
        .and_then(|any| any.downcast_ref::<crate::stats_runtime::ActiveConnectionGuard>())
    {
        guard.note_stage("dial", &format!("{dial_us}us"));
        guard.note_stage(
            "handshake",
            &format!("outbound={outbound_tag} ({dial_us}us)"),
        );
    }
}

fn classify_native_endpoint_failure(
    endpoint: &RawNativeEndpoint,
    failure: crate::vless_raw_state::VlessRawFailure,
) -> TcpDispatchError {
    if matches!(
        endpoint,
        RawNativeEndpoint::Http(_) | RawNativeEndpoint::Socks(_)
    ) {
        return crate::proxy_outbound::map_proxy_failure_to_dispatch(failure);
    }
    match failure.kind {
        VlessRawFailureKind::Cancelled => TcpDispatchError::Cancelled,
        VlessRawFailureKind::Deadline => TcpDispatchError::DeadlineExceeded,
        // This TCP refusal comes from the proxy transport before it can forward
        // the VLESS destination. Preserve the physical cause in the raw record.
        #[cfg(feature = "transport-xhttp")]
        VlessRawFailureKind::Platform(crate::PlatformNetworkError::Connect {
            kind: crate::PlatformIoErrorKind::ConnectionRefused,
        }) if matches!(endpoint, RawNativeEndpoint::Vless(ep) if ep.uses_xhttp() && !ep.is_trojan()) => {
            TcpDispatchError::VlessEstablishment
        }
        VlessRawFailureKind::Platform(e) => TcpDispatchError::Platform(e),
        _ if matches!(endpoint, RawNativeEndpoint::Trojan(_))
            || matches!(endpoint, RawNativeEndpoint::Vless(ep) if ep.is_trojan()) =>
        {
            TcpDispatchError::TrojanEstablishment
        }
        _ if matches!(endpoint, RawNativeEndpoint::Vmess(_)) => {
            TcpDispatchError::VmessEstablishment
        }
        _ => TcpDispatchError::VlessEstablishment,
    }
}

impl<R: Resolver + 'static, S: AddressSelector + 'static> RawDispatcher<R, S> {
    fn effective_outbound_deadline(&self, selected: usize, deadline: Instant) -> Instant {
        let (out_policy, connect_secs, hs_secs) = self
            .outbound_policy_meta
            .get(selected)
            .map_or((None, None, None), |(p, c, h)| (p.as_deref(), *c, *h));
        let connect_timeout = self
            .policy_enforcer
            .plan()
            .outbound_connect_timeout(out_policy, connect_secs);
        let handshake_timeout = self
            .policy_enforcer
            .plan()
            .outbound_handshake_timeout(out_policy, hs_secs);
        let effective_timeout = effective_outbound_establishment_budget(
            self.direct.contains_key(&selected),
            connect_timeout,
            handshake_timeout,
        );
        Instant::now()
            .checked_add(effective_timeout)
            .map_or(deadline, |capped| deadline.min(capped))
    }

    fn record_dispatch_stats(
        &self,
        facts: &crate::vless_raw_state::RawSessionFacts,
        args: RawDispatchStatsArgs<'_>,
    ) -> Option<CancellationToken> {
        if !self.stats.is_enabled() {
            return None;
        }
        let user = args.pending.stats_user();
        let dispatch_ip = (!self.stats.needs_session_guard())
            .then(|| args.source.map(|addr| addr.ip()))
            .flatten();
        self.stats.record_dispatch(
            args.inbound_tag.as_deref(),
            Some(args.outbound_tag),
            user,
            dispatch_ip,
        );
        let kick = self
            .stats
            .connections_tracking_enabled()
            .then(CancellationToken::new);
        let mut meta = crate::stats_runtime::NewConnectionMetadata {
            inbound_tag: args.inbound_tag,
            outbound_tag: Some(args.outbound_tag.into()),
            network: "tcp",
            source: args.source,
            target: crate::stats_runtime::format_destination(args.target).into_boxed_str(),
            account_id: None,
            account_name: None,
            matched_asn: args.matched_asn,
        };
        if let Some(user) = user {
            meta = meta.with_user(user);
        }
        if let Some(guard) = self.stats.open_connection_with_cancel(meta, kick.clone()) {
            guard.note_stage("prepare", &format!("{}us", args.prepare_us));
            guard.note_stage(
                "routing",
                &format!("outbound={} ({}us)", args.outbound_tag, args.routing_us),
            );
            if let Some(dns_us) = args.dns_us {
                guard.note_stage("dns", &format!("{dns_us}us"));
            }
            *facts
                .active_stats
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(Box::new(guard));
        }
        kick
    }

    async fn dispatch_with_sniff<'a>(
        &self,
        req: RawDispatchRequest<'_>,
        sniff_source: Option<&'a mut (dyn weneed_protocols::native_socks_transport::TcpSniffSource + 'a)>,
    ) -> Result<NativeDispatch<RawUploadReady>, TcpDispatchError> {
        let dispatch_started = Instant::now();
        check_dispatch_lifetime(req.deadline, req.cancel)?;
        let target = destination(req.pending.host().clone(), req.pending.port())?;
        let inbound_tag: Option<Box<str>> = req
            .pending
            .inbound()
            .map(|id| id.tag().into())
            .or_else(|| self.tun_inbound_tag.clone());
        let ingress = build_raw_ingress_request(req.pending, req.source);
        let prepare_us = dispatch_started.elapsed().as_micros();
        let route_started = Instant::now();
        let plan = match self
            .routes
            .plan_scoped_with_sniff(
                &target,
                req.deadline,
                req.cancel,
                req.scope,
                ingress,
                match sniff_source {
                    Some(src) => crate::routing_resolution::InitialSniffInput::Tcp(src),
                    None => crate::routing_resolution::InitialSniffInput::None,
                },
            )
            .await
        {
            Err(TcpDispatchError::RouteRejected) => {
                let delay = self.routes.take_egress_reject_delay(req.cancel);
                Self::sleep_egress_reject_delay(delay, req.deadline, req.cancel).await?;
                return Ok(NativeDispatch::Blocked);
            }
            result => result?,
        };
        let routing_us = route_started.elapsed().as_micros();
        let target = plan.target;
        validate_routed_target(req.pending, &target)?;
        let selected = plan.outbound_index;
        #[cfg(feature = "tun-tcp")]
        if let Some(facts) = req.id.and_then(|id| self.registry.get(id)) {
            let _ = facts.selected_outbound.set(selected);
        }
        if self.blackholes.contains(&selected) {
            return Ok(NativeDispatch::Blocked);
        }
        let deadline = self.effective_outbound_deadline(selected, req.deadline);
        let facts = self
            .registry
            .get(req.id.ok_or(TcpDispatchError::Internal)?)
            .ok_or(TcpDispatchError::Internal)?;
        let outbound_tag = self.outbound_tags.get(selected).map_or("", Box::as_ref);
        if let Some(asn) = plan.matched_asn.as_deref() {
            facts.update(|s| s.matched_asn = Some(asn.to_owned()));
        }
        let kick_cancel = self.record_dispatch_stats(
            &facts,
            RawDispatchStatsArgs {
                pending: req.pending,
                inbound_tag,
                outbound_tag,
                source: req.source,
                target: &target,
                matched_asn: plan.matched_asn,
                prepare_us,
                routing_us,
                dns_us: plan.dns_us,
            },
        );
        let inbound_ctx = build_inbound_source_context(req.pending, req.source);
        let local = req
            .pending
            .endpoint_context()
            .map(crate::proxy_protocol::InboundEndpointContext::route_local)
            .filter(|addr| !addr.ip().is_unspecified() || addr.port() != 0);
        let dial_started = Instant::now();
        let result = crate::platform_network::with_inbound_source_context(
            inbound_ctx,
            self.dial_selected_outbound(SelectedOutboundDial {
                selected,
                target,
                direct_targets: plan.direct_targets,
                route_options: &plan.options,
                resolver_scope: plan.resolver_scope,
                group_cancel: plan.group_cancel,
                kick_cancel,
                source: req.source,
                local,
                deadline,
                cancel: req.cancel,
                facts: Arc::clone(&facts),
            }),
        )
        .await?;
        note_dial_stage_stats(&facts, outbound_tag, dial_started.elapsed().as_micros());
        Ok(result)
    }

    async fn sleep_egress_reject_delay(
        delay: Duration,
        deadline: Instant,
        cancel: &CancellationToken,
    ) -> Result<(), TcpDispatchError> {
        if delay.is_zero() {
            return Ok(());
        }
        let until = Instant::now()
            .checked_add(delay)
            .map_or(deadline, |target| target.min(deadline));
        tokio::select! {
            biased;
            () = cancel.cancelled() => Err(TcpDispatchError::Cancelled),
            () = tokio::time::sleep_until(until.into()) => Ok(()),
        }
    }

    pub(super) async fn dispatch_explicit_outbound(
        &self,
        outbound_index: usize,
        target: &Destination,
        id: Option<usize>,
        deadline: Instant,
        cancel: &CancellationToken,
    ) -> Result<(NativeDispatch<RawUploadReady>, usize), TcpDispatchError> {
        check_dispatch_lifetime(deadline, cancel)?;
        let plan = match self
            .routes
            .plan_explicit_outbound(outbound_index, target, deadline, cancel)
            .await
        {
            Ok(plan) => plan,
            Err(TcpDispatchError::RouteRejected) => {
                let delay = self.routes.take_egress_reject_delay(cancel);
                Self::sleep_egress_reject_delay(delay, deadline, cancel).await?;
                return Err(TcpDispatchError::RouteRejected);
            }
            Err(err) => return Err(err),
        };
        let selected = plan.outbound_index;
        if self.blackholes.contains(&selected) {
            return Ok((NativeDispatch::Blocked, selected));
        }
        let deadline = self.effective_outbound_deadline(selected, deadline);
        let facts = self
            .registry
            .get(id.ok_or(TcpDispatchError::Internal)?)
            .ok_or(TcpDispatchError::Internal)?;
        let dispatch = self
            .dial_selected_outbound(SelectedOutboundDial {
                selected,
                target: plan.target,
                direct_targets: plan.direct_targets,
                route_options: &plan.options,
                resolver_scope: plan.resolver_scope,
                group_cancel: plan.group_cancel,
                kick_cancel: None,
                source: None,
                local: None,
                deadline,
                cancel,
                facts,
            })
            .await?;
        Ok((dispatch, selected))
    }

    async fn dial_direct_outbound(
        &self,
        proxy_protocol: u8,
        dial: SelectedOutboundDial<'_>,
    ) -> Result<NativeDispatch<RawUploadReady>, TcpDispatchError> {
        let _attempt = crate::vless_raw_state::LiveGuard::new(&self.io_counters.attempts);
        check_dispatch_lifetime(dial.deadline, dial.cancel)?;
        let targets = dial.direct_targets.ok_or(TcpDispatchError::Internal)?;
        let outbound_platform = self
            .outbound_platforms
            .get(dial.selected)
            .unwrap_or(&self.platform);
        let (he_enabled, he_delay_ms, _, he_max_concurrent) =
            outbound_platform.happy_eyeballs_settings();
        let attempts = crate::happy_eyeballs::build_direct_attempts(
            outbound_platform,
            &targets,
            dial.route_options.network_selection.as_deref(),
            he_delay_ms,
        )?;
        #[cfg(feature = "tun-tcp")]
        let netns = self
            .outbound_netns
            .get(dial.selected)
            .and_then(Option::as_deref);
        #[cfg(not(feature = "tun-tcp"))]
        let _ = &self.outbound_netns;
        let anti_dpi_active = outbound_platform
            .effective_tcp_anti_dpi(
                true,
                dial.route_options.tcp_fragment.as_deref(),
                dial.route_options.tls_spoof.as_deref(),
            )
            .is_some();
        let route_suppresses_tfo =
            dial.route_options.network_selection.as_deref().is_some_and(|sel| {
                matches!(
                    sel.strategy,
                    weneed_routing_core::NetworkSelectionStrategy::Hybrid
                        | weneed_routing_core::NetworkSelectionStrategy::Fallback
                )
            });
        let win = crate::happy_eyeballs::race_happy_eyeballs_platform(
            attempts,
            &crate::happy_eyeballs::HappyEyeballsRaceOptions {
                purpose: crate::PlatformNetworkPurpose::FreedomTcp,
                enabled: he_enabled,
                max_concurrent_try: he_max_concurrent,
                deadline: dial.deadline,
                cancel: dial.cancel,
                resolver_scope: dial.resolver_scope,
            },
            Some(&dial.facts.cancellation),
            anti_dpi_active || route_suppresses_tfo,
            |t| {
                #[cfg(feature = "tun-tcp")]
                if self.active_tun_subnets.is_self_loop(netns, t.address.ip()) {
                    return Err(TcpDispatchError::Platform(
                        crate::PlatformNetworkError::Connect {
                            kind: std::io::ErrorKind::AddrNotAvailable.into(),
                        },
                    ));
                }
                #[cfg(not(feature = "tun-tcp"))]
                let _ = t;
                Ok(())
            },
        )
        .await?;
        outbound_platform.record_network_selection_fallback(win.is_fallback);
        self.finish_direct_connected(
            win,
            DirectConnectedContext {
                proxy_protocol,
                verified_source: dial.source,
                route_options: dial.route_options,
            },
            dial.deadline,
            dial.cancel,
            dial.facts,
        )
        .await
    }

    async fn dial_native_endpoint(
        &self,
        dial: SelectedOutboundDial<'_>,
    ) -> Result<NativeDispatch<RawUploadReady>, TcpDispatchError> {
        let endpoint = self
            .endpoints
            .get(&dial.selected)
            .ok_or(TcpDispatchError::VlessEndpointUnavailable)?;
        if !self.capabilities.native_vless_ipv6
            && matches!(dial.target.host(), Host::Ip(IpAddr::V6(_)))
            && matches!(endpoint, RawNativeEndpoint::Vless(ep) if !ep.is_vmess_outbound())
        {
            return Err(TcpDispatchError::InvalidDestination);
        }
        let target = &dial.target;
        let (deadline, cancel, facts, scope) =
            (dial.deadline, dial.cancel, dial.facts, dial.resolver_scope);
        let ready = match endpoint {
            RawNativeEndpoint::Vmess(ep) => {
                Box::pin(ep.begin_scoped(target, deadline, cancel, facts, scope)).await
            }
            RawNativeEndpoint::Trojan(ep) => {
                Box::pin(ep.begin_scoped(target, deadline, cancel, facts, scope)).await
            }
            RawNativeEndpoint::Vless(ep) => {
                if ep.vless_disallows_tcp() {
                    return Err(TcpDispatchError::RouteRejected);
                }
                Box::pin(ep.begin_scoped(target, deadline, cancel, facts, scope)).await
            }
            #[cfg(feature = "transport-anytls")]
            RawNativeEndpoint::AnyTls(ep) => {
                Box::pin(ep.begin_scoped(target, deadline, cancel, facts, scope))
                    .await
                    .map(RawUploadReady::AnyTls)
            }
            #[cfg(feature = "transport-hysteria2")]
            RawNativeEndpoint::Hysteria2(ep) => {
                Box::pin(ep.begin_scoped(target, deadline, cancel, facts, scope))
                    .await
                    .map(RawUploadReady::Hysteria2)
            }
            #[cfg(feature = "transport-tuic")]
            RawNativeEndpoint::Tuic(ep) => {
                Box::pin(ep.begin_scoped(target, deadline, cancel, facts, scope))
                    .await
                    .map(RawUploadReady::Tuic)
            }
            RawNativeEndpoint::Http(ep) => {
                Box::pin(ep.begin_scoped(target, deadline, cancel, facts, scope)).await
            }
            RawNativeEndpoint::Socks(ep) => {
                Box::pin(ep.begin_scoped(target, deadline, cancel, facts, scope)).await
            }
            RawNativeEndpoint::VlessReverse(ep) => {
                Box::pin(ep.begin_scoped(target, deadline, cancel, facts, dial.source, dial.local))
                    .await
            }
            RawNativeEndpoint::Wireguard(ep) => {
                Box::pin(ep.connect_raw_tcp(target, deadline, cancel, facts, &self.io_counters))
                    .await
            }
        }
        .map_err(|failure| classify_native_endpoint_failure(endpoint, failure))?;
        Ok(NativeDispatch::UploadReady(ready))
    }

    async fn dial_selected_outbound(
        &self,
        mut dial: SelectedOutboundDial<'_>,
    ) -> Result<NativeDispatch<RawUploadReady>, TcpDispatchError> {
        let selected = dial.selected;
        let group_cancel = dial.group_cancel.take();
        let kick_cancel = dial.kick_cancel.take();
        let result = if let Some(&proxy_protocol) = self.direct.get(&selected) {
            self.dial_direct_outbound(proxy_protocol, dial).await?
        } else {
            self.dial_native_endpoint(dial).await?
        };
        match result {
            NativeDispatch::Blocked => Ok(NativeDispatch::Blocked),
            NativeDispatch::UploadReady(ready) => Ok(NativeDispatch::UploadReady(
                wrap_dispatched_upload_ready(ready, selected, group_cancel, kick_cancel),
            )),
        }
    }

    pub(super) async fn finish_direct_connected(
        &self,
        win: crate::happy_eyeballs::PlatformHappyEyeballsWin,
        ctx: DirectConnectedContext<'_>,
        deadline: Instant,
        cancel: &CancellationToken,
        facts: Arc<crate::vless_raw_state::RawSessionFacts>,
    ) -> Result<NativeDispatch<RawUploadReady>, TcpDispatchError> {
        let DirectConnectedContext {
            proxy_protocol,
            verified_source,
            route_options,
        } = ctx;
        let crate::happy_eyeballs::PlatformHappyEyeballsWin {
            mut socket,
            lease,
            reservation,
            target,
            platform: outbound_platform,
            is_fallback: _,
        } = win;
        if target.verify_connected_peer
            && outbound_platform.detour_dialer().is_none()
            && socket.peer_addr().ok().map(canonical_socket)
                != Some(canonical_socket(target.address))
        {
            return Err(TcpDispatchError::RouteRejected);
        }
        check_dispatch_lifetime(deadline, cancel)?;
        self.platform
            .network_authority()
            .publish_candidate(&lease)
            .map_err(|error| {
                TcpDispatchError::Platform(crate::PlatformNetworkError::NetworkAdmission(error))
            })?;
        facts.update(|state| {
            state.tcp_connected_at = Some(Instant::now());
            state.tcp_or_tls_ready_at = state.tcp_connected_at;
            state.security = Some(crate::VlessRawSecurity::Plain);
        });
        if proxy_protocol > 0 {
            let encoded = crate::proxy_protocol::encode_proxy_protocol_header(
                proxy_protocol,
                verified_source,
                target.address,
            );
            if let Some(reason) = encoded.fallback_reason {
                self.log_runtime.emit_runtime(
                    weneed_config_adapter::NativeLogLevel::Warn,
                    "outbound",
                    &format!("direct outbound proxyProtocol v{proxy_protocol} fallback: {reason}"),
                );
            }
            if !encoded.bytes.is_empty() {
                let write_fut = async {
                    socket.write_all(&encoded.bytes).await?;
                    socket.flush().await
                };
                tokio::select! {
                    biased;
                    () = cancel.cancelled() => return Err(TcpDispatchError::Cancelled),
                    () = tokio::time::sleep_until(deadline.into()) => return Err(TcpDispatchError::DeadlineExceeded),
                    res = write_fut => {
                        if let Err(err) = res {
                            return Err(TcpDispatchError::SessionPreparation { kind: err.kind() });
                        }
                    }
                }
            }
        }
        let anti_dpi = outbound_platform.effective_tcp_anti_dpi(
            true,
            route_options.tcp_fragment.as_deref(),
            route_options.tls_spoof.as_deref(),
        );
        let io = crate::vless_raw_io::OwnedRawIo::new(
            crate::vless_raw_io::RawIo::with_direct_tcp_lease(
                crate::vless_raw_io::RawIo::from_platform_tcp(socket, anti_dpi),
                lease,
                reservation,
            ),
            Arc::clone(&facts),
            &self.io_counters,
        )
        .map_err(|error| TcpDispatchError::SessionPreparation { kind: error.kind() })?;
        let (reader, writer) =
            crate::vless_raw_io::split_direct(io, facts, Arc::clone(&self.io_counters));
        Ok(NativeDispatch::UploadReady(RawUploadReady::Vless(
            VlessRawUploadReady {
                reader,
                writer,
                #[cfg(feature = "transport-ws")]
                maintenance: None,
            },
        )))
    }
}

impl<R, S> crate::wireguard::WgIcmpRouter for RawDispatcher<R, S>
where
    R: Resolver + Send + Sync + 'static,
    S: AddressSelector + Send + Sync + 'static,
{
    fn route_icmp<'a>(
        &'a self,
        inbound: &'a Arc<InboundIdentity>,
        source: Option<SocketAddr>,
        wireguard_user: Option<(Box<str>, Box<str>)>,
        dst_ip: IpAddr,
        dscp: Option<u8>,
        deadline: Instant,
        cancel: &'a CancellationToken,
    ) -> std::pin::Pin<
        Box<dyn std::future::Future<Output = crate::wireguard::WgIcmpRouteTarget> + Send + 'a>,
    > {
        Box::pin(async move {
            let canon_dst = dst_ip.to_canonical();
            let target = Destination::new(Network::Udp, Host::Ip(canon_dst), 0);
            let ingress = IngressRequest {
                source,
                inbound: Some(Arc::clone(inbound)),
                wireguard_user,
                route_network: Some(weneed_routing_core::RouteNetwork::Icmp),
                dscp,
                ..IngressRequest::default()
            };
            match self
                .routes
                .plan_scoped(&target, deadline, cancel, None, ingress)
                .await
            {
                Ok(plan) => {
                    let idx = plan.outbound_index;
                    let effective_dst_ip = match plan.target.host() {
                        Host::Ip(ip) => ip.to_canonical(),
                        Host::Domain(_) => plan
                            .direct_targets
                            .as_ref()
                            .and_then(|targets| targets.first())
                            .map_or(canon_dst, |target| target.address.ip().to_canonical()),
                    };
                    if self.blackholes.contains(&idx) {
                        crate::wireguard::WgIcmpRouteTarget::Blocked
                    } else if self.direct.contains_key(&idx) {
                        crate::wireguard::WgIcmpRouteTarget::Direct {
                            target_ip: effective_dst_ip,
                            network_selection: plan.options.network_selection,
                        }
                    } else if let Some(RawNativeEndpoint::Wireguard(ep)) = self.endpoints.get(&idx)
                    {
                        crate::wireguard::WgIcmpRouteTarget::Wireguard {
                            endpoint: Arc::clone(ep),
                            target_ip: effective_dst_ip,
                        }
                    } else {
                        crate::wireguard::WgIcmpRouteTarget::Blocked
                    }
                }
                Err(TcpDispatchError::RouteReply) => crate::wireguard::WgIcmpRouteTarget::Reply,
                Err(_) => crate::wireguard::WgIcmpRouteTarget::Blocked,
            }
        })
    }
}

pub(super) fn effective_outbound_establishment_budget(
    is_direct: bool,
    connect_timeout: Duration,
    handshake_timeout: Duration,
) -> Duration {
    if is_direct {
        connect_timeout
    } else {
        connect_timeout.saturating_add(handshake_timeout)
    }
}

#[cfg(test)]
mod connection_policy_budget_tests {
    use super::*;

    #[test]
    fn proxy_connect_and_handshake_timeouts_apply_independently_not_min() {
        // Positive: proxy outbound gets connect + handshake total budget rather than min(connect, handshake).
        let budget = effective_outbound_establishment_budget(
            false,
            Duration::from_secs(18),
            Duration::from_secs(4),
        );
        assert_eq!(budget, Duration::from_secs(22));

        // Symmetric check: short connect + longer handshake is also additive, not truncated to 2s.
        let budget_rev = effective_outbound_establishment_budget(
            false,
            Duration::from_secs(2),
            Duration::from_secs(15),
        );
        assert_eq!(budget_rev, Duration::from_secs(17));

        // Negative / Direct distinction: direct outbound has no proxy TLS/protocol handshake phase,
        // so only connect_timeout applies (handshake_timeout is NOT added).
        let direct_budget = effective_outbound_establishment_budget(
            true,
            Duration::from_secs(18),
            Duration::from_secs(4),
        );
        assert_eq!(direct_budget, Duration::from_secs(18));
    }
}
