// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Linux `systemd-resolved` DNS link state and upstream query executor.
//!
//! Receives per-interface upstream DNS servers and Split-DNS domains via
//! `org.freedesktop.resolve1` (`resolved_dbus`) and dispatches queries using
//! per-link physical socket binding (`SO_BINDTODEVICE` / `SO_MARK`).

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, RwLock};
use std::time::Instant;

use aws_lc_rs::rand::SystemRandom;
use rustls::pki_types::ServerName;
use rustls::{ClientConfig, ClientConnection, RootCertStore};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use weneed_config_adapter::{NativeDnsQueryPolicy, NativeResolvedDnsPlan};
use weneed_network_source::linux::if_index_to_name;
use weneed_reality_server_flight::CancellationToken;
use weneed_routing_core::IpPrefix;

use super::dhcp::{combine_simple_responses, filter_local_dns_endpoints, sanitize_unauthenticated_records};
use super::native::NativeRequest;
use super::{
    CACHE_TTL_CAP, DnsQuery, EndpointQueryIo, FrontendDnsMetadata, FrontendDnsSource,
    LookupFailure, LookupOutcome, MAX_DNS_MESSAGE_BYTES, ParsedDnsResponse, PreparedDnsTransport,
    QueryFamily, SharedCounters, endpoint_attempt_deadline, parse_dns_response_details_bounded,
    prepare_record_question, prepare_transport_dns_query, query_classic_endpoint,
};
use crate::platform_network::LinuxOutboundDialConfig;
use crate::tls_stream::DnsTlsStream as RustlsAsyncStream;
use crate::{PlatformNetwork, PlatformNetworkPurpose};

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(super) enum ResolvedDotMode {
    #[default]
    Off,
    Opportunistic,
    Strict,
}

impl ResolvedDotMode {
    fn parse(raw: &str) -> Self {
        match raw.trim().to_ascii_lowercase().as_str() {
            "yes" | "true" => Self::Strict,
            "opportunistic" => Self::Opportunistic,
            _ => Self::Off,
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(super) struct ResolvedUpstream {
    pub(super) addr: SocketAddr,
    pub(super) server_name: Option<String>,
}

#[derive(Clone, Debug, Default)]
pub(super) struct ResolvedLinkState {
    pub(super) ifindex: i32,
    pub(super) ifname: Option<String>,
    pub(super) servers: Vec<ResolvedUpstream>,
    /// `(normalized_domain_or_empty_for_root, routing_only)`
    pub(super) domains: Vec<(String, bool)>,
    pub(super) default_route: Option<bool>,
    pub(super) dot_mode: ResolvedDotMode,
}

pub(super) struct ResolvedState {
    plan: NativeResolvedDnsPlan,
    local_ingress: Box<[SocketAddr]>,
    roots: Arc<RootCertStore>,
    live_reload: Option<Arc<crate::live_reload::LiveReloadRegistry>>,
    links: RwLock<BTreeMap<i32, ResolvedLinkState>>,
    generation: AtomicU64,
}

impl ResolvedState {
    pub(super) fn new(
        plan: NativeResolvedDnsPlan,
        local_ingress: Box<[SocketAddr]>,
        roots: Arc<RootCertStore>,
    ) -> Self {
        Self {
            plan,
            local_ingress,
            roots,
            live_reload: crate::live_reload::current_registry(),
            links: RwLock::new(BTreeMap::new()),
            generation: AtomicU64::new(1),
        }
    }

    pub(super) fn bump_generation(&self) {
        self.generation.fetch_add(1, Ordering::AcqRel);
    }

    pub(super) fn current_generation(&self) -> u64 {
        self.generation.load(Ordering::Acquire)
    }

    #[cfg(test)]
    #[allow(
        dead_code,
        reason = "test-only accessor retained for Linux resolved state inspection"
    )]
    pub(super) fn generation(&self) -> u64 {
        self.current_generation()
    }

    pub(super) fn set_link_dns(&self, ifindex: i32, entries: Vec<(i32, Vec<u8>)>) {
        let converted = entries
            .into_iter()
            .map(|(family, bytes)| (family, bytes, 53_u16, String::new()))
            .collect();
        self.set_link_dns_ex(ifindex, converted);
    }

    pub(super) fn set_link_dns_ex(&self, ifindex: i32, entries: Vec<(i32, Vec<u8>, u16, String)>) {
        let mut parsed = Vec::with_capacity(entries.len());
        for (family, bytes, port, sni) in entries {
            let Some(ip) = parse_dbus_ip(family, &bytes) else {
                continue;
            };
            let effective_port = if port == 0 { 53 } else { port };
            let addr = SocketAddr::new(ip.to_canonical(), effective_port);
            let trimmed_sni = sni.trim();
            let server_name = (!trimmed_sni.is_empty()).then(|| trimmed_sni.to_owned());
            parsed.push(ResolvedUpstream { addr, server_name });
        }
        let ifname = resolve_ifname(ifindex);
        let mut links = self
            .links
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let entry = links.entry(ifindex).or_insert_with(|| ResolvedLinkState {
            ifindex,
            ..ResolvedLinkState::default()
        });
        if ifname.is_some() {
            entry.ifname = ifname;
        }
        entry.servers = parsed;
        self.bump_generation();
    }

    pub(super) fn set_link_domains(&self, ifindex: i32, domains: Vec<(String, bool)>) {
        let mut normalized = Vec::with_capacity(domains.len());
        for (raw, routing_only) in domains {
            let clean = normalize_link_domain(&raw);
            if !normalized
                .iter()
                .any(|(existing, existing_ro)| existing == &clean && *existing_ro == routing_only)
            {
                normalized.push((clean, routing_only));
            }
        }
        let ifname = resolve_ifname(ifindex);
        let mut links = self
            .links
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let entry = links.entry(ifindex).or_insert_with(|| ResolvedLinkState {
            ifindex,
            ..ResolvedLinkState::default()
        });
        if ifname.is_some() {
            entry.ifname = ifname;
        }
        entry.domains = normalized;
        self.bump_generation();
    }

    pub(super) fn set_link_default_route(&self, ifindex: i32, default_route: bool) {
        let ifname = resolve_ifname(ifindex);
        let mut links = self
            .links
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let entry = links.entry(ifindex).or_insert_with(|| ResolvedLinkState {
            ifindex,
            ..ResolvedLinkState::default()
        });
        if ifname.is_some() {
            entry.ifname = ifname;
        }
        entry.default_route = Some(default_route);
        self.bump_generation();
    }

    pub(super) fn set_link_dot(&self, ifindex: i32, mode: &str) {
        let parsed = ResolvedDotMode::parse(mode);
        let ifname = resolve_ifname(ifindex);
        let mut links = self
            .links
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let entry = links.entry(ifindex).or_insert_with(|| ResolvedLinkState {
            ifindex,
            ..ResolvedLinkState::default()
        });
        if ifname.is_some() {
            entry.ifname = ifname;
        }
        entry.dot_mode = parsed;
        self.bump_generation();
    }

    pub(super) fn revert_link(&self, ifindex: i32) {
        let mut links = self
            .links
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        links.remove(&ifindex);
        self.bump_generation();
    }

    /// Returns whether any active link explicitly claims `domain` as a non-root
    /// Split-DNS routing or search domain for `dns.rules[].when.preferredBy`.
    pub(super) fn claims_domain(&self, domain: &str) -> bool {
        let q = normalize_link_domain(domain);
        if q.is_empty() {
            return false;
        }
        let links = self
            .links
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        links.values().any(|link| {
            let has_usable = !filter_link_servers(link, &self.local_ingress).is_empty();
            has_usable
                && link
                    .domains
                    .iter()
                    .any(|(d, _)| !d.is_empty() && domain_matches_suffix(&q, d))
        })
    }

    fn select_targets(&self, domain: &str) -> Result<Vec<SelectedLink>, LookupFailure> {
        let q = normalize_link_domain(domain);
        let links = self
            .links
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);

        let mut best_len: usize = 0;
        let mut split_matches: Vec<&ResolvedLinkState> = Vec::new();
        for link in links.values() {
            if link.servers.is_empty() {
                continue;
            }
            let max_link_match = link
                .domains
                .iter()
                .filter(|(d, _)| !d.is_empty() && domain_matches_suffix(&q, d))
                .map(|(d, _)| d.len())
                .max();
            if let Some(len) = max_link_match {
                if len > best_len {
                    best_len = len;
                    split_matches.clear();
                    split_matches.push(link);
                } else if len == best_len {
                    split_matches.push(link);
                }
            }
        }

        if !split_matches.is_empty() {
            return finalize_selected_links(&split_matches, &self.local_ingress);
        }

        if !self.plan.accept_default_resolvers {
            return Err(LookupFailure::ResponseCode(3));
        }

        let default_links: Vec<&ResolvedLinkState> = links
            .values()
            .filter(|link| {
                !link.servers.is_empty()
                    && (link.domains.iter().any(|(d, _)| d.is_empty())
                        || link.default_route != Some(false))
            })
            .collect();
        if default_links.is_empty() {
            return Err(LookupFailure::NoUpstream);
        }
        finalize_selected_links(&default_links, &self.local_ingress)
    }
}

struct SelectedLink {
    ifindex: i32,
    ifname: Option<String>,
    dot_mode: ResolvedDotMode,
    upstreams: Vec<ResolvedUpstream>,
}

fn finalize_selected_links(
    links: &[&ResolvedLinkState],
    local_ingress: &[SocketAddr],
) -> Result<Vec<SelectedLink>, LookupFailure> {
    let mut selected = Vec::with_capacity(links.len());
    let mut saw_filtered_self_loop = false;
    for &link in links {
        let filtered = filter_link_servers(link, local_ingress);
        if filtered.is_empty() {
            if !link.servers.is_empty() {
                saw_filtered_self_loop = true;
            }
            continue;
        }
        let ifname = link.ifname.clone().or_else(|| resolve_ifname(link.ifindex));
        selected.push(SelectedLink {
            ifindex: link.ifindex,
            ifname,
            dot_mode: link.dot_mode,
            upstreams: filtered,
        });
    }
    if selected.is_empty() {
        return Err(if saw_filtered_self_loop {
            LookupFailure::ResponseCode(2)
        } else {
            LookupFailure::NoUpstream
        });
    }
    Ok(selected)
}

fn filter_link_servers(
    link: &ResolvedLinkState,
    local_ingress: &[SocketAddr],
) -> Vec<ResolvedUpstream> {
    let raw_addrs: Vec<SocketAddr> = link.servers.iter().map(|s| s.addr).collect();
    let allowed = filter_local_dns_endpoints(raw_addrs, local_ingress);
    let mut out = Vec::with_capacity(allowed.len());
    for addr in allowed {
        if let Some(found) = link.servers.iter().find(|s| s.addr == addr) {
            out.push(found.clone());
        }
    }
    out
}

fn parse_dbus_ip(family: i32, bytes: &[u8]) -> Option<IpAddr> {
    match (family, bytes.len()) {
        (2, 4) => <[u8; 4]>::try_from(bytes).ok().map(|b| IpAddr::V4(Ipv4Addr::from(b))),
        (10, 16) => <[u8; 16]>::try_from(bytes).ok().map(|b| IpAddr::V6(Ipv6Addr::from(b))),
        _ => None,
    }
}

fn resolve_ifname(ifindex: i32) -> Option<String> {
    u32::try_from(ifindex)
        .ok()
        .filter(|&idx| idx > 0)
        .and_then(|idx| if_index_to_name(idx).ok())
}

fn normalize_link_domain(raw: &str) -> String {
    let trimmed = raw.trim().trim_matches('.');
    trimmed.to_ascii_lowercase()
}

fn domain_matches_suffix(query: &str, suffix: &str) -> bool {
    query == suffix
        || query
            .strip_suffix(suffix)
            .is_some_and(|prefix| prefix.len() >= 2 && prefix.ends_with('.'))
}

struct ResolvedUpstreamTarget<'a> {
    upstream: &'a ResolvedUpstream,
    dot_mode: ResolvedDotMode,
    tls_config: Option<&'a Arc<ClientConfig>>,
    bind_sources: weneed_config_adapter::DirectDialSources,
}

fn build_link_platforms(
    base_platform: &PlatformNetwork,
    plan: &NativeResolvedDnsPlan,
    link_ifname: Option<&str>,
) -> (PlatformNetwork, PlatformNetwork) {
    let has_iface = link_ifname.is_some();
    let extra_excluded_ifname = base_platform
        .linux_dial()
        .and_then(|cfg| cfg.extra_excluded_ifname.clone());
    let link_dial = LinuxOutboundDialConfig {
        bind_interface: link_ifname.map(Box::from),
        routing_mark: plan.dial.routing_mark,
        netns: None,
        auto_detect_interface: !has_iface,
        override_android_vpn: plan.dial.override_android_vpn.unwrap_or(false),
        excluded_ifnames: Arc::from([]),
        extra_excluded_ifname: extra_excluded_ifname.clone(),
        protect_path: None,
    };
    let mut ob_iface = base_platform.outbound_dial().cloned().unwrap_or_default();
    ob_iface.bind_interface = link_ifname.map(Box::from);
    if has_iface {
        ob_iface.auto_detect_interface = false;
    }
    // Strip loopback SO_BINDTODEVICE per-endpoint below if needed, while
    // keeping routing_mark (`SO_MARK`) unconditionally active.
    let platform_with_iface = base_platform
        .clone()
        .with_outbound_dial(ob_iface)
        .with_linux_dial(link_dial);
    let platform_mark_only = base_platform.clone().with_linux_dial(LinuxOutboundDialConfig {
        bind_interface: None,
        routing_mark: plan.dial.routing_mark,
        netns: None,
        auto_detect_interface: false,
        override_android_vpn: false,
        excluded_ifnames: Arc::from([]),
        extra_excluded_ifname,
        protect_path: None,
    });
    (platform_with_iface, platform_mark_only)
}

#[allow(
    clippy::large_enum_variant,
    reason = "short-lived local control-flow enum inside async resolved upstream dispatch"
)]
enum ResolvedStep {
    Done(LookupOutcome),
    Retry {
        error: LookupFailure,
        metadata: Option<FrontendDnsMetadata>,
    },
}

async fn dispatch_resolved_upstream(
    request: &NativeRequest,
    record: Option<&super::wire_records::RecordQuestion>,
    client_subnet: Option<IpPrefix>,
    has_more_upstreams: bool,
    random: &SystemRandom,
    target: &ResolvedUpstreamTarget<'_>,
    io: &EndpointQueryIo<'_>,
) -> ResolvedStep {
    if let Some(rec) = record {
        match resolve_record_on_upstream(
            request.domain.as_str(),
            rec,
            has_more_upstreams,
            random,
            target,
            io,
        )
        .await
        {
            Ok(out) => ResolvedStep::Done(out),
            Err(LookupFailure::Cancelled) => {
                ResolvedStep::Done(LookupOutcome::failure(LookupFailure::Cancelled))
            }
            Err(error) => ResolvedStep::Retry {
                error,
                metadata: None,
            },
        }
    } else {
        let outcome =
            resolve_addresses_on_upstream(request, client_subnet, random, target, io).await;
        if outcome.result.is_ok() || matches!(outcome.result, Err(LookupFailure::Cancelled)) {
            return ResolvedStep::Done(outcome);
        }
        let error = outcome.result.err().unwrap_or(LookupFailure::EmptyResponse);
        ResolvedStep::Retry {
            error,
            metadata: Some(outcome.metadata),
        }
    }
}

struct ResolvedLinkAttemptCtx<'a> {
    plan: &'a NativeResolvedDnsPlan,
    request: &'a NativeRequest,
    record: Option<&'a super::wire_records::RecordQuestion>,
    client_subnet: Option<IpPrefix>,
    base_platform: &'a PlatformNetwork,
    effective_deadline: Instant,
    total_attempts: usize,
    dot_tls_config: Option<&'a Arc<ClientConfig>>,
    scope_gen: u64,
    dial_extra: &'a super::ServerDialExtra,
    network_cancellation: &'a CancellationToken,
    resolver_scope: Option<crate::ResolverScope>,
    random: &'a SystemRandom,
    counters: &'a Arc<SharedCounters>,
    local_registry: &'a Arc<super::loop_guard::LocalDnsIngressRegistry>,
}

async fn resolve_selected_link(
    link: SelectedLink,
    ctx: &ResolvedLinkAttemptCtx<'_>,
    attempt_idx: &mut usize,
    first_error: &mut Option<LookupFailure>,
    first_metadata: &mut Option<FrontendDnsMetadata>,
) -> Option<LookupOutcome> {
    let link_ifname = link.ifname.or_else(|| resolve_ifname(link.ifindex));
    let (platform_with_iface, platform_mark_only) =
        build_link_platforms(ctx.base_platform, ctx.plan, link_ifname.as_deref());
    let dial_surface = super::loop_guard::UpstreamDialSurface {
        detour: None,
        bind_interface: link_ifname.as_deref(),
        routing_mark: ctx.plan.dial.routing_mark,
        routing_table: ctx.plan.dial.routing_table,
        netns: None,
        auto_detect_interface: link_ifname.is_none(),
        protect_verified: false,
    };

    for upstream in link.upstreams {
        let (screened, _) = ctx.local_registry.screen_dynamic_candidates(
            &ctx.plan.tag,
            vec![upstream.addr],
            &dial_surface,
            ctx.scope_gen,
        );
        if screened.is_empty() {
            first_error.get_or_insert(LookupFailure::SelfLoop);
            continue;
        }
        *attempt_idx = attempt_idx.saturating_add(1);
        let now = Instant::now();
        if now >= ctx.effective_deadline {
            return Some(LookupOutcome::failure(LookupFailure::DeadlineExceeded));
        }
        let remaining = ctx
            .total_attempts
            .saturating_sub(attempt_idx.saturating_sub(1))
            .max(1);
        let endpoint_platform = if upstream.addr.ip().to_canonical().is_loopback() {
            &platform_mark_only
        } else {
            &platform_with_iface
        };
        let io = EndpointQueryIo {
            deadline: endpoint_attempt_deadline(now, ctx.effective_deadline, remaining),
            cancellation: ctx.request.cancellation.clone(),
            counters: Arc::clone(ctx.counters),
            platform: endpoint_platform,
            network_cancellation: ctx.network_cancellation,
            resolver_scope: ctx.resolver_scope,
            extra: Some(ctx.dial_extra),
        };
        let target = ResolvedUpstreamTarget {
            upstream: &upstream,
            dot_mode: link.dot_mode,
            tls_config: ctx.dot_tls_config,
            bind_sources: ctx.plan.dial.bind_sources,
        };
        match dispatch_resolved_upstream(
            ctx.request,
            ctx.record,
            ctx.client_subnet,
            *attempt_idx < ctx.total_attempts,
            ctx.random,
            &target,
            &io,
        )
        .await
        {
            ResolvedStep::Done(out) => return Some(out),
            ResolvedStep::Retry { error, metadata } => {
                if error == LookupFailure::SelfLoop {
                    ctx.local_registry
                        .quarantine_endpoint(&ctx.plan.tag, upstream.addr, ctx.scope_gen);
                }
                if first_error.is_none() && metadata.is_some() {
                    *first_metadata = metadata;
                }
                first_error.get_or_insert(error);
            }
        }
    }
    None
}

pub(super) async fn resolve(
    plan: &NativeResolvedDnsPlan,
    state: &ResolvedState,
    request: &NativeRequest,
    policy: NativeDnsQueryPolicy,
    runtime: &super::native::LocalResolverRuntime<'_>,
    local_registry: &Arc<super::loop_guard::LocalDnsIngressRegistry>,
) -> LookupOutcome {
    let super::native::LocalResolverRuntime {
        platform,
        network_cancellation,
        resolver_scope,
        random,
        counters,
    } = *runtime;
    let selected = match state.select_targets(request.domain.as_str()) {
        Ok(links) => links,
        Err(err) => return LookupOutcome::failure(err),
    };

    let base_platform = super::platform_with_local_dns_dial(platform, &plan.dial);
    let effective_deadline = if let Some(secs) = plan.dial.connect_timeout_secs {
        request
            .deadline
            .min(Instant::now() + std::time::Duration::from_secs(secs.max(1)))
    } else {
        request.deadline
    };

    let client_subnet = request.effective_client_subnet(policy);
    let record = request.record_for_subnet(client_subnet);
    let total_attempts: usize = selected.iter().map(|l| l.upstreams.len()).sum();
    let dot_tls_config =
        super::build_resolved_dot_tls_config(state.live_reload.as_ref(), &state.roots);
    let scope_gen = resolver_scope.map_or(0, |s| s.resolver_version() ^ s.path_version());
    let dial_extra = super::ServerDialExtra {
        bind_sources: plan.dial.bind_sources,
        local_ingress: Some(Arc::clone(local_registry)),
        dynamic_quarantine: Some((Box::from(plan.tag.as_ref()), scope_gen)),
        ..super::ServerDialExtra::default()
    };
    let ctx = ResolvedLinkAttemptCtx {
        plan,
        request,
        record: record.as_ref(),
        client_subnet,
        base_platform: &base_platform,
        effective_deadline,
        total_attempts,
        dot_tls_config: dot_tls_config.as_ref(),
        scope_gen,
        dial_extra: &dial_extra,
        network_cancellation,
        resolver_scope,
        random,
        counters,
        local_registry,
    };

    let mut attempt_idx = 0_usize;
    let mut first_error = None;
    let mut first_metadata = None;
    for link in selected {
        if let Some(outcome) =
            resolve_selected_link(link, &ctx, &mut attempt_idx, &mut first_error, &mut first_metadata)
                .await
        {
            return outcome;
        }
    }

    LookupOutcome::failure(first_error.unwrap_or(LookupFailure::NoUpstream))
        .with_metadata(first_metadata.unwrap_or_default())
}

async fn resolve_record_on_upstream(
    domain: &str,
    rec: &super::wire_records::RecordQuestion,
    has_more_upstreams: bool,
    random: &SystemRandom,
    target: &ResolvedUpstreamTarget<'_>,
    io: &EndpointQueryIo<'_>,
) -> Result<LookupOutcome, LookupFailure> {
    let query = prepare_record_question(random, domain, rec, PreparedDnsTransport::Classic)?;
    let parsed = query_resolved_upstream(&query, target, io).await?;
    let Some(mut records) = parsed.records else {
        return Err(LookupFailure::MalformedResponse);
    };
    if target.dot_mode == ResolvedDotMode::Off && target.upstream.addr.port() != 853 {
        sanitize_unauthenticated_records(&mut records);
    }
    if records.rcode == 2 && has_more_upstreams {
        return Err(LookupFailure::ResponseCode(2));
    }
    let addresses = std::mem::take(&mut records.addresses);
    let expires = records.cache_expiry(CACHE_TTL_CAP);
    let metadata = FrontendDnsMetadata {
        records: Some(Arc::new(records)),
        source: FrontendDnsSource::Upstream,
        server: Some(target.upstream.addr),
        ..FrontendDnsMetadata::default()
    };
    let mut out = LookupOutcome::failure(LookupFailure::EmptyResponse);
    out.result = Ok(addresses);
    out.observed_expiry = expires;
    out.metadata = metadata;
    Ok(out)
}

async fn resolve_addresses_on_upstream(
    request: &NativeRequest,
    client_subnet: Option<IpPrefix>,
    random: &SystemRandom,
    target: &ResolvedUpstreamTarget<'_>,
    io: &EndpointQueryIo<'_>,
) -> LookupOutcome {
    let wants_v4 = request.query.wants_ipv4();
    let wants_v6 = request.query.wants_ipv6();
    let q4 = wants_v4.then(|| {
        prepare_transport_dns_query(
            random,
            request.domain.as_str(),
            QueryFamily::Ipv4,
            PreparedDnsTransport::Classic,
            client_subnet,
        )
    });
    let q6 = wants_v6.then(|| {
        prepare_transport_dns_query(
            random,
            request.domain.as_str(),
            QueryFamily::Ipv6,
            PreparedDnsTransport::Classic,
            client_subnet,
        )
    });

    let r4 = match q4 {
        Some(Ok(ref q)) => Some(query_resolved_upstream(q, target, io).await),
        Some(Err(e)) => Some(Err(e)),
        None => None,
    };
    let r6 = match q6 {
        Some(Ok(ref q)) => Some(query_resolved_upstream(q, target, io).await),
        Some(Err(e)) => Some(Err(e)),
        None => None,
    };

    combine_simple_responses(r4, r6, target.upstream.addr)
}

async fn query_resolved_upstream(
    query: &DnsQuery,
    target: &ResolvedUpstreamTarget<'_>,
    io: &EndpointQueryIo<'_>,
) -> Result<ParsedDnsResponse, LookupFailure> {
    let use_dot = target.dot_mode == ResolvedDotMode::Strict
        || target.dot_mode == ResolvedDotMode::Opportunistic
        || target.upstream.addr.port() == 853;

    if use_dot {
        if let Some(cfg) = target.tls_config {
            let dot_port = if target.upstream.addr.port() == 53
                && target.dot_mode != ResolvedDotMode::Off
            {
                853
            } else {
                target.upstream.addr.port()
            };
            let dot_endpoint = SocketAddr::new(target.upstream.addr.ip(), dot_port);
            match query_dot_endpoint(
                query,
                dot_endpoint,
                target.upstream.server_name.as_deref(),
                cfg,
                target.bind_sources.for_address(dot_endpoint.ip()),
                io,
            )
            .await
            {
                Ok(parsed) => return Ok(parsed),
                Err(LookupFailure::Cancelled) => return Err(LookupFailure::Cancelled),
                Err(err) if target.dot_mode == ResolvedDotMode::Strict => return Err(err),
                Err(_) => {}
            }
        } else if target.dot_mode == ResolvedDotMode::Strict {
            return Err(LookupFailure::Network);
        }
    }

    query_classic_endpoint(query, target.upstream.addr, io).await
}

async fn query_dot_endpoint(
    query: &DnsQuery,
    endpoint: SocketAddr,
    sni: Option<&str>,
    tls_config: &Arc<ClientConfig>,
    bind_ip: Option<IpAddr>,
    io: &EndpointQueryIo<'_>,
) -> Result<ParsedDnsResponse, LookupFailure> {
    let server_name = if let Some(host) = sni.filter(|s| !s.is_empty()) {
        ServerName::try_from(host.to_owned()).map_err(|_| LookupFailure::Network)?
    } else {
        ServerName::IpAddress(endpoint.ip().into())
    };
    let _socket = io.platform.reserve_outbound_socket().map_err(|_| LookupFailure::Network)?;
    let anti_dpi = io.platform.effective_tcp_anti_dpi(false, None, None);
    let (stream, _lease) = io
        .platform
        .connect_tcp_platform_for_query_scoped(
            PlatformNetworkPurpose::DnsTcp,
            endpoint,
            bind_ip,
            io.deadline,
            io.network_cancellation,
            io.cancellation.clone(),
            io.resolver_scope,
            anti_dpi.is_some(),
        )
        .await
        .map_err(|_| LookupFailure::Network)?;
    let stream =
        weneed_platform_net::anti_dpi::MaybeAntiDpiTcpStream::wrap_platform(stream, anti_dpi);
    let state = ClientConnection::new(Arc::clone(tls_config), server_name)
        .map_err(|_| LookupFailure::Network)?;
    let mut tls_stream =
        RustlsAsyncStream::new(stream, state).with_client_config_ktls(tls_config);
    let mut cancellation = io.cancellation.clone();

    let exchange = async {
        tls_stream
            .complete_client_handshake()
            .await
            .map_err(|_| LookupFailure::Network)?;
        let len_bytes = u16::try_from(query.bytes.len())
            .map_err(|_| LookupFailure::MalformedResponse)?
            .to_be_bytes();
        let mut frame = Vec::with_capacity(2 + query.bytes.len());
        frame.extend_from_slice(&len_bytes);
        frame.extend_from_slice(&query.bytes);
        tls_stream
            .write_all(&frame)
            .await
            .map_err(|_| LookupFailure::Network)?;
        tls_stream.flush().await.map_err(|_| LookupFailure::Network)?;

        let mut hdr = [0_u8; 2];
        tls_stream
            .read_exact(&mut hdr)
            .await
            .map_err(|_| LookupFailure::Network)?;
        let resp_len = usize::from(u16::from_be_bytes(hdr));
        if !(12..=MAX_DNS_MESSAGE_BYTES).contains(&resp_len) {
            return Err(LookupFailure::MalformedResponse);
        }
        let mut resp = vec![0_u8; resp_len];
        tls_stream
            .read_exact(&mut resp)
            .await
            .map_err(|_| LookupFailure::Network)?;
        parse_dns_response_details_bounded(&resp, query, MAX_DNS_MESSAGE_BYTES)
    };

    tokio::select! {
        biased;
        () = io.network_cancellation.cancelled() => Err(LookupFailure::Cancelled),
        _ = cancellation.changed() => Err(LookupFailure::Cancelled),
        () = tokio::time::sleep_until(io.deadline.into()) => Err(LookupFailure::DeadlineExceeded),
        res = exchange => res,
    }
}
