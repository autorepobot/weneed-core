// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Native OS `type: "system"` DNS resolver implementation:
//! - Cross-platform `neighborDomain` lookup via `SharedRouteEnv::neighbor_resolver()`
//! - Linux read-only `systemd-resolved` D-Bus integration avoiding `127.0.0.53` self-loops
//!   and suppressing inherited `autoDetectInterface` on per-link dispatches
//! - Windows `AdapterDnsInfo` & `preferredBy` suffix collection (with test hooks)
//! - Non-zero `nativeCacheSecs` bounded cache window and OS `/etc/resolv.conf` + `lookup_host` fallback.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use aws_lc_rs::rand::SystemRandom;
use tokio::sync::watch;
use weneed_config_adapter::NativeLocalDnsDialPlan;
use weneed_reality_server_flight::CancellationToken;
use weneed_routing_core::SharedRouteEnv;

use super::dhcp::{combine_simple_responses, sanitize_unauthenticated_records};
use super::loop_guard::{LocalDnsIngressRegistry, UpstreamDialSurface};
use super::native::NativeRequest;
use super::{
    CACHE_TTL_CAP, DnsQuery, DnsQueryKind, EndpointQueryIo, FrontendDnsMetadata,
    FrontendDnsSource, LookupFailure, LookupOutcome, MAX_DNS_MESSAGE_BYTES,
    PreparedDnsTransport, QueryFamily, SharedCounters, endpoint_attempt_deadline,
    parse_dns_response_details_bounded, prepare_record_question, prepare_transport_dns_query,
    query_classic_endpoint,
};
use super::wire_records::RecordQuestion;
use crate::{PlatformNetwork, ResolverScope};

const fn scope_generation(scope: ResolverScope) -> u64 {
    scope.resolver_version() ^ scope.path_version()
}

#[cfg(test)]
static TEST_SYSTEM_ENDPOINTS_OVERRIDE: Mutex<Option<Vec<SocketAddr>>> = Mutex::new(None);

#[cfg(test)]
pub fn set_test_system_endpoints(endpoints: Option<Vec<SocketAddr>>) {
    let mut guard = TEST_SYSTEM_ENDPOINTS_OVERRIDE
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    *guard = endpoints;
}

#[derive(Default)]
struct CachedSearchDomains {
    domains: Vec<Box<str>>,
    fetched_at: Option<Instant>,
}

static SEARCH_DOMAIN_CACHE: Mutex<CachedSearchDomains> = Mutex::new(CachedSearchDomains {
    domains: Vec::new(),
    fetched_at: None,
});

#[cfg(test)]
static TEST_SEARCH_DOMAINS_OVERRIDE: Mutex<Option<Vec<Box<str>>>> = Mutex::new(None);

#[cfg(test)]
pub fn set_test_system_search_domains(domains: Option<Vec<String>>) {
    let mut guard = TEST_SEARCH_DOMAINS_OVERRIDE
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    *guard = domains.map(|list| {
        list.into_iter()
            .map(|s| Box::from(s.trim().trim_matches('.').to_ascii_lowercase()))
            .collect()
    });
}

#[must_use]
pub fn system_claims_domain(
    domain: &str,
    neighbor_domain: Option<&str>,
    shared_route_env: Option<&SharedRouteEnv>,
) -> bool {
    let query = domain.trim().trim_matches('.').to_ascii_lowercase();
    if query.is_empty() {
        return false;
    }
    if let Some(suffix) = neighbor_domain
        && shared_route_env.is_none_or(SharedRouteEnv::is_neighbor_collection_active)
        && domain_matches_suffix(&query, suffix)
    {
        return true;
    }
    for suffix in current_system_search_domains() {
        if domain_matches_suffix(&query, &suffix) {
            return true;
        }
    }
    false
}

fn domain_matches_suffix(query_lower: &str, raw_suffix: &str) -> bool {
    let suffix = raw_suffix.trim().trim_matches('.').to_ascii_lowercase();
    if suffix.is_empty() {
        return false;
    }
    query_lower == suffix
        || query_lower
            .strip_suffix(suffix.as_str())
            .is_some_and(|prefix| prefix.ends_with('.'))
}

fn current_system_search_domains() -> Vec<Box<str>> {
    #[cfg(test)]
    {
        if let Some(override_list) = TEST_SEARCH_DOMAINS_OVERRIDE
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
        {
            return override_list;
        }
    }

    let now = Instant::now();
    {
        let guard = SEARCH_DOMAIN_CACHE
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if guard
            .fetched_at
            .is_some_and(|ts| now.saturating_duration_since(ts) < Duration::from_secs(30))
        {
            return guard.domains.clone();
        }
    }

    let fresh = collect_platform_search_domains();
    let mut guard = SEARCH_DOMAIN_CACHE
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    guard.domains.clone_from(&fresh);
    guard.fetched_at = Some(now);
    fresh
}

pub fn refresh_cached_linux_resolved_domains(domains: &[(i32, String, bool)]) {
    let mut parsed: Vec<Box<str>> = Vec::new();
    for (_, domain, _) in domains {
        let cleaned = domain.trim().trim_matches('.').to_ascii_lowercase();
        if !cleaned.is_empty() && !parsed.iter().any(|s| s.as_ref() == cleaned) {
            parsed.push(Box::from(cleaned));
        }
    }
    if parsed.is_empty() {
        return;
    }
    let mut guard = SEARCH_DOMAIN_CACHE
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    for suffix in parsed {
        if !guard.domains.contains(&suffix) {
            guard.domains.push(suffix);
        }
    }
    guard.fetched_at = Some(Instant::now());
}

fn collect_platform_search_domains() -> Vec<Box<str>> {
    let mut out: Vec<Box<str>> = Vec::new();
    #[cfg(unix)]
    {
        for suffix in parse_resolv_conf_search_domains() {
            if !out.contains(&suffix) {
                out.push(suffix);
            }
        }
    }
    #[cfg(windows)]
    {
        for suffix in collect_windows_search_domains() {
            if !out.contains(&suffix) {
                out.push(suffix);
            }
        }
    }
    out
}

#[cfg(unix)]
fn parse_resolv_conf_search_domains() -> Vec<Box<str>> {
    let Ok(content) = std::fs::read_to_string("/etc/resolv.conf") else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for raw_line in content.lines() {
        let line = raw_line.split(['#', ';']).next().unwrap_or("").trim();
        let mut parts = line.split_whitespace();
        let Some(keyword) = parts.next() else {
            continue;
        };
        if keyword != "search" && keyword != "domain" {
            continue;
        }
        for token in parts {
            let suffix = token.trim().trim_matches('.').to_ascii_lowercase();
            if !suffix.is_empty() {
                let boxed = Box::from(suffix);
                if !out.contains(&boxed) {
                    out.push(boxed);
                }
            }
        }
    }
    out
}

#[cfg(windows)]
fn collect_windows_search_domains() -> Vec<Box<str>> {
    use std::os::windows::process::CommandExt as _;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;

    let mut out: Vec<Box<str>> = Vec::new();
    let mut push_domain = |raw: &str| {
        for part in raw.split([',', ';', ' ', '\t']) {
            let clean = part.trim().trim_matches('.').to_ascii_lowercase();
            if !clean.is_empty() {
                let b = Box::from(clean);
                if !out.contains(&b) {
                    out.push(b);
                }
            }
        }
    };

    if let Ok(user_dns) = std::env::var("USERDNSDOMAIN") {
        push_domain(&user_dns);
    }

    let queries = [
        r"HKLM\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters",
        r"HKLM\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces",
        r"HKLM\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient\DnsPolicyConfig",
    ];
    for key in queries {
        let output = std::process::Command::new("reg")
            .args(["query", key, "/s"])
            .creation_flags(CREATE_NO_WINDOW)
            .output();
        let Ok(output) = output else {
            continue;
        };
        if !output.status.success() {
            continue;
        }
        let text = String::from_utf8_lossy(&output.stdout);
        for line in text.lines() {
            let trimmed = line.trim();
            for value_name in ["SearchList", "Domain", "DhcpDomain", "Name"] {
                if let Some(rest) = trimmed.strip_prefix(value_name)
                    && rest.split_whitespace().nth(1).is_some()
                    && let Some((_, after_reg)) = rest.trim_start().split_once("REG_")
                    && let Some((_, tail)) = after_reg.split_once(char::is_whitespace)
                {
                    push_domain(tail.trim());
                }
            }
        }
    }
    out
}

#[derive(Clone, Copy)]
pub(super) struct SystemQueryCtx<'a> {
    pub(super) resolver_tag: &'a str,
    pub(super) native_cache_secs: u64,
    pub(super) dial: &'a NativeLocalDnsDialPlan,
    pub(super) request: &'a NativeRequest,
    pub(super) resolver_scope: ResolverScope,
    pub(super) platform: &'a PlatformNetwork,
    pub(super) counters: &'a Arc<SharedCounters>,
    pub(super) network_cancellation: &'a CancellationToken,
    pub(super) local_registry: &'a Arc<LocalDnsIngressRegistry>,
}

pub(super) async fn lookup_system(
    ctx: SystemQueryCtx<'_>,
    neighbor_domain: Option<&str>,
    shared_route_env: &Arc<SharedRouteEnv>,
) -> LookupOutcome {
    if ctx.request.query_class() != 1 {
        return LookupOutcome::failure(LookupFailure::ResponseCode(3));
    }

    // 1. Check `neighborDomain` & local `.arpa` PTR via NeighborResolver first.
    if let Some(outcome) = try_lookup_neighbor_domain(neighbor_domain, ctx.request, shared_route_env)
    {
        return outcome;
    }

    // 2. Test-override nameserver support (for deterministic unit/runtime tests).
    #[cfg(test)]
    let test_override = TEST_SYSTEM_ENDPOINTS_OVERRIDE
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .clone();
    #[cfg(test)]
    if let Some(endpoints) = test_override {
        return query_system_upstreams(&endpoints, &ctx).await;
    }

    // 3. Linux native `systemd-resolved` read-only D-Bus query (avoiding 127.0.0.53 loop).
    #[cfg(target_os = "linux")]
    {
        if let Some(outcome) = try_linux_systemd_resolved(&ctx).await {
            return outcome;
        }
    }

    // 4. Platform-discovered nameservers (Windows AdapterDnsInfo / Unix resolv.conf).
    let (upstreams, iface_override) = discover_system_upstreams(ctx.dial, ctx.platform);
    if !upstreams.is_empty() {
        let mut effective_dial = ctx.dial.clone();
        if effective_dial.bind_interface.is_none() && iface_override.is_some() {
            effective_dial.bind_interface = iface_override;
        }
        let effective_ctx = SystemQueryCtx {
            dial: &effective_dial,
            ..ctx
        };
        return query_system_upstreams(&upstreams, &effective_ctx).await;
    }

    // 5. Fallback OS `getaddrinfo` only when no wire DNS servers exist (e.g.
    // loopback `localhost` or Android netd without /etc/resolv.conf) and no
    // explicit record query was requested.
    if ctx.request.record.is_none() {
        return fallback_os_lookup_host(ctx.request, ctx.native_cache_secs).await;
    }

    LookupOutcome::failure(LookupFailure::ResponseCode(5))
}

fn try_lookup_neighbor_domain(
    neighbor_domain: Option<&str>,
    request: &NativeRequest,
    shared_route_env: &Arc<SharedRouteEnv>,
) -> Option<LookupOutcome> {
    if !shared_route_env.is_neighbor_collection_active() {
        return None;
    }
    let qtype = request.query_type.unwrap_or(if request.query.wants_ipv4() { 1 } else { 28 });
    let neighbor = shared_route_env.neighbor_resolver();

    // Reverse PTR under in-addr.arpa / ip6.arpa: check neighbor table + DHCP leases.
    if qtype == 12
        && let Some(suffix) = neighbor_domain
        && let Some(ip) = parse_reverse_arpa_ip(request.domain.as_str())
    {
        let entry = neighbor.lookup_ip(ip);
        if let Some(hostname) = entry.hostname {
            let fqdn = format!("{hostname}.{suffix}");
            return Some(synthesize_ptr_outcome(request.domain.as_str(), &fqdn));
        }
        return None;
    }

    let suffix = neighbor_domain?;
    let host_label = extract_neighbor_host(request.domain.as_str(), suffix)?;
    let ips = neighbor.lookup_hostname_ips(host_label);
    if ips.is_empty() {
        return None;
    }

    if let Some(rec) = request.record.as_ref() {
        let mut filtered = Vec::new();
        for ip in ips {
            if (rec.kind == 1 && ip.is_ipv4()) || (rec.kind == 28 && ip.is_ipv6()) {
                filtered.push(ip);
            }
        }
        if filtered.is_empty() {
            let mut out = LookupOutcome::failure(LookupFailure::EmptyResponse);
            out.result = Ok(Vec::new());
            out.observed_expiry = Some(Instant::now() + Duration::from_secs(60));
            out.metadata.source = FrontendDnsSource::StaticHosts;
            return Some(out);
        }
        return synthesize_address_record_outcome(request.domain.as_str(), rec.kind, &filtered);
    }

    let wanted = filter_ips_by_query(ips, request.query);
    if wanted.is_empty() {
        return Some(LookupOutcome::failure(LookupFailure::EmptyFamilyIntersection));
    }
    let mut out = LookupOutcome::failure(LookupFailure::EmptyResponse);
    out.result = Ok(wanted);
    out.observed_expiry = Some(Instant::now() + Duration::from_secs(60));
    out.metadata.source = FrontendDnsSource::StaticHosts;
    Some(out)
}

fn extract_neighbor_host<'a>(domain: &'a str, suffix: &str) -> Option<&'a str> {
    let dom = domain.trim().trim_end_matches('.');
    let suf = suffix.trim().trim_matches('.');
    let split_at = dom.len().checked_sub(suf.len().checked_add(1)?)?;
    if split_at == 0 || dom.as_bytes().get(split_at) != Some(&b'.') {
        return None;
    }
    if !dom.get(split_at + 1..)?.eq_ignore_ascii_case(suf) {
        return None;
    }
    let label = dom.get(..split_at)?;
    (!label.is_empty() && !label.contains('.')).then_some(label)
}

fn filter_ips_by_query(ips: Vec<IpAddr>, query: super::ResolveQuery) -> Vec<IpAddr> {
    let mut out = Vec::new();
    for ip in ips {
        if ((ip.is_ipv4() && query.wants_ipv4()) || (ip.is_ipv6() && query.wants_ipv6()))
            && !out.contains(&ip)
        {
            out.push(ip);
        }
    }
    out
}

fn synthesize_address_record_outcome(
    domain: &str,
    qtype: u16,
    ips: &[IpAddr],
) -> Option<LookupOutcome> {
    let answer_count = u16::try_from(ips.len()).ok()?;
    let mut packet = Vec::with_capacity(256);
    packet.extend_from_slice(&0_u16.to_be_bytes());
    packet.extend_from_slice(&0x8180_u16.to_be_bytes());
    packet.extend_from_slice(&1_u16.to_be_bytes());
    packet.extend_from_slice(&answer_count.to_be_bytes());
    packet.extend_from_slice(&0_u16.to_be_bytes());
    packet.extend_from_slice(&0_u16.to_be_bytes());
    if super::encode_name(domain, &mut packet).is_err() {
        return None;
    }
    packet.extend_from_slice(&qtype.to_be_bytes());
    packet.extend_from_slice(&1_u16.to_be_bytes());
    for ip in ips {
        packet.extend_from_slice(&0xC00C_u16.to_be_bytes());
        match ip {
            IpAddr::V4(v4) => {
                packet.extend_from_slice(&1_u16.to_be_bytes());
                packet.extend_from_slice(&1_u16.to_be_bytes());
                packet.extend_from_slice(&60_u32.to_be_bytes());
                packet.extend_from_slice(&4_u16.to_be_bytes());
                packet.extend_from_slice(&v4.octets());
            }
            IpAddr::V6(v6) => {
                packet.extend_from_slice(&28_u16.to_be_bytes());
                packet.extend_from_slice(&1_u16.to_be_bytes());
                packet.extend_from_slice(&60_u32.to_be_bytes());
                packet.extend_from_slice(&16_u16.to_be_bytes());
                packet.extend_from_slice(&v6.octets());
            }
        }
    }
    let query_bytes = {
        let mut qb = Vec::with_capacity(64);
        qb.extend_from_slice(&0_u16.to_be_bytes());
        qb.extend_from_slice(&0x0100_u16.to_be_bytes());
        qb.extend_from_slice(&1_u16.to_be_bytes());
        qb.extend_from_slice(&0_u16.to_be_bytes());
        qb.extend_from_slice(&0_u16.to_be_bytes());
        qb.extend_from_slice(&0_u16.to_be_bytes());
        let _ = super::encode_name(domain, &mut qb);
        qb.extend_from_slice(&qtype.to_be_bytes());
        qb.extend_from_slice(&1_u16.to_be_bytes());
        qb
    };
    let mut qname_wire = Vec::new();
    let _ = super::encode_name(domain, &mut qname_wire);
    let dns_query = DnsQuery {
        id: 0,
        kind: DnsQueryKind::Record(RecordQuestion {
            name: qname_wire.into_boxed_slice(),
            kind: qtype,
            class: 1,
            recursion_desired: true,
            checking_disabled: false,
            authentic_data_requested: false,
            edns: false,
            dnssec_ok: false,
            client_subnet: None,
            non_simple: false,
            edns_options: None,
        }),
        domain: domain.to_owned(),
        bytes: query_bytes,
    };
    let parsed = parse_dns_response_details_bounded(&packet, &dns_query, MAX_DNS_MESSAGE_BYTES).ok()?;
    let mut records = parsed.records?;
    sanitize_unauthenticated_records(&mut records);
    let addresses = records.addresses.clone();
    let mut out = LookupOutcome::failure(LookupFailure::EmptyResponse);
    out.result = Ok(addresses);
    out.observed_expiry = Some(Instant::now() + Duration::from_secs(60));
    out.metadata = FrontendDnsMetadata {
        records: Some(Arc::new(records)),
        source: FrontendDnsSource::StaticHosts,
        ..FrontendDnsMetadata::default()
    };
    Some(out)
}

fn synthesize_ptr_outcome(qname: &str, ptr_target: &str) -> LookupOutcome {
    let mut rdata = Vec::new();
    let _ = super::encode_name(ptr_target, &mut rdata);
    let mut packet = Vec::with_capacity(128 + rdata.len());
    packet.extend_from_slice(&0_u16.to_be_bytes());
    packet.extend_from_slice(&0x8180_u16.to_be_bytes());
    packet.extend_from_slice(&1_u16.to_be_bytes());
    packet.extend_from_slice(&1_u16.to_be_bytes());
    packet.extend_from_slice(&0_u16.to_be_bytes());
    packet.extend_from_slice(&0_u16.to_be_bytes());
    let _ = super::encode_name(qname, &mut packet);
    packet.extend_from_slice(&12_u16.to_be_bytes());
    packet.extend_from_slice(&1_u16.to_be_bytes());
    let q_len = packet.len();
    packet.extend_from_slice(&0xC00C_u16.to_be_bytes());
    packet.extend_from_slice(&12_u16.to_be_bytes());
    packet.extend_from_slice(&1_u16.to_be_bytes());
    packet.extend_from_slice(&60_u32.to_be_bytes());
    let Ok(rdata_len) = u16::try_from(rdata.len()) else {
        return LookupOutcome::failure(LookupFailure::ResponseCode(2));
    };
    packet.extend_from_slice(&rdata_len.to_be_bytes());
    packet.extend_from_slice(&rdata);
    let Some(query_prefix) = packet.get(..q_len) else {
        return LookupOutcome::failure(LookupFailure::ResponseCode(2));
    };
    let mut query_bytes = query_prefix.to_vec();
    if let Some(hdr) = query_bytes.first_chunk_mut::<12>() {
        hdr[2] = 0x01;
        hdr[3] = 0x00;
        hdr[6] = 0;
        hdr[7] = 0;
    }
    let mut qname_wire = Vec::new();
    let _ = super::encode_name(qname, &mut qname_wire);
    let dns_query = DnsQuery {
        id: 0,
        kind: DnsQueryKind::Record(RecordQuestion {
            name: qname_wire.into_boxed_slice(),
            kind: 12,
            class: 1,
            recursion_desired: true,
            checking_disabled: false,
            authentic_data_requested: false,
            edns: false,
            dnssec_ok: false,
            client_subnet: None,
            non_simple: false,
            edns_options: None,
        }),
        domain: qname.to_owned(),
        bytes: query_bytes,
    };
    if let Ok(parsed) = parse_dns_response_details_bounded(&packet, &dns_query, MAX_DNS_MESSAGE_BYTES)
        && let Some(mut records) = parsed.records
    {
        sanitize_unauthenticated_records(&mut records);
        let mut out = LookupOutcome::failure(LookupFailure::EmptyResponse);
        out.result = Ok(Vec::new());
        out.observed_expiry = Some(Instant::now() + Duration::from_secs(60));
        out.metadata = FrontendDnsMetadata {
            records: Some(Arc::new(records)),
            source: FrontendDnsSource::StaticHosts,
            ..FrontendDnsMetadata::default()
        };
        return out;
    }
    LookupOutcome::failure(LookupFailure::ResponseCode(2))
}

fn parse_reverse_arpa_ip(domain: &str) -> Option<IpAddr> {
    let d = domain.trim().trim_end_matches('.').to_ascii_lowercase();
    if let Some(prefix) = d.strip_suffix(".in-addr.arpa") {
        let mut octets = [0_u8; 4];
        let parts: Vec<&str> = prefix.split('.').collect();
        if parts.len() != 4 {
            return None;
        }
        for (slot, part) in octets.iter_mut().zip(parts.iter().rev()) {
            if !part.bytes().all(|byte| byte.is_ascii_digit()) || (part.len() > 1 && part.starts_with('0')) {
                return None;
            }
            *slot = part.parse::<u8>().ok()?;
        }
        return Some(IpAddr::V4(Ipv4Addr::from(octets)));
    }
    if let Some(prefix) = d.strip_suffix(".ip6.arpa") {
        let parts: Vec<&str> = prefix.split('.').collect();
        if parts.len() != 32 {
            return None;
        }
        let rev: Vec<&str> = parts.into_iter().rev().collect();
        let (pairs, remainder) = rev.as_chunks::<2>();
        if !remainder.is_empty() {
            return None;
        }
        let mut bytes = [0_u8; 16];
        let nibble = |label: &str| -> Option<u8> {
            let mut label_bytes = label.bytes();
            let byte = label_bytes.next()?;
            if label_bytes.next().is_some() {
                return None;
            }
            match byte {
                b'0'..=b'9' => Some(byte - b'0'),
                b'a'..=b'f' => Some(byte - b'a' + 10),
                b'A'..=b'F' => Some(byte - b'A' + 10),
                _ => None,
            }
        };
        for (slot, &[hi_s, lo_s]) in bytes.iter_mut().zip(pairs) {
            *slot = (nibble(hi_s)? << 4) | nibble(lo_s)?;
        }
        return Some(IpAddr::V6(Ipv6Addr::from(bytes)));
    }
    None
}

#[cfg(target_os = "linux")]
async fn try_linux_systemd_resolved(ctx: &SystemQueryCtx<'_>) -> Option<LookupOutcome> {
    let connect_timeout =
        Duration::from_secs(ctx.dial.connect_timeout_secs.unwrap_or(5).clamp(1, 30));
    let remaining = ctx.request.deadline.saturating_duration_since(Instant::now());
    if remaining.is_zero() {
        return Some(LookupOutcome::failure(LookupFailure::DeadlineExceeded));
    }
    let io_timeout = remaining.min(Duration::from_secs(10));

    if let Ok(domains) = super::resolved_dbus::query_resolved_domains_via_dbus(connect_timeout).await
    {
        refresh_cached_linux_resolved_domains(&domains);
    }

    if let Some(outcome) = try_linux_resolved_per_link_upstreams(ctx, connect_timeout).await {
        return Some(outcome);
    }

    try_linux_resolved_direct_dbus(ctx, connect_timeout, io_timeout).await
}

#[cfg(target_os = "linux")]
async fn try_linux_resolved_per_link_upstreams(
    ctx: &SystemQueryCtx<'_>,
    connect_timeout: Duration,
) -> Option<LookupOutcome> {
    // If caller set explicit physical routing/interface constraints or wants
    // per-link upstream dispatch, prefer reading real upstream servers from
    // `org.freedesktop.resolve1.Manager.DNS`/`DNSEx` and sending physical UDP
    // packets directly (never hitting 127.0.0.53 and suppressing inherited
    // `autoDetectInterface`).
    let needs_direct_upstreams = ctx.dial.bind_interface.is_some()
        || ctx.dial.routing_mark != 0
        || ctx.dial.routing_table.is_some()
        || ctx.dial.bind_sources.ipv4.is_some()
        || ctx.dial.bind_sources.ipv6.is_some()
        || linux_resolv_conf_points_to_resolved_stub();
    if !needs_direct_upstreams {
        return None;
    }
    let Ok(servers) =
        super::resolved_dbus::query_resolved_dns_servers_via_dbus(connect_timeout).await
    else {
        return None;
    };
    let mut per_link_candidates = Vec::new();
    let mut first_link_ifname: Option<Box<str>> = None;
    for (ifindex, ip, port) in servers {
        let addr = SocketAddr::new(ip, port);
        if let Ok(idx) = u32::try_from(ifindex)
            && idx > 0
            && ctx.dial.bind_interface.is_none()
            && first_link_ifname.is_none()
            && let Ok(name) = weneed_network_source::linux::if_index_to_name(idx)
        {
            first_link_ifname = Some(name.into_boxed_str());
        }
        if !per_link_candidates.contains(&addr) {
            per_link_candidates.push(addr);
        }
    }
    if per_link_candidates.is_empty() {
        return None;
    }
    let mut per_link_dial = ctx.dial.clone();
    if per_link_dial.bind_interface.is_none() && first_link_ifname.is_some() {
        per_link_dial.bind_interface = first_link_ifname;
    }
    let surface = UpstreamDialSurface {
        detour: None,
        bind_interface: per_link_dial.bind_interface.as_deref(),
        routing_mark: per_link_dial.routing_mark,
        routing_table: per_link_dial.routing_table,
        netns: None,
        auto_detect_interface: false,
        protect_verified: false,
    };
    let (safe, _) = ctx.local_registry.screen_dynamic_candidates(
        ctx.resolver_tag,
        per_link_candidates,
        &surface,
        scope_generation(ctx.resolver_scope),
    );
    if safe.is_empty() {
        return None;
    }
    let per_link_ctx = SystemQueryCtx {
        dial: &per_link_dial,
        ..*ctx
    };
    Some(query_system_upstreams(&safe, &per_link_ctx).await)
}

#[cfg(target_os = "linux")]
async fn try_linux_resolved_hostname_dbus(
    ctx: &SystemQueryCtx<'_>,
    connect_timeout: Duration,
    io_timeout: Duration,
) -> Option<LookupOutcome> {
    let family = match (
        ctx.request.query.wants_ipv4(),
        ctx.request.query.wants_ipv6(),
    ) {
        (true, false) => 2,  // AF_INET
        (false, true) => 10, // AF_INET6
        _ => 0,              // AF_UNSPEC
    };
    match super::resolved_dbus::resolve_hostname_via_dbus(
        0,
        ctx.request.domain.as_str(),
        family,
        0,
        connect_timeout,
        io_timeout,
    )
    .await
    {
        Ok((addrs, _canonical, flags)) => {
            // `ResolveHostname` returns raw address tuples without a DNS RRSet wire payload;
            // DNSSEC AD-bit propagation applies to wire RRSet answers via `ResolveRecord`.
            let _dnssec_authenticated =
                super::resolved_dbus::dbus_flags_confirm_dnssec_authenticated(flags);
            let mut ips = Vec::new();
            for (_, af, bytes) in addrs {
                let ip = match (af, bytes.len()) {
                    (2, 4) => <[u8; 4]>::try_from(bytes.as_slice())
                        .ok()
                        .map(|b| IpAddr::V4(Ipv4Addr::from(b))),
                    (10, 16) => <[u8; 16]>::try_from(bytes.as_slice())
                        .ok()
                        .map(|b| IpAddr::V6(Ipv6Addr::from(b))),
                    _ => None,
                };
                if let Some(ip) = ip
                    && ((ip.is_ipv4() && ctx.request.query.wants_ipv4())
                        || (ip.is_ipv6() && ctx.request.query.wants_ipv6()))
                    && !ips.contains(&ip)
                {
                    ips.push(ip);
                }
            }
            if ips.is_empty() {
                return Some(LookupOutcome::failure(LookupFailure::EmptyResponse));
            }
            let mut out = LookupOutcome::failure(LookupFailure::EmptyResponse);
            out.result = Ok(ips);
            if ctx.native_cache_secs > 0 {
                out.observed_expiry =
                    Some(Instant::now() + Duration::from_secs(ctx.native_cache_secs));
            }
            out.metadata.source = FrontendDnsSource::Upstream;
            Some(out)
        }
        Err(err) => map_resolved_dbus_error(&err),
    }
}

#[cfg(target_os = "linux")]
async fn try_linux_resolved_direct_dbus(
    ctx: &SystemQueryCtx<'_>,
    connect_timeout: Duration,
    io_timeout: Duration,
) -> Option<LookupOutcome> {
    // Fallback to direct `org.freedesktop.resolve1.Manager` read-only RPC when
    // no explicit physical interface bypass was required.
    if ctx.dial.bind_interface.is_some()
        || ctx.dial.routing_mark != 0
        || ctx.dial.routing_table.is_some()
    {
        return None;
    }
    if let Some(ref rec) = ctx.request.record {
        match super::resolved_dbus::resolve_record_via_dbus(
            0,
            ctx.request.domain.as_str(),
            rec.class,
            rec.kind,
            0,
            connect_timeout,
            io_timeout,
        )
        .await
        {
            Ok((raw_records, flags)) => Some(build_outcome_from_dbus_records(
                ctx.request.domain.as_str(),
                rec.kind,
                rec.class,
                &raw_records,
                flags,
                ctx.native_cache_secs,
            )),
            Err(err) => map_resolved_dbus_error(&err),
        }
    } else {
        try_linux_resolved_hostname_dbus(ctx, connect_timeout, io_timeout).await
    }
}

#[cfg(target_os = "linux")]
fn map_resolved_dbus_error(err: &std::io::Error) -> Option<LookupOutcome> {
    let msg = err.to_string();
    if msg.contains("DnsError.NXDOMAIN")
        || (msg.contains("NoNameServers") && msg.contains("NXDOMAIN"))
    {
        return Some(LookupOutcome::failure(LookupFailure::ResponseCode(3)));
    }
    if msg.contains("NoSuchRR") {
        let mut out = LookupOutcome::failure(LookupFailure::EmptyResponse);
        out.result = Ok(Vec::new());
        return Some(out);
    }
    if err.kind() == std::io::ErrorKind::AddrInUse {
        // Active Weneed Core `resolved` D-Bus service owns `org.freedesktop.resolve1`.
        return Some(LookupOutcome::failure(LookupFailure::SelfLoop));
    }
    None
}

#[cfg(any(target_os = "linux", test))]
fn build_outcome_from_dbus_records(
    domain: &str,
    qtype: u16,
    qclass: u16,
    raw_records: &[(i32, u16, u16, Vec<u8>)],
    dbus_flags: u64,
    native_cache_secs: u64,
) -> LookupOutcome {
    let Ok(answer_count) = u16::try_from(raw_records.len()) else {
        return LookupOutcome::failure(LookupFailure::MalformedResponse);
    };
    let dnssec_authenticated =
        super::resolved_dbus::dbus_flags_confirm_dnssec_authenticated(dbus_flags);
    // Set RFC 4035 AD bit (0x0020) ONLY when `systemd-resolved` D-Bus flags prove DNSSEC
    // authentication for a unicast DNS answer.
    let wire_flags: u16 = if dnssec_authenticated { 0x81a0 } else { 0x8180 };
    let mut packet = Vec::with_capacity(512);
    packet.extend_from_slice(&0_u16.to_be_bytes());
    packet.extend_from_slice(&wire_flags.to_be_bytes());
    packet.extend_from_slice(&1_u16.to_be_bytes());
    packet.extend_from_slice(&answer_count.to_be_bytes());
    packet.extend_from_slice(&0_u16.to_be_bytes());
    packet.extend_from_slice(&0_u16.to_be_bytes());
    if super::encode_name(domain, &mut packet).is_err() {
        return LookupOutcome::failure(LookupFailure::InvalidDomain);
    }
    packet.extend_from_slice(&qtype.to_be_bytes());
    packet.extend_from_slice(&qclass.to_be_bytes());
    let q_end = packet.len();
    for (_, _, _, rr_wire) in raw_records {
        packet.extend_from_slice(rr_wire);
    }
    let Some(query_prefix) = packet.get(..q_end) else {
        return LookupOutcome::failure(LookupFailure::MalformedResponse);
    };
    let mut query_bytes = query_prefix.to_vec();
    if let Some(hdr) = query_bytes.first_chunk_mut::<12>() {
        hdr[2] = 0x01;
        hdr[3] = 0x00;
        hdr[6] = 0;
        hdr[7] = 0;
    }
    let mut qname_wire = Vec::new();
    let _ = super::encode_name(domain, &mut qname_wire);
    let dns_query = DnsQuery {
        id: 0,
        kind: DnsQueryKind::Record(RecordQuestion {
            name: qname_wire.into_boxed_slice(),
            kind: qtype,
            class: qclass,
            recursion_desired: true,
            checking_disabled: false,
            authentic_data_requested: dnssec_authenticated,
            edns: false,
            dnssec_ok: false,
            client_subnet: None,
            non_simple: false,
            edns_options: None,
        }),
        domain: domain.to_owned(),
        bytes: query_bytes,
    };
    let Ok(parsed) = parse_dns_response_details_bounded(&packet, &dns_query, MAX_DNS_MESSAGE_BYTES)
    else {
        return LookupOutcome::failure(LookupFailure::MalformedResponse);
    };
    let Some(mut records) = parsed.records else {
        return LookupOutcome::failure(LookupFailure::MalformedResponse);
    };
    if dnssec_authenticated {
        records.authenticated_by_transport();
    } else {
        sanitize_unauthenticated_records(&mut records);
    }
    let addresses = records.addresses.clone();
    let mut expires = records.cache_expiry(CACHE_TTL_CAP);
    if expires.is_none() && native_cache_secs > 0 {
        expires = Some(Instant::now() + Duration::from_secs(native_cache_secs));
    }
    let metadata = FrontendDnsMetadata {
        records: Some(Arc::new(records)),
        source: FrontendDnsSource::Upstream,
        ..FrontendDnsMetadata::default()
    };
    let mut out = LookupOutcome::failure(LookupFailure::EmptyResponse);
    out.result = Ok(addresses);
    out.observed_expiry = expires;
    out.metadata = metadata;
    out
}

#[cfg(target_os = "linux")]
fn linux_resolv_conf_points_to_resolved_stub() -> bool {
    let Ok(content) = std::fs::read_to_string("/etc/resolv.conf") else {
        return false;
    };
    content.lines().any(|raw| {
        let line = raw.split(['#', ';']).next().unwrap_or("").trim();
        let mut parts = line.split_whitespace();
        parts.next() == Some("nameserver") && parts.next() == Some("127.0.0.53")
    })
}

fn discover_system_upstreams(
    dial: &NativeLocalDnsDialPlan,
    _platform: &PlatformNetwork,
) -> (Vec<SocketAddr>, Option<Box<str>>) {
    #[cfg(windows)]
    {
        if let Ok(adapters) = weneed_network_source::query_adapter_dns_info() {
            let mut candidates: Vec<_> = adapters
                .into_iter()
                .filter(|a| a.is_up && !a.is_loopback && !a.dns_servers.is_empty())
                .filter(|a| {
                    dial.bind_interface.as_deref().is_none_or(|iface| {
                        a.name.eq_ignore_ascii_case(iface)
                            || a.friendly_name.eq_ignore_ascii_case(iface)
                    })
                })
                .collect();
            candidates.sort_by_key(|a| {
                (
                    !(a.has_default_route_v4 || a.has_default_route_v6),
                    a.is_tunnel,
                    a.ipv4_metric.min(a.ipv6_metric),
                )
            });
            let mut out = Vec::new();
            let mut iface_name: Option<Box<str>> = None;
            for adapter in candidates {
                if iface_name.is_none() && !adapter.name.is_empty() {
                    iface_name = Some(adapter.name.clone().into_boxed_str());
                }
                for ip in adapter.dns_servers {
                    let addr = SocketAddr::new(ip, 53);
                    if !out.contains(&addr) {
                        out.push(addr);
                    }
                }
            }
            return (out, iface_name);
        }
        (Vec::new(), None)
    }
    #[cfg(unix)]
    {
        let _ = dial;
        let path = if std::path::Path::new("/run/systemd/resolve/resolv.conf").exists()
            && linux_resolv_conf_points_stub_or_missing()
        {
            "/run/systemd/resolve/resolv.conf"
        } else {
            "/etc/resolv.conf"
        };
        let Ok(content) = std::fs::read_to_string(path) else {
            return (Vec::new(), None);
        };
        let mut out = Vec::new();
        for raw in content.lines() {
            let line = raw.split(['#', ';']).next().unwrap_or("").trim();
            let mut parts = line.split_whitespace();
            if parts.next() == Some("nameserver")
                && let Some(token) = parts.next()
                && let Ok(ip) = token.parse::<IpAddr>()
            {
                let addr = SocketAddr::new(ip.to_canonical(), 53);
                if !super::loop_guard::is_systemd_resolved_stub(addr) && !out.contains(&addr) {
                    out.push(addr);
                }
            }
        }
        (out, None)
    }
    #[cfg(not(any(windows, unix)))]
    {
        let _ = dial;
        (Vec::new(), None)
    }
}

#[cfg(unix)]
fn linux_resolv_conf_points_stub_or_missing() -> bool {
    let Ok(content) = std::fs::read_to_string("/etc/resolv.conf") else {
        return true;
    };
    content.lines().any(|raw| {
        let line = raw.split(['#', ';']).next().unwrap_or("").trim();
        let mut parts = line.split_whitespace();
        parts.next() == Some("nameserver") && parts.next() == Some("127.0.0.53")
    })
}

fn configure_system_dial_platform(
    base: &PlatformNetwork,
    dial: &NativeLocalDnsDialPlan,
    bind_iface: Option<Box<str>>,
) -> PlatformNetwork {
    let effective_iface = dial.bind_interface.clone().or(bind_iface);
    let suppress_auto_detect = effective_iface.is_some();

    let mut out = base.clone();
    if out.outbound_dial().is_some() || effective_iface.is_some() || dial.routing_table.is_some() {
        let mut outbound = out.outbound_dial().cloned().unwrap_or_default();
        if effective_iface.is_some() {
            outbound.bind_interface.clone_from(&effective_iface);
        }
        if dial.routing_table.is_some() {
            outbound.routing_table = dial.routing_table;
            outbound.routing_table_inherited_escape = !dial.explicit_routing_table;
        }
        if let Some(override_vpn) = dial.override_android_vpn {
            outbound.override_android_vpn = override_vpn;
        }
        if suppress_auto_detect {
            outbound.auto_detect_interface = false;
        }
        out = out.with_outbound_dial(outbound);
    }

    #[cfg(target_os = "linux")]
    if out.linux_dial().is_some() || effective_iface.is_some() || dial.routing_mark != 0 {
        let mut linux_dial = out.linux_dial().cloned().unwrap_or_default();
        if effective_iface.is_some() {
            linux_dial.bind_interface = effective_iface;
        }
        if dial.routing_mark != 0 {
            linux_dial.routing_mark = dial.routing_mark;
        }
        if suppress_auto_detect {
            linux_dial.auto_detect_interface = false;
        }
        out = out.with_linux_dial(linux_dial);
    }
    out
}

enum SystemEndpointStep {
    Done(Box<LookupOutcome>),
    Retry(LookupFailure),
}

async fn query_system_record_endpoint(
    random: &SystemRandom,
    domain: &str,
    rec: &RecordQuestion,
    endpoint: SocketAddr,
    has_more_endpoints: bool,
    native_cache_secs: u64,
    io: &EndpointQueryIo<'_>,
) -> SystemEndpointStep {
    let query = match prepare_record_question(random, domain, rec, PreparedDnsTransport::Classic) {
        Ok(q) => q,
        Err(err) => return SystemEndpointStep::Done(Box::new(LookupOutcome::failure(err))),
    };
    match query_classic_endpoint(&query, endpoint, io).await {
        Ok(parsed) => {
            let Some(mut records) = parsed.records else {
                return SystemEndpointStep::Retry(LookupFailure::MalformedResponse);
            };
            sanitize_unauthenticated_records(&mut records);
            if records.rcode == 2 && has_more_endpoints {
                return SystemEndpointStep::Retry(LookupFailure::ResponseCode(2));
            }
            let addresses = std::mem::take(&mut records.addresses);
            let mut expires = records.cache_expiry(CACHE_TTL_CAP);
            if expires.is_none() && native_cache_secs > 0 {
                expires = Some(Instant::now() + Duration::from_secs(native_cache_secs));
            }
            let metadata = FrontendDnsMetadata {
                records: Some(Arc::new(records)),
                source: FrontendDnsSource::Upstream,
                server: Some(endpoint),
                ..FrontendDnsMetadata::default()
            };
            let mut out = LookupOutcome::failure(LookupFailure::EmptyResponse);
            out.result = Ok(addresses);
            out.observed_expiry = expires;
            out.metadata = metadata;
            SystemEndpointStep::Done(Box::new(out))
        }
        Err(LookupFailure::Cancelled) => {
            SystemEndpointStep::Done(Box::new(LookupOutcome::failure(LookupFailure::Cancelled)))
        }
        Err(err) => SystemEndpointStep::Retry(err),
    }
}

async fn query_system_simple_endpoint(
    random: &SystemRandom,
    request: &NativeRequest,
    endpoint: SocketAddr,
    native_cache_secs: u64,
    io: &EndpointQueryIo<'_>,
) -> LookupOutcome {
    let q4 = request.query.wants_ipv4().then(|| {
        prepare_transport_dns_query(
            random,
            request.domain.as_str(),
            QueryFamily::Ipv4,
            PreparedDnsTransport::Classic,
            None,
        )
    });
    let q6 = request.query.wants_ipv6().then(|| {
        prepare_transport_dns_query(
            random,
            request.domain.as_str(),
            QueryFamily::Ipv6,
            PreparedDnsTransport::Classic,
            None,
        )
    });
    let r4 = match q4 {
        Some(Ok(ref q)) => Some(query_classic_endpoint(q, endpoint, io).await),
        Some(Err(e)) => Some(Err(e)),
        None => None,
    };
    let r6 = match q6 {
        Some(Ok(ref q)) => Some(query_classic_endpoint(q, endpoint, io).await),
        Some(Err(e)) => Some(Err(e)),
        None => None,
    };
    let mut outcome = combine_simple_responses(r4, r6, endpoint);
    if outcome.result.is_ok() && outcome.observed_expiry.is_none() && native_cache_secs > 0 {
        outcome.observed_expiry = Some(Instant::now() + Duration::from_secs(native_cache_secs));
    }
    outcome
}

fn screen_system_endpoints(
    candidates: &[SocketAddr],
    dial_platform: &PlatformNetwork,
    ctx: &SystemQueryCtx<'_>,
    scope_gen: u64,
) -> Result<Vec<SocketAddr>, LookupFailure> {
    #[cfg(target_os = "linux")]
    let auto_detect_interface = dial_platform
        .linux_dial()
        .is_some_and(|l| l.auto_detect_interface);
    #[cfg(not(target_os = "linux"))]
    let auto_detect_interface = dial_platform
        .outbound_dial()
        .is_some_and(|o| o.auto_detect_interface);
    let surface = UpstreamDialSurface {
        detour: None,
        bind_interface: ctx.dial.bind_interface.as_deref(),
        routing_mark: ctx.dial.routing_mark,
        routing_table: ctx.dial.routing_table,
        netns: None,
        auto_detect_interface,
        protect_verified: false,
    };
    let (endpoints, rejected_loop) = ctx.local_registry.screen_dynamic_candidates(
        ctx.resolver_tag,
        candidates.to_vec(),
        &surface,
        scope_gen,
    );
    if endpoints.is_empty() {
        return Err(if rejected_loop > 0 {
            LookupFailure::SelfLoop
        } else {
            LookupFailure::NoUpstream
        });
    }
    Ok(endpoints)
}

async fn query_system_upstreams(
    candidates: &[SocketAddr],
    ctx: &SystemQueryCtx<'_>,
) -> LookupOutcome {
    let dial_platform =
        configure_system_dial_platform(ctx.platform, ctx.dial, ctx.dial.bind_interface.clone());
    let scope_gen = scope_generation(ctx.resolver_scope);
    let endpoints = match screen_system_endpoints(candidates, &dial_platform, ctx, scope_gen) {
        Ok(list) => list,
        Err(err) => return LookupOutcome::failure(err),
    };

    let deadline = if let Some(secs) = ctx.dial.connect_timeout_secs {
        ctx.request
            .deadline
            .min(Instant::now() + Duration::from_secs(secs.max(1)))
    } else {
        ctx.request.deadline
    };

    let dial_extra = super::ServerDialExtra {
        bind_sources: ctx.dial.bind_sources,
        local_ingress: Some(Arc::clone(ctx.local_registry)),
        dynamic_quarantine: Some((Box::from(ctx.resolver_tag), scope_gen)),
        ..super::ServerDialExtra::default()
    };
    let random = SystemRandom::new();
    let mut first_error = None;
    let mut first_metadata = None;

    for (pos, &endpoint) in endpoints.iter().enumerate() {
        let attempt_deadline =
            endpoint_attempt_deadline(Instant::now(), deadline, endpoints.len() - pos);
        let io = EndpointQueryIo {
            deadline: attempt_deadline,
            cancellation: ctx.request.cancellation.clone(),
            counters: Arc::clone(ctx.counters),
            platform: &dial_platform,
            network_cancellation: ctx.network_cancellation,
            resolver_scope: Some(ctx.resolver_scope),
            extra: Some(&dial_extra),
        };
        if let Some(ref rec) = ctx.request.record {
            match query_system_record_endpoint(
                &random,
                ctx.request.domain.as_str(),
                rec,
                endpoint,
                pos + 1 < endpoints.len(),
                ctx.native_cache_secs,
                &io,
            )
            .await
            {
                SystemEndpointStep::Done(out) => return *out,
                SystemEndpointStep::Retry(err) => {
                    if err == LookupFailure::SelfLoop {
                        ctx.local_registry
                            .quarantine_endpoint(ctx.resolver_tag, endpoint, scope_gen);
                    }
                    first_error.get_or_insert(err);
                }
            }
        } else {
            let outcome = query_system_simple_endpoint(
                &random,
                ctx.request,
                endpoint,
                ctx.native_cache_secs,
                &io,
            )
            .await;
            if outcome.result.is_ok() || matches!(outcome.result, Err(LookupFailure::Cancelled)) {
                return outcome;
            }
            if let Err(err) = outcome.result {
                if err == LookupFailure::SelfLoop {
                    ctx.local_registry
                        .quarantine_endpoint(ctx.resolver_tag, endpoint, scope_gen);
                }
                if first_error.is_none() {
                    first_metadata = Some(outcome.metadata);
                }
                first_error.get_or_insert(err);
            }
        }
    }

    LookupOutcome::failure(first_error.unwrap_or(LookupFailure::NoUpstream))
        .with_metadata(first_metadata.unwrap_or_default())
}

async fn fallback_os_lookup_host(
    request: &NativeRequest,
    native_cache_secs: u64,
) -> LookupOutcome {
    let target = format!("{}:0", request.domain.as_str());
    let mut cancellation = request.cancellation.clone();
    let remaining = request.deadline.saturating_duration_since(Instant::now());
    if remaining.is_zero() {
        return LookupOutcome::failure(LookupFailure::DeadlineExceeded);
    }
    let resolved = tokio::select! {
        biased;
        () = wait_cancelled(&mut cancellation) => return LookupOutcome::failure(LookupFailure::Cancelled),
        () = tokio::time::sleep(remaining) => return LookupOutcome::failure(LookupFailure::DeadlineExceeded),
        res = tokio::net::lookup_host(target) => res,
    };
    let Ok(addrs) = resolved else {
        return LookupOutcome::failure(LookupFailure::Network);
    };
    let mut ips = Vec::new();
    for addr in addrs {
        let ip = addr.ip().to_canonical();
        if ((ip.is_ipv4() && request.query.wants_ipv4())
            || (ip.is_ipv6() && request.query.wants_ipv6()))
            && !ips.contains(&ip)
        {
            ips.push(ip);
        }
    }
    if ips.is_empty() {
        return LookupOutcome::failure(LookupFailure::EmptyResponse);
    }
    let mut out = LookupOutcome::failure(LookupFailure::EmptyResponse);
    out.result = Ok(ips);
    if native_cache_secs > 0 {
        out.observed_expiry = Some(Instant::now() + Duration::from_secs(native_cache_secs));
    }
    out.metadata.source = FrontendDnsSource::Upstream;
    out
}

async fn wait_cancelled(rx: &mut watch::Receiver<bool>) {
    if *rx.borrow() {
        return;
    }
    while rx.changed().await.is_ok() {
        if *rx.borrow() {
            return;
        }
    }
}

#[cfg(test)]
mod dbus_ad_flag_tests {
    use super::*;
    use crate::config_driven_dns::resolved_dbus::{
        SD_RESOLVED_AUTHENTICATED, SD_RESOLVED_DNS, SD_RESOLVED_FROM_CACHE,
        SD_RESOLVED_FROM_NETWORK, SD_RESOLVED_FROM_ZONE, SD_RESOLVED_MDNS_IPV4,
        SD_RESOLVED_SYNTHETIC,
    };

    fn sample_a_rr(domain: &str, ip: [u8; 4]) -> Vec<u8> {
        let mut rr = Vec::new();
        super::super::encode_name(domain, &mut rr).unwrap();
        rr.extend_from_slice(&1_u16.to_be_bytes()); // A
        rr.extend_from_slice(&1_u16.to_be_bytes()); // IN
        rr.extend_from_slice(&120_u32.to_be_bytes()); // TTL
        rr.extend_from_slice(&4_u16.to_be_bytes()); // RDLENGTH
        rr.extend_from_slice(&ip);
        rr
    }

    fn sample_question(domain: &str) -> RecordQuestion {
        let mut name = Vec::new();
        super::super::encode_name(domain, &mut name).unwrap();
        RecordQuestion {
            name: name.into_boxed_slice(),
            kind: 1,
            class: 1,
            recursion_desired: true,
            checking_disabled: false,
            authentic_data_requested: true,
            edns: false,
            dnssec_ok: false,
            client_subnet: None,
            non_simple: false,
            edns_options: None,
        }
    }

    #[test]
    fn dbus_records_set_ad_bit_only_when_flags_confirm_dnssec_authenticated() {
        let domain = "dnssec.example";
        let raw = vec![(0, 1, 1, sample_a_rr(domain, [93, 184, 216, 34]))];
        let q = sample_question(domain);

        // Positive: SD_RESOLVED_DNS | SD_RESOLVED_AUTHENTICATED (+ cache/network allowed) -> AD = 1.
        for auth_flags in [
            SD_RESOLVED_DNS | SD_RESOLVED_AUTHENTICATED,
            SD_RESOLVED_DNS | SD_RESOLVED_AUTHENTICATED | SD_RESOLVED_FROM_NETWORK,
            SD_RESOLVED_DNS | SD_RESOLVED_AUTHENTICATED | SD_RESOLVED_FROM_CACHE,
        ] {
            let outcome = build_outcome_from_dbus_records(domain, 1, 1, &raw, auth_flags, 0);
            let recs = outcome
                .metadata
                .records
                .as_ref()
                .expect("parsed D-Bus RecordResponse");
            assert!(
                recs.has_authenticated_data(),
                "flags={auth_flags:#x} must set authenticated data"
            );
            let wire = recs.snapshot_wire(&q, Instant::now()).expect("wire snapshot");
            assert_ne!(
                wire[3] & 0x20,
                0,
                "wire DNS header AD bit must be 1 for flags={auth_flags:#x}"
            );
        }

        // Negative: unauthenticated, bit-0-only, missing SD_RESOLVED_DNS, synthetic, zone, mDNS -> AD = 0.
        for unauth_flags in [
            0,
            SD_RESOLVED_DNS,
            SD_RESOLVED_AUTHENTICATED,
            SD_RESOLVED_DNS | SD_RESOLVED_AUTHENTICATED | SD_RESOLVED_SYNTHETIC,
            SD_RESOLVED_DNS | SD_RESOLVED_AUTHENTICATED | SD_RESOLVED_FROM_ZONE,
            SD_RESOLVED_DNS | SD_RESOLVED_AUTHENTICATED | SD_RESOLVED_MDNS_IPV4,
        ] {
            let outcome = build_outcome_from_dbus_records(domain, 1, 1, &raw, unauth_flags, 0);
            let recs = outcome
                .metadata
                .records
                .as_ref()
                .expect("parsed D-Bus RecordResponse");
            assert!(
                !recs.has_authenticated_data(),
                "flags={unauth_flags:#x} must leave authenticated data false"
            );
            let wire = recs.snapshot_wire(&q, Instant::now()).expect("wire snapshot");
            assert_eq!(
                wire[3] & 0x20,
                0,
                "wire DNS header AD bit must be 0 for flags={unauth_flags:#x}"
            );
        }
    }
}

#[cfg(test)]
#[path = "../unit_tests/reverse_arpa_label_syntax_tests.rs"]
mod reverse_arpa_label_syntax_tests;
