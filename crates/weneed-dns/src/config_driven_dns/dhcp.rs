// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

#[cfg(not(windows))]
use std::net::IpAddr;
use std::net::SocketAddr;
use std::sync::{Mutex, OnceLock};
use std::time::Instant;

use aws_lc_rs::rand::SystemRandom;
use weneed_config_adapter::{NativeDhcpDnsPlan, NativeDnsQueryPolicy};

use super::native::NativeRequest;
use super::wire_records::RecordResponse;
use super::{
    CACHE_TTL_CAP, EndpointQueryIo, FrontendDnsMetadata, FrontendDnsSource, LookupFailure,
    LookupOutcome, ParsedDnsResponse, PreparedDnsTransport, QueryFamily, endpoint_attempt_deadline, platform_with_local_dns_dial, prepare_record_question,
    prepare_transport_dns_query, query_classic_endpoint,
};
use crate::{LocalDnsTestOverrides, PlatformNetwork};

static PROCESS_DHCP_OVERRIDE: OnceLock<Mutex<Option<LocalDnsTestOverrides>>> = OnceLock::new();

/// Configures a process-wide mock upstream override for `dns.resolvers[].type: "dhcp"`
/// (CLI flag `--dhcp-test-override <spec>`, e.g. `default=127.0.0.1:15353`).
///
/// # Errors
/// Returns an error if `<spec>` is malformed.
pub fn set_process_dhcp_test_override(spec: &str) -> Result<(), String> {
    let lock = PROCESS_DHCP_OVERRIDE.get_or_init(|| Mutex::new(None));
    let mut guard = lock
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let mut parsed = guard.take().unwrap_or_default();
    parse_dhcp_override_spec(spec, &mut parsed)?;
    *guard = Some(parsed);
    Ok(())
}

#[cfg(test)]
pub fn set_test_dhcp_endpoints(endpoints: Option<Vec<SocketAddr>>) {
    let lock = PROCESS_DHCP_OVERRIDE.get_or_init(|| Mutex::new(None));
    let mut guard = lock
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    *guard = endpoints.map(|list| LocalDnsTestOverrides {
        dhcp_default: Some(list),
        ..LocalDnsTestOverrides::default()
    });
}

/// Parses a comma-separated `--dhcp-test-override` specification into `out`.
///
/// # Errors
/// Returns an error if any entry is missing `=`, has an empty interface key,
/// or contains an invalid socket address.
pub fn parse_dhcp_override_spec(
    spec: &str,
    out: &mut LocalDnsTestOverrides,
) -> Result<(), String> {
    for part in spec.split(',') {
        let part = part.trim();
        if part.is_empty() {
            continue;
        }
        let Some((lhs, rhs)) = part.split_once('=') else {
            return Err(format!(
                "invalid --dhcp-test-override entry \"{part}\": expected key=ip:port"
            ));
        };
        let key = lhs.trim();
        if key.is_empty() {
            return Err("empty key in --dhcp-test-override".to_owned());
        }
        let mut addrs = Vec::new();
        for addr_str in rhs.split(';') {
            let addr_str = addr_str.trim();
            if addr_str.is_empty() {
                continue;
            }
            let addr: SocketAddr = addr_str.parse().map_err(|_| {
                format!("invalid socket address \"{addr_str}\" in --dhcp-test-override")
            })?;
            addrs.push(addr);
        }
        if key == "default" {
            out.dhcp_default = Some(addrs);
        } else {
            out.dhcp_by_interface.push((key.to_owned(), addrs));
        }
    }
    Ok(())
}

pub use super::loop_guard::filter_local_dns_endpoints;

pub(super) fn resolve_dhcp_upstreams(
    plan: &NativeDhcpDnsPlan,
    platform: &PlatformNetwork,
    local_ingress: &[SocketAddr],
) -> Vec<SocketAddr> {
    let raw = resolve_dhcp_upstreams_raw(plan, platform);
    filter_local_dns_endpoints(raw, local_ingress)
}

pub(super) fn upstream_snapshot_gen(
    plan: &NativeDhcpDnsPlan,
    platform: &PlatformNetwork,
    local_ingress: &super::loop_guard::LocalDnsIngressRegistry,
) -> u64 {
    let mut addrs = resolve_dhcp_upstreams(plan, platform, &local_ingress.effective_ingress_snapshot());
    addrs.sort_unstable();
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for addr in addrs {
        let port_bytes = addr.port().to_be_bytes();
        match addr.ip() {
            std::net::IpAddr::V4(v4) => {
                for b in v4.octets().iter().chain(port_bytes.iter()) {
                    hash ^= u64::from(*b);
                    hash = hash.wrapping_mul(0x0100_0000_01b3);
                }
            }
            std::net::IpAddr::V6(v6) => {
                for b in v6.octets().iter().chain(port_bytes.iter()) {
                    hash ^= u64::from(*b);
                    hash = hash.wrapping_mul(0x0100_0000_01b3);
                }
            }
        }
    }
    hash
}

fn resolve_dhcp_upstreams_raw(
    plan: &NativeDhcpDnsPlan,
    platform: &PlatformNetwork,
) -> Vec<SocketAddr> {
    let requested_iface = plan
        .interface
        .as_deref()
        .or(plan.dial.bind_interface.as_deref());

    let pick_override = |ov: &LocalDnsTestOverrides| -> Option<Vec<SocketAddr>> {
        if let Some(iface) = requested_iface {
            if let Some((_, list)) = ov
                .dhcp_by_interface
                .iter()
                .find(|(name, _)| name.eq_ignore_ascii_case(iface))
            {
                return Some(list.clone());
            }
            return None;
        }
        if let Some(default) = &ov.dhcp_default {
            return Some(default.clone());
        }
        ov.dhcp_by_interface.first().map(|(_, list)| list.clone())
    };

    if let Some(ov) = platform.local_dns_test_overrides()
        && let Some(raw) = pick_override(ov)
    {
        return raw;
    }
    if let Some(guard) = PROCESS_DHCP_OVERRIDE
        .get()
        .and_then(|m| m.lock().ok())
        && let Some(ov) = guard.as_ref()
        && let Some(raw) = pick_override(ov)
    {
        return raw;
    }

    #[cfg(windows)]
    {
        let Ok(mut adapters) = weneed_network_source::query_adapter_dns_info() else {
            return Vec::new();
        };
        let mut raw = Vec::new();
        if let Some(iface) = requested_iface {
            for adapter in adapters {
                let matches = adapter.name.eq_ignore_ascii_case(iface)
                    || adapter.friendly_name.eq_ignore_ascii_case(iface)
                    || adapter.if_index.to_string() == iface;
                if matches && adapter.is_up && !adapter.is_loopback {
                    for ip in adapter.dns_servers {
                        raw.push(SocketAddr::new(ip.to_canonical(), 53));
                    }
                }
            }
        } else {
            adapters.retain(|a| a.is_up && !a.is_loopback && !a.is_tunnel && !a.dns_servers.is_empty());
            adapters.sort_by_key(|a| {
                let has_default = a.has_default_route_v4 || a.has_default_route_v6;
                (!has_default, a.ipv4_metric.min(a.ipv6_metric), a.if_index)
            });
            for adapter in adapters {
                for ip in adapter.dns_servers {
                    raw.push(SocketAddr::new(ip.to_canonical(), 53));
                }
            }
        }
        raw
    }
    #[cfg(not(windows))]
    {
        discover_unix_dhcp_upstreams(requested_iface)
    }
}

#[cfg(not(windows))]
fn push_unique_dhcp_ip(out: &mut Vec<SocketAddr>, ip: IpAddr) {
    let canonical = ip.to_canonical();
    if !canonical.is_unspecified() && !canonical.is_multicast() {
        let addr = SocketAddr::new(canonical, 53);
        if !out.contains(&addr) {
            out.push(addr);
        }
    }
}

#[cfg(not(windows))]
fn discover_unix_dhcp_upstreams(requested_iface: Option<&str>) -> Vec<SocketAddr> {
    let mut out = Vec::new();

    // 1. systemd-networkd runtime lease files (`/run/systemd/netif/leases/*` & `/run/systemd/netif/links/*`)
    for dir_path in ["/run/systemd/netif/links", "/run/systemd/netif/leases"] {
        if let Ok(entries) = std::fs::read_dir(dir_path) {
            for entry in entries.flatten() {
                let Ok(text) = std::fs::read_to_string(entry.path()) else {
                    continue;
                };
                if let Some(iface) = requested_iface {
                    let iface_match = text.lines().any(|line| {
                        line.strip_prefix("IFNAME=")
                            .or_else(|| line.strip_prefix("INTERFACE="))
                            .is_some_and(|v| v.trim() == iface)
                    });
                    if !iface_match {
                        continue;
                    }
                }
                for line in text.lines() {
                    if let Some(rest) = line.strip_prefix("DNS=") {
                        for tok in rest.split_whitespace() {
                            if let Ok(ip) = tok.trim().parse::<IpAddr>() {
                                push_unique_dhcp_ip(&mut out, ip);
                            }
                        }
                    }
                }
            }
        }
    }

    // 2. ISC dhclient / FreeBSD dhclient / NetworkManager lease files
    let mut lease_paths = Vec::new();
    if let Some(iface) = requested_iface {
        lease_paths.push(std::path::PathBuf::from(format!("/var/db/dhclient.leases.{iface}")));
        lease_paths.push(std::path::PathBuf::from(format!("/var/lib/dhcp/dhclient.{iface}.leases")));
        lease_paths.push(std::path::PathBuf::from(format!("/var/lib/dhclient/dhclient-{iface}.leases")));
    } else {
        for dir_path in ["/var/db", "/var/lib/dhcp", "/var/lib/dhclient", "/var/lib/NetworkManager"] {
            if let Ok(entries) = std::fs::read_dir(dir_path) {
                for entry in entries.flatten() {
                    let name = entry.file_name();
                    let name = name.to_string_lossy();
                    if name.contains("dhclient") && name.contains("lease") {
                        lease_paths.push(entry.path());
                    }
                }
            }
        }
    }
    for path in lease_paths {
        if let Ok(text) = std::fs::read_to_string(&path) {
            // Take the latest lease block's `option domain-name-servers ...;`
            let mut latest_ips = Vec::new();
            for line in text.lines() {
                let trimmed = line.trim();
                if let Some(rest) = trimmed.strip_prefix("option domain-name-servers") {
                    let mut parsed = Vec::new();
                    for tok in rest.trim_end_matches(';').split(',') {
                        if let Ok(ip) = tok.trim().parse::<IpAddr>() {
                            parsed.push(ip);
                        }
                    }
                    if !parsed.is_empty() {
                        latest_ips = parsed;
                    }
                }
            }
            for ip in latest_ips {
                push_unique_dhcp_ip(&mut out, ip);
            }
        }
    }

    // 3. Fallback: `/etc/resolv.conf` when no specific lease file provided non-stub entries
    if out.is_empty()
        && requested_iface.is_none()
        && let Ok(text) = std::fs::read_to_string("/etc/resolv.conf")
    {
        for raw in text.lines() {
            let line = raw.split(['#', ';']).next().unwrap_or("").trim();
            let mut parts = line.split_whitespace();
            if parts.next() == Some("nameserver")
                && let Some(addr_str) = parts.next()
                && let Ok(ip) = addr_str.parse::<IpAddr>()
                && !super::loop_guard::is_systemd_resolved_stub(SocketAddr::new(ip.to_canonical(), 53))
            {
                push_unique_dhcp_ip(&mut out, ip);
            }
        }
    }
    out
}

pub(super) fn sanitize_unauthenticated_records(records: &mut RecordResponse) {
    records.clear_authenticated_data();
}

enum DhcpEndpointStep {
    Done(Box<LookupOutcome>),
    Retry(LookupFailure),
}

fn build_dhcp_dial_platform(
    plan: &NativeDhcpDnsPlan,
    platform: &PlatformNetwork,
) -> PlatformNetwork {
    let mut dial_platform = platform_with_local_dns_dial(platform, &plan.dial);
    let effective_iface = plan
        .interface
        .clone()
        .or_else(|| plan.dial.bind_interface.clone());
    if let Some(ref iface) = effective_iface {
        let mut outbound = dial_platform.outbound_dial().cloned().unwrap_or_default();
        outbound.bind_interface = Some(iface.clone());
        outbound.auto_detect_interface = false;
        dial_platform = dial_platform.with_outbound_dial(outbound);
        #[cfg(target_os = "linux")]
        {
            let mut lcfg = dial_platform.linux_dial().cloned().unwrap_or_default();
            lcfg.bind_interface = Some(iface.clone());
            lcfg.auto_detect_interface = false;
            if plan.dial.routing_mark != 0 {
                lcfg.routing_mark = plan.dial.routing_mark;
            }
            dial_platform = dial_platform.with_linux_dial(lcfg);
        }
    } else {
        #[cfg(target_os = "linux")]
        if plan.dial.routing_mark != 0 {
            let mut lcfg = dial_platform.linux_dial().cloned().unwrap_or_default();
            lcfg.routing_mark = plan.dial.routing_mark;
            dial_platform = dial_platform.with_linux_dial(lcfg);
        }
    }
    dial_platform
}

async fn query_dhcp_record_endpoint(
    random: &SystemRandom,
    domain: &str,
    rec: &super::wire_records::RecordQuestion,
    endpoint: SocketAddr,
    has_more_endpoints: bool,
    io: &EndpointQueryIo<'_>,
) -> DhcpEndpointStep {
    let query = match prepare_record_question(
        random,
        domain,
        rec,
        PreparedDnsTransport::Classic,
    ) {
        Ok(q) => q,
        Err(err) => return DhcpEndpointStep::Done(Box::new(LookupOutcome::failure(err))),
    };
    match query_classic_endpoint(&query, endpoint, io).await {
        Ok(parsed) => {
            let Some(mut records) = parsed.records else {
                return DhcpEndpointStep::Retry(LookupFailure::MalformedResponse);
            };
            sanitize_unauthenticated_records(&mut records);
            if records.rcode == 2 && has_more_endpoints {
                return DhcpEndpointStep::Retry(LookupFailure::ResponseCode(2));
            }
            let res_rcode = records.rcode;
            let addresses = std::mem::take(&mut records.addresses);
            let expires = records.cache_expiry(CACHE_TTL_CAP);
            let metadata = FrontendDnsMetadata {
                records: Some(std::sync::Arc::new(records)),
                source: FrontendDnsSource::Upstream,
                server: Some(endpoint),
                ..FrontendDnsMetadata::default()
            };
            let mut out = LookupOutcome::failure(LookupFailure::EmptyResponse);
            out.result = Ok(if res_rcode == 0 {
                addresses
            } else {
                Vec::new()
            });
            out.observed_expiry = expires;
            out.metadata = metadata;
            DhcpEndpointStep::Done(Box::new(out))
        }
        Err(LookupFailure::Cancelled) => {
            DhcpEndpointStep::Done(Box::new(LookupOutcome::failure(LookupFailure::Cancelled)))
        }
        Err(err) => DhcpEndpointStep::Retry(err),
    }
}

async fn query_dhcp_simple_endpoint(
    random: &SystemRandom,
    request: &NativeRequest,
    client_subnet: Option<weneed_routing_core::IpPrefix>,
    endpoint: SocketAddr,
    io: &EndpointQueryIo<'_>,
) -> LookupOutcome {
    let q4 = request.query.wants_ipv4().then(|| {
        prepare_transport_dns_query(
            random,
            request.domain.as_str(),
            QueryFamily::Ipv4,
            PreparedDnsTransport::Classic,
            client_subnet,
        )
    });
    let q6 = request.query.wants_ipv6().then(|| {
        prepare_transport_dns_query(
            random,
            request.domain.as_str(),
            QueryFamily::Ipv6,
            PreparedDnsTransport::Classic,
            client_subnet,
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

    combine_simple_responses(r4, r6, endpoint)
}

fn screen_dhcp_endpoints(
    plan: &NativeDhcpDnsPlan,
    resolver_tag: &str,
    local_registry: &super::loop_guard::LocalDnsIngressRegistry,
    platform: &PlatformNetwork,
    scope_gen: u64,
) -> Result<Vec<SocketAddr>, LookupFailure> {
    let raw_candidates = resolve_dhcp_upstreams_raw(plan, platform);
    if raw_candidates.is_empty() {
        return Err(LookupFailure::NoUpstream);
    }
    let effective_iface = plan
        .interface
        .as_deref()
        .or(plan.dial.bind_interface.as_deref());
    let auto_detect_interface = platform
        .outbound_dial()
        .is_some_and(|o| o.auto_detect_interface);
    let dial_surface = super::loop_guard::UpstreamDialSurface {
        detour: None,
        bind_interface: effective_iface,
        routing_mark: plan.dial.routing_mark,
        routing_table: plan.dial.routing_table,
        netns: None,
        auto_detect_interface,
        protect_verified: false,
    };
    let (endpoints, rejected_loop) = local_registry.screen_dynamic_candidates(
        resolver_tag,
        raw_candidates,
        &dial_surface,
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

pub(super) async fn resolve(
    plan: &NativeDhcpDnsPlan,
    resolver_tag: &str,
    local_registry: &std::sync::Arc<super::loop_guard::LocalDnsIngressRegistry>,
    request: &NativeRequest,
    policy: NativeDnsQueryPolicy,
    runtime: &super::native::LocalResolverRuntime<'_>,
) -> LookupOutcome {
    let super::native::LocalResolverRuntime {
        platform,
        network_cancellation,
        resolver_scope,
        random,
        counters,
    } = *runtime;
    let dial_platform = build_dhcp_dial_platform(plan, platform);
    let platform = &dial_platform;
    let deadline = if let Some(secs) = plan.dial.connect_timeout_secs {
        request
            .deadline
            .min(Instant::now() + std::time::Duration::from_secs(secs.max(1)))
    } else {
        request.deadline
    };
    let scope_gen = resolver_scope.map_or(0, |s| s.resolver_version() ^ s.path_version());
    let endpoints = match screen_dhcp_endpoints(plan, resolver_tag, local_registry, platform, scope_gen) {
        Ok(list) => list,
        Err(err) => return LookupOutcome::failure(err),
    };

    let dial_extra = super::ServerDialExtra {
        bind_sources: plan.dial.bind_sources,
        local_ingress: Some(std::sync::Arc::clone(local_registry)),
        dynamic_quarantine: Some((Box::from(resolver_tag), scope_gen)),
        ..super::ServerDialExtra::default()
    };
    let client_subnet = request.effective_client_subnet(policy);
    let record = request.record_for_subnet(client_subnet);
    let mut first_error = None;
    let mut first_metadata = None;

    for (pos, endpoint) in endpoints.iter().copied().enumerate() {
        let now = Instant::now();
        if now >= deadline {
            return LookupOutcome::failure(LookupFailure::DeadlineExceeded);
        }
        let attempt_deadline = endpoint_attempt_deadline(
            now,
            deadline,
            endpoints.len().saturating_sub(pos),
        );
        let io = EndpointQueryIo {
            deadline: attempt_deadline,
            cancellation: request.cancellation.clone(),
            counters: std::sync::Arc::clone(counters),
            platform,
            network_cancellation,
            resolver_scope,
            extra: Some(&dial_extra),
        };

        if let Some(ref rec) = record {
            match query_dhcp_record_endpoint(
                random,
                request.domain.as_str(),
                rec,
                endpoint,
                pos + 1 < endpoints.len(),
                &io,
            )
            .await
            {
                DhcpEndpointStep::Done(out) => return *out,
                DhcpEndpointStep::Retry(err) => {
                    if err == LookupFailure::SelfLoop {
                        local_registry.quarantine_endpoint(resolver_tag, endpoint, scope_gen);
                    }
                    first_error.get_or_insert(err);
                }
            }
        } else {
            let outcome =
                query_dhcp_simple_endpoint(random, request, client_subnet, endpoint, &io).await;
            if outcome.result.is_ok() || matches!(outcome.result, Err(LookupFailure::Cancelled)) {
                return outcome;
            }
            if let Err(err) = outcome.result {
                if err == LookupFailure::SelfLoop {
                    local_registry.quarantine_endpoint(resolver_tag, endpoint, scope_gen);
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

pub(super) fn combine_simple_responses(
    r4: Option<Result<ParsedDnsResponse, LookupFailure>>,
    r6: Option<Result<ParsedDnsResponse, LookupFailure>>,
    endpoint: SocketAddr,
) -> LookupOutcome {
    let mut addresses = Vec::new();
    let mut cnames = Vec::new();
    let mut min_ttl: Option<std::time::Duration> = None;
    let mut first_err = None;
    for res in [r4, r6].into_iter().flatten() {
        match res {
            Ok(parsed) => {
                if parsed.rcode != 0 {
                    first_err.get_or_insert(super::failure_for_rcode(parsed.rcode));
                    continue;
                }
                if parsed.addresses.is_empty() {
                    first_err.get_or_insert(LookupFailure::EmptyResponse);
                    continue;
                }
                for ip in parsed.addresses {
                    if !addresses.contains(&ip) {
                        addresses.push(ip);
                    }
                }
                for cn in parsed.cnames {
                    if !cnames.iter().any(|existing: &super::FrontendCname| existing.owner == cn.owner && existing.target == cn.target) {
                        cnames.push(cn);
                    }
                }
                min_ttl = Some(min_ttl.map_or(parsed.ttl, |t| t.min(parsed.ttl)));
            }
            Err(err) => {
                first_err.get_or_insert(err);
            }
        }
    }
    let metadata = FrontendDnsMetadata {
        cnames,
        source: FrontendDnsSource::Upstream,
        server: Some(endpoint),
        ..FrontendDnsMetadata::default()
    };
    if addresses.is_empty() {
        LookupOutcome::failure(first_err.unwrap_or(LookupFailure::EmptyResponse))
            .with_metadata(metadata)
    } else {
        let mut out = LookupOutcome::failure(LookupFailure::EmptyResponse);
        out.result = Ok(addresses);
        out.observed_expiry = Some(Instant::now() + min_ttl.unwrap_or_default().min(CACHE_TTL_CAP));
        out.metadata = metadata;
        out
    }
}
