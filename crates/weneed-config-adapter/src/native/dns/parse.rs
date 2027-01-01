// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Top-level `$.dns` parser, resolver graph & ECH cycle validation, DNS rule compiler, and query option parsers.

use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, SocketAddr};
use std::num::NonZeroUsize;
use std::path::Path;
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};

use serde_json::Value;
use weneed_routing_core::{
    Condition, DnsClientSubnet, DnsResolverId, DomainName, DomainPattern, IpPrefix, MatchTarget,
    Network, StaticRouteEnvGates, Truth,
};

use super::group;
use super::peer::{LocalDnsIngressEntry, NativeTunDnsOverlayEntry};
use super::resolvers::{ResolverParseCtx, parse_resolver, validate_fake_ip_pools};
use super::{
    DDR_NAME, DEFAULT_CACHE_CAPACITY, DnsPlanFlags, DnsReferences, DnsRule, DnsRuleAction,
    NativeDnsCacheExpiry, NativeDnsIpStrategy, NativeDnsPlan, NativeDnsResolverKind, QueryOptions,
    ResolverPlan, StaticLoopCandidate,
};
use super::super::rules::{Context, InboundRuleContext, RuleSets, parse_when};
use super::super::tun::TunHostPlatform;
use super::super::{
    empty_object, integer, invalid, missing, optional_bool, optional_string, required_string,
    take_array, take_object,
};
use crate::json::JsonObject;
use crate::{ConfigError, ConfigWarning};

pub(super) fn explicit_ddr_domain(condition: &Condition) -> bool {
    let direct = |condition: &Condition| {
        matches!(condition, Condition::Domain(patterns) if patterns.iter().any(|pattern| {
            matches!(pattern, DomainPattern::Full(name) if name.as_ref() == DDR_NAME)
        }))
    };
    match condition {
        Condition::All(children) => children.iter().any(direct),
        _ => direct(condition),
    }
}

pub(in crate::native) struct DnsParseEnv<'a> {
    pub(in crate::native) directory: Option<&'a Path>,
    pub(in crate::native) inbounds: InboundRuleContext<'a>,
    pub(in crate::native) state: Option<super::super::NativeStatePlan>,
    pub(in crate::native) default_escape: &'a crate::OutboundDialOptions,
    pub(in crate::native) tun_platform: TunHostPlatform,
}

pub(in crate::native) struct DnsParseCtx<'a, 'c> {
    pub(in crate::native) certificates: &'a mut super::super::certificates::Certificates<'c>,
    pub(in crate::native) sets: &'a mut RuleSets,
    pub(in crate::native) warnings: &'a mut Vec<ConfigWarning>,
}

#[allow(
    clippy::too_many_lines,
    reason = "orchestrates full $.dns parsing, cross-resolver linkage, cycle validation, and route-env wiring"
)]
pub(in crate::native) fn parse(
    dns: Option<JsonObject>,
    env: DnsParseEnv<'_>,
    ctx: &mut DnsParseCtx<'_, '_>,
) -> Result<(NativeDnsPlan, DnsReferences), ConfigError> {
    let DnsParseEnv {
        directory,
        inbounds,
        mut state,
        default_escape,
        tun_platform,
    } = env;
    let DnsParseCtx {
        certificates,
        sets,
        warnings,
    } = ctx;
    let explicit_config = dns.is_some();
    let mut dns = dns.unwrap_or_else(|| empty_object("$.dns".to_owned()));
    let timeout = parse_timeout(&mut dns, "timeoutSecs")?.unwrap_or(Duration::from_secs(5));
    let ip_strategy = parse_ip_strategy(&mut dns)?.unwrap_or_default();
    let client_subnet = parse_client_subnet(&mut dns)?;
    let reverse_mapping = optional_bool(&mut dns, "reverseMapping")?.unwrap_or(false);
    let (cache_enabled, cache_capacity, cache_expiry) = if let Some(mut cache) = take_object(&mut dns, "cache")? {
        let enabled = optional_bool(&mut cache, "enabled")?.unwrap_or(true);
        let expiry = cache_expiration(&mut cache, enabled, warnings)?;
        let capacity = if let Some(value) = cache.take_exact("maxEntries") {
            let path = cache.field_path("maxEntries");
            let capacity = usize::try_from(integer(&path, &value)?)
                .ok()
                .and_then(NonZeroUsize::new)
                .ok_or_else(|| {
                    invalid(
                        &path,
                        "DNS cache maxEntries must be a positive platform-sized integer",
                    )
                })?;
            if !enabled {
                warnings.push(ConfigWarning {
                    path,
                    message: "maxEntries is ignored while DNS caching is disabled".into(),
                });
            }
            capacity
        } else {
            DEFAULT_CACHE_CAPACITY
        };
        cache.finish()?;
        (enabled, capacity, expiry)
    } else {
        (true, DEFAULT_CACHE_CAPACITY, NativeDnsCacheExpiry::Ttl)
    };
    if !cache_enabled
        && let Some(state) = state.as_mut().filter(|state| state.store_dns_cache())
    {
        state.disable_dns_cache();
        warnings.push(ConfigWarning {
            path: "$.general.state.storeDnsCache".to_owned(),
            message: "storeDnsCache is ignored while DNS caching is disabled".into(),
        });
    }
    let mut indices = HashMap::new();
    let mut resolver_objects = Vec::new();
    for (index, value) in take_array(&mut dns, "resolvers")?.into_iter().enumerate() {
        let mut object = JsonObject::from_value(value, format!("$.dns.resolvers[{index}]"))?;
        let tag = required_string(&mut object, "tag")?;
        if indices.insert(tag.clone(), index).is_some() {
            return Err(invalid(object.field_path("tag"), "duplicate resolver tag"));
        }
        resolver_objects.push((tag.into_boxed_str(), object));
    }
    let mut seen_resolved = false;
    let mut resolvers = resolver_objects
        .into_iter()
        .map(|(tag, object)| {
            parse_resolver(
                tag,
                object,
                &mut ResolverParseCtx {
                    directory,
                    certificates,
                    indices: &indices,
                    seen_resolved: &mut seen_resolved,
                    default_escape,
                    tun_platform,
                    warnings,
                },
            )
        })
        .collect::<Result<Box<[_]>, _>>()?;
    let fake_ip: HashSet<usize> = resolvers
        .iter()
        .enumerate()
        .filter_map(|(idx, resolver)| matches!(resolver.kind, NativeDnsResolverKind::FakeIp(_)).then_some(idx))
        .collect();
    let hosts: HashSet<usize> = resolvers
        .iter()
        .enumerate()
        .filter_map(|(idx, resolver)| matches!(resolver.kind, NativeDnsResolverKind::Hosts(_)).then_some(idx))
        .collect();
    for (idx, resolver) in resolvers.iter_mut().enumerate() {
        let ech_info = resolver
            .kind
            .client_tls()
            .and_then(|tls| tls.ech())
            .and_then(|ech| match &ech.source {
                crate::ClientEchSource::DynamicDns {
                    domain_resolver_tag,
                    ..
                } => Some(domain_resolver_tag.as_ref().map(ToString::to_string)),
                _ => None,
            });
        if let Some(maybe_tag) = ech_info {
            let err_path = format!("$.dns.resolvers[{idx}].tls.ech.domainResolver");
            if let Some(tag) = maybe_tag {
                let target = find_resolver(&tag, &err_path, &indices)?;
                if target == idx {
                    return Err(invalid(
                        err_path,
                        "ECH domainResolver cannot reference the resolver itself",
                    ));
                }
                if fake_ip.contains(&target) {
                    return Err(invalid(
                        err_path,
                        "ECH domainResolver cannot reference a fakeIp resolver",
                    ));
                }
                if hosts.contains(&target) {
                    return Err(invalid(
                        err_path,
                        "ECH domainResolver cannot reference a hosts resolver",
                    ));
                }
                if let Some(tls) = resolver.kind.client_tls_mut() {
                    tls.set_ech_domain_resolver(DnsResolverId::from_index(target));
                }
            } else if resolver
                .kind
                .server()
                .is_some_and(|s| s.detour.is_none())
            {
                return Err(invalid(
                    err_path,
                    "encrypted DNS resolver without dial.detour enabling dynamic DNS ECH requires explicit tls.ech.domainResolver",
                ));
            }
        }
    }
    validate_fake_ip_pools(&resolvers)?;
    for (idx, resolver) in resolvers.iter().enumerate() {
        if let NativeDnsResolverKind::Group(group) = &resolver.kind
            && group.members().iter().any(|id| fake_ip.contains(&id.index()))
        {
            return Err(invalid(
                format!("$.dns.resolvers[{idx}].settings.members"),
                "DNS group members cannot reference a fakeIp resolver",
            ));
        }
        if let Some(server) = resolver.kind.server()
            && let Some(domain_res) = server.bootstrap.or(server.domain_resolver())
            && fake_ip.contains(&domain_res.index())
        {
            return Err(invalid(
                format!("$.dns.resolvers[{idx}].dial.domainResolver"),
                "DNS bootstrap resolver cannot reference a fakeIp resolver",
            ));
        }
    }
    group::check_cycles(&resolvers)?;
    let final_index = if resolvers.is_empty() {
        if dns.take_exact("final").is_some() {
            return Err(invalid(
                dns.field_path("final"),
                "dns.final requires a named resolver",
            ));
        }
        None
    } else {
        let tag = required_string(&mut dns, "final")?;
        let idx = find_resolver(&tag, &dns.field_path("final"), &indices)?;
        if fake_ip.contains(&idx) {
            return Err(invalid(
                dns.field_path("final"),
                "dns.final cannot reference a fakeIp resolver",
            ));
        }
        Some(idx)
    };
    let preferred_by_resolvers: Vec<(&str, bool)> = resolvers
        .iter()
        .map(|resolver| {
            (
                resolver.tag.as_ref(),
                matches!(
                    resolver.kind,
                    NativeDnsResolverKind::System(_)
                        | NativeDnsResolverKind::Hosts(_)
                        | NativeDnsResolverKind::Mdns(_)
                        | NativeDnsResolverKind::Resolved(_)
                ),
            )
        })
        .collect();
    let rule_inbounds = InboundRuleContext {
        preferred_by_resolvers: &preferred_by_resolvers,
        ..inbounds
    };
    let path = dns.field_path("rules");
    let mut predefined = Vec::new();
    let mut evaluations = EvaluationLabels::default();
    let mut normal_terminated = false;
    let mut ddr_terminated = false;
    let rules = take_array(&mut dns, "rules")?
        .into_iter()
        .enumerate()
        .map(|(index, value)| {
            let rule_path = format!("{path}[{index}]");
            let rule = parse_rule(
                value, &rule_path, &indices, sets, rule_inbounds, &mut predefined, &mut evaluations,
            )?;
            if let DnsRuleAction::Evaluate { resolver, .. } = rule.action
                && fake_ip.contains(&resolver)
            {
                return Err(invalid(
                    format!("{rule_path}.action.resolver"),
                    "DNS evaluate action cannot target a fakeIp resolver",
                ));
            }
            if let Some(when) = &rule.when {
                super::super::rules::warn_unreachable_inbounds(
                    when,
                    inbounds,
                    &format!("{rule_path}.when"),
                    warnings,
                );
            }
            let is_ddr_rule = rule.when.as_ref().is_some_and(explicit_ddr_domain);
            let ddr_applicable = match rule.action {
                DnsRuleAction::Route(idx, _) => {
                    !fake_ip.contains(&idx) && can_resolver_handle_record_queries(&resolvers, idx)
                }
                DnsRuleAction::Reject(_)
                | DnsRuleAction::Drop
                | DnsRuleAction::Predefined(_) => true,
                DnsRuleAction::Respond(_)
                | DnsRuleAction::SetOptions(_)
                | DnsRuleAction::Evaluate { .. } => false,
            };
            let is_terminating = matches!(
                rule.action,
                DnsRuleAction::Route(..)
                    | DnsRuleAction::Reject(_)
                    | DnsRuleAction::Drop
                    | DnsRuleAction::Predefined(_)
                    | DnsRuleAction::Respond(_)
            );
            let can_match_ddr = (is_ddr_rule && rule.response.is_none() && ddr_applicable)
                || matches!(rule.action, DnsRuleAction::SetOptions(_));
            if ddr_terminated && is_ddr_rule && rule.response.is_none() {
                warnings.push(ConfigWarning {
                    path: rule_path.clone(),
                    message: "DNS DDR rule is unreachable after an earlier unconditional DDR rule"
                        .into(),
                });
            } else if normal_terminated
                && (is_terminating || matches!(rule.action, DnsRuleAction::Evaluate { .. }))
                && !can_match_ddr
            {
                warnings.push(ConfigWarning {
                    path: rule_path,
                    message: "DNS rule is unreachable after an earlier unconditional rule".into(),
                });
            }
            if rule.when.is_none()
                && match rule.action {
                    DnsRuleAction::Route(idx, _) => !fake_ip.contains(&idx),
                    DnsRuleAction::Reject(_)
                    | DnsRuleAction::Drop
                    | DnsRuleAction::Predefined(_)
                    | DnsRuleAction::Respond(_) => true,
                    DnsRuleAction::SetOptions(_) | DnsRuleAction::Evaluate { .. } => false,
                }
            {
                normal_terminated = true;
            }
            if rule.response.is_none()
                && ddr_applicable
                && rule.when.as_ref().is_some_and(is_unconditional_ddr_domain_only)
            {
                ddr_terminated = true;
            }
            Ok(rule)
        })
        .collect::<Result<Box<[_]>, _>>()?;
    let evaluates_responses = !evaluations.declared.is_empty();
    evaluations.warn_unused(warnings);
    if !inbounds.route_id_enabled && rules.iter().any(|rule| {
        rule.when.as_ref().is_some_and(Condition::uses_inbound_route_id)
    }) {
        warnings.push(ConfigWarning {
            path,
            message: "no inbound has route ID extraction enabled".into(),
        });
    }
    dns.finish()?;
    check_implicit_ech_cycles(&resolvers, final_index, &rules)?;
    let mut preferred_by_used = Vec::new();
    for rule in &rules {
        if let Some(when) = &rule.when {
            when.collect_dns_preferred_by(&mut preferred_by_used);
        }
    }
    let used = rules
        .iter()
        .filter_map(|rule| match rule.action {
            DnsRuleAction::Route(index, _) | DnsRuleAction::Evaluate { resolver: index, .. } => Some(index),
            _ => None,
        })
        .chain(preferred_by_used)
        .chain(final_index)
        .chain(
            resolvers
                .iter()
                .filter_map(|resolver| {
                    let s = resolver.kind.server()?;
                    s.bootstrap.or(s.domain_resolver()).map(DnsResolverId::index)
                }),
        )
        .chain(
            resolvers
                .iter()
                .filter_map(|resolver| resolver.kind.ech_domain_resolver().map(DnsResolverId::index)),
        )
        .chain(
            resolvers
                .iter()
                .filter_map(|resolver| match &resolver.kind {
                    NativeDnsResolverKind::Group(group) => Some(group.members()),
                    _ => None,
                })
                .flatten()
                .map(|member| member.index()),
        )
        .collect::<HashSet<_>>();
    let timeout_limit = resolvers
        .iter()
        .filter_map(|resolver| resolver.options.timeout)
        .chain(rules.iter().filter_map(|rule| match rule.action {
            DnsRuleAction::SetOptions(options) | DnsRuleAction::Route(_, options)
            | DnsRuleAction::Evaluate { options, .. } => {
                options.timeout
            }
            _ => None,
        }))
        .fold(timeout, Duration::max);
    let group_members: Box<[Box<[usize]>]> = resolvers
        .iter()
        .map(|resolver| match &resolver.kind {
            NativeDnsResolverKind::Group(group) => group
                .members()
                .iter()
                .map(|id| id.index())
                .collect::<Vec<_>>()
                .into_boxed_slice(),
            _ => Box::new([]),
        })
        .collect();
    let static_candidates: Box<[StaticLoopCandidate]> = resolvers
        .iter()
        .enumerate()
        .filter_map(|(index, resolver)| {
            let server = resolver.kind.server()?.clone();
            let (kind_name, doh_path, tls_sni) = match &resolver.kind {
                NativeDnsResolverKind::Udp { .. } => ("udp", None, None),
                NativeDnsResolverKind::Tcp { .. } => ("tcp", None, None),
                NativeDnsResolverKind::Tls { tls, .. } => {
                    ("tls", None, Some(tls.server_name().to_owned().into_boxed_str()))
                }
                NativeDnsResolverKind::Http(h) | NativeDnsResolverKind::Http2c(h) => {
                    ("http", Some(h.path.clone().into_boxed_str()), None)
                }
                NativeDnsResolverKind::Https(h) => (
                    "https",
                    Some(h.http.path.clone().into_boxed_str()),
                    Some(h.tls.server_name().to_owned().into_boxed_str()),
                ),
                NativeDnsResolverKind::Quic { tls, .. } => {
                    ("quic", None, Some(tls.server_name().to_owned().into_boxed_str()))
                }
                NativeDnsResolverKind::Http3(h) => (
                    "h3",
                    Some(h.http.path.clone().into_boxed_str()),
                    Some(h.tls.server_name().to_owned().into_boxed_str()),
                ),
                _ => return None,
            };
            Some(StaticLoopCandidate {
                index,
                server,
                kind_name,
                doh_path,
                tls_sni,
            })
        })
        .collect();
    let shared_local_endpoints = Arc::new(RwLock::new(Box::<[SocketAddr]>::default()));
    let shared_structured_endpoints =
        Arc::new(RwLock::new(Box::<[LocalDnsIngressEntry]>::default()));
    let shared_tun_overlays = Arc::new(RwLock::new(Box::<[NativeTunDnsOverlayEntry]>::default()));
    let shared_route_env = sets.shared_route_env();
    shared_route_env.register_dns_host_inputs(rules.iter().filter_map(|rule| rule.when.as_ref()));
    let has_neighbor_domain = resolvers.iter().any(|r| {
        matches!(
            &r.kind,
            NativeDnsResolverKind::System(sys) if sys.neighbor_domain.is_some()
        )
    });
    let dns_neighbor = rules
        .iter()
        .any(|rule| rule.when.as_ref().is_some_and(Condition::uses_neighbor_predicate));
    shared_route_env.set_static_gates(StaticRouteEnvGates {
        dns_neighbor,
        neighbor_domain: has_neighbor_domain,
        ..StaticRouteEnvGates::default()
    });
    let mut flags = DnsPlanFlags::default();
    flags.set(DnsPlanFlags::EVALUATES_RESPONSES, evaluates_responses);
    flags.set(DnsPlanFlags::CACHE_ENABLED, cache_enabled);
    flags.set(DnsPlanFlags::REVERSE_MAPPING, reverse_mapping);
    flags.set(DnsPlanFlags::EXPLICIT_CONFIG, explicit_config);
    let mut plan = NativeDnsPlan {
        resolvers,
        rules,
        predefined: predefined.into_boxed_slice(),
        final_index,
        timeout,
        timeout_limit,
        ip_strategy,
        client_subnet,
        cache_capacity,
        cache_expiry,
        flags,
        state,
        local_dns_ingress_endpoints: Box::new([]),
        shared_local_endpoints: Arc::clone(&shared_local_endpoints),
        shared_structured_endpoints: Arc::clone(&shared_structured_endpoints),
        tun_overlays: Arc::clone(&shared_tun_overlays),
        shared_route_env: Arc::clone(&shared_route_env),
        find_process: crate::FindProcessMode::Auto,
        process_live_sets: Vec::new(),
        user_agent: super::super::default_user_agent().into_boxed_str(),
    };
    let initial_static = plan.uses_static_process_predicate();
    let initial_live = plan.live_rule_sets();
    for live in &initial_live {
        shared_route_env.watch_live_rule_set(live);
    }
    plan.set_process_gate(crate::FindProcessMode::Auto, initial_static, initial_live);
    Ok((
        plan,
        DnsReferences {
            indices,
            fake_ip,
            hosts,
            used,
            caller_timeout: Duration::ZERO,
            group_members,
            static_candidates,
            shared_local_endpoints,
            shared_structured_endpoints,
            shared_tun_overlays,
            tun_platform,
        },
    ))
}

fn can_resolver_handle_record_queries(resolvers: &[ResolverPlan], index: usize) -> bool {
    let mut pending = vec![index];
    let mut seen = HashSet::new();
    while let Some(idx) = pending.pop() {
        if !seen.insert(idx) {
            continue;
        }
        let Some(resolver) = resolvers.get(idx) else {
            continue;
        };
        match &resolver.kind {
            NativeDnsResolverKind::System(_)
            | NativeDnsResolverKind::Hosts(_)
            | NativeDnsResolverKind::FakeIp(_) => {}
            NativeDnsResolverKind::Group(group) => {
                pending.extend(group.members().iter().map(|id| id.index()));
            }
            _ => return true,
        }
    }
    false
}

fn is_unconditional_ddr_domain_only(condition: &Condition) -> bool {
    let matches_ddr_clause = |c: &Condition| match c {
        Condition::Domain(patterns) => patterns
            .iter()
            .any(|p| matches!(p, DomainPattern::Full(name) if name.as_ref() == DDR_NAME)),
        Condition::DnsQueryType(types) => types.contains(&64),
        _ => false,
    };
    match condition {
        Condition::Domain(patterns) => patterns
            .iter()
            .any(|p| matches!(p, DomainPattern::Full(name) if name.as_ref() == DDR_NAME)),
        Condition::All(children) => {
            children.iter().any(|c| matches!(c, Condition::Domain(patterns) if patterns.iter().any(|p| matches!(p, DomainPattern::Full(name) if name.as_ref() == DDR_NAME))))
                && children.iter().all(matches_ddr_clause)
        }
        _ => false,
    }
}

#[allow(
    clippy::too_many_lines,
    reason = "computes implicit ECH query targets across DNS rules and checks for dependency cycles"
)]
fn check_implicit_ech_cycles(
    resolvers: &[ResolverPlan],
    final_index: Option<usize>,
    rules: &[DnsRule],
) -> Result<(), ConfigError> {
    fn implicit_ech_targets(
        query_name: &str,
        final_index: Option<usize>,
        rules: &[DnsRule],
    ) -> Vec<usize> {
        let Ok(qdomain) = DomainName::from_hostname(query_name) else {
            return final_index.into_iter().collect();
        };
        let target = MatchTarget::query_on(&qdomain, Network::Udp, Some(443)).with_query_type(Some(65));
        let mut out = Vec::new();
        let mut fell_through = true;
        for rule in rules {
            let truth = rule
                .when
                .as_ref()
                .map_or(Truth::True, |cond| cond.evaluate(&target));
            if truth == Truth::False {
                continue;
            }
            match rule.action {
                DnsRuleAction::Route(dst, _) => {
                    out.push(dst);
                    if truth == Truth::True {
                        fell_through = false;
                        break;
                    }
                }
                DnsRuleAction::Evaluate { resolver: dst, .. } => {
                    out.push(dst);
                }
                DnsRuleAction::Respond(_)
                | DnsRuleAction::Predefined(_)
                | DnsRuleAction::Reject(_)
                | DnsRuleAction::Drop => {
                    if truth == Truth::True {
                        fell_through = false;
                        break;
                    }
                }
                DnsRuleAction::SetOptions(_) => {}
            }
        }
        if fell_through && let Some(fin) = final_index {
            out.push(fin);
        }
        out
    }

    let implicit_edges: Vec<Vec<usize>> = resolvers
        .iter()
        .map(|resolver| {
            let mut edges = Vec::new();
            if let NativeDnsResolverKind::Group(group) = &resolver.kind {
                edges.extend(group.members().iter().map(|id| id.index()));
            }
            if let Some(s) = resolver.kind.server()
                && let Some(bootstrap) = s.bootstrap.or(s.domain_resolver())
            {
                edges.push(bootstrap.index());
            }
            if let Some(ech) = resolver.kind.client_tls().and_then(|tls| tls.ech())
                && let crate::ClientEchSource::DynamicDns {
                    query_server_name,
                    domain_resolver,
                    ..
                } = &ech.source
            {
                if let Some(explicit) = domain_resolver {
                    edges.push(explicit.index());
                } else {
                    edges.extend(implicit_ech_targets(query_server_name, final_index, rules));
                }
            }
            edges
        })
        .collect();

    for (idx, resolver) in resolvers.iter().enumerate() {
        let is_dynamic_ech = resolver
            .kind
            .client_tls()
            .and_then(|tls| tls.ech())
            .is_some_and(|ech| matches!(ech.source, crate::ClientEchSource::DynamicDns { .. }));
        if !is_dynamic_ech {
            continue;
        }
        let mut stack = implicit_edges.get(idx).cloned().unwrap_or_default();
        let mut visited = HashSet::new();
        while let Some(cur) = stack.pop() {
            if cur == idx {
                return Err(invalid(
                    format!("$.dns.resolvers[{idx}].tls.ech"),
                    "DNS resolver ECH dependency contains a cycle",
                ));
            }
            if visited.insert(cur)
                && let Some(next_edges) = implicit_edges.get(cur)
            {
                stack.extend_from_slice(next_edges);
            }
        }
    }
    Ok(())
}

fn cache_expiration(
    cache: &mut JsonObject, enabled: bool, warnings: &mut Vec<ConfigWarning>,
) -> Result<NativeDnsCacheExpiry, ConfigError> {
    let disable_expire = optional_bool(cache, "disableExpire")?;
    if !enabled && disable_expire.is_some() {
        warnings.push(ConfigWarning {
            path: cache.field_path("disableExpire"),
            message: "disableExpire is ignored while DNS caching is disabled".into(),
        });
    }
    let retain = enabled && disable_expire.unwrap_or(false);
    if let Some(mut optimistic) = take_object(cache, "optimistic")? {
        let active = optional_bool(&mut optimistic, "enabled")?.unwrap_or(false);
        let stale_path = optimistic.field_path("staleTtlSecs");
        let seconds = optimistic.take_exact("staleTtlSecs")
            .map(|value| integer(&stale_path, &value)).transpose()?;
        if active {
            if !enabled || retain {
                return Err(invalid(optimistic.field_path("enabled"), "optimistic caching requires enabled caching with TTL expiration"));
            }
            optimistic.finish()?;
            let seconds = seconds.unwrap_or(259_200);
            return Ok(NativeDnsCacheExpiry::Optimistic {
                stale_window: (seconds != 0).then(|| Duration::from_secs(seconds)),
            });
        }
        if seconds.is_some() {
            warnings.push(ConfigWarning {
                path: stale_path,
                message: "staleTtlSecs is ignored while optimistic caching is disabled".into(),
            });
        }
        optimistic.finish()?;
    }
    Ok(if retain { NativeDnsCacheExpiry::CapacityOnly } else { NativeDnsCacheExpiry::Ttl })
}


pub(super) fn qname(value: &str, path: &str) -> Result<String, ConfigError> {
    let domain = value.strip_suffix('.').unwrap_or(value);
    if domain.len() > 253
        || domain.split('.').any(|label| {
            label.is_empty()
                || label.len() > 63
                || !label
                    .bytes()
                    .all(|byte| (0x21..=0x7e).contains(&byte) && byte != b'\\')
        })
    {
        return Err(invalid(path, "invalid DNS name"));
    }
    Ok(domain.to_ascii_lowercase())
}

pub(in crate::native) fn parse_options(object: &mut JsonObject) -> Result<Option<QueryOptions>, ConfigError> {
    parse_options_inner(object, true)
}

pub(super) fn parse_resolver_options(object: &mut JsonObject) -> Result<Option<QueryOptions>, ConfigError> {
    parse_options_inner(object, false)
}

fn parse_options_inner(
    object: &mut JsonObject,
    allow_rewrite_ttl: bool,
) -> Result<Option<QueryOptions>, ConfigError> {
    let ip_strategy = parse_ip_strategy(object)?;
    let timeout = parse_timeout(object, "timeoutSecs")?;
    let rewrite_ttl = if allow_rewrite_ttl {
        parse_rewrite_ttl(object)?
    } else {
        None
    };
    let client_subnet = parse_client_subnet(object)?;
    let disable_cache = optional_bool(object, "disableCache")?;
    let disable_optimistic = optional_bool(object, "disableOptimistic")?;
    Ok(
        (ip_strategy.is_some() || timeout.is_some() || rewrite_ttl.is_some() || client_subnet.is_some()
            || disable_cache.is_some() || disable_optimistic.is_some()).then(|| {
            QueryOptions {
                ip_strategy,
                timeout,
                rewrite_ttl,
                client_subnet,
                disable_cache: disable_cache.unwrap_or(false),
                disable_optimistic: disable_optimistic.unwrap_or(false),
            }
        }),
    )
}

pub(super) fn parse_client_subnet(object: &mut JsonObject) -> Result<Option<DnsClientSubnet>, ConfigError> {
    optional_string(object, "clientSubnet")?
        .map(|value| {
            if value.is_empty() {
                Ok(DnsClientSubnet::Strip)
            } else {
                subnet(&value, &object.field_path("clientSubnet")).map(DnsClientSubnet::Hint)
            }
        })
        .transpose()
}

pub(in crate::native) fn subnet(value: &str, path: &str) -> Result<IpPrefix, ConfigError> {
    let bad_subnet = || invalid(path, "expected an IPv4 or IPv6 address or CIDR");
    let (host, prefix) = value.split_once('/').map_or((value, None), |(host, prefix)| (host, Some(prefix)));
    let address: IpAddr = host.parse().map_err(|_| bad_subnet())?;
    let width = if address.is_ipv4() { 32 } else { 128 };
    let length = prefix.map(str::parse::<u8>).transpose().map_err(|_| bad_subnet())?.unwrap_or(width);
    IpPrefix::new(address, length).map_err(|_| bad_subnet())
}

pub(super) fn parse_rewrite_ttl(object: &mut JsonObject) -> Result<Option<u32>, ConfigError> {
    let path = object.field_path("rewriteTtlSecs");
    object.take_exact("rewriteTtlSecs").map(|value| {
        let seconds = integer(&path, &value)?;
        if seconds > i32::MAX as u64 {
            return Err(invalid(&path, "DNS TTL must fit in 31 bits"));
        }
        u32::try_from(seconds).map_err(|_| invalid(&path, "DNS TTL must fit in 31 bits"))
    }).transpose()
}

pub(super) fn parse_timeout(object: &mut JsonObject, field: &str) -> Result<Option<Duration>, ConfigError> {
    let path = object.field_path(field);
    object
        .take_exact(field)
        .map(|value| {
            let seconds = integer(&path, &value)?;
            if seconds == 0 {
                return Err(invalid(&path, "DNS timeout must be positive"));
            }
            let timeout = Duration::from_secs(seconds);
            if Instant::now().checked_add(timeout).is_none() {
                return Err(invalid(
                    &path,
                    "DNS timeout exceeds the platform deadline range",
                ));
            }
            Ok(timeout)
        })
        .transpose()
}

pub(in crate::native) fn parse_ip_strategy(object: &mut JsonObject) -> Result<Option<NativeDnsIpStrategy>, ConfigError> {
    let strategy = match optional_string(object, "ipStrategy")?.as_deref() {
        None => return Ok(None),
        Some("dual") => NativeDnsIpStrategy::Dual,
        Some("ipv4Only") => NativeDnsIpStrategy::Ipv4Only,
        Some("ipv6Only") => NativeDnsIpStrategy::Ipv6Only,
        Some("preferIpv4") => NativeDnsIpStrategy::PreferIpv4,
        Some("preferIpv6") => NativeDnsIpStrategy::PreferIpv6,
        Some(_) => {
            return Err(invalid(
                object.field_path("ipStrategy"),
                "unknown IP strategy",
            ));
        }
    };
    Ok(Some(strategy))
}

#[derive(Default)]
struct EvaluationLabels {
    named: HashMap<String, usize>,
    anonymous: Option<usize>,
    declared: Vec<EvaluationLabel>,
    preceding_race: bool,
}

struct EvaluationLabel {
    path: String,
    referenced: bool,
    warn_when_unused: bool,
}

impl EvaluationLabels {
    fn declare(&mut self, name: Option<String>, path: String) -> Result<usize, ConfigError> {
        let result = self.declared.len();
        let named = name.is_some();
        if let Some(name) = name {
            if name.is_empty() || self.named.contains_key(&name) {
                return Err(invalid(path, "DNS resultTag must be non-empty and unique"));
            }
            self.named.insert(name, result);
        } else if let Some(previous) = self.anonymous.replace(result)
            && let Some(entry) = self.declared.get_mut(previous)
        {
            entry.warn_when_unused = true;
        }
        self.declared.push(EvaluationLabel { path, referenced: false, warn_when_unused: named });
        Ok(result)
    }

    fn reference(&mut self, name: Option<&str>, path: &str) -> Result<usize, ConfigError> {
        let result = if let Some(name) = name {
            self.named.get(name).copied()
        } else {
            self.anonymous
        };
        let result = result.ok_or_else(|| invalid(path, "requires a matching earlier DNS evaluate"))?;
        if let Some(entry) = self.declared.get_mut(result) {
            entry.referenced = true;
        }
        Ok(result)
    }

    fn warn_unused(&self, warnings: &mut Vec<ConfigWarning>) {
        warnings.extend(self.declared.iter().filter(|entry| entry.warn_when_unused && !entry.referenced)
            .map(|entry| ConfigWarning {
                path: entry.path.clone(),
                message: "DNS evaluate result is never referenced".into(),
            }));
    }
}

#[allow(
    clippy::too_many_lines,
    reason = "parses DNS rule conditions, actions, fromResult evaluation links, and predefined responses"
)]
fn parse_rule(
    value: Value,
    path: &str,
    indices: &HashMap<String, usize>,
    sets: &mut RuleSets,
    inbounds: InboundRuleContext<'_>,
    predefined: &mut Vec<super::super::NativeDnsPredefined>,
    evaluations: &mut EvaluationLabels,
) -> Result<DnsRule, ConfigError> {
    let mut rule = JsonObject::from_value(value, path.to_owned())?;
    optional_string(&mut rule, "name")?;
    let when = parse_when(&mut rule, sets, Context::Dns, inbounds)?;
    let mut action = take_object(&mut rule, "action")?.ok_or_else(|| missing(&rule, "action"))?;
    let kind = required_string(&mut action, "type")?;
    let has_response = when.as_ref().is_some_and(Condition::uses_dns_response);
    let from_result = optional_string(&mut rule, "fromResult")?
        .map(|name| {
            let path = rule.field_path("fromResult");
            if !has_response && kind != "respond" {
                return Err(invalid(path, "fromResult requires a response condition or respond"));
            }
            evaluations.reference(Some(&name), &path)
        })
        .transpose()?;
    let response = if has_response {
        Some(match from_result {
            Some(result) => result,
            None => evaluations.reference(None, &rule.field_path("when"))?,
        })
    } else {
        None
    };
    let race = optional_bool(&mut rule, "race")?.unwrap_or(false);
    let speculative = matches!(kind.as_str(), "evaluate" | "route")
        && optional_bool(&mut action, "speculative")?.unwrap_or(false);
    if race && (!has_response || !matches!(kind.as_str(), "route" | "respond" | "predefined" | "reject")) {
        return Err(invalid(rule.field_path("race"), "race requires a terminating action and a response condition"));
    }
    if speculative && (race || !evaluations.preceding_race) {
        return Err(invalid(action.field_path("speculative"), "speculative requires an earlier race and cannot race itself"));
    }
    evaluations.preceding_race |= race;
    rule.finish()?;
    let selection = match kind.as_str() {
        "route" => {
            let resolver = required_string(&mut action, "resolver")?;
            let index = find_resolver(&resolver, &action.field_path("resolver"), indices)?;
            DnsRuleAction::Route(index, parse_options(&mut action)?.unwrap_or_default())
        }
        "evaluate" => {
            let resolver = required_string(&mut action, "resolver")?;
            let resolver = find_resolver(&resolver, &action.field_path("resolver"), indices)?;
            let name = optional_string(&mut action, "resultTag")?;
            let path = if name.is_some() { action.field_path("resultTag") } else { action.path().to_owned() };
            let result = evaluations.declare(name, path)?;
            DnsRuleAction::Evaluate { resolver, options: parse_options(&mut action)?.unwrap_or_default(), result }
        }
        "respond" => {
            let path = action.field_path("resultTag");
            let result = match (optional_string(&mut action, "resultTag")?, from_result) {
                (Some(name), _) => evaluations.reference(Some(&name), &path)?,
                (None, Some(result)) => result,
                (None, None) => evaluations.reference(None, &path)?,
            };
            DnsRuleAction::Respond(result)
        }
        "setOptions" => {
            DnsRuleAction::SetOptions(parse_options(&mut action)?.ok_or_else(|| {
                invalid(
                    action.path(),
                    "setOptions requires at least one query option",
                )
            })?)
        }
        "predefined" => {
            let index = predefined.len();
            predefined.push(super::super::dns_predefined::parse(&mut action)?);
            DnsRuleAction::Predefined(index)
        }
        "reject" => match optional_string(&mut action, "method")?.as_deref() {
            None | Some("rcode") => {
                let code = match optional_string(&mut action, "rcode")?.as_deref() {
                    None | Some("refused") => 5,
                    Some("nxdomain") => 3,
                    Some("nodata") => 0,
                    Some("servfail") => 2,
                    Some("formerr") => 1,
                    Some("notimp") => 4,
                    _ => {
                        return Err(invalid(
                            action.field_path("rcode"),
                            "unsupported DNS rejection code",
                        ));
                    }
                };
                DnsRuleAction::Reject(code)
            }
            Some("drop") => DnsRuleAction::Drop,
            _ => {
                return Err(invalid(
                    action.field_path("method"),
                    "unsupported DNS rejection method",
                ));
            }
        },
        _ => {
            return Err(invalid(
                action.field_path("type"),
                "supported DNS actions are route, reject, setOptions, predefined, evaluate and respond",
            ));
        }
    };
    action.finish()?;
    Ok(DnsRule {
        when,
        response,
        action: selection,
        race,
        speculative,
    })
}

pub(super) fn find_resolver(
    tag: &str,
    path: &str,
    indices: &HashMap<String, usize>,
) -> Result<usize, ConfigError> {
    indices
        .get(tag)
        .copied()
        .ok_or_else(|| invalid(path, "resolver tag does not exist"))
}

