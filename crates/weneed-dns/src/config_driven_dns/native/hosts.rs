// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Local hosts answers, alias continuation and synthetic address allocation.

use super::answers::{NativeLeafStep, address_answer};
use super::{NativeRequest, PreparedNativeDns};
use crate::config_driven_dns::{
    FrontendCname, FrontendDnsSource, LookupFailure, LookupOutcome, encode_name, wire_records,
};
use std::net::IpAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};
use weneed_config_adapter::{NativeDnsQueryPolicy, NativeHostEntry};
use weneed_routing_core::{DomainName, ResolveQuery};

fn resolve_hosts_cname(
    prepared: &PreparedNativeDns,
    idx: usize,
    table: &weneed_config_adapter::LiveHostsTable,
    request: &NativeRequest,
) -> LookupOutcome {
    let hosts_tag: Box<str> = Box::from(prepared.plan.resolver_tag(idx));
    let hosts_digest = prepared
        .plan
        .resolver_identity_digest(idx)
        .unwrap_or([0; 32]);
    let hosts_gen = table.generation();
    let ttl = table.ttl_secs();
    let entries = table.snapshot();
    match entries.get(request.domain.as_str()) {
        Some(NativeHostEntry::Alias(alias)) => {
            let mut out = if request.record.is_some() {
                let mut owner_wire = Vec::new();
                let mut rdata_wire = Vec::new();
                if encode_name(request.domain.as_str(), &mut owner_wire).is_err()
                    || encode_name(alias, &mut rdata_wire).is_err()
                {
                    return LookupOutcome::failure(LookupFailure::InvalidDomain);
                }
                let rec = weneed_config_adapter::NativeDnsRecord {
                    owner: owner_wire.into_boxed_slice(),
                    kind: 5,
                    class: 1,
                    ttl,
                    rdata: rdata_wire.into_boxed_slice(),
                };
                let mut out = address_answer(Vec::new());
                out.metadata.records = Some(Arc::new(wire_records::RecordResponse::from_hosts(
                    Vec::new(),
                    [vec![rec], Vec::new(), Vec::new()],
                    ttl,
                )));
                out
            } else {
                LookupOutcome::failure(LookupFailure::EmptyResponse)
            };
            out.observed_expiry = Some(Instant::now() + Duration::from_secs(u64::from(ttl)));
            out.metadata.raw_observed_expiry = out.observed_expiry;
            out.metadata.reverse_leaf = Some((hosts_tag, hosts_digest, hosts_gen));
            out.metadata.source = FrontendDnsSource::StaticHosts;
            out.metadata.cnames.push(FrontendCname {
                owner: request.domain.as_str().to_owned(),
                target: alias.clone(),
                ttl,
            });
            out
        }
        Some(NativeHostEntry::Addresses(_)) => {
            if request.record.is_some() {
                let mut out = address_answer(Vec::new());
                out.metadata.records = Some(Arc::new(wire_records::RecordResponse::from_hosts(
                    Vec::new(),
                    [Vec::new(), Vec::new(), Vec::new()],
                    ttl,
                )));
                out.observed_expiry = Some(Instant::now() + Duration::from_secs(u64::from(ttl)));
                out.metadata.source = FrontendDnsSource::StaticHosts;
                out
            } else {
                LookupOutcome::failure(LookupFailure::EmptyResponse)
            }
        }
        None => LookupOutcome::failure(LookupFailure::ResponseCode(3)),
    }
}

fn resolve_hosts_non_address(
    table: &weneed_config_adapter::LiveHostsTable,
    request: &mut NativeRequest,
    aliases: &mut Vec<FrontendCname>,
) -> Option<LookupOutcome> {
    let entries = table.snapshot();
    match entries.get(request.domain.as_str()) {
        Some(NativeHostEntry::Alias(alias)) if !entries.contains_key(alias) => {
            let Ok(target) = DomainName::new(alias.clone()) else {
                return Some(LookupOutcome::failure(LookupFailure::InvalidDomain));
            };
            if request.is_bootstrap() {
                return Some(LookupOutcome::failure(LookupFailure::BootstrapExhausted));
            }
            let ttl = table.ttl_secs();
            aliases.push(FrontendCname {
                owner: request.domain.as_str().to_owned(),
                target: alias.clone(),
                ttl,
            });
            if let Some(ref mut rec) = request.record {
                let mut wire = Vec::new();
                if encode_name(target.as_str(), &mut wire).is_err() {
                    return Some(LookupOutcome::failure(LookupFailure::InvalidDomain));
                }
                rec.name = wire.into_boxed_slice();
            }
            request.domain = target;
            None
        }
        Some(_) => Some(LookupOutcome::failure(LookupFailure::EmptyResponse)),
        None => Some(LookupOutcome::failure(LookupFailure::ResponseCode(3))),
    }
}

fn build_hosts_record_answer(
    domain: &str,
    addresses: &[IpAddr],
    query: ResolveQuery,
    ttl: u32,
) -> Result<LookupOutcome, LookupFailure> {
    let filtered: Vec<IpAddr> = addresses
        .iter()
        .map(IpAddr::to_canonical)
        .filter(|ip| (ip.is_ipv4() && query.wants_ipv4()) || (ip.is_ipv6() && query.wants_ipv6()))
        .collect();
    let mut owner_wire = Vec::new();
    if encode_name(domain, &mut owner_wire).is_err() {
        return Err(LookupFailure::InvalidDomain);
    }
    let owner_box: Box<[u8]> = owner_wire.into_boxed_slice();
    let rrs: Vec<weneed_config_adapter::NativeDnsRecord> = filtered
        .iter()
        .map(|ip| match ip {
            IpAddr::V4(v4) => weneed_config_adapter::NativeDnsRecord {
                owner: owner_box.clone(),
                kind: 1,
                class: 1,
                ttl,
                rdata: v4.octets().to_vec().into_boxed_slice(),
            },
            IpAddr::V6(v6) => weneed_config_adapter::NativeDnsRecord {
                owner: owner_box.clone(),
                kind: 28,
                class: 1,
                ttl,
                rdata: v6.octets().to_vec().into_boxed_slice(),
            },
        })
        .collect();
    let mut out = address_answer(filtered.clone());
    out.metadata.records = Some(Arc::new(wire_records::RecordResponse::from_hosts(
        filtered,
        [rrs, Vec::new(), Vec::new()],
        ttl,
    )));
    Ok(out)
}

fn resolve_hosts_address(
    prepared: &PreparedNativeDns,
    idx: usize,
    table: &weneed_config_adapter::LiveHostsTable,
    request: &mut NativeRequest,
    aliases: &mut Vec<FrontendCname>,
) -> NativeLeafStep {
    let hosts_tag: Box<str> = Box::from(prepared.plan.resolver_tag(idx));
    let hosts_digest = prepared
        .plan
        .resolver_identity_digest(idx)
        .unwrap_or([0; 32]);
    let hosts_gen = table.generation();
    let ttl = table.ttl_secs();
    let entries = table.snapshot();
    match entries.get(request.domain.as_str()) {
        Some(NativeHostEntry::Addresses(addresses)) => {
            let mut out = if request.record.is_some() {
                match build_hosts_record_answer(
                    request.domain.as_str(),
                    addresses,
                    request.query,
                    ttl,
                ) {
                    Ok(out) => out,
                    Err(err) => return NativeLeafStep::Return(LookupOutcome::failure(err)),
                }
            } else {
                address_answer(addresses.to_vec())
            };
            out.observed_expiry = Some(Instant::now() + Duration::from_secs(u64::from(ttl)));
            out.metadata.raw_observed_expiry = out.observed_expiry;
            out.metadata.reverse_leaf = Some((hosts_tag, hosts_digest, hosts_gen));
            out.metadata.source = FrontendDnsSource::StaticHosts;
            NativeLeafStep::Normalize(out)
        }
        Some(NativeHostEntry::Alias(alias)) => {
            let Ok(target) = DomainName::new(alias.clone()) else {
                return NativeLeafStep::Return(LookupOutcome::failure(
                    LookupFailure::InvalidDomain,
                ));
            };
            let keep_selection = entries.contains_key(alias);
            if !keep_selection && request.is_bootstrap() {
                return NativeLeafStep::Return(LookupOutcome::failure(
                    LookupFailure::BootstrapExhausted,
                ));
            }
            aliases.push(FrontendCname {
                owner: request.domain.as_str().to_owned(),
                target: alias.clone(),
                ttl,
            });
            if let Some(ref mut rec) = request.record {
                let mut wire = Vec::new();
                if encode_name(target.as_str(), &mut wire).is_err() {
                    return NativeLeafStep::Return(LookupOutcome::failure(
                        LookupFailure::InvalidDomain,
                    ));
                }
                rec.name = wire.into_boxed_slice();
            }
            request.domain = target;
            NativeLeafStep::FollowAlias { keep_selection }
        }
        None => NativeLeafStep::Return(LookupOutcome::failure(LookupFailure::ResponseCode(3))),
    }
}

pub(super) fn resolve_fake_ip(
    prepared: &PreparedNativeDns,
    resolver_idx: usize,
    fake_plan: &weneed_config_adapter::NativeFakeIpPlan,
    request: &NativeRequest,
    policy: NativeDnsQueryPolicy,
) -> LookupOutcome {
    if request.query_class() != 1 || !matches!(request.query_type, None | Some(1 | 28)) {
        return LookupOutcome::failure(LookupFailure::ResponseCode(3));
    }
    let Some(registry) = prepared.fake_ip.as_ref() else {
        return LookupOutcome::failure(LookupFailure::UnknownResolver);
    };
    let effective_ttl = policy.rewrite_ttl.unwrap_or(fake_plan.ttl_secs);
    let mut outcome = match registry.allocate(
        resolver_idx,
        &request.domain,
        request.query,
        effective_ttl,
        Instant::now(),
    ) {
        Ok((addresses, ttl_secs)) => {
            let mut out = address_answer(addresses);
            out.observed_expiry = Some(Instant::now() + Duration::from_secs(u64::from(ttl_secs)));
            out.metadata.rewrite_ttl = Some(ttl_secs);
            out
        }
        Err(err) => LookupOutcome::failure(err),
    };
    outcome.metadata.source = FrontendDnsSource::Policy;
    outcome.metadata.ip_strategy = policy.ip_strategy;
    outcome
}

pub(super) fn dispatch_hosts_leaf(
    prepared: &PreparedNativeDns,
    idx: usize,
    table: &weneed_config_adapter::LiveHostsTable,
    request: &mut NativeRequest,
    aliases: &mut Vec<FrontendCname>,
) -> NativeLeafStep {
    if request.query_class() != 1 {
        return NativeLeafStep::Normalize(LookupOutcome::failure(LookupFailure::ResponseCode(3)));
    }
    if request.query_type == Some(5) {
        return NativeLeafStep::Normalize(resolve_hosts_cname(prepared, idx, table, request));
    }
    if request.is_non_address_record() {
        return resolve_hosts_non_address(table, request, aliases).map_or(
            NativeLeafStep::FollowAlias {
                keep_selection: false,
            },
            NativeLeafStep::Normalize,
        );
    }
    resolve_hosts_address(prepared, idx, table, request, aliases)
}
