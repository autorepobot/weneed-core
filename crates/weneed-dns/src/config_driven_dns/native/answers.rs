// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Finish address families, record aliases and reverse identities without executing queries.

use crate::config_driven_dns::{
    CacheAction, FrontendCname, FrontendDnsMetadata, LookupFailure, LookupOutcome, encode_name,
};
use std::collections::HashSet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Arc;
use weneed_config_adapter::NativeDnsIpStrategy;
use weneed_routing_core::{DomainName, ResolveQuery};

pub(super) enum NativeLeafStep {
    Normalize(LookupOutcome),
    Return(LookupOutcome),
    FollowAlias { keep_selection: bool },
}

pub(super) fn constrain_query(
    query: ResolveQuery,
    strategy: NativeDnsIpStrategy,
) -> Option<ResolveQuery> {
    match strategy {
        NativeDnsIpStrategy::Ipv4Only => query.wants_ipv4().then_some(ResolveQuery::IPV4),
        NativeDnsIpStrategy::Ipv6Only => query.wants_ipv6().then_some(ResolveQuery::IPV6),
        _ => Some(query),
    }
}

pub(super) fn normalize_addresses(
    outcome: &mut LookupOutcome,
    query: ResolveQuery,
    strategy: NativeDnsIpStrategy,
    aliases: Vec<FrontendCname>,
) {
    if outcome.metadata.records.is_some() {
        if !aliases.is_empty() && outcome.result.is_ok() {
            if let Some(records_arc) = outcome.metadata.records.as_mut() {
                let mut cname_records = Vec::with_capacity(aliases.len());
                let mut ok = true;
                for alias in &aliases {
                    let mut owner_wire = Vec::new();
                    let mut rdata_wire = Vec::new();
                    if encode_name(&alias.owner, &mut owner_wire).is_ok()
                        && encode_name(&alias.target, &mut rdata_wire).is_ok()
                    {
                        cname_records.push(weneed_config_adapter::NativeDnsRecord {
                            owner: owner_wire.into_boxed_slice(),
                            kind: 5,
                            class: 1,
                            ttl: alias.ttl,
                            rdata: rdata_wire.into_boxed_slice(),
                        });
                    } else {
                        ok = false;
                    }
                }
                if ok {
                    Arc::make_mut(records_arc).prepend_cnames(&cname_records);
                }
            }
            outcome.metadata.cnames.splice(0..0, aliases);
        }
        return;
    }
    let Ok(addresses) = &mut outcome.result else {
        if !aliases.is_empty()
            && matches!(
                outcome.result,
                Err(LookupFailure::EmptyResponse | LookupFailure::ResponseCode(_))
            )
        {
            outcome.metadata.cnames.splice(0..0, aliases);
        }
        return;
    };
    let mut unique = HashSet::new();
    for address in addresses.iter_mut() {
        *address = address.to_canonical();
    }
    addresses.retain(|address| {
        let allowed = if address.is_ipv4() {
            query.wants_ipv4()
        } else {
            query.wants_ipv6()
        };
        allowed && unique.insert(*address)
    });
    if addresses.is_empty() {
        let evaluations = std::mem::take(&mut outcome.metadata.evaluations);
        let mut cnames = std::mem::take(&mut outcome.metadata.cnames);
        cnames.splice(0..0, aliases);
        *outcome = LookupOutcome::failure(LookupFailure::EmptyResponse);
        outcome.metadata.evaluations = evaluations;
        outcome.metadata.cnames = cnames;
        return;
    }
    match strategy {
        NativeDnsIpStrategy::PreferIpv4 => addresses.sort_by_key(IpAddr::is_ipv6),
        NativeDnsIpStrategy::PreferIpv6 => addresses.sort_by_key(IpAddr::is_ipv4),
        _ => {}
    }
    outcome.metadata.cnames.splice(0..0, aliases);
}

pub(super) fn address_answer(addresses: Vec<IpAddr>) -> LookupOutcome {
    LookupOutcome {
        result: Ok(addresses),
        cache_actions: Vec::new(),
        bootstrap_actions: Vec::new(),
        observed_expiry: None,
        bootstrap_source: None,
        doh_publication: None,
        metadata: FrontendDnsMetadata::default(),
    }
}

pub(super) fn predefined_addresses(
    response: &weneed_config_adapter::NativeDnsPredefined,
    domain: &DomainName,
) -> LookupOutcome {
    if response.rcode != 0 {
        return LookupOutcome::failure(LookupFailure::ResponseCode(
            u8::try_from(response.rcode)
                .ok()
                .filter(|rcode| *rcode <= 15)
                .unwrap_or(2),
        ));
    }
    let mut query_name = Vec::new();
    if crate::tun_dns::write_name(&mut query_name, domain.as_str()).is_none() {
        return LookupOutcome::failure(LookupFailure::InvalidDomain);
    }
    let addresses = response
        .answer
        .iter()
        .filter(|record| {
            record.class == 1
                && record
                    .owner_for(&query_name)
                    .eq_ignore_ascii_case(&query_name)
        })
        .filter_map(|record| match record.kind {
            1 => <[u8; 4]>::try_from(record.rdata.as_ref())
                .ok()
                .map(|bytes| Ipv4Addr::from(bytes).into()),
            28 => <[u8; 16]>::try_from(record.rdata.as_ref())
                .ok()
                .map(|bytes| Ipv6Addr::from(bytes).into()),
            _ => None,
        })
        .collect();
    address_answer(addresses)
}

pub(super) fn propagate_reverse_leaf(outcome: &mut LookupOutcome, leaf: (Box<str>, [u8; 32], u64)) {
    for action in &mut outcome.cache_actions {
        if let CacheAction::InsertEntry { entry, .. } = action {
            if entry.metadata.reverse_leaf.is_none() {
                entry.metadata.reverse_leaf = Some(leaf.clone());
            }
            if let Some(exp) = outcome
                .metadata
                .raw_observed_expiry
                .or(outcome.observed_expiry)
            {
                entry.metadata.raw_observed_expiry.get_or_insert(exp);
            }
        }
    }
    if outcome.metadata.reverse_leaf.is_none() {
        outcome.metadata.reverse_leaf = Some(leaf);
    }
}
