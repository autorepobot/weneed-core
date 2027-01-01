// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Read the same server cache identities for admission and group races.

use crate::config_driven_dns::{
    CacheKey, CacheQuestion, CacheServerIdentity, EndpointGeneration, ExecutionView, FamilyResult,
    LookupOutcome, PreparedServer, PreparedServerAddress, QueryFamily, combine_family_results,
    record_cache_hit, wire_records,
};
use std::time::Instant;
use weneed_routing_core::{IpPrefix, ResolveQuery};

fn cache_identity_for_server(
    view: &ExecutionView,
    slot: usize,
    server: &PreparedServer,
    now: Instant,
) -> Option<CacheServerIdentity> {
    if let Some(path) = server.unix_path.as_deref() {
        let unix_gen = if let Some((uid, gid, _)) = server.trusted_peer {
            view.local_ingress
                .recheck_unix_trusted_peer(path, uid, gid)
                .ok()?
        } else {
            view.local_ingress.unix_peer_generation(path)
        };
        return Some(CacheServerIdentity::Unix {
            transport: server.transport,
            identity_digest: server.identity_digest,
            generation: unix_gen,
        });
    }
    if server.detour_domain.is_some()
        || matches!(server.address, PreparedServerAddress::Domain { .. })
    {
        let (endpoint, generation) = if server.detour_domain.is_some() {
            let PreparedServerAddress::Literal(ep) = server.address else {
                return None;
            };
            (ep, EndpointGeneration::IMMUTABLE)
        } else {
            let entry = view
                .bootstrap_cache
                .peek(slot, None, view.resolver_scope, now)?;
            (*entry.endpoints.first()?, entry.generation)
        };
        return Some(CacheServerIdentity::Domain {
            transport: server.transport,
            server_index: slot,
            endpoint,
            generation,
            remote_binding: None,
        });
    }
    let PreparedServerAddress::Literal(endpoint) = server.address else {
        return None;
    };
    Some(CacheServerIdentity::Literal {
        transport: server.transport,
        endpoint,
    })
}

pub(super) fn cached_server_record(
    view: &ExecutionView,
    slot: usize,
    server: &PreparedServer,
    domain: &str,
    question: &wire_records::RecordQuestion,
    now: Instant,
) -> Option<LookupOutcome> {
    if server.disable_cache() {
        return None;
    }
    let server_identity = cache_identity_for_server(view, slot, server, now)?;
    let key = CacheKey {
        domain: domain.into(),
        question: CacheQuestion::Record(question.cache_key()),
        server: server_identity,
        policy_id: server.policy_id,
        resolver_scope: view.resolver_scope,
    };
    let (key, entry) = view.answer_cache.frontend_entry(&key, now)?;
    Some(record_cache_hit(key, entry))
}

pub(super) fn cached_server(
    view: &ExecutionView,
    slot: usize,
    server: &PreparedServer,
    domain: &str,
    query: ResolveQuery,
    client_subnet: Option<IpPrefix>,
    now: Instant,
) -> Option<LookupOutcome> {
    if server.disable_cache() {
        return None;
    }
    let server_identity = cache_identity_for_server(view, slot, server, now)?;
    let cache = &view.answer_cache;
    let family = |wanted: bool, family: QueryFamily| {
        if !wanted {
            return Some(FamilyResult::not_requested());
        }
        let question = client_subnet.map_or(CacheQuestion::Address(family), |subnet| {
            let question = wire_records::RecordQuestion::address(Box::default(), family, subnet);
            CacheQuestion::Record(question.cache_key())
        });
        let key = CacheKey {
            domain: domain.into(),
            question,
            server: server_identity.clone(),
            policy_id: server.policy_id,
            resolver_scope: view.resolver_scope,
        };
        let (key, entry) = cache.frontend_entry(&key, now)?;
        if client_subnet.is_some() {
            Some(FamilyResult::from_record(record_cache_hit(key, entry)))
        } else {
            Some(FamilyResult::from_cache(key, entry))
        }
    };
    let ipv4 = family(query.wants_ipv4(), QueryFamily::Ipv4)?;
    let ipv6 = family(query.wants_ipv6(), QueryFamily::Ipv6)?;
    Some(combine_family_results(ipv4, ipv6))
}
