// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::{
    Arc, CacheKey, CacheQuestion, CacheServerIdentity, EndpointGeneration, ExecutionView,
    FamilyResult, GroupAttempt, HashSet, Instant, IpPrefix, LookupFailure, LookupOutcome,
    NativeDnsGroupPlan, NativeDnsGroupStrategy, NativeDnsPlan, NativeDnsQueryPolicy,
    NativeDnsResolverKind, NativeDnsResolverPath, NativeDnsSelection, NativeExecutor,
    NativeRequest, PreparedNativeDns, PreparedServer, PreparedServerAddress, QueryFamily,
    ResolveQuery, combine_family_results, constrain_query, dynamic_cache_question,
    normalize_addresses, propagate_reverse_leaf, record_cache_hit, retry_group_member,
    wire_records,
};

impl NativeExecutor {
    pub(super) async fn race_group(self: &Arc<Self>, mut group: GroupAttempt<'_>) -> LookupOutcome {
        if group.plan.strategy() == NativeDnsGroupStrategy::Fastest
            && let Some(mut outcome) = self.first_cached(&group)
        {
            group.merge(&mut outcome);
            return outcome;
        }

        let mut jobs = tokio::task::JoinSet::new();
        let delay = group.plan.fallback_delay();
        let mut hedge = delay.and_then(|delay| Instant::now().checked_add(delay));
        let mut last = LookupOutcome::failure(LookupFailure::DeadlineExceeded);
        if group.plan.strategy() == NativeDnsGroupStrategy::Fastest {
            while self.start_next(&mut group, &mut jobs) {}
        }
        let winner = loop {
            if jobs.is_empty() {
                let started = self.start_next(&mut group, &mut jobs);
                if !started && group.start_probe_round() {
                    if group.plan.strategy() == NativeDnsGroupStrategy::Fastest {
                        while self.start_next(&mut group, &mut jobs) {}
                    } else {
                        self.start_next(&mut group, &mut jobs);
                    }
                }
                if jobs.is_empty() {
                    break last;
                }
                hedge = delay.and_then(|delay| Instant::now().checked_add(delay));
            }
            tokio::select! {
                biased;
                finished = jobs.join_next() => {
                    let outcome = finished
                        .and_then(Result::ok)
                        .unwrap_or_else(|| LookupOutcome::failure(LookupFailure::Network));
                    if !retry_group_member(&outcome) {
                        break outcome;
                    }
                    group.record_result(&outcome);
                    last = outcome;
                }
                () = hedge_time(hedge) => {
                    hedge = if self.start_next(&mut group, &mut jobs) {
                        delay.and_then(|delay| Instant::now().checked_add(delay))
                    } else {
                        None
                    };
                }
            }
        };
        jobs.shutdown().await;
        let mut winner = winner;
        group.merge(&mut winner);
        winner
    }

    fn start_next(
        self: &Arc<Self>,
        group: &mut GroupAttempt<'_>,
        jobs: &mut tokio::task::JoinSet<LookupOutcome>,
    ) -> bool {
        let Some((request, selection)) = group.next(&self.prepared().plan) else {
            return false;
        };
        jobs.spawn(Arc::clone(self).execute(request, selection));
        true
    }

    fn cached_dynamic_group_member(
        &self,
        prepared: &PreparedNativeDns,
        index: usize,
        request: &NativeRequest,
        query: ResolveQuery,
        policy: NativeDnsQueryPolicy,
        record: Option<&wire_records::RecordQuestion>,
    ) -> Option<LookupOutcome> {
        let resolver = prepared.plan.resolver(index);
        if !matches!(
            resolver,
            NativeDnsResolverKind::System(_)
                | NativeDnsResolverKind::Dhcp(_)
                | NativeDnsResolverKind::Mdns(_)
                | NativeDnsResolverKind::Resolved(_)
        ) {
            return None;
        }
        let tag = prepared.plan.resolver_tag(index);
        let digest = prepared
            .plan
            .resolver_identity_digest(index)
            .unwrap_or([0; 32]);
        let dynamic_gen = self.dynamic_resolver_generation(index, resolver);
        let effective_subnet = matches!(
            resolver,
            NativeDnsResolverKind::Dhcp(_) | NativeDnsResolverKind::Resolved(_)
        )
        .then(|| request.effective_client_subnet(policy))
        .flatten();
        let key = CacheKey {
            domain: Box::from(request.domain.as_str().to_ascii_lowercase()),
            question: dynamic_cache_question(query, effective_subnet, record),
            server: CacheServerIdentity::Dynamic {
                tag: Box::from(tag),
                identity_digest: digest,
                generation: dynamic_gen,
            },
            policy_id: 0,
            resolver_scope: self.view.resolver_scope,
        };
        let now = Instant::now();
        let (cached_key, entry) = self.view.answer_cache.frontend_entry(&key, now)?;
        if entry.expires <= now {
            return None;
        }
        let mut outcome = record_cache_hit(cached_key, entry);
        normalize_addresses(&mut outcome, query, policy.ip_strategy, Vec::new());
        outcome.metadata.rewrite_ttl = policy.rewrite_ttl;
        outcome.metadata.ip_strategy = policy.ip_strategy;
        propagate_reverse_leaf(&mut outcome, (Box::from(tag), digest, dynamic_gen));
        Some(outcome)
    }

    fn first_cached(&self, group: &GroupAttempt<'_>) -> Option<LookupOutcome> {
        if group.request.disable_cache {
            return None;
        }
        let prepared = self.prepared();
        let mut pending = Vec::new();
        let mut visited = HashSet::new();
        enqueue_members(
            &mut pending,
            &prepared.plan,
            group.parent,
            group.plan,
            group.request.query,
        );
        while let Some((selection, query)) = pending.pop() {
            let policy = selection.policy();
            if Instant::now() >= group.request.deadline {
                return None;
            }
            if policy.disable_cache {
                continue;
            }
            let Some(index) = selection.index() else {
                continue;
            };
            let effective = if group.request.is_non_address_record() {
                Some(query)
            } else {
                constrain_query(query, policy.ip_strategy)
            };
            let Some(query) = effective else {
                continue;
            };
            let client_subnet = group.request.effective_client_subnet(policy);
            let record = group.request.record_for_subnet(client_subnet);
            if !visited.insert((index, query.wants_ipv4(), query.wants_ipv6(), policy.client_subnet)) {
                continue;
            }
            if let NativeDnsResolverKind::Group(group) = prepared.plan.resolver(index) {
                if group.strategy() != NativeDnsGroupStrategy::RoundRobin {
                    enqueue_members(&mut pending, &prepared.plan, selection, group, query);
                }
            } else if let Some(slot) = prepared.server_indices.get(index).copied().flatten()
                && let Some(server) = self.view.plan.servers.get(slot)
            {
                let domain = group.request.domain.as_str();
                let now = Instant::now();
                let cached = match record.as_ref() {
                    Some(record) => cached_server_record(&self.view, slot, server, domain, record, now),
                    None => cached_server(&self.view, slot, server, domain, query, client_subnet, now),
                };
                if let Some(mut outcome) = cached
                    && outcome.observed_expiry.is_some_and(|expiry| expiry > now)
                {
                    normalize_addresses(&mut outcome, query, policy.ip_strategy, Vec::new());
                    outcome.metadata.rewrite_ttl = policy.rewrite_ttl;
                    outcome.metadata.ip_strategy = policy.ip_strategy;
                    return Some(outcome);
                }
            } else if let Some(outcome) = self.cached_dynamic_group_member(
                prepared,
                index,
                &group.request,
                query,
                policy,
                record.as_ref(),
            ) {
                return Some(outcome);
            }
        }
        None
    }
}

fn cache_identity_for_server(
    view: &ExecutionView,
    slot: usize,
    server: &PreparedServer,
    now: Instant,
) -> Option<CacheServerIdentity> {
    if let Some(path) = server.unix_path.as_deref() {
        let unix_gen = if let Some((uid, gid, _)) = server.trusted_peer {
            view.local_ingress.recheck_unix_trusted_peer(path, uid, gid).ok()?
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

async fn hedge_time(next: Option<Instant>) {
    if let Some(next) = next {
        tokio::time::sleep_until(next.into()).await;
    } else {
        std::future::pending::<()>().await;
    }
}

fn enqueue_members(
    pending: &mut Vec<(NativeDnsResolverPath, ResolveQuery)>,
    dns: &NativeDnsPlan,
    parent: NativeDnsResolverPath,
    group: &NativeDnsGroupPlan,
    query: ResolveQuery,
) {
    pending.extend(group.members().iter().rev().filter_map(|member| {
        let NativeDnsSelection::Resolver(path) = dns.select_group_member(parent, *member)? else {
            return None;
        };
        Some((path, query))
    }));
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
