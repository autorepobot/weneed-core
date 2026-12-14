// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::*;

#[derive(Clone)]
pub(super) struct FamilyWork {
    pub(super) family: QueryFamily,
    pub(super) question: QuestionWork,
    pub(super) cache: QueryCacheWork,
    pub(super) cache_negative: bool,
}

#[derive(Clone)]
pub(super) struct RecordWork {
    pub(super) question: QuestionWork,
    pub(super) cache: QueryCacheWork,
    pub(super) key: wire_records::RecordCacheKey,
}

pub(super) struct CacheRefresh {
    pub(super) key: CacheKey,
    pub(super) cached_key: CacheKey,
    pub(super) endpoint: SocketAddr,
    pub(super) work: RefreshQuestion,
}

pub(super) type DynamicRefreshFn = Box<
    dyn FnOnce(Instant, watch::Receiver<bool>) -> std::pin::Pin<Box<dyn std::future::Future<Output = LookupOutcome> + Send>>
        + Send,
>;

pub(super) struct DynamicRefreshWork {
    pub(super) platform: PlatformNetwork,
    pub(super) shared_queries: Option<(Arc<singleflight::Queries>, Duration)>,
    pub(super) network_cancellation: CancellationToken,
    pub(super) query_fn: DynamicRefreshFn,
}

pub(super) enum RefreshQuestion {
    Address(FamilyWork),
    Record(RecordWork),
    Dynamic(DynamicRefreshWork),
}

impl CacheRefresh {
    pub(super) async fn run(self, counters: Arc<SharedCounters>) -> Vec<CacheAction> {
        let now = Instant::now();
        match self.work {
            RefreshQuestion::Dynamic(work) => {
                if self.key.resolver_scope.is_some_and(|scope| {
                    work.platform
                        .network_authority()
                        .publish_resolution(scope, ())
                        .is_err()
                }) {
                    return Vec::new();
                }
                let timeout = work
                    .shared_queries
                    .as_ref()
                    .map_or(Duration::from_secs(5), |(_, t)| *t);
                let deadline = now + timeout;
                let (_keepalive, cancellation) = watch::channel(false);
                query_pipeline::run_dynamic_background_refresh(
                    self.key,
                    work.shared_queries,
                    work.network_cancellation,
                    deadline,
                    cancellation,
                    work.query_fn,
                )
                .await
            }
            work => {
                let (cache, question) = match &work {
                    RefreshQuestion::Address(work) => (&work.cache, &work.question),
                    RefreshQuestion::Record(work) => (&work.cache, &work.question),
                    RefreshQuestion::Dynamic(_) => return Vec::new(),
                };
                if cache.cache_not_after.is_some_and(|expires| expires <= now)
                    || self.key.resolver_scope.is_some_and(|scope| {
                        question
                            .platform
                            .network_authority()
                            .publish_resolution(scope, ())
                            .is_err()
                    })
                {
                    return Vec::new();
                }
                let Some((_, timeout)) = cache.shared_queries.as_ref() else {
                    return Vec::new();
                };
                let deadline = now + *timeout;
                let (_keepalive, cancellation) = watch::channel(false);
                match work {
                    RefreshQuestion::Address(mut work) => {
                        work.cache.refresh = true;
                        Box::pin(execute_family_query(
                            work,
                            self.endpoint,
                            deadline,
                            cancellation,
                            counters,
                        ))
                        .await
                        .action
                        .into_iter()
                        .collect()
                    }
                    RefreshQuestion::Record(mut work) => {
                        work.cache.refresh = true;
                        Box::pin(execute_record_question(
                            work,
                            self.endpoint,
                            deadline,
                            cancellation,
                            counters,
                        ))
                        .await
                        .cache_actions
                    }
                    RefreshQuestion::Dynamic(_) => Vec::new(),
                }
            }
        }
    }
}

#[derive(Clone)]
pub(super) struct QueryCacheWork {
    pub(super) domain: Box<str>,
    pub(super) identity: CacheIdentitySeed,
    pub(super) policy_id: u32,
    pub(super) disable_cache: bool,
    pub(super) cache_not_after: Option<Instant>,
    pub(super) answer_cache: Arc<AnswerCache>,
    pub(super) shared_queries: Option<(Arc<singleflight::Queries>, Duration)>,
    pub(super) allow_optimistic: bool,
    pub(super) refresh: bool,
    pub(super) tls_auth_gen: Option<(Arc<std::sync::atomic::AtomicU64>, u64)>,
}

impl QueryCacheWork {
    pub(super) fn is_tls_auth_stale(&self) -> bool {
        self.tls_auth_gen
            .as_ref()
            .is_some_and(|(watch, snap)| watch.load(Ordering::Acquire) != *snap)
    }
    pub(super) fn hit(&self, key: &CacheKey, now: Instant) -> Option<(CacheKey, &CacheEntry)> {
        if self.disable_cache || self.refresh {
            return None;
        }
        self.answer_cache.entry(key, now, self.allow_optimistic)
    }

    pub(super) fn refresh_hit(&self, entry: &CacheEntry, now: Instant) -> bool {
        self.allow_optimistic && matches!(self.answer_cache.expiry, NativeDnsCacheExpiry::Optimistic { .. })
            && entry.expires <= now
    }

    pub(super) fn key(
        &self,
        question: CacheQuestion,
        endpoint: SocketAddr,
        resolver_scope: Option<crate::ResolverScope>,
        doh_endpoint: Option<&DohEndpointQueryContext>,
    ) -> Result<CacheKey, LookupFailure> {
        Ok(CacheKey {
            domain: self.domain.clone(),
            question,
            server: cache_server(&self.identity, endpoint, doh_endpoint)?,
            policy_id: self.policy_id,
            resolver_scope,
        })
    }
}

#[derive(Clone, Default)]
pub(super) struct ServerDialExtra {
    pub(super) unix_path: Option<Box<str>>,
    pub(super) detour_domain: Option<(Box<str>, u16)>,
    pub(super) detour_client: Option<Arc<dyn crate::hooks::DnsDetourClient>>,
    pub(super) trusted_peer: Option<(Option<u32>, Option<u32>, [u8; 32])>,
    pub(super) local_ingress: Option<Arc<loop_guard::LocalDnsIngressRegistry>>,
    pub(super) bind_sources: weneed_config_adapter::DirectDialSources,
    pub(super) dynamic_quarantine: Option<(Box<str>, u64)>,
    pub(super) is_staggered_probe: bool,
}

#[derive(Clone)]
pub(super) struct QuestionWork {
    pub(super) query: Result<DnsQuery, LookupFailure>,
    pub(super) retries: Option<native::DnsRetries>,
    pub(super) transport: PreparedDnsTransport,
    pub(super) native_client: Option<native::Client>,
    pub(super) path_evidence: Option<Arc<health::PathEvidence>>,
    pub(super) remote_dispatcher: Option<Arc<PreparedRemoteDispatcher>>,
    pub(super) remote_binding: Option<RemoteRouteBinding>,
    pub(super) doh: Option<DohQueryContext>,
    pub(super) platform: PlatformNetwork,
    pub(super) network_cancellation: CancellationToken,
    pub(super) resolver_scope: Option<crate::ResolverScope>,
    pub(super) random: Option<Arc<SystemRandom>>,
    pub(super) edns_caps: Option<Arc<Mutex<EdnsCapabilityRegistry>>>,
    pub(super) extra: ServerDialExtra,
}

#[derive(Clone)]
pub(super) struct ServerWork {
    pub(super) endpoints: Arc<[SocketAddr]>,
    pub(super) v4: Option<FamilyWork>,
    pub(super) v6: Option<FamilyWork>,
    pub(super) records: Option<RecordWork>,
    pub(super) endpoint_failover: EndpointFailover,
}

impl ServerWork {
    fn with_staggered_probe(mut self, is_staggered: bool) -> Self {
        if let Some(v4) = &mut self.v4 {
            v4.question.extra.is_staggered_probe = is_staggered;
        }
        if let Some(v6) = &mut self.v6 {
            v6.question.extra.is_staggered_probe = is_staggered;
        }
        if let Some(records) = &mut self.records {
            records.question.extra.is_staggered_probe = is_staggered;
        }
        self
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum EndpointFailover {
    General,
    DohPreBodyOnly,
}

pub(super) type ServerQueryFuture = Pin<Box<dyn Future<Output = LookupOutcome>>>;

#[derive(Clone, Copy)]
pub(super) enum ParallelKind {
    Application,
    Bootstrap,
}

pub(super) fn server_attempt_deadline(command_deadline: Instant, timeout: Duration) -> Instant {
    server_attempt_deadline_at(Instant::now(), command_deadline, timeout)
}

pub(super) fn server_attempt_deadline_at(
    started: Instant,
    command_deadline: Instant,
    timeout: Duration,
) -> Instant {
    started
        .checked_add(timeout)
        .unwrap_or(command_deadline)
        .min(command_deadline)
}

pub(super) fn endpoint_attempt_deadline(
    started: Instant,
    branch_deadline: Instant,
    remaining_endpoints: usize,
) -> Instant {
    let divisor = u32::try_from(remaining_endpoints.max(1)).unwrap_or(u32::MAX);
    let slice = branch_deadline.saturating_duration_since(started) / divisor;
    started
        .checked_add(slice)
        .unwrap_or(branch_deadline)
        .min(branch_deadline)
}

pub(super) fn prepare_dns_query(
    random: &SystemRandom,
    domain: &str,
    family: QueryFamily,
) -> Result<DnsQuery, LookupFailure> {
    let mut id = [0_u8; 2];
    random.fill(&mut id).map_err(|_| LookupFailure::Entropy)?;
    build_dns_query(domain, family, u16::from_be_bytes(id))
}

pub(super) fn prepare_transport_dns_query(
    random: &SystemRandom,
    domain: &str,
    family: QueryFamily,
    transport: PreparedDnsTransport,
    client_subnet: Option<weneed_routing_core::IpPrefix>,
) -> Result<DnsQuery, LookupFailure> {
    if let Some(subnet) = client_subnet {
        let domain = canonical_domain(domain)?;
        let mut name = Vec::new();
        encode_name(&domain, &mut name)?;
        let question = wire_records::RecordQuestion::address(name.into(), family, subnet);
        return prepare_record_question(random, &domain, &question, transport);
    }
    if transport.fixed_dns_id() {
        build_dns_query(domain, family, 0)
    } else {
        prepare_dns_query(random, domain, family)
    }
}

pub(super) fn prepare_record_question(
    random: &SystemRandom,
    domain: &str,
    record: &wire_records::RecordQuestion,
    transport: PreparedDnsTransport,
) -> Result<DnsQuery, LookupFailure> {
    let mut id = [0; 2];
    if !transport.fixed_dns_id() {
        random.fill(&mut id).map_err(|_| LookupFailure::Entropy)?;
    }
    let id = u16::from_be_bytes(id);
    Ok(DnsQuery {
        id,
        kind: DnsQueryKind::Record(record.clone()),
        domain: domain.to_owned(),
        bytes: record.query_body(id)?,
    })
}

fn build_cache_identity_seed(
    work: &ApplicationCandidateWork,
    resolved: &ResolvedServer,
    remote_binding: Option<&RemoteRouteBinding>,
) -> CacheIdentitySeed {
    if let Some(path) = work.server.unix_path.as_deref() {
        CacheIdentitySeed::Unix {
            transport: work.server.transport,
            identity_digest: work.server.identity_digest,
            generation: work.view.local_ingress.unix_peer_generation(path),
        }
    } else if work.server.detour_domain.is_some() {
        CacheIdentitySeed::Domain {
            transport: work.server.transport,
            server_index: work.server_index,
            generation: resolved.generation,
            remote_binding: remote_binding.cloned(),
        }
    } else {
        match &work.server.address {
            PreparedServerAddress::Literal(_) => CacheIdentitySeed::Literal {
                transport: work.server.transport,
            },
            PreparedServerAddress::DohLiteral(_) | PreparedServerAddress::DohDomain(_) => {
                CacheIdentitySeed::Doh
            }
            PreparedServerAddress::Domain { .. } => CacheIdentitySeed::Domain {
                transport: work.server.transport,
                server_index: work.server_index,
                generation: resolved.generation,
                remote_binding: remote_binding.cloned(),
            },
        }
    }
}

fn build_doh_query_context(
    work: &ApplicationCandidateWork,
    resolved: &ResolvedServer,
    identity: &CacheIdentitySeed,
    remote_binding: Option<&RemoteRouteBinding>,
) -> Result<Option<DohQueryContext>, LookupFailure> {
    match (identity, &work.server.address) {
        (
            CacheIdentitySeed::Doh,
            PreparedServerAddress::DohLiteral(endpoint)
            | PreparedServerAddress::DohDomain(endpoint),
        ) => {
            let source = match &work.server.address {
                PreparedServerAddress::DohLiteral(_) => DohEndpointSourceIdentity::Literal,
                PreparedServerAddress::DohDomain(_) => resolved
                    .bootstrap_source
                    .clone()
                    .map_or(DohEndpointSourceIdentity::StaticHosts, |source| {
                        DohEndpointSourceIdentity::Bootstrap(Box::new(source))
                    }),
                PreparedServerAddress::Literal(_) | PreparedServerAddress::Domain { .. } => {
                    return Err(LookupFailure::RemoteDispatchInvariant);
                }
            };
            Ok(Some(DohQueryContext {
                server_index: work.server_index,
                endpoint: endpoint.clone(),
                remote_binding: remote_binding
                    .cloned()
                    .ok_or(LookupFailure::RemoteDispatchInvariant)?,
                endpoint_generation: resolved.generation,
                source,
                pool: work
                    .view
                    .doh_pool
                    .clone()
                    .ok_or(LookupFailure::RemoteDispatchInvariant)?,
                policy_id: work.server.policy_id,
                resolver_scope: work.view.resolver_scope,
            }))
        }
        (
            CacheIdentitySeed::Literal { .. }
            | CacheIdentitySeed::Domain { .. }
            | CacheIdentitySeed::Unix { .. },
            _,
        ) => Ok(None),
        _ => Err(LookupFailure::RemoteDispatchInvariant),
    }
}

pub(super) fn prepare_resolved_server_work(
    work: &ApplicationCandidateWork,
    resolved: &ResolvedServer,
    remote_binding: Option<&RemoteRouteBinding>,
) -> Result<ServerWork, LookupFailure> {
    let mask = work.server.family_mask.constrain_call(work.query);
    let identity = build_cache_identity_seed(work, resolved, remote_binding);
    let doh = build_doh_query_context(work, resolved, &identity, remote_binding)?;
    let extra = ServerDialExtra {
        unix_path: work.server.unix_path.clone(),
        detour_domain: work.server.detour_domain.clone(),
        detour_client: work
            .server
            .detour_index
            .and_then(|idx| work.view.plan.detour_clients.get(&idx).cloned()),
        trusted_peer: work.server.trusted_peer,
        local_ingress: Some(Arc::clone(&work.view.local_ingress)),
        bind_sources: work.server.native_server.as_ref().map_or_else(
            weneed_config_adapter::DirectDialSources::default,
            weneed_config_adapter::NativeDnsServer::fixed_dial_sources,
        ),
        dynamic_quarantine: None,
        is_staggered_probe: false,
    };
    let question = |query| QuestionWork {
        query,
        retries: (work.server.retries != 0).then(|| native::DnsRetries {
            count: work.server.retries,
            random: (!work.server.transport.fixed_dns_id()).then(|| Arc::clone(&work.view.random)),
        }),
        transport: work.server.transport,
        native_client: work.native_client.clone(),
        path_evidence: work.path_evidence.clone(),
        remote_dispatcher: work.view.plan.remote_dispatcher.clone(),
        remote_binding: remote_binding.cloned(),
        doh: doh.clone(),
        platform: work.view.platform.clone(),
        network_cancellation: work.view.network_cancellation.clone(),
        resolver_scope: work.view.resolver_scope,
        random: Some(Arc::clone(&work.view.random)),
        edns_caps: Some(Arc::clone(&work.view.edns_caps)),
        extra: extra.clone(),
    };
    let uses_tls_cache_guard = doh.is_some()
        || work
            .native_client
            .as_ref()
            .is_some_and(native::Client::uses_authenticated_tls);
    let tls_auth_gen = if uses_tls_cache_guard {
        work.view.plan.live_reload.as_ref().map(|reg| {
            let handle = reg.tls_auth_gen_handle();
            let snap = handle.load(Ordering::Acquire);
            (handle, snap)
        })
    } else {
        None
    };
    let cache = QueryCacheWork {
        domain: work.domain.clone(),
        identity,
        policy_id: work.server.policy_id,
        disable_cache: work.server.disable_cache(),
        cache_not_after: resolved.valid_until,
        answer_cache: Arc::clone(&work.view.answer_cache),
        shared_queries: work.view.shared_queries.clone(),
        allow_optimistic: work.allow_optimistic,
        refresh: false,
        tls_auth_gen,
    };
    let prepare = |family| FamilyWork {
        family,
        question: question(prepare_transport_dns_query(
            &work.view.random, &work.domain, family, work.server.transport, work.address_client_subnet,
        )),
        cache: cache.clone(),
        cache_negative: work.server.flags.contains(PreparedServerFlags::CACHE_NEGATIVE),
    };
    Ok(ServerWork {
        endpoints: Arc::clone(&resolved.endpoints),
        v4: (work.record.is_none() && mask.wants(QueryFamily::Ipv4))
            .then(|| prepare(QueryFamily::Ipv4)),
        v6: (work.record.is_none() && mask.wants(QueryFamily::Ipv6))
            .then(|| prepare(QueryFamily::Ipv6)),
        records: work.record.as_ref().map(|record| RecordWork {
            question: question(prepare_record_question(&work.view.random, &work.domain, record, work.server.transport)),
            cache: cache.clone(),
            key: record.cache_key(),
        }),
        endpoint_failover: if matches!(work.server.address, PreparedServerAddress::DohDomain(_)) {
            EndpointFailover::DohPreBodyOnly
        } else {
            EndpointFailover::General
        },
    })
}

pub(super) fn prepare_remote_server_binding(
    plan: &PreparedDnsPlan,
    server: &PreparedServer,
    counters: &SharedCounters,
) -> Result<Option<RemoteRouteBinding>, LookupFailure> {
    let context = match (server.transport, &server.address) {
        (PreparedDnsTransport::TcpRemote, PreparedServerAddress::Domain { host, port }) => {
            RemoteDnsDispatchContext::for_domain(host, *port)?
        }
        (PreparedDnsTransport::DohRemote, PreparedServerAddress::DohLiteral(endpoint)) => {
            RemoteDnsDispatchContext::for_doh_endpoint(
                endpoint
                    .literal_socket()
                    .ok_or(LookupFailure::RemoteDispatchInvariant)?,
            )
        }
        (PreparedDnsTransport::DohRemote, PreparedServerAddress::DohDomain(endpoint)) => {
            RemoteDnsDispatchContext::for_doh_domain(
                endpoint
                    .domain()
                    .ok_or(LookupFailure::RemoteDispatchInvariant)?,
                endpoint.port(),
            )?
        }
        _ => return Ok(None),
    };
    saturating_increment(&counters.remote_tcp_dispatches);
    let result = plan
        .remote_dispatcher
        .as_deref()
        .ok_or(LookupFailure::RemoteDispatchInvariant)
        .and_then(|dispatcher| match context.protocol {
            RemoteDnsProtocol::Dns => dispatcher.bind_domain(&context),
            RemoteDnsProtocol::Https if matches!(context.target.host(), Host::Domain(_)) => {
                dispatcher.bind_domain(&context)
            }
            RemoteDnsProtocol::Https => dispatcher.bind_doh_endpoint(&context),
        });
    match result {
        Ok(binding) => Ok(Some(binding)),
        Err(error) => {
            saturating_increment(&counters.remote_tcp_dispatch_failures);
            if error == LookupFailure::RemoteBlocked {
                saturating_increment(&counters.remote_tcp_blocked);
            }
            saturating_increment(&counters.configured_tcp_failures);
            Err(error)
        }
    }
}

pub(super) async fn execute_application_candidate(
    work: ApplicationCandidateWork,
    deadline: Instant,
    cancellation: watch::Receiver<bool>,
    counters: Arc<SharedCounters>,
) -> LookupOutcome {
    let tentative_publication = match (&work.server.address, work.fresh_generation) {
        (PreparedServerAddress::DohDomain(_), Some(generation)) => Some(DohPublicationScope {
            server_index: work.server_index,
            generation,
            fresh: true,
            resolver_scope: work.view.resolver_scope,
        }),
        _ => None,
    };
    let remote_binding =
        match prepare_remote_server_binding(&work.view.plan, &work.server, &counters) {
            Ok(binding) => binding,
            Err(error) => {
                return LookupOutcome::failure(error).with_doh_publication(tentative_publication);
            }
        };
    let mut resolved = match resolve_server_endpoints(
        &work,
        remote_binding.as_ref(),
        deadline,
        cancellation.clone(),
        Arc::clone(&counters),
    )
    .await
    {
        Ok(resolved) => resolved,
        Err(error) => {
            return LookupOutcome::failure(error)
                .with_metadata(FrontendDnsMetadata {
                    dependency_failure: true,
                    ..FrontendDnsMetadata::default()
                })
                .with_doh_publication(tentative_publication);
        }
    };
    let publication = matches!(&work.server.address, PreparedServerAddress::DohDomain(_))
        .then_some(DohPublicationScope {
            server_index: work.server_index,
            generation: resolved.generation,
            fresh: resolved.fresh,
            resolver_scope: work.view.resolver_scope,
        });
    if let Some(binding) = remote_binding.as_ref() {
        resolved.endpoints = match binding.order_endpoints(&resolved.endpoints) {
            Ok(endpoints) => endpoints,
            Err(error) => {
                saturating_increment(&counters.remote_tcp_dispatch_failures);
                saturating_increment(&counters.configured_tcp_failures);
                return LookupOutcome::failure(error).with_doh_publication(publication);
            }
        };
    }
    let server_work = match prepare_resolved_server_work(&work, &resolved, remote_binding.as_ref())
    {
        Ok(work) => work,
        Err(error) => {
            return LookupOutcome::failure(error).with_doh_publication(publication);
        }
    };
    let mut outcome = Box::pin(execute_server_work(
        server_work,
        work.server,
        deadline,
        cancellation,
        counters,
    ))
    .await;
    if outcome.result.is_ok() {
        outcome
            .bootstrap_actions
            .append(&mut resolved.bootstrap_actions);
    } else {
        outcome.cache_actions.clear();
        outcome.bootstrap_actions.clear();
    }
    outcome.doh_publication = publication;
    outcome
}

pub(super) async fn resolve_server_endpoints(
    work: &ApplicationCandidateWork,
    remote_binding: Option<&RemoteRouteBinding>,
    deadline: Instant,
    cancellation: watch::Receiver<bool>,
    counters: Arc<SharedCounters>,
) -> Result<ResolvedServer, LookupFailure> {
    match (&work.server.address, &work.bootstrap) {
        (PreparedServerAddress::Literal(endpoint), None) => Ok(ResolvedServer::literal(*endpoint)),
        (PreparedServerAddress::DohLiteral(endpoint), None) => endpoint.literal_socket()
            .map(ResolvedServer::literal)
            .ok_or(LookupFailure::RemoteDispatchInvariant),
        (
            PreparedServerAddress::Domain { .. } | PreparedServerAddress::DohDomain(_),
            Some(PreparedBootstrapPlan::Static { endpoints }),
        ) => {
            saturating_increment(&counters.bootstrap_lookups);
            Ok(ResolvedServer {
                endpoints: Arc::clone(endpoints),
                generation: EndpointGeneration::IMMUTABLE,
                valid_until: None,
                bootstrap_actions: Vec::new(),
                bootstrap_source: None,
                fresh: false,
            })
        }
        (
            address @ (PreparedServerAddress::Domain { .. } | PreparedServerAddress::DohDomain(_)),
            Some(PreparedBootstrapPlan::LiteralRoots { roots }),
        ) => {
            let (host, port) = match address {
                PreparedServerAddress::Domain { host, port } => (host.as_ref(), *port),
                PreparedServerAddress::DohDomain(endpoint) => (
                    endpoint.domain().ok_or(LookupFailure::BootstrapInvariant)?,
                    endpoint.port(),
                ),
                PreparedServerAddress::Literal(_) | PreparedServerAddress::DohLiteral(_) => {
                    return Err(LookupFailure::BootstrapInvariant);
                }
            };
            resolve_dynamic_server_endpoints(
                work,
                roots,
                DynamicEndpointTarget {
                    host,
                    port,
                    remote_binding,
                },
                deadline,
                cancellation,
                counters,
            )
            .await
        }
        _ => Err(LookupFailure::BootstrapInvariant),
    }
}

struct DynamicEndpointTarget<'a> {
    host: &'a str,
    port: u16,
    remote_binding: Option<&'a RemoteRouteBinding>,
}

async fn resolve_dynamic_server_endpoints(
    work: &ApplicationCandidateWork,
    roots: &[usize],
    target: DynamicEndpointTarget<'_>,
    deadline: Instant,
    cancellation: watch::Receiver<bool>,
    counters: Arc<SharedCounters>,
) -> Result<ResolvedServer, LookupFailure> {
    let DynamicEndpointTarget {
        host,
        port,
        remote_binding,
    } = target;
    saturating_increment(&counters.bootstrap_lookups);
    if let Some(entry) = work.view.bootstrap_cache.peek(
        work.server_index,
        remote_binding,
        work.view.resolver_scope,
        Instant::now(),
    ) {
        return Ok(ResolvedServer {
            endpoints: entry.endpoints,
            generation: entry.generation,
            valid_until: Some(entry.expires),
            bootstrap_actions: vec![BootstrapCacheAction::Hit {
                server_index: work.server_index,
                source: entry.source.clone(),
                remote_binding: entry.remote_binding,
            }],
            bootstrap_source: Some(entry.source),
            fresh: false,
        });
    }
    let generation = work
        .fresh_generation
        .ok_or(LookupFailure::BootstrapInvariant)?;
    let outcome = execute_bootstrap_roots(
        work,
        roots,
        host,
        deadline,
        cancellation,
        Arc::clone(&counters),
    )
    .await;
    let addresses = outcome.result?;
    let source = outcome
        .bootstrap_source
        .ok_or(LookupFailure::BootstrapInvariant)?;
    let endpoints = bootstrap_socket_endpoints(addresses, port).inspect_err(|_| {
        saturating_increment(&counters.bootstrap_failures);
    })?;
    let observed_expiry = outcome.observed_expiry;
    let expires = observed_expiry.filter(|expires| *expires > Instant::now());
    Ok(ResolvedServer {
        endpoints: Arc::clone(&endpoints),
        generation,
        valid_until: observed_expiry,
        bootstrap_actions: vec![BootstrapCacheAction::Commit(BootstrapCacheCommit {
            server_index: work.server_index,
            endpoints,
            expires,
            generation,
            source: source.clone(),
            remote_binding: remote_binding.cloned(),
            resolver_scope: work.view.resolver_scope,
        })],
        bootstrap_source: Some(source),
        fresh: true,
    })
}

pub(super) fn bootstrap_socket_endpoints(
    addresses: Vec<IpAddr>,
    port: u16,
) -> Result<Arc<[SocketAddr]>, LookupFailure> {
    let mut endpoints = Vec::with_capacity(addresses.len().min(MAX_BOOTSTRAP_ADDRESSES));
    for address in addresses {
        let endpoint = SocketAddr::new(address, port);
        if endpoints.contains(&endpoint) {
            continue;
        }
        if endpoints.len() >= MAX_BOOTSTRAP_ADDRESSES {
            return Err(LookupFailure::BootstrapResourceLimit);
        }
        endpoints.push(endpoint);
    }
    if endpoints.is_empty() {
        return Err(LookupFailure::BootstrapExhausted);
    }
    Ok(endpoints.into())
}

pub(super) struct BootstrapRootWork {
    pub(super) root_index: usize,
    pub(super) root: PreparedServer,
    pub(super) endpoints: Arc<[SocketAddr]>,
    pub(super) v4: Option<Result<DnsQuery, LookupFailure>>,
    pub(super) v6: Option<Result<DnsQuery, LookupFailure>>,
    pub(super) remote_dispatcher: Option<Arc<PreparedRemoteDispatcher>>,
    pub(super) remote_binding: Option<RemoteRouteBinding>,
    pub(super) doh: Option<DohQueryContext>,
    pub(super) platform: PlatformNetwork,
    pub(super) network_cancellation: CancellationToken,
    pub(super) resolver_scope: Option<crate::ResolverScope>,
}

#[derive(Clone)]
pub(super) struct BootstrapFamilyExecution {
    pub(super) transport: PreparedDnsTransport,
    pub(super) endpoints: Arc<[SocketAddr]>,
    pub(super) counters: Arc<SharedCounters>,
    pub(super) remote_dispatcher: Option<Arc<PreparedRemoteDispatcher>>,
    pub(super) remote_binding: Option<RemoteRouteBinding>,
    pub(super) doh: Option<DohQueryContext>,
    pub(super) platform: PlatformNetwork,
    pub(super) network_cancellation: CancellationToken,
    pub(super) resolver_scope: Option<crate::ResolverScope>,
}

pub(super) fn prepare_bootstrap_root_work(
    work: &ApplicationCandidateWork,
    root_index: usize,
    hostname: &str,
    counters: &SharedCounters,
) -> Result<BootstrapRootWork, LookupFailure> {
    let root = work
        .view
        .plan
        .servers
        .get(root_index)
        .cloned()
        .ok_or(LookupFailure::BootstrapInvariant)?;
    let endpoint = root
        .address
        .literal()
        .ok_or(LookupFailure::BootstrapInvariant)?;
    let remote_binding = prepare_remote_server_binding(&work.view.plan, &root, counters)?;
    let doh = match &root.address {
        PreparedServerAddress::DohLiteral(endpoint) => {
            let pool = work
                .view
                .doh_pool
                .clone()
                .ok_or(LookupFailure::RemoteDispatchInvariant)?;
            Some(DohQueryContext {
                server_index: root_index,
                endpoint: endpoint.clone(),
                remote_binding: remote_binding
                    .clone()
                    .ok_or(LookupFailure::RemoteDispatchInvariant)?,
                endpoint_generation: EndpointGeneration::IMMUTABLE,
                source: DohEndpointSourceIdentity::Literal,
                pool,
                policy_id: root.policy_id,
                resolver_scope: work.view.resolver_scope,
            })
        }
        PreparedServerAddress::Literal(_)
        | PreparedServerAddress::Domain { .. }
        | PreparedServerAddress::DohDomain(_) => None,
    };
    let v4 = root.family_mask.wants(QueryFamily::Ipv4).then(|| {
        prepare_transport_dns_query(
            &work.view.random,
            hostname,
            QueryFamily::Ipv4,
            root.transport,
            None,
        )
    });
    let v6 = root.family_mask.wants(QueryFamily::Ipv6).then(|| {
        prepare_transport_dns_query(
            &work.view.random,
            hostname,
            QueryFamily::Ipv6,
            root.transport,
            None,
        )
    });
    Ok(BootstrapRootWork {
        root_index,
        root,
        endpoints: Arc::from([endpoint]),
        v4,
        v6,
        remote_dispatcher: work.view.plan.remote_dispatcher.clone(),
        remote_binding,
        doh,
        platform: work.view.platform.clone(),
        network_cancellation: work.view.network_cancellation.clone(),
        resolver_scope: work.view.resolver_scope,
    })
}

pub(super) async fn execute_bootstrap_root_work(
    work: BootstrapRootWork,
    deadline: Instant,
    cancellation: watch::Receiver<bool>,
    counters: Arc<SharedCounters>,
) -> LookupOutcome {
    let Some(&source_endpoint) = work.endpoints.first() else {
        return LookupOutcome::failure(LookupFailure::BootstrapInvariant);
    };
    let family_execution = BootstrapFamilyExecution {
        transport: work.root.transport,
        endpoints: Arc::clone(&work.endpoints),
        counters: Arc::clone(&counters),
        remote_dispatcher: work.remote_dispatcher.clone(),
        remote_binding: work.remote_binding.clone(),
        doh: work.doh.clone(),
        platform: work.platform.clone(),
        network_cancellation: work.network_cancellation.clone(),
        resolver_scope: work.resolver_scope,
    };
    let (v4, v6) = tokio::join!(
        execute_bootstrap_family_work(
            work.v4,
            family_execution.clone(),
            deadline,
            cancellation.clone(),
        ),
        execute_bootstrap_family_work(work.v6, family_execution, deadline, cancellation),
    );
    let mut outcome = apply_server_filters_counted(
        &work.root,
        combine_family_results(v4, v6),
        &counters.bootstrap_filtered_answers,
    );
    if work.root.disable_cache() && outcome.result.is_ok() {
        outcome.observed_expiry = Some(Instant::now());
    }
    if outcome.result.is_ok() {
        let doh = match work.doh.as_ref() {
            Some(context) => {
                let result = work
                    .remote_dispatcher
                    .as_deref()
                    .ok_or(LookupFailure::RemoteDispatchInvariant)
                    .and_then(|dispatcher| {
                        context
                            .for_endpoint(dispatcher, source_endpoint)
                            .map(|endpoint| endpoint.execution)
                    });
                match result {
                    Ok(execution) => Some(execution),
                    Err(error) => return LookupOutcome::failure(error),
                }
            }
            None => None,
        };
        outcome.bootstrap_source = Some(BootstrapSourceIdentity {
            index: work.root_index,
            policy_id: work.root.policy_id,
            transport: work.root.transport,
            endpoint: source_endpoint,
            doh,
        });
    }
    outcome
}

pub(super) async fn execute_bootstrap_family_work(
    query: Option<Result<DnsQuery, LookupFailure>>,
    execution: BootstrapFamilyExecution,
    deadline: Instant,
    cancellation: watch::Receiver<bool>,
) -> FamilyResult {
    let Some(query) = query else {
        return FamilyResult::not_requested();
    };
    let query = match query {
        Ok(query) => query,
        Err(error) => return FamilyResult::failure(error),
    };
    let mut first_error = None;
    for (position, endpoint) in execution.endpoints.iter().copied().enumerate() {
        let doh_endpoint = match execution.doh.as_ref() {
            Some(context) => {
                let Some(dispatcher) = execution.remote_dispatcher.as_deref() else {
                    return FamilyResult::failure(LookupFailure::RemoteDispatchInvariant);
                };
                match context.for_endpoint(dispatcher, endpoint) {
                    Ok(context) => Some(context),
                    Err(error) => return FamilyResult::failure(error),
                }
            }
            None => None,
        };
        let transport = match EndpointQueryTransport::prepare(
            execution.transport,
            execution.remote_dispatcher.as_deref(),
            execution.remote_binding.as_ref(),
            doh_endpoint.as_ref(),
        ) {
            Ok(transport) => transport,
            Err(error) => return FamilyResult::failure(error),
        };
        match Box::pin(query_server_endpoint(
            transport,
            &query,
            endpoint,
            EndpointQueryIo {
                deadline,
                cancellation: cancellation.clone(),
                counters: Arc::clone(&execution.counters),
                platform: &execution.platform,
                network_cancellation: &execution.network_cancellation,
                resolver_scope: execution.resolver_scope,
                extra: None,
            },
        ))
        .await
        .and_then(ParsedDnsResponse::addresses_required)
        {
            Ok(parsed) => {
                let observed = Instant::now();
                let expires = observed
                    .checked_add(parsed.ttl.min(CACHE_TTL_CAP))
                    .unwrap_or(observed + CACHE_TTL_CAP);
                return FamilyResult::success(
                    parsed.addresses,
                    None,
                    Some(expires),
                    parsed.doh_generation,
                );
            }
            Err(error)
                if matches!(
                    error,
                    LookupFailure::Cancelled | LookupFailure::DeadlineExceeded
                ) =>
            {
                return FamilyResult::failure(error);
            }
            Err(error) => {
                first_error.get_or_insert(error);
                if position + 1 < execution.endpoints.len() {
                    saturating_increment(&execution.counters.endpoint_failovers);
                }
            }
        }
    }
    FamilyResult::failure(first_error.unwrap_or(LookupFailure::BootstrapExhausted))
}

pub(super) async fn execute_bootstrap_roots(
    work: &ApplicationCandidateWork,
    roots: &[usize],
    hostname: &str,
    deadline: Instant,
    cancellation: watch::Receiver<bool>,
    counters: Arc<SharedCounters>,
) -> LookupOutcome {
    if work.view.plan.enable_parallel_query() && roots.len() > 1 {
        saturating_increment(&counters.bootstrap_parallel_lookups);
        let started = Instant::now();
        let mut policy_ids = Vec::with_capacity(roots.len());
        let mut futures = Vec::with_capacity(roots.len());
        for &root_index in roots {
            let root_work = match prepare_bootstrap_root_work(work, root_index, hostname, &counters)
            {
                Ok(root_work) => root_work,
                Err(error) => return LookupOutcome::failure(error),
            };
            let attempt_deadline =
                server_attempt_deadline_at(started, deadline, root_work.root.timeout);
            policy_ids.push(root_work.root.policy_id);
            saturating_increment(&counters.bootstrap_root_attempts);
            futures.push(Some(Box::pin(execute_bootstrap_root_work(
                root_work,
                attempt_deadline,
                cancellation.clone(),
                Arc::clone(&counters),
            )) as ServerQueryFuture));
        }
        let outcome = select_parallel_outcome(
            futures,
            policy_ids,
            deadline,
            cancellation,
            Arc::clone(&counters),
            ParallelKind::Bootstrap,
        )
        .await;
        if outcome.result.is_err() && outcome.result != Err(LookupFailure::Cancelled) {
            saturating_increment(&counters.bootstrap_failures);
            if outcome.result == Err(LookupFailure::DeadlineExceeded) {
                return outcome;
            }
            return LookupOutcome::failure(LookupFailure::BootstrapExhausted);
        }
        return outcome;
    }

    let mut saw_timeout = false;
    for (position, &root_index) in roots.iter().enumerate() {
        if *cancellation.borrow() {
            return LookupOutcome::failure(LookupFailure::Cancelled);
        }
        if Instant::now() >= deadline {
            return LookupOutcome::failure(LookupFailure::DeadlineExceeded);
        }
        if position > 0 {
            saturating_increment(&counters.bootstrap_policy_fallbacks);
        }
        let root_work = match prepare_bootstrap_root_work(work, root_index, hostname, &counters) {
            Ok(root_work) => root_work,
            Err(error) => return LookupOutcome::failure(error),
        };
        let attempt_deadline = server_attempt_deadline(deadline, root_work.root.timeout);
        saturating_increment(&counters.bootstrap_root_attempts);
        let outcome = Box::pin(execute_bootstrap_root_work(
            root_work,
            attempt_deadline,
            cancellation.clone(),
            Arc::clone(&counters),
        ))
        .await;
        if outcome.result.is_ok() {
            return outcome;
        }
        if outcome.result == Err(LookupFailure::Cancelled) {
            return outcome;
        }
        if outcome.result == Err(LookupFailure::DeadlineExceeded) {
            saw_timeout = true;
            if Instant::now() >= deadline {
                saturating_increment(&counters.bootstrap_failures);
                return outcome;
            }
        }
    }
    saturating_increment(&counters.bootstrap_failures);
    LookupOutcome::failure(if saw_timeout {
        LookupFailure::DeadlineExceeded
    } else {
        LookupFailure::BootstrapExhausted
    })
}

pub(super) async fn select_parallel_outcome(
    mut futures: Vec<Option<ServerQueryFuture>>,
    policy_ids: Vec<u32>,
    deadline: Instant,
    cancellation: watch::Receiver<bool>,
    counters: Arc<SharedCounters>,
    kind: ParallelKind,
) -> LookupOutcome {
    let mut results = (0..futures.len()).map(|_| None).collect::<Vec<_>>();
    let arbiter_cancellation = cancellation;
    let mut polled_once = false;
    let mut counted_fallback_boundary = 0_usize;

    std::future::poll_fn(move |context| {
        if *arbiter_cancellation.borrow() {
            return Poll::Ready(LookupOutcome::failure(LookupFailure::Cancelled));
        }
        if !polled_once && Instant::now() >= deadline {
            return Poll::Ready(LookupOutcome::failure(LookupFailure::DeadlineExceeded));
        }
        polled_once = true;

        for (future, slot) in futures.iter_mut().zip(results.iter_mut()) {
            let Some(pending) = future.as_mut() else {
                continue;
            };
            if let Poll::Ready(outcome) = pending.as_mut().poll(context) {
                *slot = Some(outcome);
                *future = None;
            }
        }

        if *arbiter_cancellation.borrow() {
            return Poll::Ready(LookupOutcome::failure(LookupFailure::Cancelled));
        }
        let deadline_reached = Instant::now() >= deadline;
        let mut group_start = 0_usize;
        while group_start < results.len() {
            let start_policy = policy_ids.get(group_start).copied();
            let mut group_end = group_start + 1;
            while group_end < results.len()
                && policy_ids.get(group_end).copied() == start_policy
            {
                group_end += 1;
            }
            if let Some(group) = results.get_mut(group_start..group_end) {
                if let Some(winner) = group
                    .iter_mut()
                    .find(|slot| slot.as_ref().is_some_and(|outcome| outcome.result.is_ok()))
                    && let Some(outcome) = winner.take()
                {
                    return Poll::Ready(outcome);
                }
                if group.iter().all(Option::is_some) {
                    group_start = group_end;
                    if group_start < results.len() && group_start > counted_fallback_boundary {
                        saturating_increment(match kind {
                            ParallelKind::Application => &counters.policy_fallbacks,
                            ParallelKind::Bootstrap => &counters.bootstrap_policy_fallbacks,
                        });
                        counted_fallback_boundary = group_start;
                    }
                    continue;
                }
            }
            return if deadline_reached {
                Poll::Ready(LookupOutcome::failure(LookupFailure::DeadlineExceeded))
            } else {
                Poll::Pending
            };
        }

        let preferred = results
            .iter()
            .position(|result| {
                result
                    .as_ref()
                    .is_some_and(|outcome| outcome.result == Err(LookupFailure::Cancelled))
            })
            .or_else(|| {
                results.iter().position(|result| {
                    result.as_ref().is_some_and(|outcome| {
                        outcome.result == Err(LookupFailure::DeadlineExceeded)
                    })
                })
            })
            .unwrap_or(0);
        Poll::Ready(
            results
                .get_mut(preferred)
                .and_then(Option::take)
                .unwrap_or_else(|| LookupOutcome::failure(LookupFailure::EmptyResponse)),
        )
    })
    .await
}

/// Interleaves DNS resolver endpoints per RFC 8305 §4 and `dial.ipStrategy`.
pub(super) fn order_happy_eyeballs_endpoints(
    endpoints: &[SocketAddr],
    strategy: Option<weneed_config_adapter::NativeDnsIpStrategy>,
    interleave: usize,
) -> Vec<SocketAddr> {
    use weneed_config_adapter::NativeDnsIpStrategy;

    let mut deduped = Vec::with_capacity(endpoints.len());
    for &addr in endpoints {
        if !deduped.contains(&addr) {
            deduped.push(addr);
        }
    }
    match strategy {
        Some(NativeDnsIpStrategy::Ipv4Only) => {
            deduped.retain(|addr| addr.ip().to_canonical().is_ipv4());
            return deduped;
        }
        Some(NativeDnsIpStrategy::Ipv6Only) => {
            deduped.retain(|addr| addr.ip().to_canonical().is_ipv6());
            return deduped;
        }
        _ => {}
    }

    let mut v4s = std::collections::VecDeque::new();
    let mut v6s = std::collections::VecDeque::new();
    for addr in deduped {
        if addr.ip().to_canonical().is_ipv6() {
            v6s.push_back(addr);
        } else {
            v4s.push_back(addr);
        }
    }

    let prefer_v6 = match strategy {
        Some(NativeDnsIpStrategy::PreferIpv4) => false,
        Some(NativeDnsIpStrategy::PreferIpv6) => true,
        _ => endpoints
            .first()
            .is_some_and(|first| first.ip().to_canonical().is_ipv6()),
    };

    let (mut primary, mut secondary) = if prefer_v6 { (v6s, v4s) } else { (v4s, v6s) };
    if interleave == 0 {
        let mut out = Vec::with_capacity(primary.len() + secondary.len());
        out.extend(primary);
        out.extend(secondary);
        return out;
    }

    let step = interleave.max(1);
    let mut out = Vec::with_capacity(primary.len() + secondary.len());
    while !primary.is_empty() || !secondary.is_empty() {
        for _ in 0..step {
            if let Some(addr) = primary.pop_front() {
                out.push(addr);
            } else {
                break;
            }
        }
        if let Some(addr) = secondary.pop_front() {
            out.push(addr);
        }
    }
    out
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct HappyEyeballsParams {
    pub(super) delay_ms: u64,
    pub(super) max_concurrent_try: usize,
}

#[derive(Default)]
struct EndpointFailureState {
    first_error: Option<LookupFailure>,
    first_metadata: Option<FrontendDnsMetadata>,
    first_expiry: Option<Instant>,
    saw_timeout: bool,
}

impl EndpointFailureState {
    fn record(&mut self, outcome: &LookupOutcome) {
        if let Some(error) = outcome.result.as_ref().err().copied() {
            if self.first_error.is_none() {
                self.first_metadata = Some(outcome.metadata.clone());
                self.first_expiry = outcome.observed_expiry;
            }
            self.first_error.get_or_insert(error);
        }
    }

    fn into_outcome(self) -> LookupOutcome {
        let first_error = self.first_error.unwrap_or(LookupFailure::Network);
        LookupOutcome::failure(if self.saw_timeout {
            LookupFailure::DeadlineExceeded
        } else if first_error == LookupFailure::DohAlternateEndpoint {
            LookupFailure::Network
        } else {
            first_error
        })
        .with_metadata(self.first_metadata.unwrap_or_default())
        .with_expiry(self.first_expiry)
    }
}

fn is_cacheable_negative_outcome(server: &PreparedServer, outcome: &LookupOutcome) -> bool {
    server.flags.contains(PreparedServerFlags::CACHE_NEGATIVE)
        && matches!(
            outcome.result,
            Err(LookupFailure::ResponseCode(3) | LookupFailure::EmptyResponse)
        )
        && !outcome.cache_actions.is_empty()
}

async fn execute_single_endpoint_attempt(
    work: &ServerWork,
    server: &PreparedServer,
    endpoint: SocketAddr,
    endpoint_deadline: Instant,
    cancellation: watch::Receiver<bool>,
    counters: Arc<SharedCounters>,
) -> LookupOutcome {
    let outcome = if let Some(question) = work.records.as_ref() {
        Box::pin(execute_record_question(
            question.clone(),
            endpoint,
            endpoint_deadline,
            cancellation,
            Arc::clone(&counters),
        ))
        .await
    } else {
        let (v4_result, v6_result) = tokio::join!(
            execute_family_work(
                work.v4.clone(),
                endpoint,
                endpoint_deadline,
                cancellation.clone(),
                Arc::clone(&counters),
            ),
            execute_family_work(
                work.v6.clone(),
                endpoint,
                endpoint_deadline,
                cancellation,
                Arc::clone(&counters),
            ),
        );
        let combined = combine_family_results(v4_result, v6_result);
        if is_cacheable_negative_outcome(server, &combined) {
            return combined;
        }
        apply_server_filters(server, combined, &counters)
    };
    enforce_domain_doh_replay_boundary(work.endpoint_failover, outcome)
}

#[allow(
    clippy::too_many_lines,
    reason = "Happy Eyeballs coordinator manages staggered candidate launches, cancellation, and serial degradation under capacity limits in one linear select loop"
)]
async fn execute_server_work_happy_eyeballs(
    work: ServerWork,
    server: PreparedServer,
    endpoints: Vec<SocketAddr>,
    deadline: Instant,
    mut cancellation: watch::Receiver<bool>,
    counters: Arc<SharedCounters>,
    params: HappyEyeballsParams,
) -> LookupOutcome {
    let stagger = Duration::from_millis(params.delay_ms.max(1));
    let mut max_concurrent = params.max_concurrent_try.max(1);
    let (race_cancel_tx, race_cancel_rx) = watch::channel(*cancellation.borrow());
    let mut queue = std::collections::VecDeque::from(endpoints);
    let mut jobs: tokio::task::JoinSet<(SocketAddr, bool, LookupOutcome)> =
        tokio::task::JoinSet::new();
    let mut next_launch_at: Option<Instant> = None;
    let mut failures = EndpointFailureState::default();

    let spawn_next = |jobs: &mut tokio::task::JoinSet<(SocketAddr, bool, LookupOutcome)>,
                      queue: &mut std::collections::VecDeque<SocketAddr>|
     -> bool {
        let Some(endpoint) = queue.pop_front() else {
            return false;
        };
        let is_staggered = !jobs.is_empty();
        let work_cloned = work.clone().with_staggered_probe(is_staggered);
        let server_cloned = server.clone();
        let cancel_rx = race_cancel_rx.clone();
        let counters_cloned = Arc::clone(&counters);
        jobs.spawn(async move {
            let outcome = Box::pin(execute_single_endpoint_attempt(
                &work_cloned,
                &server_cloned,
                endpoint,
                deadline,
                cancel_rx,
                counters_cloned,
            ))
            .await;
            (endpoint, is_staggered, outcome)
        });
        true
    };

    if spawn_next(&mut jobs, &mut queue) && !queue.is_empty() && max_concurrent > 1 {
        next_launch_at = Some(Instant::now() + stagger);
    }

    while !jobs.is_empty() {
        let sleep_until =
            next_launch_at.filter(|_| !queue.is_empty() && jobs.len() < max_concurrent);
        tokio::select! {
            biased;
            changed = cancellation.changed() => {
                if changed.is_err() || *cancellation.borrow() {
                    let _ = race_cancel_tx.send(true);
                    jobs.shutdown().await;
                    return LookupOutcome::failure(LookupFailure::Cancelled);
                }
            }
            joined = jobs.join_next() => {
                let Some(joined) = joined else { break; };
                let (endpoint, is_staggered, outcome) = match joined {
                    Ok(item) => item,
                    Err(_) => (
                        SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
                        false,
                        LookupOutcome::failure(LookupFailure::Network),
                    ),
                };
                if outcome.result.is_ok()
                    || is_cacheable_negative_outcome(&server, &outcome)
                    || outcome.result == Err(LookupFailure::Cancelled)
                {
                    let _ = race_cancel_tx.send(true);
                    jobs.shutdown().await;
                    return outcome;
                }
                if is_staggered && outcome.result == Err(LookupFailure::QueueFull) {
                    // Staggered probe hit QuicMemoryLimit / socket capacity while an earlier
                    // candidate was in flight: preserve active candidate(s), re-queue this
                    // endpoint for serial fallback, and degrade concurrency to 1.
                    max_concurrent = 1;
                    next_launch_at = None;
                    queue.push_front(endpoint);
                    if jobs.is_empty() {
                        spawn_next(&mut jobs, &mut queue);
                    }
                    continue;
                }
                if outcome.result == Err(LookupFailure::DeadlineExceeded) {
                    failures.saw_timeout = true;
                    if Instant::now() >= deadline {
                        let _ = race_cancel_tx.send(true);
                        jobs.shutdown().await;
                        return outcome;
                    }
                }
                failures.record(&outcome);
                if !queue.is_empty() {
                    saturating_increment(&counters.endpoint_failovers);
                    if jobs.len() < max_concurrent && spawn_next(&mut jobs, &mut queue) {
                        next_launch_at = (!queue.is_empty() && max_concurrent > 1)
                            .then(|| Instant::now() + stagger);
                    }
                }
            }
            () = async {
                if let Some(at) = sleep_until {
                    tokio::time::sleep_until(at.into()).await;
                } else {
                    std::future::pending::<()>().await;
                }
            } => {
                next_launch_at = None;
                if jobs.len() < max_concurrent && spawn_next(&mut jobs, &mut queue) {
                    saturating_increment(&counters.endpoint_failovers);
                    next_launch_at = (!queue.is_empty() && max_concurrent > 1)
                        .then(|| Instant::now() + stagger);
                }
            }
        }
    }

    let _ = race_cancel_tx.send(true);
    jobs.shutdown().await;
    failures.into_outcome()
}

const DEFAULT_QUIC_HAPPY_EYEBALLS_MAX_CANDIDATES: usize = 4;

pub(super) fn resolve_happy_eyeballs_plan(
    endpoints: &[SocketAddr],
    native_srv: &weneed_config_adapter::NativeDnsServer,
    is_quic_transport: bool,
) -> Option<(Vec<SocketAddr>, HappyEyeballsParams)> {
    let explicit = native_srv.happy_eyeballs();
    let (he_enabled, delay_ms, interleave, max_concurrent_try) =
        explicit.unwrap_or(if is_quic_transport {
            (true, 300, 1, 2)
        } else {
            (true, 300, 1, 4)
        });
    if !he_enabled {
        return None;
    }
    let mut ordered =
        order_happy_eyeballs_endpoints(endpoints, native_srv.dial_ip_strategy(), interleave);
    if is_quic_transport && explicit.is_none() {
        ordered.truncate(DEFAULT_QUIC_HAPPY_EYEBALLS_MAX_CANDIDATES);
    }
    if ordered.len() <= 1 {
        return None;
    }
    Some((
        ordered,
        HappyEyeballsParams {
            delay_ms,
            max_concurrent_try,
        },
    ))
}

pub(super) async fn execute_server_work(
    work: ServerWork,
    server: PreparedServer,
    deadline: Instant,
    cancellation: watch::Receiver<bool>,
    counters: Arc<SharedCounters>,
) -> LookupOutcome {
    if work.v4.is_none() && work.v6.is_none() && work.records.is_none() {
        // Keep the legacy per-server empty-result category while distinguishing
        // policy suppression from a hosts/upstream response for the frontend.
        return LookupOutcome::failure(LookupFailure::EmptyResponse).with_metadata(
            FrontendDnsMetadata {
                source: FrontendDnsSource::Policy,
                ..FrontendDnsMetadata::default()
            },
        );
    }
    if work.endpoints.len() > 1
        && work.endpoint_failover == EndpointFailover::General
        && let Some(native_srv) = server.native_server.as_ref()
    {
        #[cfg(any(feature = "transport-quic", feature = "transport-xhttp-h3"))]
        let is_quic_transport = server.transport.over_quic();
        #[cfg(not(any(feature = "transport-quic", feature = "transport-xhttp-h3")))]
        let is_quic_transport = false;
        if let Some((ordered, params)) =
            resolve_happy_eyeballs_plan(&work.endpoints, native_srv, is_quic_transport)
        {
            return Box::pin(execute_server_work_happy_eyeballs(
                work,
                server,
                ordered,
                deadline,
                cancellation,
                counters,
                params,
            ))
            .await;
        }
    }
    let mut failures = EndpointFailureState::default();
    for (position, endpoint) in work.endpoints.iter().copied().enumerate() {
        let endpoint_deadline = endpoint_attempt_deadline(
            Instant::now(),
            deadline,
            work.endpoints.len().saturating_sub(position),
        );
        let outcome = Box::pin(execute_single_endpoint_attempt(
            &work,
            &server,
            endpoint,
            endpoint_deadline,
            cancellation.clone(),
            Arc::clone(&counters),
        ))
        .await;
        if is_cacheable_negative_outcome(&server, &outcome)
            || outcome.result.is_ok()
            || outcome.result == Err(LookupFailure::Cancelled)
        {
            return outcome;
        }
        if outcome.result == Err(LookupFailure::DohAlternateEndpoint) && Instant::now() >= deadline
        {
            return LookupOutcome::failure(LookupFailure::DeadlineExceeded);
        }
        if work.endpoint_failover == EndpointFailover::DohPreBodyOnly
            && outcome.result != Err(LookupFailure::DohAlternateEndpoint)
        {
            return outcome;
        }
        if outcome.result == Err(LookupFailure::DeadlineExceeded) {
            failures.saw_timeout = true;
            if Instant::now() >= deadline {
                return outcome;
            }
        }
        failures.record(&outcome);
        if position + 1 < work.endpoints.len() {
            saturating_increment(&counters.endpoint_failovers);
        }
    }
    failures.into_outcome()
}

pub(super) fn enforce_domain_doh_replay_boundary(
    endpoint_failover: EndpointFailover,
    outcome: LookupOutcome,
) -> LookupOutcome {
    if endpoint_failover == EndpointFailover::DohPreBodyOnly
        && outcome.result == Err(LookupFailure::DohGenerationMismatch)
    {
        LookupOutcome::failure(LookupFailure::DohReplayUnsafe)
    } else {
        outcome
    }
}

pub(super) async fn execute_family_work(
    work: Option<FamilyWork>,
    endpoint: SocketAddr,
    deadline: Instant,
    cancellation: watch::Receiver<bool>,
    counters: Arc<SharedCounters>,
) -> FamilyResult {
    match work {
        Some(work) => {
            Box::pin(execute_family_query(
                work,
                endpoint,
                deadline,
                cancellation,
                counters,
            ))
            .await
        }
        None => FamilyResult::not_requested(),
    }
}

