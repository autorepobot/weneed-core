// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::*;

#[derive(Clone, Debug)]
pub(super) struct ParsedDnsResponse {
    pub(super) truncated: bool,
    pub(super) addresses: Vec<IpAddr>,
    pub(super) ttl: Duration,
    pub(super) negative_ttl: Option<Duration>,
    pub(super) doh_generation: Option<u64>,
    pub(super) cnames: Vec<FrontendCname>,
    pub(super) rcode: u16,
    pub(super) records: Option<wire_records::RecordResponse>,
}

impl ParsedDnsResponse {
    pub(super) fn lookup_failure(&self) -> Option<LookupFailure> {
        if self.records.is_some() {
            None
        } else if self.rcode != 0 {
            Some(failure_for_rcode(self.rcode))
        } else if !self.truncated && self.addresses.is_empty() {
            Some(LookupFailure::EmptyResponse)
        } else {
            None
        }
    }

    pub(super) fn addresses_required(self) -> Result<Self, LookupFailure> {
        self.lookup_failure().map_or(Ok(self), Err)
    }
}

pub(super) fn build_dns_query(domain: &str, family: QueryFamily, id: u16) -> Result<DnsQuery, LookupFailure> {
    let domain = canonical_domain(domain)?;
    let mut bytes = Vec::with_capacity(12 + domain.len() + 6);
    bytes.extend_from_slice(&id.to_be_bytes());
    bytes.extend_from_slice(&0x0100_u16.to_be_bytes());
    bytes.extend_from_slice(&1_u16.to_be_bytes());
    bytes.extend_from_slice(&0_u16.to_be_bytes());
    bytes.extend_from_slice(&0_u16.to_be_bytes());
    bytes.extend_from_slice(&0_u16.to_be_bytes());
    encode_name(&domain, &mut bytes)?;
    bytes.extend_from_slice(&family.qtype().to_be_bytes());
    bytes.extend_from_slice(&1_u16.to_be_bytes());
    if bytes.len() > 512 {
        return Err(LookupFailure::InvalidDomain);
    }
    Ok(DnsQuery {
        id,
        kind: DnsQueryKind::Address(family),
        domain,
        bytes,
    })
}

pub(super) fn encode_name(domain: &str, output: &mut Vec<u8>) -> Result<(), LookupFailure> {
    for label in domain.split('.') {
        let length = u8::try_from(label.len()).map_err(|_| LookupFailure::InvalidDomain)?;
        if length == 0 || length > 63 {
            return Err(LookupFailure::InvalidDomain);
        }
        output.push(length);
        output.extend_from_slice(label.as_bytes());
    }
    output.push(0);
    Ok(())
}

fn effective_edns_capability(
    caps: &Arc<Mutex<EdnsCapabilityRegistry>>,
    unix_path: Option<&str>,
    endpoint: SocketAddr,
    resolver_scope: Option<crate::ResolverScope>,
) -> EffectiveEdnsCapability {
    let mut guard = lock_recover(caps);
    match unix_path {
        Some(path) => guard.effective_for_unix(path, resolver_scope),
        None => guard.effective_for_endpoint(endpoint, resolver_scope),
    }
}

fn maybe_pre_downgrade_no_opt(question: &mut QuestionWork, endpoint: SocketAddr) -> (bool, bool) {
    let simple_edns_eligible = question
        .query
        .as_ref()
        .is_ok_and(DnsQuery::is_simple_edns_downgrade_eligible);
    let mut pre_downgraded_no_opt = false;
    if simple_edns_eligible
        && let Some(caps) = question.edns_caps.as_ref()
        && effective_edns_capability(
            caps,
            question.extra.unix_path.as_deref(),
            endpoint,
            question.resolver_scope,
        ) == EffectiveEdnsCapability::NoOpt
    {
        pre_downgraded_no_opt = true;
        let current_query =
            std::mem::replace(&mut question.query, Err(LookupFailure::MalformedResponse));
        question.query = match (current_query, question.random.as_ref()) {
            (Ok(q), Some(random)) => q.without_opt(random, question.transport.fixed_dns_id()),
            (other, _) => other,
        };
    }
    (simple_edns_eligible, pre_downgraded_no_opt)
}

fn maybe_wrap_post_downgrade_no_opt(
    key: &mut CacheKey,
    pre_downgraded_no_opt: bool,
    simple_edns_eligible: bool,
    caps_ref: Option<&Arc<Mutex<EdnsCapabilityRegistry>>>,
    unix_path: Option<&str>,
    endpoint: SocketAddr,
    resolver_scope: Option<crate::ResolverScope>,
) {
    if !pre_downgraded_no_opt
        && simple_edns_eligible
        && caps_ref.is_some_and(|caps| {
            effective_edns_capability(caps, unix_path, endpoint, resolver_scope)
                == EffectiveEdnsCapability::NoOpt
        })
        && !matches!(key.server, CacheServerIdentity::NoOpt(_))
    {
        let prev = std::mem::replace(
            &mut key.server,
            CacheServerIdentity::Literal {
                transport: PreparedDnsTransport::Classic,
                endpoint,
            },
        );
        key.server = CacheServerIdentity::NoOpt(Box::new(prev));
    }
}

#[derive(Clone, Copy)]
struct FamilyCachePolicy {
    disable_cache: bool,
    cache_not_after: Option<Instant>,
    cache_negative: bool,
    tls_auth_gen: Option<u64>,
}

fn build_family_upstream_result(
    policy: FamilyCachePolicy,
    key: CacheKey,
    endpoint: SocketAddr,
    parsed: ParsedDnsResponse,
    observed: Instant,
    flight_allows_cache_write: bool,
) -> FamilyResult {
    let allow_cache_store = !policy.disable_cache || flight_allows_cache_write;
    let failure = parsed.lookup_failure();
    let metadata = FrontendDnsMetadata {
        cnames: parsed.cnames,
        source: FrontendDnsSource::Upstream,
        server: Some(endpoint),
        raw_observed_expiry: observed.checked_add(parsed.ttl),
        tls_auth_gen: policy.tls_auth_gen,
        ..FrontendDnsMetadata::default()
    };
    let ttl = if policy.cache_negative {
        parsed.negative_ttl.unwrap_or(parsed.ttl)
    } else {
        parsed.ttl
    };
    let mut expires = observed
        .checked_add(ttl.min(CACHE_TTL_CAP))
        .unwrap_or(observed + CACHE_TTL_CAP);
    if let Some(not_after) = policy.cache_not_after {
        expires = expires.min(not_after);
    }
    if let Some(failure) = failure {
        let action = (matches!(parsed.rcode, 0 | 3)
            && policy.cache_negative
            && allow_cache_store
            && parsed.negative_ttl.is_some()
            && expires > observed)
            .then(|| CacheAction::InsertEntry {
                key,
                entry: CacheEntry {
                    result: Err(failure),
                    expires,
                    metadata: metadata.clone(),
                },
            });
        return FamilyResult {
            action,
            metadata,
            observed_expiry: Some(expires),
            ..FamilyResult::failure(failure)
        };
    }
    let action = (matches!(parsed.rcode, 0 | 3)
        && allow_cache_store
        && !parsed.ttl.is_zero()
        && expires > observed)
        .then(|| CacheAction::Insert {
            key,
            addresses: parsed.addresses.clone(),
            expires,
            metadata: metadata.clone(),
        });
    FamilyResult::success(
        parsed.addresses,
        action,
        Some(expires),
        parsed.doh_generation,
    )
    .with_metadata(metadata)
}

#[allow(
    clippy::too_many_lines,
    reason = "runs one address-family DNS query with EDNS Unix/IP capability downgrade, retries, and TCP fallback"
)]
pub(super) async fn execute_family_query(
    mut work: FamilyWork,
    endpoint: SocketAddr,
    deadline: Instant,
    cancellation: watch::Receiver<bool>,
    counters: Arc<SharedCounters>,
) -> FamilyResult {
    if let Ok(DnsQuery { kind: DnsQueryKind::Record(question), .. }) = &work.question.query {
        let record = RecordWork { key: question.cache_key(), question: work.question, cache: work.cache };
        return FamilyResult::from_record(
            Box::pin(execute_record_question(
                record,
                endpoint,
                deadline,
                cancellation,
                counters,
            ))
            .await,
        );
    }
    let doh_endpoint = match prepare_question_doh_endpoint(&work.question, endpoint) {
        Ok(context) => context,
        Err(error) => return FamilyResult::failure(error),
    };
    let (simple_edns_eligible, pre_downgraded_no_opt) =
        maybe_pre_downgrade_no_opt(&mut work.question, endpoint);
    if let Err(error) = &work.question.query {
        return FamilyResult::failure(*error);
    }
    let mut key = match work.cache.key(
        CacheQuestion::Address(work.family),
        endpoint,
        work.question.resolver_scope,
        doh_endpoint.as_ref(),
    ) {
        Ok(key) => key,
        Err(error) => return FamilyResult::failure(error),
    };
    if pre_downgraded_no_opt {
        key.server = CacheServerIdentity::NoOpt(Box::new(key.server));
    }
    let now = Instant::now();
    if let Some((cached_key, entry)) = work.cache.hit(&key, now) {
        let refresh = work.cache.refresh_hit(entry, now);
        let mut result = FamilyResult::from_cache(cached_key.clone(), entry);
        if refresh {
            result.action = Some(CacheAction::Refresh(Box::new(CacheRefresh {
                key,
                cached_key,
                endpoint,
                work: RefreshQuestion::Address(work),
            })));
        }
        return result;
    }
    let caps_ref = work.question.edns_caps.clone();
    let unix_path_ref = work.question.extra.unix_path.clone();
    let resolver_scope = work.question.resolver_scope;
    let cache_policy = FamilyCachePolicy {
        disable_cache: work.cache.disable_cache,
        cache_not_after: work.cache.cache_not_after,
        cache_negative: work.cache_negative,
        tls_auth_gen: work.cache.tls_auth_gen.as_ref().map(|(_, snap)| *snap),
    };
    let result = Box::pin(exchange_cached_question(
        work.question,
        &work.cache,
        &key,
        CachedExchangeCall {
            endpoint,
            deadline,
            cancellation,
            counters,
            doh_endpoint,
        },
    ))
    .await;
    match result {
        Ok((parsed, observed, flight_allows_cache_write)) => {
            maybe_wrap_post_downgrade_no_opt(
                &mut key,
                pre_downgraded_no_opt,
                simple_edns_eligible,
                caps_ref.as_ref(),
                unix_path_ref.as_deref(),
                endpoint,
                resolver_scope,
            );
            let stale_tls_auth = work.cache.is_tls_auth_stale();
            let effective_policy = FamilyCachePolicy {
                disable_cache: cache_policy.disable_cache || stale_tls_auth,
                ..cache_policy
            };
            build_family_upstream_result(
                effective_policy,
                key,
                endpoint,
                parsed,
                observed,
                flight_allows_cache_write && !stale_tls_auth,
            )
        }
        Err(error) => FamilyResult::failure(error).with_metadata(FrontendDnsMetadata {
            source: FrontendDnsSource::Upstream,
            server: Some(endpoint),
            ..FrontendDnsMetadata::default()
        }),
    }
}

struct CachedExchangeCall {
    endpoint: SocketAddr,
    deadline: Instant,
    cancellation: watch::Receiver<bool>,
    counters: Arc<SharedCounters>,
    doh_endpoint: Option<DohEndpointQueryContext>,
}

async fn exchange_cached_question(
    mut work: QuestionWork,
    cache: &QueryCacheWork,
    key: &CacheKey,
    call: CachedExchangeCall,
) -> Result<(ParsedDnsResponse, Instant, bool), LookupFailure> {
    let CachedExchangeCall {
        endpoint,
        deadline,
        cancellation,
        counters,
        doh_endpoint,
    } = call;
    let simple = work.query.as_ref().is_ok_and(|query| {
        !matches!(&query.kind, DnsQueryKind::Record(record) if record.non_simple)
    });
    let Some((shared, maximum)) = cache.shared_queries.as_ref().filter(|_| simple) else {
        let response = Box::pin(exchange_network_question(
            work,
            endpoint,
            deadline,
            None,
            cancellation,
            counters,
            doh_endpoint.as_ref(),
        ))
        .await?;
        return Ok((response, Instant::now(), !cache.disable_cache));
    };
    if *cancellation.borrow() || work.network_cancellation.is_cancelled() {
        return Err(LookupFailure::Cancelled);
    }
    let now = Instant::now();
    if now >= deadline {
        return Err(LookupFailure::DeadlineExceeded);
    }
    let worker_deadline = deadline.max(now.checked_add(*maximum).unwrap_or(deadline));
    let network_cancellation = work.network_cancellation.clone();
    let evidence = work.path_evidence.take();
    let allow_cache_write = !cache.disable_cache;
    let query = shared.join_with_options(
        key,
        worker_deadline,
        allow_cache_write,
        cache.refresh,
        |transport_evidence, stopped, flight_deadline| async move {
            work.path_evidence = Some(transport_evidence);
            Box::pin(exchange_network_question(
                work,
                endpoint,
                worker_deadline,
                Some(flight_deadline),
                stopped,
                counters,
                doh_endpoint.as_ref(),
            ))
            .await
            .map(|response| (response, Instant::now()))
        },
    );
    let permit = query.register_cache_permit(allow_cache_write);
    let answer = query.answer(deadline, cancellation, &network_cancellation).await;
    if let Some(evidence) = evidence
        && query.has_started()
        && (answer.is_ok() || (answer.as_ref().err() == Some(&LookupFailure::DeadlineExceeded)
            && Arc::strong_count(&query) == 1))
    {
        evidence.started();
        if let Ok(answer) = answer.as_ref() {
            evidence.completed(answer.as_ref().as_ref().map(|_| ()).map_err(|error| *error));
        }
    }
    let arc_ans = answer?;
    if let Some(p) = permit {
        let _ = p.keep_for_commit();
    }
    let can_cache = query.any_active_cache_writer();
    let (parsed, observed) = arc_ans.as_ref().clone()?;
    Ok((parsed, observed, can_cache))
}

#[allow(
    clippy::too_many_lines,
    reason = "executes one network DNS exchange with EDNS Unix/IP downgrade tracking and bounded TCP fallback"
)]
pub(super) async fn exchange_network_question(
    work: QuestionWork,
    endpoint: SocketAddr,
    deadline: Instant,
    mut flight_deadline: Option<singleflight::FlightDeadline>,
    cancellation: watch::Receiver<bool>,
    counters: Arc<SharedCounters>,
    doh_endpoint: Option<&DohEndpointQueryContext>,
) -> Result<ParsedDnsResponse, LookupFailure> {
    let query = work.query?;
    let transport = match work.native_client.as_ref() {
        Some(native::Client::Tcp(client)) => EndpointQueryTransport::TcpNative(client),
        Some(native::Client::Http2(client)) => EndpointQueryTransport::Http2Native(client),
        Some(native::Client::Http1(client)) => EndpointQueryTransport::Http1Native(client),
        #[cfg(any(feature = "transport-quic", feature = "transport-xhttp-h3"))]
        Some(native::Client::Doq(client)) => EndpointQueryTransport::DoqNative(client),
        #[cfg(feature = "transport-xhttp-h3")]
        Some(native::Client::Doh3(client)) => EndpointQueryTransport::Doh3Native(client),
        None => EndpointQueryTransport::prepare(
            work.transport,
            work.remote_dispatcher.as_deref(),
            work.remote_binding.as_ref(),
            doh_endpoint,
        )?,
    };
    let effective_deadline = flight_deadline
        .as_ref()
        .map_or(deadline, |fd| deadline.max(fd.current()));
    let make_io = |dl| EndpointQueryIo {
        deadline: dl,
        cancellation: cancellation.clone(),
        counters: Arc::clone(&counters),
        platform: &work.platform,
        network_cancellation: &work.network_cancellation,
        resolver_scope: work.resolver_scope,
        extra: Some(&work.extra),
    };
    if let Some(evidence) = work.path_evidence.as_ref()
        && !*cancellation.borrow()
        && !work.network_cancellation.is_cancelled()
        && Instant::now() < effective_deadline
    {
        evidence.started();
    }
    let authenticated = transport.uses_authenticated_tls();
    let simple_downgrade = query.is_simple_edns_downgrade_eligible();
    let flight_deadline_read = flight_deadline.clone();
    let mut attempt_fut = Box::pin(async {
        let io = make_io(effective_deadline);
        let mut res = match work.retries.as_ref() {
            Some(retries) => Box::pin(retries.query(transport, query.clone(), endpoint, io)).await,
            None => Box::pin(query_server_endpoint(transport, &query, endpoint, io)).await,
        };
        if simple_downgrade
            && let Ok(ref parsed) = res
        {
            let wire_rcode = parsed.records.as_ref().map_or(parsed.rcode, |r| r.rcode);
            if matches!(wire_rcode, 1 | 4 | 16)
                && Instant::now() < effective_deadline
            {
                if let Some(caps) = work.edns_caps.as_ref() {
                    let mut guard = lock_recover(caps);
                    if let Some(path) = work.extra.unix_path.as_deref() {
                        guard.mark_unix_no_opt(path, work.resolver_scope);
                    } else {
                        guard.mark_endpoint_no_opt(endpoint, work.resolver_scope);
                    }
                }
                if let Some(random) = work.random.as_ref()
                    && let Ok(stripped) = query.without_opt(random, work.transport.fixed_dns_id())
                {
                    let retry_dl = flight_deadline_read
                        .as_ref()
                        .map_or(effective_deadline, |fd| effective_deadline.max(fd.current()));
                    let retry_io = make_io(retry_dl);
                    res = match work.retries.as_ref() {
                        Some(retries) => {
                            Box::pin(retries.query(transport, stripped, endpoint, retry_io)).await
                        }
                        None => {
                            Box::pin(query_server_endpoint(transport, &stripped, endpoint, retry_io))
                                .await
                        }
                    };
                }
            }
        }
        res
    });
    let mut result = if let Some(ref mut fd) = flight_deadline {
        tokio::select! {
            biased;
            () = fd.wait() => Err(LookupFailure::DeadlineExceeded),
            res = &mut attempt_fut => res,
        }
    } else {
        attempt_fut.await
    };
    if authenticated
        && let Ok(parsed) = result.as_mut()
        && let Some(records) = parsed.records.as_mut()
    {
        records.authenticated_by_transport();
    }
    if let Some(evidence) = work.path_evidence.as_ref() {
        evidence.completed(result.as_ref().map(|_| ()).map_err(|error| *error));
    }
    result
}

pub(super) async fn execute_record_question(
    mut work: RecordWork,
    endpoint: SocketAddr,
    deadline: Instant,
    cancellation: watch::Receiver<bool>,
    counters: Arc<SharedCounters>,
) -> LookupOutcome {
    let doh = match prepare_question_doh_endpoint(&work.question, endpoint) {
        Ok(doh) => doh,
        Err(error) => return LookupOutcome::failure(error),
    };
    let (simple_edns_eligible, pre_downgraded_no_opt) =
        maybe_pre_downgrade_no_opt(&mut work.question, endpoint);
    let mut key = match work.cache.key(CacheQuestion::Record(work.key), endpoint, work.question.resolver_scope, doh.as_ref()) {
        Ok(key) => key,
        Err(error) => return LookupOutcome::failure(error),
    };
    if pre_downgraded_no_opt {
        key.server = CacheServerIdentity::NoOpt(Box::new(key.server));
    }
    let now = Instant::now();
    if let Some((cached_key, entry)) = work.cache.hit(&key, now) {
        let refresh = work.cache.refresh_hit(entry, now);
        let mut outcome = record_cache_hit(cached_key.clone(), entry);
        if refresh {
            outcome.cache_actions = vec![CacheAction::Refresh(Box::new(CacheRefresh {
                key, cached_key, endpoint, work: RefreshQuestion::Record(work),
            }))];
        }
        return outcome;
    }
    let caps_ref = work.question.edns_caps.clone();
    let unix_path_ref = work.question.extra.unix_path.clone();
    let resolver_scope = work.question.resolver_scope;
    let (parsed, flight_allows_cache_write) = match Box::pin(exchange_cached_question(
        work.question,
        &work.cache,
        &key,
        CachedExchangeCall {
            endpoint,
            deadline,
            cancellation,
            counters,
            doh_endpoint: doh,
        },
    ))
    .await
    {
        Ok((parsed, _, can_cache)) => (parsed, can_cache),
        Err(error) => return LookupOutcome::failure(error),
    };
    maybe_wrap_post_downgrade_no_opt(
        &mut key,
        pre_downgraded_no_opt,
        simple_edns_eligible,
        caps_ref.as_ref(),
        unix_path_ref.as_deref(),
        endpoint,
        resolver_scope,
    );
    let allow_cache_store = !work.cache.is_tls_auth_stale()
        && (!work.cache.disable_cache || flight_allows_cache_write);
    let Some(mut records) = parsed.records else {
        return LookupOutcome::failure(LookupFailure::MalformedResponse);
    };
    let addresses = std::mem::take(&mut records.addresses);
    let raw_expiry = records.cache_expiry(Duration::MAX);
    let expires = records.cache_expiry(CACHE_TTL_CAP)
        .map(|expiry| work.cache.cache_not_after.map_or(expiry, |bootstrap| expiry.min(bootstrap)));
    let metadata = FrontendDnsMetadata {
        records: Some(Arc::new(records)),
        source: FrontendDnsSource::Upstream,
        server: Some(endpoint),
        raw_observed_expiry: raw_expiry,
        tls_auth_gen: work.cache.tls_auth_gen.as_ref().map(|(_, snap)| *snap),
        ..FrontendDnsMetadata::default()
    };
    let cache_actions = expires
        .filter(|expiry| allow_cache_store && *expiry > Instant::now())
        .map(|expires| CacheAction::InsertEntry {
            key,
            entry: CacheEntry { result: Ok(addresses.clone().into_boxed_slice()), expires, metadata: metadata.clone() },
        }).into_iter().collect();
    LookupOutcome {
        result: Ok(addresses),
        cache_actions,
        bootstrap_actions: Vec::new(),
        observed_expiry: expires,
        bootstrap_source: None,
        doh_publication: None,
        metadata,
    }
}

pub(super) fn record_cache_hit(key: CacheKey, entry: &CacheEntry) -> LookupOutcome {
    let mut metadata = entry.metadata.clone();
    metadata.stale_hit = entry.expires <= Instant::now();
    metadata.source = FrontendDnsSource::Cache;
    LookupOutcome {
        result: entry.result.clone().map(<[IpAddr]>::into_vec),
        cache_actions: vec![CacheAction::Hit(key)],
        bootstrap_actions: Vec::new(),
        observed_expiry: Some(entry.expires),
        bootstrap_source: None,
        doh_publication: None,
        metadata,
    }
}

pub(super) fn dynamic_cache_question(
    query: ResolveQuery,
    effective_subnet: Option<weneed_routing_core::IpPrefix>,
    record: Option<&wire_records::RecordQuestion>,
) -> CacheQuestion {
    if let Some(rec) = record {
        let mut key = rec.cache_key();
        key.client_subnet = effective_subnet;
        if effective_subnet.is_some() {
            key.flags = key.flags.with(wire_records::RecordQueryFlags::EDNS, true);
        }
        return CacheQuestion::Record(key);
    }
    if effective_subnet.is_none() {
        if query == ResolveQuery::IPV4 {
            return CacheQuestion::Address(QueryFamily::Ipv4);
        }
        if query == ResolveQuery::IPV6 {
            return CacheQuestion::Address(QueryFamily::Ipv6);
        }
    }
    CacheQuestion::Record(wire_records::RecordCacheKey {
        kind: if query == ResolveQuery::BOTH {
            0
        } else if query == ResolveQuery::IPV4 {
            1
        } else {
            28
        },
        class: 1,
        flags: wire_records::RecordQueryFlags::empty()
            .with(wire_records::RecordQueryFlags::RECURSION_DESIRED, true)
            .with(
                wire_records::RecordQueryFlags::EDNS,
                effective_subnet.is_some(),
            ),
        client_subnet: effective_subnet,
    })
}

fn build_dynamic_singleflight_outcome(
    key: CacheKey,
    parsed: ParsedDnsResponse,
    observed: Instant,
    allow_cache_store: bool,
) -> LookupOutcome {
    let expiry = observed
        .checked_add(parsed.ttl.min(CACHE_TTL_CAP))
        .filter(|exp| *exp > observed);
    let metadata = FrontendDnsMetadata {
        cnames: parsed.cnames,
        records: parsed.records.map(Arc::new),
        source: FrontendDnsSource::Upstream,
        ..FrontendDnsMetadata::default()
    };
    let cache_actions = if allow_cache_store {
        expiry
            .map(|expires| CacheAction::InsertEntry {
                key,
                entry: CacheEntry {
                    result: Ok(parsed.addresses.clone().into_boxed_slice()),
                    expires,
                    metadata: metadata.clone(),
                },
            })
            .into_iter()
            .collect()
    } else {
        Vec::new()
    };
    LookupOutcome {
        result: Ok(parsed.addresses),
        cache_actions,
        bootstrap_actions: Vec::new(),
        observed_expiry: expiry,
        bootstrap_source: None,
        doh_publication: None,
        metadata,
    }
}

fn finalize_uncached_dynamic_outcome(
    key: CacheKey,
    mut raw: LookupOutcome,
    allow_cache_write: bool,
) -> LookupOutcome {
    if allow_cache_write
        && let (Ok(addresses), Some(expires)) = (&raw.result, raw.observed_expiry)
        && expires > Instant::now()
    {
        raw.cache_actions.push(CacheAction::InsertEntry {
            key,
            entry: CacheEntry {
                result: Ok(addresses.clone().into_boxed_slice()),
                expires,
                metadata: raw.metadata.clone(),
            },
        });
    }
    raw
}

pub(super) async fn run_dynamic_background_refresh(
    key: CacheKey,
    shared_queries: Option<(Arc<singleflight::Queries>, Duration)>,
    network_cancellation: CancellationToken,
    deadline: Instant,
    cancellation: watch::Receiver<bool>,
    query_fn: DynamicRefreshFn,
) -> Vec<CacheAction> {
    if let Some((shared, maximum)) = shared_queries {
        let now = Instant::now();
        let worker_deadline = deadline.max(now.checked_add(maximum).unwrap_or(deadline));
        let bg_cancel = cancellation.clone();
        let query = shared.join_with_options(
            &key,
            worker_deadline,
            true,
            true,
            |_evidence, _stopped, _flight_deadline| async move {
                let raw = query_fn(worker_deadline, bg_cancel).await;
                let now = Instant::now();
                let ttl = raw
                    .observed_expiry
                    .map_or(Duration::ZERO, |exp| exp.saturating_duration_since(now));
                let addresses = raw.result?;
                Ok((
                    ParsedDnsResponse {
                        truncated: false,
                        addresses,
                        ttl,
                        negative_ttl: None,
                        doh_generation: None,
                        cnames: raw.metadata.cnames,
                        rcode: raw.metadata.records.as_ref().map_or(0, |r| r.rcode),
                        records: raw.metadata.records.as_deref().cloned(),
                    },
                    now,
                ))
            },
        );
        let permit = query.register_cache_permit(true);
        let Ok(arc_ans) = query
            .answer(deadline, cancellation, &network_cancellation)
            .await
        else {
            return Vec::new();
        };
        if let Some(p) = permit {
            let _ = p.keep_for_commit();
        }
        match arc_ans.as_ref().clone() {
            Ok((parsed, observed)) => {
                build_dynamic_singleflight_outcome(key, parsed, observed, true).cache_actions
            }
            Err(_) => Vec::new(),
        }
    } else {
        let raw = query_fn(deadline, cancellation).await;
        finalize_uncached_dynamic_outcome(key, raw, true).cache_actions
    }
}

pub(super) struct DynamicResolverIdentity<'a> {
    pub(super) tag: &'a str,
    pub(super) identity_digest: [u8; 32],
    pub(super) generation: u64,
}

#[derive(Clone, Copy)]
pub(super) struct DynamicQueryParams {
    pub(super) effective_client_subnet: Option<weneed_routing_core::IpPrefix>,
    pub(super) policy: weneed_config_adapter::NativeDnsQueryPolicy,
}

#[allow(
    clippy::too_many_lines,
    reason = "dynamic resolver cache wrapper coordinates lookup, singleflight, optimistic refresh, and cache commit in one flow"
)]
pub(super) async fn execute_dynamic_with_cache<F, Fut>(
    view: &ExecutionView,
    identity: DynamicResolverIdentity<'_>,
    request: &native::NativeRequest,
    params: DynamicQueryParams,
    query_fn: F,
) -> LookupOutcome
where
    F: FnOnce(Instant, watch::Receiver<bool>) -> Fut + Send + 'static,
    Fut: Future<Output = LookupOutcome> + Send + 'static,
{
    let DynamicResolverIdentity {
        tag,
        identity_digest,
        generation,
    } = identity;
    let DynamicQueryParams {
        effective_client_subnet,
        policy,
    } = params;
    if *request.cancellation.borrow() || view.network_cancellation.is_cancelled() {
        return LookupOutcome::failure(LookupFailure::Cancelled);
    }
    let now = Instant::now();
    if now >= request.deadline {
        return LookupOutcome::failure(LookupFailure::DeadlineExceeded);
    }
    let question = dynamic_cache_question(
        request.query,
        effective_client_subnet,
        request.record.as_ref(),
    );
    let key = CacheKey {
        domain: Box::from(request.domain.as_str().to_ascii_lowercase()),
        question,
        server: CacheServerIdentity::Dynamic {
            tag: Box::from(tag),
            identity_digest,
            generation,
        },
        policy_id: 0,
        resolver_scope: view.resolver_scope,
    };
    let disable_cache = request.disable_cache || policy.disable_cache;
    let allow_optimistic = !policy.disable_optimistic;
    if !disable_cache
        && !request.force_refresh
        && let Some((cached_key, entry)) = view.answer_cache.entry(&key, now, allow_optimistic)
    {
        // The owner counts the cache action only after successful delivery.
        // A cancelled or discarded lookup must leave the hit counter untouched.
        let mut outcome = record_cache_hit(cached_key.clone(), entry);
        let needs_optimistic_refresh = allow_optimistic
            && matches!(
                view.answer_cache.expiry,
                NativeDnsCacheExpiry::Optimistic { .. }
            )
            && entry.expires <= now;
        if needs_optimistic_refresh {
            outcome.cache_actions = vec![CacheAction::Refresh(Box::new(CacheRefresh {
                key,
                cached_key,
                endpoint: SocketAddr::from(([0, 0, 0, 0], 0)),
                work: RefreshQuestion::Dynamic(DynamicRefreshWork {
                    platform: view.platform.clone(),
                    shared_queries: view.shared_queries.clone(),
                    network_cancellation: view.network_cancellation.clone(),
                    query_fn: Box::new(move |dl, cancel| Box::pin(query_fn(dl, cancel))),
                }),
            }))];
        } else if entry.result.is_err() {
            outcome.cache_actions = vec![CacheAction::HitNegative(cached_key)];
        }
        return outcome;
    }

    let allow_cache_write = !disable_cache;
    if let Some((shared, maximum)) = view.shared_queries.as_ref() {
        let worker_deadline = request
            .deadline
            .max(now.checked_add(*maximum).unwrap_or(request.deadline));
        let fg_cancel = request.cancellation.clone();
        let query = shared.join_with_options(
            &key,
            worker_deadline,
            allow_cache_write,
            request.force_refresh,
            |_evidence, _stopped, _flight_deadline| async move {
                let raw = query_fn(worker_deadline, fg_cancel).await;
                let now = Instant::now();
                let ttl = raw
                    .observed_expiry
                    .map_or(Duration::ZERO, |exp| exp.saturating_duration_since(now));
                let addresses = raw.result?;
                Ok((
                    ParsedDnsResponse {
                        truncated: false,
                        addresses,
                        ttl,
                        negative_ttl: None,
                        doh_generation: None,
                        cnames: raw.metadata.cnames,
                        rcode: raw.metadata.records.as_ref().map_or(0, |r| r.rcode),
                        records: raw.metadata.records.as_deref().cloned(),
                    },
                    now,
                ))
            },
        );
        let permit = query.register_cache_permit(allow_cache_write);
        let answer = query
            .answer(
                request.deadline,
                request.cancellation.clone(),
                &view.network_cancellation,
            )
            .await;
        let arc_ans = match answer {
            Ok(a) => a,
            Err(err) => return LookupOutcome::failure(err),
        };
        if let Some(p) = permit {
            let _ = p.keep_for_commit();
        }
        let can_cache = query.any_active_cache_writer();
        match arc_ans.as_ref().clone() {
            Ok((parsed, observed)) => {
                build_dynamic_singleflight_outcome(key, parsed, observed, !disable_cache || can_cache)
            }
            Err(err) => LookupOutcome::failure(err),
        }
    } else {
        let raw = query_fn(request.deadline, request.cancellation.clone()).await;
        finalize_uncached_dynamic_outcome(key, raw, allow_cache_write)
    }
}

pub(super) fn cache_server(
    identity: &CacheIdentitySeed,
    endpoint: SocketAddr,
    doh_endpoint: Option<&DohEndpointQueryContext>,
) -> Result<CacheServerIdentity, LookupFailure> {
    Ok(match identity {
        CacheIdentitySeed::Literal { transport } => CacheServerIdentity::Literal {
            transport: *transport,
            endpoint,
        },
        CacheIdentitySeed::Domain {
            transport,
            server_index,
            generation,
            remote_binding,
        } => CacheServerIdentity::Domain {
            transport: *transport,
            server_index: *server_index,
            endpoint,
            generation: *generation,
            remote_binding: remote_binding.clone(),
        },
        CacheIdentitySeed::Unix {
            transport,
            identity_digest,
            generation,
        } => CacheServerIdentity::Unix {
            transport: *transport,
            identity_digest: *identity_digest,
            generation: *generation,
        },
        CacheIdentitySeed::Doh => CacheServerIdentity::Doh {
            execution: match doh_endpoint {
                Some(context) => context.execution.clone(),
                None => return Err(LookupFailure::RemoteDispatchInvariant),
            },
        },
    })
}

pub(super) fn prepare_question_doh_endpoint(
    work: &QuestionWork,
    endpoint: SocketAddr,
) -> Result<Option<DohEndpointQueryContext>, LookupFailure> {
    let Some(context) = work.doh.as_ref() else {
        return Ok(None);
    };
    let dispatcher = work
        .remote_dispatcher
        .as_deref()
        .ok_or(LookupFailure::RemoteDispatchInvariant)?;
    context.for_endpoint(dispatcher, endpoint).map(Some)
}

pub(super) async fn query_classic_endpoint(
    query: &DnsQuery,
    endpoint: SocketAddr,
    io: &EndpointQueryIo<'_>,
) -> Result<ParsedDnsResponse, LookupFailure> {
    saturating_increment(&io.counters.udp_queries);
    let udp = query_udp(
        query,
        endpoint,
        DirectQueryNet {
            deadline: io.deadline,
            cancellation: io.cancellation.clone(),
            platform: io.platform,
            network_cancellation: io.network_cancellation,
            scope: io.resolver_scope,
        },
        io.extra,
    )
    .await;
    match udp {
        Ok(parsed) if parsed.truncated => {
            saturating_increment(&io.counters.tcp_fallbacks);
            match query_tcp(
                query,
                endpoint,
                None,
                DirectQueryNet {
                    deadline: io.deadline,
                    cancellation: io.cancellation.clone(),
                    platform: io.platform,
                    network_cancellation: io.network_cancellation,
                    scope: io.resolver_scope,
                },
            )
            .await
            {
                Ok(parsed) if !parsed.truncated => Ok(parsed),
                Ok(_) => Err(LookupFailure::MalformedResponse),
                Err(error) => Err(error),
            }
        }
        result => result,
    }
}

