// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::*;

pub(super) struct FamilyResult {
    pub(super) requested: bool,
    pub(super) result: Result<Vec<IpAddr>, LookupFailure>,
    pub(super) action: Option<CacheAction>,
    pub(super) observed_expiry: Option<Instant>,
    pub(super) doh_generation: Option<u64>,
    pub(super) metadata: FrontendDnsMetadata,
}

impl FamilyResult {
    pub(super) fn from_record(mut outcome: LookupOutcome) -> Self {
        let result = outcome.result.and_then(|addresses| {
            let records = outcome.metadata.records.take().ok_or(LookupFailure::MalformedResponse)?;
            match records.rcode {
                0 if addresses.is_empty() => Err(LookupFailure::EmptyResponse),
                0 => Ok(addresses),
                code => Err(failure_for_rcode(code)),
            }
        });
        Self {
            requested: true,
            result,
            action: outcome.cache_actions.pop(),
            observed_expiry: outcome.observed_expiry,
            doh_generation: None,
            metadata: outcome.metadata,
        }
    }

    pub(super) fn from_cache(key: CacheKey, entry: &CacheEntry) -> Self {
        let mut metadata = entry.metadata.clone();
        metadata.source = FrontendDnsSource::Cache;
        match &entry.result {
            Ok(addresses) => Self::success(
                addresses.to_vec(), Some(CacheAction::Hit(key)), Some(entry.expires), None,
            ).with_metadata(metadata),
            Err(error) => Self {
                action: Some(CacheAction::HitNegative(key)),
                metadata,
                observed_expiry: Some(entry.expires),
                ..Self::failure(*error)
            },
        }
    }

    pub(super) fn not_requested() -> Self {
        Self {
            requested: false,
            result: Err(LookupFailure::EmptyFamilyIntersection),
            action: None,
            observed_expiry: None,
            doh_generation: None,
            metadata: FrontendDnsMetadata::default(),
        }
    }

    pub(super) fn success(
        addresses: Vec<IpAddr>,
        action: Option<CacheAction>,
        observed_expiry: Option<Instant>,
        doh_generation: Option<u64>,
    ) -> Self {
        Self {
            requested: true,
            result: Ok(addresses),
            action,
            observed_expiry,
            doh_generation,
            metadata: FrontendDnsMetadata::default(),
        }
    }

    pub(super) fn failure(error: LookupFailure) -> Self {
        Self {
            requested: true,
            result: Err(error),
            action: None,
            observed_expiry: None,
            doh_generation: None,
            metadata: FrontendDnsMetadata::default(),
        }
    }

    pub(super) fn with_metadata(mut self, metadata: FrontendDnsMetadata) -> Self {
        self.metadata = metadata;
        self
    }
}

pub(super) fn combine_family_results(v4: FamilyResult, v6: FamilyResult) -> LookupOutcome {
    if let Some(error) = doh_family_coherence_failure(&v4, &v6) {
        return LookupOutcome::failure(error);
    }
    let mut addresses = Vec::new();
    let mut actions = Vec::new();
    let mut first_error = None;
    let mut observed_expiry = None;
    let mut failure_expiry = None;
    let mut name_negative = None;
    let mut metadata = FrontendDnsMetadata::default();
    for family in [v4, v6] {
        if !family.requested {
            continue;
        }
        if let Some(action) = family.action {
            if family.result == Err(LookupFailure::ResponseCode(3)) {
                if let Some(expiry) = family.observed_expiry
                    && name_negative.as_ref().is_none_or(|(previous, _, _)| expiry < *previous)
                {
                    name_negative = Some((expiry, action, family.metadata.clone()));
                }
            } else {
                actions.push(action);
            }
        }
        if metadata.source == FrontendDnsSource::StaticHosts || family.result.is_ok() {
            metadata = family.metadata;
        }
        if family.result.is_err() && first_error.is_none() {
            failure_expiry = family.observed_expiry;
        }
        match family.result {
            Ok(family_addresses) => {
                for address in family_addresses {
                    if !addresses.contains(&address) {
                        addresses.push(address);
                    }
                }
                if let Some(expires) = family.observed_expiry {
                    observed_expiry = Some(
                        observed_expiry.map_or(expires, |current: Instant| current.min(expires)),
                    );
                }
            }
            Err(LookupFailure::Cancelled) => first_error = Some(LookupFailure::Cancelled),
            Err(LookupFailure::DeadlineExceeded)
                if first_error != Some(LookupFailure::Cancelled) =>
            {
                first_error = Some(LookupFailure::DeadlineExceeded);
            }
            Err(LookupFailure::DohDomainPreBodyRetirement { .. }) => {
                first_error.get_or_insert(LookupFailure::DohAlternateEndpoint);
            }
            Err(error) => {
                first_error.get_or_insert(error);
            }
        }
    }
    let result = if addresses.is_empty() {
        observed_expiry = failure_expiry;
        if matches!(first_error, Some(LookupFailure::Cancelled | LookupFailure::DeadlineExceeded)) {
            actions.clear();
        } else if let Some((expiry, action, negative_metadata)) = name_negative {
            actions.clear();
            actions.push(action);
            observed_expiry = Some(expiry);
            metadata = negative_metadata;
            first_error = Some(LookupFailure::ResponseCode(3));
        }
        Err(first_error.unwrap_or(LookupFailure::EmptyResponse))
    } else {
        Ok(addresses)
    };
    LookupOutcome {
        result,
        cache_actions: actions,
        bootstrap_actions: Vec::new(),
        observed_expiry,
        bootstrap_source: None,
        doh_publication: None,
        metadata,
    }
}

pub(super) fn doh_family_coherence_failure(v4: &FamilyResult, v6: &FamilyResult) -> Option<LookupFailure> {
    if v4.result == Err(LookupFailure::DohReplayUnsafe)
        || v6.result == Err(LookupFailure::DohReplayUnsafe)
    {
        return Some(LookupFailure::DohReplayUnsafe);
    }
    let v4_domain_retired = match &v4.result {
        Err(LookupFailure::DohDomainPreBodyRetirement { first, last }) => {
            debug_assert!(first <= last);
            Some((*first, *last))
        }
        _ => None,
    };
    let v6_domain_retired = match &v6.result {
        Err(LookupFailure::DohDomainPreBodyRetirement { first, last }) => {
            debug_assert!(first <= last);
            Some((*first, *last))
        }
        _ => None,
    };
    if (v4_domain_retired.is_some() && v6.result.is_ok() && v6.doh_generation.is_some())
        || (v6_domain_retired.is_some() && v4.result.is_ok() && v4.doh_generation.is_some())
    {
        return Some(LookupFailure::DohReplayUnsafe);
    }
    let retired_generations = match (&v4.result, &v6.result) {
        (Err(LookupFailure::DohRetiredGenerations { first, last }), Ok(_))
            if v6.doh_generation.is_some() =>
        {
            Some((*first, *last))
        }
        (Ok(_), Err(LookupFailure::DohRetiredGenerations { first, last }))
            if v4.doh_generation.is_some() =>
        {
            Some((*first, *last))
        }
        _ => None,
    };
    if let Some((first, last)) = retired_generations {
        return Some(LookupFailure::DohRetiredGenerations { first, last });
    }
    if v4.result.is_ok()
        && v6.result.is_ok()
        && matches!(
            (v4.doh_generation, v6.doh_generation),
            (Some(v4_generation), Some(v6_generation)) if v4_generation != v6_generation
        )
    {
        return Some(LookupFailure::DohGenerationMismatch);
    }
    None
}

struct NativeLookupDispatch {
    native: Arc<native::PreparedNativeDns>,
    domain: Box<str>,
    query: ResolveQuery,
    route: Box<LookupRoute>,
    deadline: Instant,
    state: Arc<RequestState>,
    response: LookupResponse,
}

fn derive_lookup_capture_domain(route: &LookupRoute, shared: &SharedOwner) -> Box<str> {
    route.ingress.as_ref().map_or_else(
        || Box::from("default"),
        |i| {
            let inferred_dom = if i.capture_domain.is_some() {
                None
            } else {
                i.inbound.as_deref().and_then(|id| {
                    shared.local_ingress.capture_domain_for_inbound(id.tag())
                })
            };
            let explicit = i.capture_domain.as_deref().or(inferred_dom.as_deref());
            reverse_mapping::derive_capture_domain(
                explicit,
                i.inbound.as_deref(),
                i.inbound_user
                    .as_ref()
                    .map(weneed_routing_core::OwnedInboundUser::as_borrowed),
            )
        },
    )
}

struct NativeReverseMappingCtx<'a> {
    is_external: bool,
    client_ip: Option<IpAddr>,
    qname_str: &'a str,
    capture_domain: &'a str,
    req_scope: Option<crate::ResolverScope>,
}

fn record_native_lookup_side_effects(
    outcome: &LookupOutcome,
    shared_for_leaf: &SharedOwner,
    fake_ip_reg: Option<&Arc<fake_ip::FakeIpRegistry>>,
    ctx: &NativeReverseMappingCtx<'_>,
) {
    if !outcome.metadata.stale_hit
        && !outcome.metadata.dependency_failure
        && outcome.result.is_ok()
        && let Some((tag, digest, leaf_gen)) = outcome.metadata.reverse_leaf.as_ref()
    {
        let mut leaves = lock_recover(&shared_for_leaf.active_reverse_leaves);
        leaves.insert(tag.clone(), (*digest, *leaf_gen));
    }
    if ctx.is_external
        && ctx.client_ip.is_some()
        && !outcome.metadata.stale_hit
        && !outcome.metadata.dependency_failure
        && let Ok(ref addrs) = outcome.result
        && !addrs.is_empty()
        && let Some(fake_ip) = fake_ip_reg
        && !addrs.iter().any(|ip| fake_ip.contains_fake_ip(*ip))
        && let Some(rm) = fake_ip.reverse_mapping()
        && let Some(raw_exp) = outcome
            .metadata
            .raw_observed_expiry
            .or(outcome.observed_expiry)
    {
        let now = Instant::now();
        if raw_exp > now {
            let raw_ttl = raw_exp.saturating_duration_since(now);
            let (leaf_tag, leaf_digest, leaf_gen) = match outcome.metadata.reverse_leaf.as_ref() {
                Some((tag, digest, leaf_gen)) => (Some(tag.clone()), Some(*digest), *leaf_gen),
                None => (None, None, 0),
            };
            rm.record(
                ctx.qname_str,
                addrs,
                raw_ttl,
                reverse_mapping::ReverseMappingView {
                    capture_domain: Box::from(ctx.capture_domain),
                    client_ip: ctx.client_ip,
                    resolver_scope: ctx.req_scope,
                    leaf_tag,
                    leaf_digest,
                    leaf_gen,
                },
            );
        }
    }
}

#[cfg(test)]
#[path = "../unit_tests/configured_dns_terminal_tests.rs"]
mod terminal_tests;

struct AbortedNativeLookupGuard {
    state: Arc<RequestState>,
    shared: Arc<SharedOwner>,
}

impl Drop for AbortedNativeLookupGuard {
    fn drop(&mut self) {
        if let Some(failure) = request_failure(&self.shared, &self.state) {
            self.state.abandon(failure, &self.shared.counters);
        }
    }
}

fn spawn_native_lookup_task(
    owner: &OwnerState,
    shared: &Arc<SharedOwner>,
    cancellation: &watch::Receiver<bool>,
    lookups: &mut tokio::task::JoinSet<CompletedNativeLookup>,
    dispatch: NativeLookupDispatch,
) {
    let NativeLookupDispatch {
        native,
        domain,
        query,
        route,
        deadline,
        state,
        response,
    } = dispatch;
    let shutdown = cancellation.clone();
    let (stop, stopped) = if state.context.is_some() {
        let (stop, stopped) = watch::channel(false);
        (Some(stop), stopped)
    } else {
        (None, shutdown.clone())
    };
    let is_external = route.is_external_client_query;
    let qname_str: Box<str> = Box::from(domain.as_ref());
    let client_ip: Option<IpAddr> = route
        .ingress
        .as_ref()
        .and_then(|i| i.source.map(|s| s.ip().to_canonical()));
    let capture_domain = derive_lookup_capture_domain(&route, shared);
    let req_scope = request_network_scope(&state);
    let fake_ip_reg = owner.plan.fake_ip_registry().cloned();
    let shared_for_leaf = Arc::clone(shared);
    let work = owner.lookup_native(
        &native,
        native::NativeLookupCall {
            domain: &domain,
            query,
            route: *route,
            deadline,
            resolver_scope: req_scope,
            cancellation: stopped,
        },
    );
    // Registration must survive shutdown even if the spawned future is
    // aborted before its first poll.
    let abort_guard = AbortedNativeLookupGuard {
        state: Arc::clone(&state),
        shared: Arc::clone(&shared_for_leaf),
    };
    lookups.spawn(async move {
        let (mut outcome, failure, request_stop) = match (&state.context, stop) {
            (Some(context), Some(stop)) => {
                let (outcome, failure, stop) = monitor_request(context, shutdown, stop, work).await;
                (outcome, failure, Some(stop))
            }
            _ => (work.await, None, None),
        };
        if let Some(failure) = failure {
            outcome.discard(failure);
        }
        record_native_lookup_side_effects(
            &outcome,
            &shared_for_leaf,
            fake_ip_reg.as_ref(),
            &NativeReverseMappingCtx {
                is_external,
                client_ip,
                qname_str: &qname_str,
                capture_domain: &capture_domain,
                req_scope,
            },
        );
        CompletedNativeLookup {
            outcome,
            state,
            response,
            request_stop,
            _abort_guard: abort_guard,
        }
    });
}

async fn shutdown_owner_resources(
    owner: OwnerState,
    disk_cache: Option<&disk_cache::DiskCache>,
    counters: &SharedCounters,
) -> bool {
    if let Some(pool) = owner.doh_pool.as_ref() {
        pool.shutdown().await;
    }
    for client in owner.native_clients.iter().flatten() {
        if let native::Client::Http2(client) = client {
            client.shutdown().await;
        }
    }
    #[cfg(any(feature = "transport-quic", feature = "transport-xhttp-h3"))]
    if let Some(registry) = owner.native_quic.as_ref() {
        // Bound both DNS transports together. Their connection-specific
        // close timers can exceed the former two-second registry limit.
        let cap = Duration::from_secs(10);
        let budget = counters.quic_deadline.get().map_or(cap, |end| {
            end.saturating_duration_since(Instant::now()).min(cap)
        });
        registry.shutdown(budget).await;
        if let Some(snapshot) = registry.shutdown_snapshot() {
            let _ = counters.quic_drain.set(snapshot);
        }
    }
    let deadline = Instant::now() + Duration::from_secs(5);
    #[cfg(any(feature = "transport-quic", feature = "transport-xhttp-h3"))]
    let deadline = counters.quic_deadline.get().map_or(deadline, |end| deadline.min(*end));
    let detours_clean = owner.plan.detours.shutdown(deadline).await;
    if let Some(disk_cache) = disk_cache
        && let Err(error) =
            disk_cache.save(&owner.cache, owner.platform.network_authority().resolver_scope())
    {
        eprintln!("Core DNS cache state write failed ({})", error.kind());
    }
    if let Some(fake_ip) = owner.plan.fake_ip_registry() {
        fake_ip.flush_to_disk();
    }
    drop(owner);
    counters
        .answer_cache_retained_entries
        .store(0, Ordering::Release);
    counters
        .bootstrap_cache_retained_entries
        .store(0, Ordering::Release);
    counters
        .bootstrap_last_endpoint_sets
        .store(0, Ordering::Release);
    detours_clean
}

fn spawn_pending_refreshes(
    owner: &mut OwnerState,
    counters: &Arc<SharedCounters>,
    refreshes: &mut tokio::task::JoinSet<Vec<CacheAction>>,
    refresh_keys: &mut HashMap<tokio::task::Id, CacheKey>,
) {
    while let Some(refresh) = owner.pending_refreshes.pop_front() {
        if owner
            .cache
            .entries
            .get(&refresh.key)
            .is_some_and(|entry| entry.expires > Instant::now())
        {
            owner.refreshing.remove(&refresh.key);
            continue;
        }
        let key = refresh.key.clone();
        let task = refreshes.spawn(refresh.run(Arc::clone(counters)));
        refresh_keys.insert(task.id(), key);
    }
}

async fn dispatch_owner_command(
    owner: &mut OwnerState,
    shared: &Arc<SharedOwner>,
    cancellation: &watch::Receiver<bool>,
    lookups: &mut tokio::task::JoinSet<CompletedNativeLookup>,
    command: OwnerCommand,
) {
    owner.sync_tls_auth_gen();
    match (owner.plan.native.clone(), command) {
        (
            Some(native),
            OwnerCommand::Lookup {
                domain,
                query,
                route,
                deadline,
                state,
                response,
            },
        ) => {
            if let Some(scope) = state
                .context
                .as_ref()
                .and_then(|context| context.resolver_scope)
            {
                let _ = owner.retire_stale_doh_scopes(scope).await;
            }
            if state.status.load(Ordering::Acquire) != REQUEST_PENDING {
                return;
            }
            if let Some(failure) =
                request_start_failure(shared, &owner.platform, &state, deadline)
            {
                owner
                    .publish_lookup(shared, &state, &response, LookupOutcome::failure(failure))
                    .await;
                return;
            }
            spawn_native_lookup_task(
                owner,
                shared,
                cancellation,
                lookups,
                NativeLookupDispatch {
                    native,
                    domain,
                    query,
                    route,
                    deadline,
                    state,
                    response,
                },
            );
        }
        #[cfg(test)]
        (_, OwnerCommand::Drain { drained }) => {
            while let Some(completed) = lookups.join_next().await {
                if let Ok(completed) = completed {
                    completed.publish(owner, shared).await;
                }
            }
            let _ = drained.send(());
        }
        (_, command) => {
            Box::pin(process_owner_command(
                owner,
                command,
                cancellation.clone(),
                shared.as_ref(),
            ))
            .await;
        }
    }
}

pub(super) struct OwnerLoopArgs {
    pub(super) plan: PreparedDnsPlan,
    pub(super) commands: mpsc::Receiver<OwnerCommand>,
    pub(super) cancellation: watch::Receiver<bool>,
    pub(super) shared: Arc<SharedOwner>,
    pub(super) doh_pool: Option<ConfiguredDohPool>,
    pub(super) platform: PlatformNetwork,
    pub(super) network_cancellation: CancellationToken,
    pub(super) disk_cache: Option<disk_cache::DiskCache>,
    #[cfg(target_os = "linux")]
    pub(super) resolved_dbus: Option<resolved_dbus::ResolvedDbusService>,
}

pub(super) async fn run_owner(args: OwnerLoopArgs) -> ConfiguredNetworkReport {
    let OwnerLoopArgs {
        plan,
        mut commands,
        mut cancellation,
        shared,
        doh_pool,
        platform,
        network_cancellation,
        disk_cache,
        #[cfg(target_os = "linux")]
        resolved_dbus,
    } = args;
    let counters = Arc::clone(&shared.counters);
    let mut owner = OwnerState::with_doh_pool(
        plan,
        Arc::clone(&counters),
        doh_pool,
        platform,
        network_cancellation,
    );
    owner.local_ingress = Arc::clone(&shared.local_ingress);
    #[cfg(target_os = "linux")]
    let resolved_dbus_task = resolved_dbus.map(|svc| {
        let cancel_rx = cancellation.clone();
        tokio::spawn(svc.run(cancel_rx))
    });
    if let Some(disk_cache) = disk_cache.as_ref() {
        let scope = owner.platform.network_authority().resolver_scope();
        disk_cache.restore(Arc::make_mut(&mut owner.cache), scope);
        owner.observe_cache_retention();
    }
    let mut lookups = tokio::task::JoinSet::<CompletedNativeLookup>::new();
    let mut refreshes = tokio::task::JoinSet::new();
    let mut refresh_keys = HashMap::new();
    loop {
        if *cancellation.borrow() {
            break;
        }
        if shared.doh_reconcile_dirty.swap(false, Ordering::AcqRel) {
            let current = owner.platform.network_authority().resolver_scope();
            if !owner.retire_stale_doh_scopes(current).await {
                // The captured view expired before its validation linearized.
                // Keep the demand and its saved wake for a fresh current view.
                shared.reconcile_doh_scope();
            }
        }
        spawn_pending_refreshes(&mut owner, &counters, &mut refreshes, &mut refresh_keys);
        let command = tokio::select! {
            biased;
            changed = cancellation.changed() => {
                let _ = changed;
                break;
            }
            () = shared.doh_reconcile_notify.notified() => {
                continue;
            }
            completed = lookups.join_next(), if !lookups.is_empty() => {
                if let Some(Ok(completed)) = completed {
                    completed.publish(&mut owner, &shared).await;
                }
                continue;
            }
            completed = refreshes.join_next_with_id(), if !refreshes.is_empty() => {
                match completed {
                    Some(Ok((id, actions))) => {
                        if let Some(key) = refresh_keys.remove(&id) {
                            owner.publish_refresh(&shared, &key, actions);
                        }
                    }
                    Some(Err(error)) => {
                        if let Some(key) = refresh_keys.remove(&error.id()) {
                            owner.refreshing.remove(&key);
                        }
                    }
                    None => {}
                }
                continue;
            }
            command = commands.recv(), if lookups.len() < COMMAND_QUEUE_CAPACITY => {
                let Some(command) = command else { break; };
                command
            }
        };
        dispatch_owner_command(&mut owner, &shared, &cancellation, &mut lookups, command).await;
    }
    lookups.shutdown().await;
    refreshes.shutdown().await;
    #[cfg(target_os = "linux")]
    if let Some(task) = resolved_dbus_task {
        task.abort();
        let _ = task.await;
    }
    let detours_clean = shutdown_owner_resources(owner, disk_cache.as_ref(), &counters).await;
    let mut report = counters.snapshot();
    report.detour_cleanup_failed = !detours_clean;
    report
}

pub(super) struct CompletedNativeLookup {
    pub(super) outcome: LookupOutcome,
    pub(super) state: Arc<RequestState>,
    pub(super) response: LookupResponse,
    pub(super) request_stop: Option<watch::Sender<bool>>,
    _abort_guard: AbortedNativeLookupGuard,
}

impl CompletedNativeLookup {
    pub(super) async fn publish(self, owner: &mut OwnerState, shared: &SharedOwner) {
        let Self {
            outcome,
            state,
            response,
            request_stop: _request_stop,
            _abort_guard,
        } = self;
        owner.publish_lookup(shared, &state, &response, outcome).await;
    }
}

pub(super) fn request_network_scope(state: &RequestState) -> Option<crate::ResolverScope> {
    state
        .context
        .as_ref()
        .and_then(|context| context.resolver_scope)
}

pub(super) fn request_network_failure(
    platform: &crate::PlatformNetwork,
    state: &RequestState,
) -> Option<LookupFailure> {
    request_network_scope(state).and_then(|scope| {
        platform
            .network_authority()
            .publish_resolution(scope, ())
            .err()
            .map(|error| map_platform_failure(PlatformNetworkError::NetworkAdmission(error)))
    })
}
pub(super) fn request_failure(shared: &SharedOwner, state: &RequestState) -> Option<LookupFailure> {
    if shared.cancellation_requested() {
        Some(LookupFailure::Cancelled)
    } else {
        state.context_failure()
    }
}

pub(super) fn request_start_failure(
    shared: &SharedOwner, platform: &PlatformNetwork, state: &RequestState, deadline: Instant,
) -> Option<LookupFailure> {
    request_failure(shared, state)
        .or_else(|| request_network_failure(platform, state))
        .or_else(|| (Instant::now() >= deadline).then_some(LookupFailure::DeadlineExceeded))
}

/// Forward cancellation inside the same owner future, then await its existing
/// cleanup path. No per-request task or independent runtime is spawned.
pub(super) async fn run_request<F, T>(
    state: &RequestState,
    cancellation: watch::Receiver<bool>,
    make_work: impl FnOnce(watch::Receiver<bool>) -> F,
) -> (T, Option<LookupFailure>, Option<watch::Sender<bool>>)
where
    F: Future<Output = T>,
{
    let Some(context) = state.context.as_ref() else {
        return (make_work(cancellation).await, None, None);
    };
    let (stop, stopped) = watch::channel(false);
    let (result, failure, stop) = monitor_request(context, cancellation, stop, make_work(stopped)).await;
    (result, failure, Some(stop))
}

pub(super) async fn monitor_request<F, T>(
    context: &LookupContext, mut cancellation: watch::Receiver<bool>, stop: watch::Sender<bool>, work: F,
) -> (T, Option<LookupFailure>, watch::Sender<bool>)
where
    F: Future<Output = T>,
{
    tokio::pin!(work);
    let cancellation_reason = async {
        if *cancellation.borrow() {
            return LookupFailure::Cancelled;
        }
        if let Some(failure) = context.failure() {
            return failure;
        }
        tokio::select! {
            biased;
            changed = cancellation.changed() => {
                let _ = changed;
                LookupFailure::Cancelled
            }
            () = context.cancellation.cancelled() => LookupFailure::Cancelled,
            () = tokio::time::sleep_until(tokio::time::Instant::from_std(context.deadline)) => {
                LookupFailure::DeadlineExceeded
            }
        }
    };
    tokio::select! {
        biased;
        reason = cancellation_reason => {
            stop.send_replace(true);
            (work.await, Some(reason), stop)
        }
        result = &mut work => (result, None, stop),
    }
}

pub(super) async fn process_owner_command(
    owner: &mut OwnerState,
    command: OwnerCommand,
    cancellation: watch::Receiver<bool>,
    shared: &SharedOwner,
) {
    owner.sync_tls_auth_gen();
    match command {
        OwnerCommand::Lookup {
            domain,
            query,
            route,
            deadline,
            state,
            response,
        } => {
            if let Some(scope) = state
                .context
                .as_ref()
                .and_then(|context| context.resolver_scope)
            {
                let _ = owner.retire_stale_doh_scopes(scope).await;
            }
            if state.status.load(Ordering::Acquire) != REQUEST_PENDING {
                return;
            }
            let initial_failure = request_start_failure(shared, &owner.platform, &state, deadline);
            let (outcome, _request_stop) = if let Some(failure) = initial_failure {
                (LookupOutcome::failure(failure), None)
            } else {
                let resolver_scope = state
                    .context
                    .as_ref()
                    .and_then(|context| context.resolver_scope);
                let (mut outcome, stopped, stop) = run_request(&state, cancellation, |stop| {
                    owner.lookup_scoped(&domain, query, *route, deadline, resolver_scope, stop)
                })
                .await;
                if let Some(failure) = stopped {
                    outcome.discard(failure);
                }
                (outcome, stop)
            };
            owner
                .publish_lookup(shared, &state, &response, outcome)
                .await;
        }
        #[cfg(test)]
        OwnerCommand::Drain { drained } => {
            let _ = drained.send(());
        }
        OwnerCommand::Dial {
            target,
            deadline,
            state,
            response,
        } => {
            if state.status.load(Ordering::Acquire) != REQUEST_PENDING {
                return;
            }
            let initial_failure = request_start_failure(shared, &owner.platform, &state, deadline);
            let (outcome, _request_stop) = if let Some(failure) = initial_failure {
                (DialOutcome {
                    result: Err(failure),
                    cache_actions: Vec::new(),
                    bootstrap_actions: Vec::new(),
                    doh_publication: None,
                    evaluations: Vec::new(),
                }, None)
            } else {
                let resolver_scope = state
                    .context
                    .as_ref()
                    .and_then(|context| context.resolver_scope);
                let (mut outcome, stopped, stop) = run_request(&state, cancellation, |stop| {
                    owner.dial(target, deadline, resolver_scope, stop)
                })
                .await;
                if let Some(failure) = stopped {
                    outcome.result = Err(failure);
                    outcome.cache_actions.clear();
                    outcome.bootstrap_actions.clear();
                }
                (outcome, stop)
            };
            owner.publish_dial(shared, &state, &response, outcome).await;
        }
    }
}

pub(super) fn record_terminal_failure(failure: Option<LookupFailure>, counters: &SharedCounters) {
    match failure {
        Some(LookupFailure::Cancelled) => saturating_increment(&counters.cancelled),
        Some(LookupFailure::DeadlineExceeded) => saturating_increment(&counters.timeouts),
        _ => {}
    }
}

pub(super) async fn connect_socket(
    platform: &PlatformNetwork,
    network_cancellation: &CancellationToken,
    target: SocketAddr,
    deadline: Instant,
    cancellation: watch::Receiver<bool>,
) -> Result<TcpStream, LookupFailure> {
    let stream = platform
        .connect_tcp_tokio(
            PlatformNetworkPurpose::FreedomTcp,
            target,
            None,
            deadline,
            network_cancellation,
            cancellation,
        )
        .await
        .map_err(map_platform_failure)?;
    let stream = stream.into_std().map_err(|_| LookupFailure::Network)?;
    stream
        .set_nonblocking(false)
        .map_err(|_| LookupFailure::Network)?;
    Ok(stream)
}

pub(super) const fn map_platform_failure(error: PlatformNetworkError) -> LookupFailure {
    match error {
        PlatformNetworkError::Cancelled
        | PlatformNetworkError::NetworkAdmission(crate::NetworkAdmissionError::Stopped) => {
            LookupFailure::Cancelled
        }
        PlatformNetworkError::DeadlineExceeded => LookupFailure::DeadlineExceeded,
        PlatformNetworkError::OutboundSocketLimit | PlatformNetworkError::QuicMemoryLimit => {
            LookupFailure::QueueFull
        }
        PlatformNetworkError::NetworkAdmission(
            crate::NetworkAdmissionError::StaleResolverScope
            | crate::NetworkAdmissionError::StaleCandidate,
        ) => LookupFailure::NetworkScope,
        PlatformNetworkError::NetworkAdmission(_)
        | PlatformNetworkError::UnsupportedPurpose { .. }
        | PlatformNetworkError::PurposeKindMismatch
        | PlatformNetworkError::SourceFamilyMismatch
        | PlatformNetworkError::SourceSelectionConflict
        | PlatformNetworkError::InvalidPollInterval
        | PlatformNetworkError::AttemptIdExhausted
        | PlatformNetworkError::Create { .. }
        | PlatformNetworkError::PolicyDenied { .. }
        | PlatformNetworkError::PolicyPanicked
        | PlatformNetworkError::Bind { .. }
        | PlatformNetworkError::Connect { .. }
        | PlatformNetworkError::Wait { .. }
        | PlatformNetworkError::Finalize { .. } => LookupFailure::Network,
    }
}

pub(super) async fn cancel_or_timeout<F, T>(
    future: F,
    deadline: Instant,
    cancellation: &mut watch::Receiver<bool>,
) -> Result<T, LookupFailure>
where
    F: std::future::Future<Output = T>,
{
    if *cancellation.borrow() {
        return Err(LookupFailure::Cancelled);
    }
    let deadline = tokio::time::Instant::from_std(deadline);
    if tokio::time::Instant::now() >= deadline {
        return Err(LookupFailure::DeadlineExceeded);
    }
    tokio::select! {
        biased;
        changed = cancellation.changed() => {
            let _ = changed;
            Err(LookupFailure::Cancelled)
        }
        () = tokio::time::sleep_until(deadline) => {
            Err(LookupFailure::DeadlineExceeded)
        }
        result = future => Ok(result)
    }
}

#[derive(Debug)]
pub(super) enum HostResolution {
    Addresses(Vec<IpAddr>),
    Upstream(String),
}

// Mirrors only the already validated static-host alias path. Immutable aliases
// do not shorten the upstream lifetime; wire publication caps them to that
// lifetime (or the frontend's explicit static-host TTL policy).
pub(super) fn static_frontend_aliases(
    mappings: &[PreparedHost],
    domain: &str,
    mask: FamilyMask,
) -> Vec<FrontendCname> {
    let mut chain = Vec::new();
    let mut current = domain.to_owned();
    for _ in 0..MAX_ALIAS_DEPTH {
        let matching: Vec<_> = mappings
            .iter()
            .filter(|mapping| host_rule_matches(mapping, &current))
            .collect();
        if matching.iter().any(|mapping| {
            mapping.ips.iter().any(|address| match address {
                IpAddr::V4(_) => mask.wants(QueryFamily::Ipv4),
                IpAddr::V6(_) => mask.wants(QueryFamily::Ipv6),
            })
        }) {
            break;
        }
        let aliases: Vec<_> = matching
            .iter()
            .filter_map(|mapping| mapping.alias.as_deref())
            .collect();
        let [target] = aliases.as_slice() else { break };
        let next = (*target).to_owned();
        chain.push(FrontendCname {
            owner: current,
            target: next.clone(),
            ttl: u32::MAX,
        });
        current = next;
    }
    chain
}

pub(super) fn normalize_query_domain(value: &str) -> String {
    value.strip_suffix('.').unwrap_or(value).to_lowercase()
}

pub(super) fn canonical_domain(value: &str) -> Result<String, LookupFailure> {
    if value.ends_with("..") {
        return Err(LookupFailure::InvalidDomain);
    }
    let canonical = value.strip_suffix('.').unwrap_or(value).to_lowercase();
    if canonical.is_empty() || !canonical.is_ascii() || canonical.len() > 253 {
        return Err(LookupFailure::InvalidDomain);
    }
    for label in canonical.split('.') {
        if label.is_empty()
            || label.len() > 63
            || label
                .bytes()
                .any(|byte| !byte.is_ascii_alphanumeric() && byte != b'-' && byte != b'_')
        {
            return Err(LookupFailure::InvalidDomain);
        }
    }
    Ok(canonical)
}

pub(super) fn host_rule_matches(mapping: &PreparedHost, domain: &str) -> bool {
    match mapping.kind {
        DnsDomainKind::Full => domain == mapping.rule.as_ref(),
        DnsDomainKind::Suffix => {
            domain == mapping.rule.as_ref()
                || domain
                    .strip_suffix(mapping.rule.as_ref())
                    .is_some_and(|prefix| prefix.ends_with('.'))
        }
        DnsDomainKind::Substring => domain.contains(mapping.rule.as_ref()),
    }
}

pub(super) fn resolve_static_hosts(
    mappings: &[PreparedHost],
    domain: &str,
    mask: FamilyMask,
) -> Result<HostResolution, LookupFailure> {
    let mut visited = HashSet::new();
    resolve_static_hosts_at(mappings, domain, mask, 0, &mut visited)
}

pub(super) fn resolve_static_hosts_at(
    mappings: &[PreparedHost],
    domain: &str,
    mask: FamilyMask,
    depth: usize,
    visited: &mut HashSet<String>,
) -> Result<HostResolution, LookupFailure> {
    if !visited.insert(domain.to_owned()) {
        return Err(LookupFailure::HostAliasCycle);
    }

    let mut matched = false;
    let mut saw_ip_mapping = false;
    let mut addresses = Vec::new();
    let mut aliases = Vec::<&str>::new();
    for mapping in mappings {
        if !host_rule_matches(mapping, domain) {
            continue;
        }
        matched = true;
        saw_ip_mapping |= !mapping.ips.is_empty();
        for &address in &mapping.ips {
            let accepted = match address {
                IpAddr::V4(_) => mask.wants(QueryFamily::Ipv4),
                IpAddr::V6(_) => mask.wants(QueryFamily::Ipv6),
            };
            if accepted && !addresses.contains(&address) {
                addresses.push(address);
            }
        }
        if let Some(alias) = mapping.alias.as_deref() {
            aliases.push(alias);
        }
    }

    if !addresses.is_empty() {
        return Ok(HostResolution::Addresses(addresses));
    }
    if saw_ip_mapping {
        return Err(LookupFailure::EmptyResponse);
    }
    if aliases.len() > 1 {
        return Err(LookupFailure::HostAliasAmbiguous);
    }
    if let Some(alias) = aliases.first().copied() {
        if depth >= MAX_ALIAS_DEPTH {
            return Err(LookupFailure::HostAliasDepth);
        }
        return resolve_static_hosts_at(mappings, alias, mask, depth + 1, visited);
    }
    if matched {
        return Err(LookupFailure::EmptyResponse);
    }
    Ok(HostResolution::Upstream(domain.to_owned()))
}

#[derive(Clone)]
pub(super) struct DnsQuery {
    pub(super) id: u16,
    pub(super) kind: DnsQueryKind,
    pub(super) domain: String,
    pub(super) bytes: Vec<u8>,
}

#[derive(Clone)]
pub(super) enum DnsQueryKind {
    Address(QueryFamily),
    Record(wire_records::RecordQuestion),
}

impl DnsQuery {
    pub(super) fn with_fresh_id(&self, random: &SystemRandom) -> Result<Self, LookupFailure> {
        let mut id = [0_u8; 2];
        random.fill(&mut id).map_err(|_| LookupFailure::Entropy)?;
        let mut next = self.clone();
        next.id = u16::from_be_bytes(id);
        if next.id == self.id {
            next.id = next.id.wrapping_add(1);
        }
        let Some(header_id) = next.bytes.get_mut(..2) else {
            return Err(LookupFailure::MalformedResponse);
        };
        header_id.copy_from_slice(&next.id.to_be_bytes());
        Ok(next)
    }

    pub(super) fn with_padding(&self) -> Self {
        const BLOCK: usize = 128;
        const OPT_HEADER_AND_OPTION: usize = 15;
        let mut padded = self.clone();
        let opt_length = match &self.kind {
            DnsQueryKind::Record(question) => question.opt_length_offset(),
            DnsQueryKind::Address(_) => None,
        };
        let minimum = padded.bytes.len() + if opt_length.is_some() { 4 } else { OPT_HEADER_AND_OPTION };
        let padded_size = minimum.next_multiple_of(BLOCK);
        if padded_size > usize::from(u16::MAX) {
            return padded;
        }
        let Ok(length) = u16::try_from(padded_size.saturating_sub(minimum)) else {
            return padded;
        };
        if let Some(offset) = opt_length {
            let Some(old_bytes) = padded
                .bytes
                .get_mut(offset..offset.saturating_add(2))
                .and_then(|slice| <&mut [u8; 2]>::try_from(slice).ok())
            else {
                return padded;
            };
            let old = u16::from_be_bytes(*old_bytes);
            let Some(new_len) = old.checked_add(4).and_then(|value| value.checked_add(length)) else {
                return padded;
            };
            *old_bytes = new_len.to_be_bytes();
        } else {
            let Some(arcount) = padded.bytes.get_mut(10..12) else {
                return padded;
            };
            arcount.copy_from_slice(&1_u16.to_be_bytes());
            padded.bytes.push(0);
            padded.bytes.extend_from_slice(&41_u16.to_be_bytes());
            padded.bytes.extend_from_slice(&1232_u16.to_be_bytes());
            padded.bytes.extend_from_slice(&0_u32.to_be_bytes());
            padded.bytes.extend_from_slice(&(4 + length).to_be_bytes());
        }
        padded.bytes.extend_from_slice(&12_u16.to_be_bytes());
        padded.bytes.extend_from_slice(&length.to_be_bytes());
        padded.bytes.resize(padded_size, 0);
        padded
    }

    pub(super) fn has_opt(&self) -> bool {
        self.bytes.get(10..12) == Some(&[0, 1])
    }

    pub(super) fn is_simple_edns_downgrade_eligible(&self) -> bool {
        match &self.kind {
            DnsQueryKind::Record(q) => q.is_simple_edns_downgrade_eligible(),
            DnsQueryKind::Address(_) => self.has_opt(),
        }
    }

    pub(super) fn without_opt(&self, random: &SystemRandom, use_fixed_id: bool) -> Result<Self, LookupFailure> {
        let mut next = self.clone();
        if !use_fixed_id {
            next = next.with_fresh_id(random)?;
        }
        match &mut next.kind {
            DnsQueryKind::Record(q) => {
                let stripped = q.without_opt();
                next.bytes = stripped.query_body(next.id)?;
                *q = stripped;
            }
            DnsQueryKind::Address(family) => {
                next = build_dns_query(&next.domain, *family, next.id)?;
            }
        }
        Ok(next)
    }
}

