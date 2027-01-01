// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Network lookup, path admission, endpoint retries and bootstrap handling.

use super::answers::{NativeLeafStep, propagate_reverse_leaf};
use super::cache_probe;
use super::request::{LookupFuture, bootstrap_native_request};
use super::{Client, NativeRequest, PreparedNativeDns};
use crate::PlatformNetwork;
use crate::config_driven_dns::{
    CacheAction, DnsQuery, EndpointGeneration, EndpointQueryIo, EndpointQueryTransport,
    ExecutionView, LookupFailure, LookupOutcome, ParsedDnsResponse, PreparedServer,
    PreparedServerAddress, PreparedServerFlags, ResolvedServer, SharedCounters,
    bootstrap_socket_endpoints, endpoint_attempt_deadline, execute_server_work, health, loop_guard,
    prepare_resolved_server_work, query_server_endpoint, saturating_increment, wire_records,
};
use aws_lc_rs::rand::SystemRandom;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Instant;
use weneed_config_adapter::{
    NativeDnsIpStrategy, NativeDnsQueryPolicy, NativeDnsResolverKind, NativeDnsSelection,
};
use weneed_routing_core::{DomainName, IpPrefix};

#[derive(Clone)]
pub(in crate::config_driven_dns) struct DnsRetries {
    pub(in crate::config_driven_dns) count: u16,
    pub(in crate::config_driven_dns) random: Option<Arc<SystemRandom>>,
}

impl DnsRetries {
    pub(in crate::config_driven_dns) async fn query(
        &self,
        transport: EndpointQueryTransport<'_>,
        mut query: DnsQuery,
        endpoint: SocketAddr,
        mut io: EndpointQueryIo<'_>,
    ) -> Result<ParsedDnsResponse, LookupFailure> {
        let deadline = io.deadline;
        for retries_left in (1..=self.count).rev() {
            io.deadline =
                endpoint_attempt_deadline(Instant::now(), deadline, usize::from(retries_left) + 1);
            let result = Box::pin(query_server_endpoint(
                transport,
                &query,
                endpoint,
                io.clone(),
            ))
            .await;
            if !matches!(
                &result,
                Ok(ParsedDnsResponse { rcode: 2, .. })
                    | Err(LookupFailure::DeadlineExceeded
                        | LookupFailure::Network
                        | LookupFailure::MalformedResponse)
            ) || Instant::now() >= deadline
            {
                return result;
            }
            if *io.cancellation.borrow() || io.network_cancellation.is_cancelled() {
                return Err(LookupFailure::Cancelled);
            }
            if let Some(random) = &self.random {
                query = query.with_fresh_id(random)?;
            }
        }
        io.deadline = deadline;
        Box::pin(query_server_endpoint(transport, &query, endpoint, io)).await
    }
}

/// A borrowed view of a single network dispatch. Recursion is limited to
/// resolving the explicitly selected bootstrap path.
pub(super) struct Upstream<'a, F> {
    view: &'a ExecutionView,
    prepared: &'a PreparedNativeDns,
    clients: &'a [Option<Client>],
    path_health: &'a Arc<health::PathHealth>,
    counters: &'a Arc<SharedCounters>,
    bootstrap: F,
}

impl<'a, F> Upstream<'a, F>
where
    F: Fn(NativeRequest, NativeDnsSelection) -> LookupFuture + Sync,
{
    pub(super) fn new(
        view: &'a ExecutionView,
        prepared: &'a PreparedNativeDns,
        clients: &'a [Option<Client>],
        path_health: &'a Arc<health::PathHealth>,
        counters: &'a Arc<SharedCounters>,
        bootstrap: F,
    ) -> Self {
        Self {
            view,
            prepared,
            clients,
            path_health,
            counters,
            bootstrap,
        }
    }

    pub(super) async fn dispatch(
        &self,
        resolver_idx: usize,
        resolver: &NativeDnsResolverKind,
        request: &NativeRequest,
        policy: NativeDnsQueryPolicy,
        leaf_timeout_is_limit: bool,
    ) -> NativeLeafStep {
        let Some(server) = self.prepared.server_slot(resolver_idx) else {
            return NativeLeafStep::Return(LookupOutcome::failure(LookupFailure::UnknownResolver));
        };
        let Some(bootstrap) = resolver.server().map(|s| s.bootstrap) else {
            return NativeLeafStep::Return(LookupOutcome::failure(LookupFailure::UnknownResolver));
        };
        NativeLeafStep::Normalize(
            Box::pin(self.query_network(
                resolver_idx,
                server,
                bootstrap,
                request,
                policy,
                leaf_timeout_is_limit,
            ))
            .await,
        )
    }

    fn cached_group_member_lookup(
        &self,
        server: usize,
        request: &NativeRequest,
        record: Option<&wire_records::RecordQuestion>,
        client_subnet: Option<IpPrefix>,
    ) -> Option<LookupOutcome> {
        let plan = self.view.plan.servers.get(server)?;
        let domain = request.domain.as_str();
        let now = Instant::now();
        match record {
            Some(record) => {
                cache_probe::cached_server_record(self.view, server, plan, domain, record, now)
            }
            None => cache_probe::cached_server(
                self.view,
                server,
                plan,
                domain,
                request.query,
                client_subnet,
                now,
            ),
        }
    }

    fn network_reverse_leaf(
        &self,
        resolver_index: usize,
        server: &PreparedServer,
        resolved: &ResolvedServer,
    ) -> (Box<str>, [u8; 32], u64) {
        let scope_gen = self
            .view
            .resolver_scope
            .map_or(0, |s| s.resolver_version() ^ s.path_version());
        let rev_gen = if let Some(path) = server.unix_path.as_deref() {
            self.view.local_ingress.unix_peer_generation(path)
        } else if matches!(server.address, PreparedServerAddress::Domain { .. }) {
            resolved.generation.0
        } else {
            scope_gen
        };
        (
            Box::from(self.prepared.plan.resolver_tag(resolver_index)),
            server.identity_digest,
            rev_gen,
        )
    }

    async fn query_network(
        &self,
        resolver_index: usize,
        server: usize,
        bootstrap: Option<weneed_routing_core::DnsResolverId>,
        request: &NativeRequest,
        policy: NativeDnsQueryPolicy,
        leaf_timeout_is_limit: bool,
    ) -> LookupOutcome {
        let client_subnet = request.effective_client_subnet(policy);
        let record = request.record_for_subnet(client_subnet);
        let attempt = if request.is_ungrouped() {
            None
        } else {
            if !request.disable_cache
                && !request.force_refresh
                && let Some(cached) =
                    self.cached_group_member_lookup(server, request, record.as_ref(), client_subnet)
            {
                return cached;
            }
            match self.acquire_path(server, request).await {
                Ok(attempt) => Some(attempt),
                Err(error) => return LookupOutcome::failure(error),
            }
        };
        let Ok(mut work) = self.view.application_candidate(
            server,
            request.domain.as_str(),
            request.query,
            None,
            self.clients.get(server).cloned().flatten(),
        ) else {
            return LookupOutcome::failure(LookupFailure::UnknownResolver);
        };
        work.record = record;
        work.address_client_subnet = client_subnet;
        work.allow_optimistic = !policy.disable_optimistic;
        work.server.flags = work
            .server
            .flags
            .with(PreparedServerFlags::DISABLE_CACHE, request.disable_cache);
        let evidence = attempt
            .as_ref()
            .map(|_| Arc::new(health::PathEvidence::default()));
        work.path_evidence = evidence.clone();
        let (resolved, bootstrap_cache) = match self
            .resolve_network_server(&work.server, &work.view.platform, bootstrap, request)
            .await
        {
            Ok(result) => result,
            Err(outcome) => return *outcome,
        };
        if bootstrap.is_some()
            && let Some(Client::Http2(client)) = &work.native_client
        {
            let scope = work
                .view
                .resolver_scope
                .unwrap_or_else(|| work.view.platform.network_authority().resolver_scope());
            client.retain_endpoints(scope, &resolved.endpoints).await;
        }
        saturating_increment(&self.counters.server_attempts);
        let reverse_leaf = self.network_reverse_leaf(resolver_index, &work.server, &resolved);
        let mut outcome = match prepare_resolved_server_work(&work, &resolved, None) {
            Ok(ready) => {
                Box::pin(execute_server_work(
                    ready,
                    work.server,
                    request.deadline,
                    request.cancellation.clone(),
                    Arc::clone(self.counters),
                ))
                .await
            }
            Err(error) => LookupOutcome::failure(error),
        };
        if let Some(exp) = outcome.observed_expiry {
            outcome.metadata.raw_observed_expiry.get_or_insert(exp);
        }
        propagate_reverse_leaf(&mut outcome, reverse_leaf);
        outcome.cache_actions.splice(0..0, bootstrap_cache);
        if let (Some(attempt), Some(evidence)) = (attempt, evidence) {
            let now = Instant::now();
            let leaf_timed_out = leaf_timeout_is_limit
                && now >= request.deadline
                && outcome.result == Err(LookupFailure::DeadlineExceeded);
            attempt.finish(evidence.classify(leaf_timed_out), now);
        }
        outcome
    }

    fn filter_bootstrapped_endpoints(
        &self,
        server_plan: &PreparedServer,
        dial_surface: &loop_guard::UpstreamDialSurface<'_>,
        mut endpoints: Vec<SocketAddr>,
        cache_actions: Vec<CacheAction>,
    ) -> Result<(Vec<SocketAddr>, Vec<CacheAction>), Box<LookupOutcome>> {
        if let Some(strategy) = server_plan
            .native_server
            .as_ref()
            .and_then(weneed_config_adapter::NativeDnsServer::dial_ip_strategy)
        {
            match strategy {
                NativeDnsIpStrategy::Ipv4Only => endpoints.retain(SocketAddr::is_ipv4),
                NativeDnsIpStrategy::Ipv6Only => endpoints.retain(SocketAddr::is_ipv6),
                NativeDnsIpStrategy::PreferIpv4 => endpoints.sort_by_key(SocketAddr::is_ipv6),
                NativeDnsIpStrategy::PreferIpv6 => endpoints.sort_by_key(SocketAddr::is_ipv4),
                NativeDnsIpStrategy::Dual => {}
            }
            if endpoints.is_empty() {
                let mut failure = LookupOutcome::failure(LookupFailure::EmptyFamilyIntersection);
                failure.cache_actions = cache_actions;
                return Err(Box::new(failure));
            }
        }
        endpoints.retain(|ep| {
            self.view
                .local_ingress
                .screen_static_ip_upstream(*ep, dial_surface)
                != loop_guard::EscapeProof::ProvenLocal
        });
        if endpoints.is_empty() {
            let mut failure = LookupOutcome::failure(LookupFailure::SelfLoop);
            failure.cache_actions = cache_actions;
            return Err(Box::new(failure));
        }
        Ok((endpoints, cache_actions))
    }

    async fn resolve_network_server(
        &self,
        server_plan: &PreparedServer,
        server_platform: &PlatformNetwork,
        bootstrap: Option<weneed_routing_core::DnsResolverId>,
        parent: &NativeRequest,
    ) -> Result<(ResolvedServer, Vec<CacheAction>), Box<LookupOutcome>> {
        let dial_surface = server_dial_surface(server_plan, server_platform);
        if let Some(unix_path) = server_plan.unix_path.as_deref() {
            if self.view.local_ingress.screen_unix_upstream(unix_path)
                == loop_guard::EscapeProof::ProvenLocal
            {
                return Err(Box::new(LookupOutcome::failure(LookupFailure::SelfLoop)));
            }
            let PreparedServerAddress::Literal(endpoint) = server_plan.address else {
                return Err(Box::new(LookupOutcome::failure(
                    LookupFailure::BootstrapInvariant,
                )));
            };
            return Ok((ResolvedServer::literal(endpoint), Vec::new()));
        }
        if server_plan.detour_domain.is_some()
            && let PreparedServerAddress::Literal(endpoint) = server_plan.address
        {
            return Ok((ResolvedServer::literal(endpoint), Vec::new()));
        }
        let (host, port, resolver) = match (&server_plan.address, bootstrap) {
            (PreparedServerAddress::Literal(endpoint), _) => {
                if self
                    .view
                    .local_ingress
                    .screen_static_ip_upstream(*endpoint, &dial_surface)
                    == loop_guard::EscapeProof::ProvenLocal
                {
                    return Err(Box::new(LookupOutcome::failure(LookupFailure::SelfLoop)));
                }
                return Ok((ResolvedServer::literal(*endpoint), Vec::new()));
            }
            (PreparedServerAddress::Domain { host, port }, Some(resolver)) => {
                (host, *port, resolver)
            }
            _ => {
                return Err(Box::new(LookupOutcome::failure(
                    LookupFailure::BootstrapInvariant,
                )));
            }
        };
        let domain = DomainName::new(host.to_string())
            .map_err(|_| Box::new(LookupOutcome::failure(LookupFailure::InvalidDomain)))?;
        let selection =
            self.prepared.plan.select_named(resolver).ok_or_else(|| {
                Box::new(LookupOutcome::failure(LookupFailure::BootstrapInvariant))
            })?;
        let request = bootstrap_native_request(domain, parent);
        saturating_increment(&self.counters.bootstrap_lookups);
        let outcome = (self.bootstrap)(request, selection).await;
        let endpoints: Vec<SocketAddr> = match outcome
            .result
            .and_then(|addresses| bootstrap_socket_endpoints(addresses, port))
        {
            Ok(endpoints) => endpoints.to_vec(),
            Err(error) => {
                saturating_increment(&self.counters.bootstrap_failures);
                let mut failure = LookupOutcome::failure(error);
                failure.metadata.dependency_failure = true;
                failure.cache_actions = outcome.cache_actions;
                return Err(Box::new(failure));
            }
        };
        let (endpoints, cache_actions) = self.filter_bootstrapped_endpoints(
            server_plan,
            &dial_surface,
            endpoints,
            outcome.cache_actions,
        )?;
        Ok((
            ResolvedServer {
                endpoints: Arc::from(endpoints),
                generation: EndpointGeneration::IMMUTABLE,
                valid_until: outcome.observed_expiry,
                bootstrap_actions: Vec::new(),
                bootstrap_source: None,
                fresh: false,
            },
            cache_actions,
        ))
    }

    async fn acquire_path(
        &self,
        server: usize,
        request: &NativeRequest,
    ) -> Result<health::Attempt, LookupFailure> {
        let force_probe = request.recovering();
        let mut cancellation = request.cancellation.clone();
        let authority = self.view.platform.network_authority();
        let scope = self
            .view
            .resolver_scope
            .unwrap_or_else(|| authority.resolver_scope());
        loop {
            if *cancellation.borrow() || self.view.network_cancellation.is_cancelled() {
                return Err(LookupFailure::Cancelled);
            }
            let now = Instant::now();
            if now >= request.deadline {
                return Err(LookupFailure::DeadlineExceeded);
            }
            if scope != authority.resolver_scope() {
                return Err(LookupFailure::NetworkScope);
            }
            let changed = self.path_health.notified();
            tokio::pin!(changed);
            changed.as_mut().enable();
            match self.path_health.begin(scope, server, now, force_probe) {
                health::Admission::Ready(attempt) => return Ok(attempt),
                health::Admission::Stale => return Err(LookupFailure::NetworkScope),
                health::Admission::Busy if force_probe => {
                    tokio::select! {
                        biased;
                        _ = cancellation.changed() => return Err(LookupFailure::Cancelled),
                        () = self.view.network_cancellation.cancelled() => return Err(LookupFailure::Cancelled),
                        () = tokio::time::sleep_until(request.deadline.into()) => return Err(LookupFailure::DeadlineExceeded),
                        () = &mut changed => {},
                    }
                }
                health::Admission::Cooling | health::Admission::Busy => {
                    return Err(LookupFailure::ResolverCooling);
                }
            }
        }
    }
}
fn server_dial_surface<'a>(
    server: &'a PreparedServer,
    platform: &'a PlatformNetwork,
) -> loop_guard::UpstreamDialSurface<'a> {
    let platform_ob = platform.outbound_dial();
    let detour = server
        .native_server
        .as_ref()
        .and_then(|s| s.detour.as_deref());
    let bind_interface = platform_ob.and_then(|o| o.bind_interface.as_deref());
    #[cfg(target_os = "linux")]
    let linux_mark = platform.linux_dial().map_or(0, |l| l.routing_mark);
    #[cfg(not(target_os = "linux"))]
    let linux_mark = 0_u32;
    let linux_netns = server.native_server.as_ref().and_then(|s| s.netns());
    let ob_mark = server
        .native_server
        .as_ref()
        .map_or(0, |s| s.outbound_dial_options().routing_mark);
    let routing_mark = if ob_mark != 0 { ob_mark } else { linux_mark };
    let routing_table = server
        .routing_table
        .or_else(|| platform_ob.and_then(|o| o.routing_table));
    let auto_detect_interface = platform_ob.is_some_and(|o| o.auto_detect_interface);
    let protect_verified = platform_ob
        .and_then(|o| o.protect_path.as_deref())
        .is_some();
    loop_guard::UpstreamDialSurface {
        detour,
        bind_interface,
        routing_mark,
        routing_table,
        netns: linux_netns,
        auto_detect_interface,
        protect_verified,
    }
}
