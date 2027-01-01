// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Build the per-lookup execution view and drive resolver and group transitions.

use super::answers::{NativeLeafStep, normalize_addresses};
use super::dynamic::DynamicResolver;
use super::group::{GroupAttempt, retry_group_member};
use super::request::LookupFuture;
use super::selection::extract_resolver_path;
use super::upstream::Upstream;
use super::{Client, NativeLookupCall, NativeRequest, PreparedNativeDns};
use crate::config_driven_dns::{
    ExecutionView, FrontendCname, LookupFailure, LookupOutcome, OwnerState, SharedCounters, health,
    saturating_increment,
};
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use weneed_config_adapter::{
    NativeDnsQueryPolicy, NativeDnsResolverKind, NativeDnsSelection, is_ddr_query,
};

enum NativeStep<'a> {
    Complete(LookupOutcome),
    Group(GroupAttempt<'a>),
}

impl OwnerState {
    pub(in crate::config_driven_dns) fn lookup_native(
        &self,
        prepared: &PreparedNativeDns,
        call: NativeLookupCall<'_>,
    ) -> LookupFuture {
        let Some(native) = self.plan.native.clone() else {
            return Box::pin(std::future::ready(LookupOutcome::failure(
                LookupFailure::UnknownResolver,
            )));
        };

        let resolver_scope = call.resolver_scope;
        let (request, selection) = match NativeRequest::start(call, &prepared.plan) {
            Ok(pair) => pair,
            Err(reason) => return Box::pin(std::future::ready(LookupOutcome::failure(reason))),
        };
        let executor = Arc::new(NativeExecutor {
            prepared: native,
            view: self.execution_view(resolver_scope),
            clients: Arc::clone(&self.native_clients),
            group_positions: Arc::clone(&self.native_group_positions),
            path_health: Arc::clone(&self.native_path_health),
            counters: Arc::clone(&self.counters),
        });

        executor.execute(request, selection)
    }
}

pub(super) struct NativeExecutor {
    prepared: Arc<PreparedNativeDns>,
    view: ExecutionView,
    clients: Arc<[Option<Client>]>,
    group_positions: Arc<Mutex<HashMap<usize, usize>>>,
    path_health: Arc<health::PathHealth>,
    counters: Arc<SharedCounters>,
}

impl NativeExecutor {
    pub(super) fn prepared(&self) -> &PreparedNativeDns {
        &self.prepared
    }

    pub(super) fn view(&self) -> &ExecutionView {
        &self.view
    }

    fn local(&self) -> DynamicResolver<'_> {
        DynamicResolver {
            view: &self.view,
            counters: &self.counters,
        }
    }

    pub(super) fn execute(
        self: Arc<Self>,
        request: NativeRequest,
        selection: Option<NativeDnsSelection>,
    ) -> LookupFuture {
        Box::pin(async move {
            if selection.is_none() && self.uses_dns_program(&request) {
                Box::pin(self.run_dns_program(request)).await
            } else {
                Box::pin(self.run(request, selection)).await
            }
        })
    }

    fn uses_dns_program(&self, request: &NativeRequest) -> bool {
        self.prepared().plan.evaluates_responses()
            && !(request.is_external_client_query
                && request
                    .query_type
                    .is_some_and(|kind| is_ddr_query(request.domain.as_str(), kind)))
    }

    async fn run(
        self: &Arc<Self>,
        request: NativeRequest,
        selection: Option<NativeDnsSelection>,
    ) -> LookupOutcome {
        let prepared = self.prepared();
        let mut input = (request, selection);
        let mut groups: Vec<GroupAttempt<'_>> = Vec::new();
        loop {
            let mut outcome = match Box::pin(self.resolve_native_step(prepared, input.0, input.1))
                .await
            {
                NativeStep::Complete(outcome) => outcome,
                NativeStep::Group(group) if group.plan().races() => self.race_group(group).await,
                NativeStep::Group(mut group) => {
                    let next = group.next(&prepared.plan);
                    groups.push(group);
                    if let Some(next) = next {
                        input = next;
                        continue;
                    }
                    LookupOutcome::failure(LookupFailure::DeadlineExceeded)
                }
            };
            loop {
                let Some(group) = groups.last_mut() else {
                    return outcome;
                };
                if retry_group_member(&outcome) {
                    group.record_result(&outcome);
                    let next = group.next(&prepared.plan).or_else(|| {
                        group
                            .start_probe_round()
                            .then(|| group.next(&prepared.plan))
                            .flatten()
                    });
                    if let Some(next) = next {
                        saturating_increment(&self.counters.policy_fallbacks);
                        input = next;
                        break;
                    }
                }
                if let Some(finished_group) = groups.pop() {
                    finished_group.merge(&mut outcome);
                }
            }
        }
    }

    async fn dispatch_native_leaf(
        self: &Arc<Self>,
        prepared: &PreparedNativeDns,
        resolver: Option<(usize, &NativeDnsResolverKind)>,
        request: &mut NativeRequest,
        policy: NativeDnsQueryPolicy,
        leaf_timeout_is_limit: bool,
        aliases: &mut Vec<FrontendCname>,
    ) -> NativeLeafStep {
        match resolver {
            None
            | Some((_, NativeDnsResolverKind::System(_) | NativeDnsResolverKind::Hosts(_)))
                if request
                    .record
                    .as_ref()
                    .is_some_and(|record| record.edns_options.is_some()) =>
            {
                NativeLeafStep::Normalize(LookupOutcome::failure(LookupFailure::ResponseCode(4)))
            }
            Some((idx, NativeDnsResolverKind::Hosts(table))) => {
                super::hosts::dispatch_hosts_leaf(prepared, idx, table, request, aliases)
            }
            Some((resolver_idx, NativeDnsResolverKind::FakeIp(fake_plan))) => {
                NativeLeafStep::Return(super::hosts::resolve_fake_ip(
                    prepared,
                    resolver_idx,
                    fake_plan,
                    request,
                    policy,
                ))
            }
            Some((idx, resolver @ NativeDnsResolverKind::Dhcp(dhcp_plan))) => {
                NativeLeafStep::Normalize(
                    Box::pin(
                        self.local()
                            .resolve_dhcp(prepared, idx, resolver, dhcp_plan, request, policy),
                    )
                    .await,
                )
            }
            Some((idx, NativeDnsResolverKind::Mdns(mdns_plan))) => NativeLeafStep::Normalize(
                Box::pin(
                    self.local()
                        .resolve_mdns(prepared, idx, mdns_plan, request, policy),
                )
                .await,
            ),
            #[cfg(target_os = "linux")]
            Some((idx, resolver @ NativeDnsResolverKind::Resolved(resolved_plan))) => {
                NativeLeafStep::Normalize(
                    Box::pin(self.local().resolve_systemd_resolved(
                        prepared,
                        idx,
                        resolver,
                        resolved_plan,
                        request,
                        policy,
                    ))
                    .await,
                )
            }
            #[cfg(not(target_os = "linux"))]
            Some((_, NativeDnsResolverKind::Resolved(_))) => {
                NativeLeafStep::Return(LookupOutcome::failure(LookupFailure::UnknownResolver))
            }
            implicit_or_sys @ (None | Some((_, NativeDnsResolverKind::System(_)))) => {
                NativeLeafStep::Normalize(
                    Box::pin(self.local().resolve_system(
                        prepared,
                        implicit_or_sys,
                        request,
                        policy,
                    ))
                    .await,
                )
            }
            Some((
                resolver_idx,
                resolver @ (NativeDnsResolverKind::Udp { .. }
                | NativeDnsResolverKind::Tcp { .. }
                | NativeDnsResolverKind::Tls { .. }
                | NativeDnsResolverKind::Http(_)
                | NativeDnsResolverKind::Http2c(_)
                | NativeDnsResolverKind::Https(_)
                | NativeDnsResolverKind::Http3(_)
                | NativeDnsResolverKind::Quic { .. }),
            )) => {
                let network = Upstream::new(
                    &self.view,
                    prepared,
                    &self.clients,
                    &self.path_health,
                    &self.counters,
                    |request, selection| Arc::clone(self).execute(request, Some(selection)),
                );
                Box::pin(network.dispatch(
                    resolver_idx,
                    resolver,
                    request,
                    policy,
                    leaf_timeout_is_limit,
                ))
                .await
            }
            Some((_, NativeDnsResolverKind::Group(_))) => {
                NativeLeafStep::Return(LookupOutcome::failure(LookupFailure::UnknownResolver))
            }
        }
    }

    async fn resolve_native_step<'a>(
        self: &Arc<Self>,
        prepared: &'a PreparedNativeDns,
        mut request: NativeRequest,
        mut next_selection: Option<NativeDnsSelection>,
    ) -> NativeStep<'a> {
        let mut aliases = Vec::new();
        loop {
            if next_selection.is_none() && self.uses_dns_program(&request) {
                let query = request.query;
                let mut outcome = Arc::clone(self).execute(request, None).await;
                let strategy = outcome.metadata.ip_strategy;
                normalize_addresses(&mut outcome, query, strategy, aliases);
                return NativeStep::Complete(outcome);
            }
            if let Err(reason) = request.enter_step() {
                return NativeStep::Complete(LookupOutcome::failure(reason));
            }
            let selection = next_selection.take().unwrap_or_else(|| {
                prepared.selection(
                    &request.domain,
                    request.ingress.as_ref(),
                    request.is_external_client_query,
                    request.query_type,
                    request.sniff_protocol,
                    request.options,
                )
            });
            let path = match extract_resolver_path(prepared, selection, &request, &mut aliases) {
                Ok(path) => path,
                Err(outcome) => return NativeStep::Complete(*outcome),
            };
            let policy = path.policy();
            let leaf_timeout_is_limit = match request.apply_policy(policy) {
                Ok(is_limit) => is_limit,
                Err(failure) => return NativeStep::Complete(LookupOutcome::failure(failure)),
            };
            let resolver = path.index().map(|idx| (idx, prepared.plan.resolver(idx)));
            if let Some((idx, NativeDnsResolverKind::Group(plan))) = resolver {
                return NativeStep::Group(GroupAttempt::begin(
                    &self.group_positions,
                    idx,
                    plan,
                    path,
                    request,
                    aliases,
                ));
            }
            let mut outcome = match Box::pin(self.dispatch_native_leaf(
                prepared,
                resolver,
                &mut request,
                policy,
                leaf_timeout_is_limit,
                &mut aliases,
            ))
            .await
            {
                NativeLeafStep::Normalize(out) => out,
                NativeLeafStep::Return(out) => return NativeStep::Complete(out),
                NativeLeafStep::FollowAlias { keep_selection } => {
                    if keep_selection {
                        next_selection = Some(NativeDnsSelection::Resolver(path));
                    }
                    continue;
                }
            };
            normalize_addresses(&mut outcome, request.query, policy.ip_strategy, aliases);
            outcome.metadata.rewrite_ttl = policy.rewrite_ttl;
            outcome.metadata.ip_strategy = policy.ip_strategy;
            return NativeStep::Complete(outcome);
        }
    }
}
