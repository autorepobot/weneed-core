// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Dynamic local resolver generations, renewable request inputs and cache publication.

use super::answers::propagate_reverse_leaf;
use super::{LocalResolverRuntime, NativeRequest, PreparedNativeDns};
use crate::PlatformNetwork;
use crate::config_driven_dns::{
    DynamicQueryParams, DynamicResolverIdentity, ExecutionView, LookupOutcome, SharedCounters,
    dhcp, execute_dynamic_with_cache, mdns, system,
};
#[cfg(target_os = "linux")]
use crate::config_driven_dns::{LookupFailure, resolved};
use aws_lc_rs::rand::SystemRandom;
use std::sync::Arc;
use std::time::Instant;
use tokio::sync::watch;
use weneed_config_adapter::{NativeDnsQueryPolicy, NativeDnsResolverKind};
use weneed_reality_server_flight::CancellationToken;

#[cfg(target_os = "linux")]
fn resolved_generation(prepared: &PreparedNativeDns, index: usize) -> u64 {
    prepared
        .resolved_state(index)
        .map_or(0, |s| s.current_generation())
}

#[cfg(not(target_os = "linux"))]
fn resolved_generation(_prepared: &PreparedNativeDns, _index: usize) -> u64 {
    0
}

/// Computes the canonical dynamic cache generation for `system` / `dhcp` / `mdns` / `resolved`
/// so both leaf execution and `group fastest` warm-cache short-circuit share identical
/// invalidation semantics when DHCP or systemd-resolved upstreams rotate.
pub(super) fn dynamic_resolver_generation(
    view: &ExecutionView,
    prepared: &PreparedNativeDns,
    index: usize,
    resolver: &NativeDnsResolverKind,
) -> u64 {
    let base_scope_gen = || {
        view.resolver_scope
            .map_or(0, |s| s.resolver_version() ^ s.path_version())
    };
    match resolver {
        NativeDnsResolverKind::Dhcp(dhcp_plan) => {
            base_scope_gen()
                ^ dhcp::upstream_snapshot_gen(dhcp_plan, &view.platform, &view.local_ingress)
        }
        NativeDnsResolverKind::Resolved(_) => {
            base_scope_gen() ^ resolved_generation(prepared, index)
        }
        NativeDnsResolverKind::System(_) => {
            let effective_scope = view
                .resolver_scope
                .unwrap_or_else(|| view.platform.network_authority().resolver_scope());
            effective_scope.resolver_version() ^ effective_scope.path_version()
        }
        _ => base_scope_gen(),
    }
}

/// Only these request inputs are retained across a cached local refresh.
/// A refresh uses the cache owner's deadline and cancellation.
struct LocalRefresh {
    request: NativeRequest,
    platform: PlatformNetwork,
    network_cancellation: CancellationToken,
    resolver_scope: Option<crate::ResolverScope>,
    random: Arc<SystemRandom>,
    counters: Arc<SharedCounters>,
}

impl LocalRefresh {
    fn bind(
        &mut self,
        deadline: Instant,
        cancellation: watch::Receiver<bool>,
    ) -> (&NativeRequest, LocalResolverRuntime<'_>) {
        self.request.deadline = deadline;
        self.request.cancellation = cancellation;
        (
            &self.request,
            LocalResolverRuntime {
                platform: &self.platform,
                network_cancellation: &self.network_cancellation,
                resolver_scope: self.resolver_scope,
                random: &self.random,
                counters: &self.counters,
            },
        )
    }
}

fn complete(
    mut outcome: LookupOutcome,
    tag: Box<str>,
    digest: [u8; 32],
    generation: u64,
) -> LookupOutcome {
    if let Some(exp) = outcome.observed_expiry {
        outcome.metadata.raw_observed_expiry.get_or_insert(exp);
    }
    propagate_reverse_leaf(&mut outcome, (tag, digest, generation));
    outcome
}

pub(super) struct DynamicResolver<'a> {
    pub(super) view: &'a ExecutionView,
    pub(super) counters: &'a Arc<SharedCounters>,
}
impl DynamicResolver<'_> {
    fn capture(&self, request: &NativeRequest) -> LocalRefresh {
        LocalRefresh {
            request: request.clone(),
            platform: self.view.platform.clone(),
            network_cancellation: self.view.network_cancellation.clone(),
            resolver_scope: self.view.resolver_scope,
            random: Arc::clone(&self.view.random),
            counters: Arc::clone(self.counters),
        }
    }
    pub(super) async fn resolve_dhcp(
        &self,
        prepared: &PreparedNativeDns,
        idx: usize,
        resolver: &NativeDnsResolverKind,
        dhcp_plan: &weneed_config_adapter::NativeDhcpDnsPlan,
        request: &NativeRequest,
        policy: NativeDnsQueryPolicy,
    ) -> LookupOutcome {
        let tag: Box<str> = Box::from(prepared.plan.resolver_tag(idx));
        let digest = prepared
            .plan
            .resolver_identity_digest(idx)
            .unwrap_or([0; 32]);
        let dhcp_gen = dynamic_resolver_generation(self.view, prepared, idx, resolver);
        let dhcp_plan = dhcp_plan.clone();
        let mut refresh = self.capture(request);
        let local_reg_owned = Arc::clone(&self.view.local_ingress);
        let tag_for_leaf = tag.clone();
        let effective_subnet = request.effective_client_subnet(policy);
        let out = execute_dynamic_with_cache(
            self.view,
            DynamicResolverIdentity {
                tag: &tag,
                identity_digest: digest,
                generation: dhcp_gen,
            },
            request,
            DynamicQueryParams {
                effective_client_subnet: effective_subnet,
                policy,
            },
            move |deadline, cancellation| async move {
                let (req_owned, runtime) = refresh.bind(deadline, cancellation);
                let res = dhcp::resolve(
                    &dhcp_plan,
                    &tag_for_leaf,
                    &local_reg_owned,
                    req_owned,
                    policy,
                    &runtime,
                )
                .await;
                complete(res, tag_for_leaf, digest, dhcp_gen)
            },
        )
        .await;
        complete(out, tag, digest, dhcp_gen)
    }

    pub(super) async fn resolve_mdns(
        &self,
        prepared: &PreparedNativeDns,
        idx: usize,
        mdns_plan: &weneed_config_adapter::NativeMdnsPlan,
        request: &NativeRequest,
        policy: NativeDnsQueryPolicy,
    ) -> LookupOutcome {
        let tag: Box<str> = Box::from(prepared.plan.resolver_tag(idx));
        let digest = prepared
            .plan
            .resolver_identity_digest(idx)
            .unwrap_or([0; 32]);
        let scope_gen = self
            .view
            .resolver_scope
            .map_or(0, |s| s.resolver_version() ^ s.path_version());
        let mdns_plan = mdns_plan.clone();
        let mut refresh = self.capture(request);
        let tag_for_leaf = tag.clone();
        let out = execute_dynamic_with_cache(
            self.view,
            DynamicResolverIdentity {
                tag: &tag,
                identity_digest: digest,
                generation: scope_gen,
            },
            request,
            DynamicQueryParams {
                effective_client_subnet: None,
                policy,
            },
            move |deadline, cancellation| async move {
                let (req_owned, runtime) = refresh.bind(deadline, cancellation);
                let res = mdns::resolve(&mdns_plan, req_owned, policy, &runtime).await;
                complete(res, tag_for_leaf, digest, scope_gen)
            },
        )
        .await;
        complete(out, tag, digest, scope_gen)
    }

    #[cfg(target_os = "linux")]
    pub(super) async fn resolve_systemd_resolved(
        &self,
        prepared: &PreparedNativeDns,
        idx: usize,
        resolver: &NativeDnsResolverKind,
        resolved_plan: &weneed_config_adapter::NativeResolvedDnsPlan,
        request: &NativeRequest,
        policy: NativeDnsQueryPolicy,
    ) -> LookupOutcome {
        let Some(state) = prepared.resolved_state(idx) else {
            return LookupOutcome::failure(LookupFailure::UnknownResolver);
        };
        let tag: Box<str> = Box::from(prepared.plan.resolver_tag(idx));
        let digest = prepared
            .plan
            .resolver_identity_digest(idx)
            .unwrap_or([0; 32]);
        let resolved_gen = dynamic_resolver_generation(self.view, prepared, idx, resolver);
        let resolved_plan = resolved_plan.clone();
        let state_owned = Arc::clone(state);
        let mut refresh = self.capture(request);
        let local_reg_owned = Arc::clone(&self.view.local_ingress);
        let tag_for_leaf = tag.clone();
        let effective_subnet = request.effective_client_subnet(policy);
        let out = execute_dynamic_with_cache(
            self.view,
            DynamicResolverIdentity {
                tag: &tag,
                identity_digest: digest,
                generation: resolved_gen,
            },
            request,
            DynamicQueryParams {
                effective_client_subnet: effective_subnet,
                policy,
            },
            move |deadline, cancellation| async move {
                let (req_owned, runtime) = refresh.bind(deadline, cancellation);
                let res = resolved::resolve(
                    &resolved_plan,
                    &state_owned,
                    req_owned,
                    policy,
                    &runtime,
                    &local_reg_owned,
                )
                .await;
                complete(res, tag_for_leaf, digest, resolved_gen)
            },
        )
        .await;
        complete(out, tag, digest, resolved_gen)
    }

    pub(super) async fn resolve_system(
        &self,
        prepared: &PreparedNativeDns,
        implicit_or_sys: Option<(usize, &NativeDnsResolverKind)>,
        request: &NativeRequest,
        policy: NativeDnsQueryPolicy,
    ) -> LookupOutcome {
        let (tag, digest, native_cache_secs, neighbor_domain, dial): (
            Box<str>,
            [u8; 32],
            u64,
            Option<Box<str>>,
            weneed_config_adapter::NativeLocalDnsDialPlan,
        ) = match implicit_or_sys {
            Some((idx, NativeDnsResolverKind::System(plan))) => (
                Box::from(prepared.plan.resolver_tag(idx)),
                prepared
                    .plan
                    .resolver_identity_digest(idx)
                    .unwrap_or([0; 32]),
                plan.native_cache_secs,
                plan.neighbor_domain.clone(),
                plan.dial.clone(),
            ),
            _ => (
                Box::from("system"),
                [0; 32],
                0_u64,
                None,
                weneed_config_adapter::NativeLocalDnsDialPlan::default(),
            ),
        };
        let effective_scope = self
            .view
            .resolver_scope
            .unwrap_or_else(|| self.view.platform.network_authority().resolver_scope());
        let scope_gen = effective_scope.resolver_version() ^ effective_scope.path_version();
        let req_owned = request.clone();
        let platform_owned = self.view.platform.clone();
        let cancel_owned = self.view.network_cancellation.clone();
        let counters_owned = Arc::clone(self.counters);
        let local_reg_owned = Arc::clone(&self.view.local_ingress);
        let route_env_owned = Arc::clone(prepared.plan.shared_route_env());
        let tag_for_leaf = tag.clone();
        let out = execute_dynamic_with_cache(
            self.view,
            DynamicResolverIdentity {
                tag: &tag,
                identity_digest: digest,
                generation: scope_gen,
            },
            request,
            DynamicQueryParams {
                effective_client_subnet: None,
                policy,
            },
            move |deadline, cancellation| async move {
                let mut req_owned = req_owned;
                req_owned.deadline = deadline;
                req_owned.cancellation = cancellation;
                let res = system::lookup_system(
                    system::SystemQueryCtx {
                        resolver_tag: &tag_for_leaf,
                        native_cache_secs,
                        dial: &dial,
                        request: &req_owned,
                        resolver_scope: effective_scope,
                        platform: &platform_owned,
                        counters: &counters_owned,
                        network_cancellation: &cancel_owned,
                        local_registry: &local_reg_owned,
                    },
                    neighbor_domain.as_deref(),
                    &route_env_owned,
                )
                .await;
                complete(res, tag_for_leaf, digest, scope_gen)
            },
        )
        .await;
        complete(out, tag, digest, scope_gen)
    }
}
