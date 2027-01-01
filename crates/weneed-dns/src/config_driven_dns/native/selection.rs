// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Build the routing target and resolve policy-only terminal selections.

use super::answers::{address_answer, constrain_query, normalize_addresses, predefined_addresses};
use super::{NativeRequest, PreparedNativeDns};
use crate::config_driven_dns::{
    DnsIngress, FrontendCname, FrontendDnsPolicy, FrontendDnsSource, LookupFailure, LookupOutcome,
    mdns, system, wire_records,
};
use std::sync::Arc;
use weneed_config_adapter::{
    NativeDnsQueryPolicy, NativeDnsResolverKind, NativeDnsResolverPath, NativeDnsSelection,
    is_ddr_query,
};
use weneed_routing_core::{DnsQueryOptions, DomainName, HostNetworkSnapshot, MatchTarget};

#[derive(Clone, Copy)]
struct SelectionInput<'a> {
    domain: &'a DomainName,
    ingress: Option<&'a DnsIngress>,
    is_external_client_query: bool,
    query_type: Option<u16>,
    sniff_protocol: Option<weneed_routing_core::SniffProtocol>,
    options: DnsQueryOptions,
    host: Option<&'a HostNetworkSnapshot>,
}

impl PreparedNativeDns {
    pub(in crate::config_driven_dns) fn preferred_resolvers(
        &self,
        domain: &DomainName,
    ) -> Vec<usize> {
        let mut preferred = Vec::new();
        if !self.plan.uses_dns_preferred_by() {
            return preferred;
        }
        for (idx, resolver) in self.plan.resolvers().enumerate() {
            let claimed = match resolver {
                NativeDnsResolverKind::Hosts(table) => {
                    table.snapshot().contains_key(domain.as_str())
                }
                NativeDnsResolverKind::Mdns(_) => mdns::is_mdns_domain(domain.as_str()),
                NativeDnsResolverKind::System(sys_plan) => system::system_claims_domain(
                    domain.as_str(),
                    sys_plan.neighbor_domain.as_deref(),
                    Some(self.plan.shared_route_env().as_ref()),
                ),
                #[cfg(target_os = "linux")]
                NativeDnsResolverKind::Resolved(_) => self
                    .resolved_state(idx)
                    .is_some_and(|state| state.claims_domain(domain.as_str())),
                _ => false,
            };
            if claimed {
                preferred.push(idx);
            }
        }
        preferred
    }

    pub(super) fn selection(&self, request: &NativeRequest) -> NativeDnsSelection {
        self.select_with(SelectionInput {
            domain: &request.domain,
            ingress: request.ingress.as_ref(),
            is_external_client_query: request.is_external_client_query,
            query_type: request.query_type,
            sniff_protocol: request.sniff_protocol,
            options: request.options,
            host: request.host_view.as_deref(),
        })
    }

    fn select_with(&self, input: SelectionInput<'_>) -> NativeDnsSelection {
        let SelectionInput {
            domain,
            ingress,
            is_external_client_query,
            query_type,
            sniff_protocol,
            options,
            host,
        } = input;
        let preferred = self
            .plan
            .uses_dns_preferred_by()
            .then(|| self.preferred_resolvers(domain));
        let neighbor = collect_neighbor(ingress, self.plan.shared_route_env());
        let mut target = rule_target(
            domain,
            ingress,
            query_type,
            self.plan.should_collect_process(),
            sniff_protocol,
            host,
            neighbor.as_ref(),
        );
        if let Some(preferred) = preferred.as_deref() {
            target = target.with_preferred_resolvers(preferred);
        }
        if is_external_client_query
            && query_type.is_some_and(|kind| is_ddr_query(domain.as_str(), kind))
        {
            self.plan.select_ddr(&target)
        } else {
            let qclass = ingress
                .and_then(|i| i.record.as_ref())
                .map_or(1, |r| r.class);
            self.plan.select_query(
                &target,
                options,
                is_external_client_query,
                qclass,
                query_type,
            )
        }
    }

    pub(in crate::config_driven_dns) fn frontend_policy(
        &self,
        domain: &DomainName,
        ingress: &DnsIngress,
        query_type: u16,
    ) -> FrontendDnsPolicy<'_> {
        if self.plan.evaluates_responses() && !is_ddr_query(domain.as_str(), query_type) {
            return FrontendDnsPolicy::EvaluateRules;
        }
        let host = self.plan.shared_route_env().dns_host_snapshot();
        self.frontend_with_host(domain, ingress, query_type, host.as_deref())
    }

    pub(in crate::config_driven_dns) fn frontend_with_host(
        &self,
        domain: &DomainName,
        ingress: &DnsIngress,
        query_type: u16,
        host: Option<&HostNetworkSnapshot>,
    ) -> FrontendDnsPolicy<'_> {
        match self.select_with(SelectionInput {
            domain,
            ingress: Some(ingress),
            is_external_client_query: true,
            query_type: Some(query_type),
            sniff_protocol: ingress.sniff_protocol,
            options: DnsQueryOptions::default(),
            host,
        }) {
            NativeDnsSelection::Reject(code) => FrontendDnsPolicy::Rcode(code),
            NativeDnsSelection::Drop => FrontendDnsPolicy::Drop,
            NativeDnsSelection::Predefined(index, policy) => {
                FrontendDnsPolicy::Predefined(self.plan.predefined(index), policy)
            }
            NativeDnsSelection::Resolver(path) => FrontendDnsPolicy::Resolver(path),
        }
    }
}

pub(super) fn collect_neighbor(
    ingress: Option<&DnsIngress>,
    shared_route_env: &weneed_routing_core::SharedRouteEnv,
) -> Option<weneed_routing_core::NeighborEntry> {
    if shared_route_env.is_neighbor_collection_active() {
        ingress
            .filter(|i| !i.source_rewritten)
            .and_then(|i| i.source)
            .map(|src| shared_route_env.neighbor_resolver().lookup_ip(src.ip()))
    } else {
        None
    }
}

pub(super) fn rule_target<'a>(
    domain: &'a DomainName,
    ingress: Option<&'a DnsIngress>,
    query_type: Option<u16>,
    collect_process: bool,
    sniff_protocol: Option<weneed_routing_core::SniffProtocol>,
    host_env: Option<&'a weneed_routing_core::HostNetworkSnapshot>,
    neighbor: Option<&'a weneed_routing_core::NeighborEntry>,
) -> MatchTarget<'a> {
    let effective_sniff = sniff_protocol.or_else(|| ingress.and_then(|i| i.sniff_protocol));
    let mut target = match ingress {
        None => {
            let mut target = MatchTarget::query(domain);
            if host_env.is_some() || effective_sniff.is_some() {
                target = target.with_ingress(weneed_routing_core::IngressContext {
                    sniff_protocol: effective_sniff,
                    host_env,
                    ..weneed_routing_core::IngressContext::default()
                });
            }
            target
        }
        Some(ingress) => {
            let mut target = MatchTarget::query_on(domain, ingress.network, ingress.target_port)
                .with_source(ingress.source)
                .with_inbound(ingress.inbound.as_deref())
                .with_query_edns(ingress.client_subnet, ingress.dnssec_requested);
            let owner = if !collect_process || ingress.source_rewritten {
                None
            } else {
                ingress
                    .process_owner
                    .get_or_init(|| {
                        crate::process_info::lookup_socket_owner(
                            ingress.network,
                            ingress.source,
                            ingress.source_rewritten,
                        )
                    })
                    .as_ref()
            };
            let mut ctx = weneed_routing_core::IngressContext {
                source: ingress.source,
                inbound: ingress.inbound.as_deref(),
                source_rewritten: ingress.source_rewritten,
                user: ingress
                    .inbound_user
                    .as_ref()
                    .map(weneed_routing_core::OwnedInboundUser::as_borrowed),
                route_id: ingress.inbound_route_id,
                sniff_protocol: effective_sniff,
                source_mac: neighbor.and_then(|n| n.mac),
                source_hostname: neighbor.and_then(|n| n.hostname.as_deref()),
                host_env,
                ..weneed_routing_core::IngressContext::default()
            };
            if !ingress.source_rewritten {
                crate::process_info::enrich_ingress(&mut ctx, owner);
            }
            target = target.with_ingress(ctx);
            target
        }
    };
    if effective_sniff.is_some() {
        target = target.with_sniff_metadata(effective_sniff, None, None);
    }
    target.with_query_type(query_type)
}

fn resolve_predefined_selection(
    prepared: &PreparedNativeDns,
    index: usize,
    policy: NativeDnsQueryPolicy,
    request: &NativeRequest,
    aliases: Vec<FrontendCname>,
) -> LookupOutcome {
    let predefined = prepared.plan.predefined(index);
    if request.record.is_some() {
        let mut outcome = address_answer(Vec::new());
        outcome.metadata.records = Some(Arc::new(wire_records::RecordResponse::from_predefined(
            predefined,
        )));
        outcome.metadata.source = FrontendDnsSource::Policy;
        outcome.metadata.ip_strategy = policy.ip_strategy;
        outcome.metadata.rewrite_ttl = policy.rewrite_ttl;
        return outcome;
    }
    let mut answer = predefined_addresses(predefined, &request.domain);
    let strategy = policy.ip_strategy;
    if let Some(query) = constrain_query(request.query, strategy) {
        normalize_addresses(&mut answer, query, strategy, aliases);
    } else {
        answer = LookupOutcome::failure(LookupFailure::EmptyFamilyIntersection);
    }
    answer
}

pub(super) fn extract_resolver_path(
    prepared: &PreparedNativeDns,
    selection: NativeDnsSelection,
    request: &NativeRequest,
    aliases: &mut Vec<FrontendCname>,
) -> Result<NativeDnsResolverPath, Box<LookupOutcome>> {
    match selection {
        NativeDnsSelection::Resolver(path) => Ok(path),
        NativeDnsSelection::Drop => Err(Box::new(LookupOutcome::failure(
            LookupFailure::PolicyDiscarded,
        ))),
        NativeDnsSelection::Reject(0) => Err(Box::new(LookupOutcome::failure(
            LookupFailure::EmptyResponse,
        ))),
        NativeDnsSelection::Reject(code) => Err(Box::new(LookupOutcome::failure(
            LookupFailure::ResponseCode(code),
        ))),
        NativeDnsSelection::Predefined(index, policy) => {
            let taken_aliases = std::mem::take(aliases);
            Err(Box::new(resolve_predefined_selection(
                prepared,
                index,
                policy,
                request,
                taken_aliases,
            )))
        }
    }
}
