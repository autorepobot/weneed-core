// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Per-query state, alias history, bootstrap isolation and the original deadline budget.

use super::answers::constrain_query;
use crate::PlatformNetwork;
use crate::config_driven_dns::{
    DnsIngress, LookupFailure, LookupOutcome, LookupRoute, MAX_ALIAS_DEPTH, SharedCounters,
    normalize_query_domain, wire_records,
};
use aws_lc_rs::rand::SystemRandom;
use std::collections::HashSet;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Instant;
use tokio::sync::watch;
use weneed_config_adapter::{
    DnsClientSubnet, NativeDnsPlan, NativeDnsQueryPolicy, NativeDnsSelection,
};
use weneed_reality_server_flight::CancellationToken;
use weneed_routing_core::{DnsQueryOptions, DomainName, IpPrefix, ResolveQuery};

pub(super) type LookupFuture = Pin<Box<dyn Future<Output = LookupOutcome> + Send>>;

pub(in crate::config_driven_dns) struct LocalResolverRuntime<'a> {
    pub(in crate::config_driven_dns) platform: &'a PlatformNetwork,
    pub(in crate::config_driven_dns) network_cancellation: &'a CancellationToken,
    pub(in crate::config_driven_dns) resolver_scope: Option<crate::ResolverScope>,
    pub(in crate::config_driven_dns) random: &'a SystemRandom,
    pub(in crate::config_driven_dns) counters: &'a Arc<SharedCounters>,
}

pub(in crate::config_driven_dns) struct NativeLookupCall<'a> {
    pub(in crate::config_driven_dns) domain: &'a str,
    pub(in crate::config_driven_dns) query: ResolveQuery,
    pub(in crate::config_driven_dns) route: LookupRoute,
    pub(in crate::config_driven_dns) deadline: Instant,
    pub(in crate::config_driven_dns) resolver_scope: Option<crate::ResolverScope>,
    pub(in crate::config_driven_dns) cancellation: watch::Receiver<bool>,
}

#[derive(Clone, Copy)]
struct NativeRequestMode {
    capture_response: bool,
    bootstrap: bool,
}

#[derive(Clone)]
pub(in crate::config_driven_dns) struct NativeRequest {
    pub(in crate::config_driven_dns) domain: DomainName,
    pub(super) host_view: Option<Arc<weneed_routing_core::HostNetworkSnapshot>>,
    pub(in crate::config_driven_dns) ingress: Option<DnsIngress>,
    pub(in crate::config_driven_dns) is_external_client_query: bool,
    pub(in crate::config_driven_dns) query: ResolveQuery,
    pub(in crate::config_driven_dns) options: DnsQueryOptions,
    pub(in crate::config_driven_dns) sniff_protocol: Option<weneed_routing_core::SniffProtocol>,
    pub(in crate::config_driven_dns) force_refresh: bool,
    pub(in crate::config_driven_dns) query_type: Option<u16>,
    pub(in crate::config_driven_dns) record: Option<wire_records::RecordQuestion>,
    pub(in crate::config_driven_dns) deadline: Instant,
    root_deadline: Option<Instant>,
    pub(in crate::config_driven_dns) cancellation: watch::Receiver<bool>,
    seen: HashSet<String>,
    pub(in crate::config_driven_dns) disable_cache: bool,
    mode: NativeRequestMode,
    probe: ProbeMode,
}

impl NativeRequest {
    pub(in crate::config_driven_dns) fn query_class(&self) -> u16 {
        self.record.as_ref().map_or(1, |r| r.class)
    }

    pub(super) fn is_non_address_record(&self) -> bool {
        self.record
            .as_ref()
            .is_some_and(|record| record.address_family().is_none())
    }

    pub(in crate::config_driven_dns) fn effective_client_subnet(
        &self,
        policy: NativeDnsQueryPolicy,
    ) -> Option<IpPrefix> {
        let incoming = self
            .ingress
            .as_ref()
            .and_then(|ingress| ingress.client_subnet);
        match policy.client_subnet {
            Some(DnsClientSubnet::Hint(hint)) => Some(hint),
            Some(DnsClientSubnet::Strip) => None,
            None => incoming.and_then(|prefix| {
                // RFC 7871 section 11.1 privacy limits for client-supplied prefixes.
                let cap = if prefix.network().is_ipv4() { 24 } else { 56 };
                IpPrefix::new(prefix.network(), prefix.prefix_len().min(cap)).ok()
            }),
        }
    }

    pub(in crate::config_driven_dns) fn record_for_subnet(
        &self,
        sent: Option<IpPrefix>,
    ) -> Option<wire_records::RecordQuestion> {
        let question = self.record.as_ref()?;
        if sent.is_none()
            && self
                .ingress
                .as_ref()
                .is_none_or(|ingress| ingress.client_subnet.is_none())
            && !self.is_non_address_record()
            && !self.mode.capture_response
            && !question.non_simple
            && !question.authentic_data_requested
            && !question.dnssec_ok
            && !question.checking_disabled
            && question.recursion_desired
        {
            return None;
        }
        Some(wire_records::RecordQuestion {
            client_subnet: sent,
            ..question.clone()
        })
    }
}

#[derive(Clone, Copy, Eq, PartialEq)]
enum ProbeMode {
    Ungrouped,
    Member,
    Recovering,
}

impl NativeRequest {
    pub(super) fn start(
        call: NativeLookupCall<'_>,
        plan: &NativeDnsPlan,
    ) -> Result<(Self, Option<NativeDnsSelection>), LookupFailure> {
        let NativeLookupCall {
            domain,
            query,
            mut route,
            deadline,
            resolver_scope: _,
            cancellation,
        } = call;
        let has_raw_record_lookup = route.record.is_some();
        let record = route.record.take().or_else(|| {
            route
                .ingress
                .as_mut()
                .and_then(|ingress| ingress.record.take())
        });
        let disable_cache = record.as_ref().is_some_and(|record| record.non_simple);
        let domain = if record.is_some() && domain == "." {
            ".".to_owned()
        } else {
            normalize_query_domain(domain)
        };

        let domain = DomainName::new(domain).map_err(|_| LookupFailure::InvalidDomain)?;
        let selection = match route.resolver {
            None => route.selected.map(NativeDnsSelection::Resolver),
            Some(resolver) => Some(
                plan.select_named_with_options(resolver, route.options)
                    .ok_or(LookupFailure::UnknownResolver)?,
            ),
        };
        let sniff_protocol = route
            .sniff_protocol
            .or_else(|| route.ingress.as_ref().and_then(|i| i.sniff_protocol));
        Ok((
            Self {
                domain,
                host_view: None,
                ingress: route.ingress,
                is_external_client_query: route.is_external_client_query,
                query,
                options: route.options,
                sniff_protocol,
                force_refresh: false,
                query_type: record.as_ref().map(|record| record.kind).or(match query {
                    ResolveQuery::IPV4 => Some(1),
                    ResolveQuery::IPV6 => Some(28),
                    _ => None,
                }),
                record,
                deadline,
                root_deadline: None,
                cancellation,
                seen: HashSet::new(),
                disable_cache,
                mode: NativeRequestMode {
                    capture_response: has_raw_record_lookup,
                    bootstrap: false,
                },
                probe: ProbeMode::Ungrouped,
            },
            selection,
        ))
    }

    pub(super) fn capture_response(&mut self) {
        self.mode.capture_response = true;
    }
    pub(super) fn is_bootstrap(&self) -> bool {
        self.mode.bootstrap
    }
    pub(super) fn is_ungrouped(&self) -> bool {
        self.probe == ProbeMode::Ungrouped
    }
    pub(super) fn recovering(&self) -> bool {
        self.probe == ProbeMode::Recovering
    }

    /// Pin one host view for both request predicates and response matching.
    pub(super) async fn observe_host(&mut self, plan: &NativeDnsPlan) -> Result<(), LookupFailure> {
        if self.host_view.is_some() {
            return Ok(());
        }
        if *self.cancellation.borrow() {
            return Err(LookupFailure::Cancelled);
        }
        if Instant::now() >= self.deadline {
            return Err(LookupFailure::DeadlineExceeded);
        }
        self.host_view = match plan.shared_route_env().begin_dns_host_read() {
            None => None,
            Some(weneed_routing_core::HostNetworkRead::Ready(view)) => Some(view),
            Some(weneed_routing_core::HostNetworkRead::Pending(wait)) => {
                let mut cancellation = self.cancellation.clone();
                let view = tokio::select! {
                    biased;
                    _ = cancellation.changed() => return Err(LookupFailure::Cancelled),
                    () = tokio::time::sleep_until(self.deadline.into()) => return Err(LookupFailure::DeadlineExceeded),
                    view = wait => view,
                };
                Some(view)
            }
        };
        Ok(())
    }

    pub(super) fn enter_step(&mut self) -> Result<(), LookupFailure> {
        if !self.seen.insert(self.domain.as_str().to_owned()) {
            return Err(LookupFailure::HostAliasCycle);
        }
        if self.seen.len() > MAX_ALIAS_DEPTH {
            return Err(LookupFailure::HostAliasDepth);
        }
        Ok(())
    }

    pub(super) fn enter_group(&mut self) {
        // Selecting another resolver for the same name is not an alias hop.
        self.seen.remove(self.domain.as_str());
    }

    pub(super) fn for_member(&self, recovering: bool) -> Self {
        let mut member = self.clone();
        member.probe = if recovering {
            ProbeMode::Recovering
        } else {
            ProbeMode::Member
        };
        member
    }

    pub(super) fn apply_policy(
        &mut self,
        policy: NativeDnsQueryPolicy,
    ) -> Result<bool, LookupFailure> {
        if !self.is_non_address_record() {
            let effective_query = constrain_query(self.query, policy.ip_strategy)
                .ok_or(LookupFailure::EmptyFamilyIntersection)?;
            self.query = effective_query;
        }
        let now = Instant::now();
        let leaf_deadline = now.checked_add(policy.timeout).unwrap_or(self.deadline);
        let leaf_timeout_is_limit = leaf_deadline < self.deadline
            && self.root_deadline.is_some_and(|root| leaf_deadline < root);
        self.deadline = self.deadline.min(leaf_deadline);
        self.root_deadline.get_or_insert(self.deadline);
        self.disable_cache |= policy.disable_cache;
        if *self.cancellation.borrow() {
            return Err(LookupFailure::Cancelled);
        }
        if Instant::now() >= self.deadline {
            return Err(LookupFailure::DeadlineExceeded);
        }
        Ok(leaf_timeout_is_limit)
    }
}

pub(super) fn bootstrap_native_request(
    domain: DomainName,
    parent: &NativeRequest,
) -> NativeRequest {
    NativeRequest {
        domain,
        host_view: None,
        ingress: None,
        is_external_client_query: false,
        query: ResolveQuery::BOTH,
        options: DnsQueryOptions::default(),
        sniff_protocol: None,
        force_refresh: false,
        query_type: None,
        record: None,
        deadline: parent.deadline,
        root_deadline: Some(parent.deadline),
        cancellation: parent.cancellation.clone(),
        seen: HashSet::new(),
        disable_cache: parent.disable_cache,
        mode: NativeRequestMode {
            capture_response: false,
            bootstrap: true,
        },
        probe: ProbeMode::Ungrouped,
    }
}
