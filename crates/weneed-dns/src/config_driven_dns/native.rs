// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::collections::HashSet;

use weneed_config_adapter::{
    AddressPlan, DnsClientSubnet, NativeDnsGroupPlan, NativeDnsGroupStrategy, NativeDnsIpStrategy,
    NativeDnsPlan, NativeDnsQueryPolicy, NativeDnsResolverKind, NativeDnsResolverPath,
    NativeDnsSelection, NativeHostEntry,
    is_ddr_query,
};
use weneed_routing_core::{IpPrefix, MatchTarget};

use super::*;

#[cfg(feature = "transport-xhttp-h3")]
pub(super) mod doh3;
#[cfg(any(feature = "transport-quic", feature = "transport-xhttp-h3"))]
pub(super) mod doq;
pub(super) mod http1;
pub(super) mod https;
#[cfg(any(feature = "transport-quic", feature = "transport-xhttp-h3"))]
mod quic;
mod race;
mod rules;
pub(super) use rules::EvaluationTasks;

pub(super) struct PreparedNativeDns {
    pub(super) plan: NativeDnsPlan,
    server_indices: Box<[Option<usize>]>,
    clients: Box<[Option<PreparedClient>]>,
    pub(super) fake_ip: Option<Arc<super::fake_ip::FakeIpRegistry>>,
    #[cfg(target_os = "linux")]
    pub(super) resolved_states: Box<[Option<Arc<super::resolved::ResolvedState>>]>,
}

enum PreparedClient {
    Tcp {
        idle_timeout: Option<Duration>,
        tls: Option<tcp::Tls>,
    },
    Http2(https::Prepared),
    Http1(Box<http1::Client>),
    #[cfg(any(feature = "transport-quic", feature = "transport-xhttp-h3"))]
    Doq(doq::Prepared),
    #[cfg(feature = "transport-xhttp-h3")]
    Doh3(doh3::Prepared),
}

impl PreparedClient {
    fn tls_identity(&self) -> Option<[u8; 32]> {
        match self {
            Self::Tcp { tls, .. } => tls.as_ref().map(tcp::Tls::identity),
            Self::Http2(http) => http.tls_identity(),
            Self::Http1(http) => http.tls_identity(),
            #[cfg(any(feature = "transport-quic", feature = "transport-xhttp-h3"))]
            Self::Doq(client) => Some(client.tls_identity()),
            #[cfg(feature = "transport-xhttp-h3")]
            Self::Doh3(client) => Some(client.tls_identity()),
        }
    }
}

#[derive(Clone)]
pub(super) enum Client {
    Tcp(Arc<tcp::Client>),
    Http2(Arc<https::Client>),
    Http1(Arc<http1::Client>),
    #[cfg(any(feature = "transport-quic", feature = "transport-xhttp-h3"))]
    Doq(Arc<doq::Client>),
    #[cfg(feature = "transport-xhttp-h3")]
    Doh3(Arc<doh3::Client>),
}

impl Client {
    pub(super) fn uses_authenticated_tls(&self) -> bool {
        match self {
            Self::Tcp(client) => client.uses_authenticated_tls(),
            Self::Http2(client) => client.uses_authenticated_tls(),
            Self::Http1(client) => client.uses_authenticated_tls(),
            #[cfg(any(feature = "transport-quic", feature = "transport-xhttp-h3"))]
            Self::Doq(client) => client.uses_authenticated_tls(),
            #[cfg(feature = "transport-xhttp-h3")]
            Self::Doh3(client) => client.uses_authenticated_tls(),
        }
    }
}

impl PreparedNativeDns {
    pub(in crate::config_driven_dns) fn needs_classic_dns(&self) -> bool {
        self.plan.resolvers().any(|resolver| {
            matches!(
                resolver,
                NativeDnsResolverKind::Dhcp(_)
                    | NativeDnsResolverKind::Mdns(_)
                    | NativeDnsResolverKind::Resolved(_)
            )
        })
    }

    #[cfg(target_os = "linux")]
    pub(in crate::config_driven_dns) fn active_resolved_state(
        &self,
    ) -> Option<Arc<super::resolved::ResolvedState>> {
        self.resolved_states.iter().flatten().next().cloned()
    }

    pub(in crate::config_driven_dns) fn preferred_resolvers(&self, domain: &DomainName) -> Vec<usize> {
        let mut preferred = Vec::new();
        if !self.plan.uses_dns_preferred_by() {
            return preferred;
        }
        for (idx, resolver) in self.plan.resolvers().enumerate() {
            let claimed = match resolver {
                NativeDnsResolverKind::Hosts(table) => {
                    table.snapshot().contains_key(domain.as_str())
                }
                NativeDnsResolverKind::Mdns(_) => super::mdns::is_mdns_domain(domain.as_str()),
                NativeDnsResolverKind::System(sys_plan) => super::system::system_claims_domain(
                    domain.as_str(),
                    sys_plan.neighbor_domain.as_deref(),
                    Some(self.plan.shared_route_env().as_ref()),
                ),
                #[cfg(target_os = "linux")]
                NativeDnsResolverKind::Resolved(_) => self
                    .resolved_states
                    .get(idx)
                    .and_then(Option::as_ref)
                    .is_some_and(|state| state.claims_domain(domain.as_str())),
                _ => false,
            };
            if claimed {
                preferred.push(idx);
            }
        }
        preferred
    }

    fn selection(
        &self,
        domain: &DomainName,
        ingress: Option<&DnsIngress>,
        is_external_client_query: bool,
        query_type: Option<u16>,
        sniff_protocol: Option<weneed_routing_core::SniffProtocol>,
        options: DnsQueryOptions,
    ) -> NativeDnsSelection {
        let preferred = self
            .plan
            .uses_dns_preferred_by()
            .then(|| self.preferred_resolvers(domain));
        let (host_env, neighbor) = collect_target_env(ingress, self.plan.shared_route_env());
        let mut target = rule_target(
            domain,
            ingress,
            query_type,
            self.plan.should_collect_process(),
            sniff_protocol,
            host_env.as_ref(),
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
            let qclass = ingress.and_then(|i| i.record.as_ref()).map_or(1, |r| r.class);
            self.plan
                .select_query(&target, options, is_external_client_query, qclass, query_type)
        }
    }

    pub(super) fn frontend_policy(
        &self, domain: &DomainName, ingress: &DnsIngress, query_type: u16,
    ) -> FrontendDnsPolicy<'_> {
        if self.plan.evaluates_responses() && !is_ddr_query(domain.as_str(), query_type) {
            return FrontendDnsPolicy::EvaluateRules;
        }
        match self.selection(
            domain,
            Some(ingress),
            true,
            Some(query_type),
            ingress.sniff_protocol,
            DnsQueryOptions::default(),
        ) {
            NativeDnsSelection::Reject(code) => FrontendDnsPolicy::Rcode(code),
            NativeDnsSelection::Drop => FrontendDnsPolicy::Drop,
            NativeDnsSelection::Predefined(index, policy) => {
                FrontendDnsPolicy::Predefined(self.plan.predefined(index), policy)
            }
            NativeDnsSelection::Resolver(path) => FrontendDnsPolicy::Resolver(path),
        }
    }

    pub(super) fn timeout(&self) -> Duration {
        self.plan.timeout_limit()
    }

    pub(super) fn cache_capacity(&self) -> usize {
        self.plan.cache_capacity()
    }

    pub(super) fn cache_expiry(&self) -> NativeDnsCacheExpiry {
        self.plan.cache_expiry()
    }

    pub(super) fn state(&self) -> Option<&weneed_config_adapter::NativeStatePlan> {
        self.plan.state()
    }

    pub(super) fn persistent_resolvers(&self, servers: &[PreparedServer]) -> Vec<disk_cache::ResolverStamp> {
        self.plan.resolvers().enumerate().filter_map(|(index, resolver)| {
            let tag = self.plan.resolver_tag(index);
            let Some(slot) = self.server_indices.get(index).copied().flatten() else {
                if matches!(
                    resolver,
                    NativeDnsResolverKind::System(_)
                        | NativeDnsResolverKind::Dhcp(_)
                        | NativeDnsResolverKind::Mdns(_)
                        | NativeDnsResolverKind::Resolved(_)
                ) {
                    let digest = self.plan.resolver_identity_digest(index)?;
                    return Some(disk_cache::ResolverStamp::dynamic(tag, digest, 0));
                }
                return None;
            };
            let server = servers.get(slot)?;
            let tls = || {
                self.clients
                    .get(slot)
                    .and_then(Option::as_ref)
                    .and_then(PreparedClient::tls_identity)
            };
            let encrypt_stamp = |stamp: disk_cache::ResolverStamp| {
                match resolver {
                    NativeDnsResolverKind::Tls { tls: t, padding, .. }
                    | NativeDnsResolverKind::Quic { tls: t, padding, .. } => {
                        Some(stamp.encrypted(tls()?, server.transport, *padding, !t.insecure()))
                    }
                    NativeDnsResolverKind::Https(p) | NativeDnsResolverKind::Http3(p) => Some(
                        stamp.encrypted(tls()?, server.transport, p.http.padding, !p.tls.insecure()),
                    ),
                    _ => Some(stamp),
                }
            };
            if server.unix_path.is_some() {
                let base = disk_cache::ResolverStamp::unix(
                    tag,
                    server.transport,
                    server.identity_digest,
                    server.policy_id,
                    server.trusted_peer.is_some(),
                );
                return encrypt_stamp(base);
            }
            if matches!(server.address, PreparedServerAddress::Domain { .. })
                || server.detour_domain.is_some()
            {
                let base = disk_cache::ResolverStamp::domain(
                    tag,
                    slot,
                    server.transport,
                    server.identity_digest,
                    server.policy_id,
                    false,
                );
                return encrypt_stamp(base);
            }
            let PreparedServerAddress::Literal(endpoint) = server.address else {
                return None;
            };
            match resolver {
                NativeDnsResolverKind::Udp { .. } | NativeDnsResolverKind::Tcp { .. } => {
                    let idle = match resolver {
                        NativeDnsResolverKind::Tcp { idle_timeout, .. } => *idle_timeout,
                        _ => None,
                    };
                    Some(disk_cache::ResolverStamp::new(
                        tag, endpoint, server.transport, server.retries, idle, server.policy_id,
                    ))
                }
                NativeDnsResolverKind::Http(plan) => Some(disk_cache::ResolverStamp::http(
                    tag, endpoint, plan, false, server.policy_id,
                )),
                NativeDnsResolverKind::Http2c(plan) => Some(disk_cache::ResolverStamp::http(
                    tag, endpoint, plan, true, server.policy_id,
                )),
                NativeDnsResolverKind::Tls { tls: tls_plan, idle_timeout, padding, .. } => Some(
                    disk_cache::ResolverStamp::new(
                        tag, endpoint, PreparedDnsTransport::TcpLocal, server.retries, *idle_timeout, server.policy_id,
                    ).encrypted(tls()?, server.transport, *padding, !tls_plan.insecure())
                ),
                NativeDnsResolverKind::Https(plan) | NativeDnsResolverKind::Http3(plan) => Some(
                    disk_cache::ResolverStamp::http(tag, endpoint, &plan.http, false, server.policy_id)
                        .encrypted(tls()?, server.transport, plan.http.padding, !plan.tls.insecure())
                ),
                NativeDnsResolverKind::Quic { tls: tls_plan, padding, .. } => Some(
                    disk_cache::ResolverStamp::new(
                        tag, endpoint, PreparedDnsTransport::Classic, server.retries, None, server.policy_id,
                    ).encrypted(tls()?, server.transport, *padding, !tls_plan.insecure())
                ),
                _ => None,
            }
        }).collect()
    }

    #[cfg_attr(
        not(any(feature = "transport-quic", feature = "transport-xhttp-h3")),
        allow(
            clippy::bind_instead_of_map,
            reason = "DoQ and DoH3 match arms return Option when transport-quic or transport-xhttp-h3 is enabled"
        )
    )]
    pub(super) fn clients(
        &self,
        servers: &[PreparedServer],
        random: &Arc<SystemRandom>,
        platform: &PlatformNetwork,
        network_cancellation: &CancellationToken,
        #[cfg(any(feature = "transport-quic", feature = "transport-xhttp-h3"))] native_quic: Option<
            &Arc<dyn crate::hooks::DnsQuicRegistry>,
        >,
    ) -> Box<[Option<Client>]> {
        self.clients
            .iter()
            .enumerate()
            .map(|(slot, client)| {
                let server_platform = platform_with_native_server_dial(
                    platform,
                    servers.get(slot).and_then(|s| s.native_server.as_ref()),
                    servers.get(slot).and_then(|s| s.routing_table),
                    servers.get(slot).and_then(|s| s.detour_index),
                );
                client.as_ref().and_then(|client| match client {
                    PreparedClient::Tcp { idle_timeout, tls } => Some(Client::Tcp(Arc::new(
                        tcp::Client::new(*idle_timeout, tls.clone(), Arc::clone(random)),
                    ))),
                    PreparedClient::Http2(options) => Some(Client::Http2(Arc::new(
                        options.client(server_platform, network_cancellation.clone()),
                    ))),
                    PreparedClient::Http1(plan) => Some(Client::Http1(Arc::new((**plan).clone()))),
                    #[cfg(any(feature = "transport-quic", feature = "transport-xhttp-h3"))]
                    PreparedClient::Doq(options) => native_quic.map(|quic| {
                        Client::Doq(Arc::new(options.client(Arc::clone(quic))))
                    }),
                    #[cfg(feature = "transport-xhttp-h3")]
                    PreparedClient::Doh3(options) => native_quic.map(|quic| {
                        Client::Doh3(Arc::new(options.client(Arc::clone(quic))))
                    }),
                })
            })
            .collect()
    }
}

pub(super) fn collect_target_env(
    ingress: Option<&DnsIngress>,
    shared_route_env: &weneed_routing_core::SharedRouteEnv,
) -> (
    Option<weneed_routing_core::HostNetworkSnapshot>,
    Option<weneed_routing_core::NeighborEntry>,
) {
    let host_env = shared_route_env.host_network_snapshot();
    let neighbor = if shared_route_env.is_neighbor_collection_active() {
        ingress
            .filter(|i| !i.source_rewritten)
            .and_then(|i| i.source)
            .map(|src| shared_route_env.neighbor_resolver().lookup_ip(src.ip()))
    } else {
        None
    };
    (host_env, neighbor)
}

fn rule_target<'a>(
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

#[derive(Clone)]
pub(super) struct DnsRetries {
    pub(super) count: u16,
    pub(super) random: Option<Arc<SystemRandom>>,
}

impl DnsRetries {
    pub(super) async fn query(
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
            let result =
                Box::pin(query_server_endpoint(transport, &query, endpoint, io.clone())).await;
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

fn prepare_quic_resolver_transport(
    resolver: &NativeDnsResolverKind,
    resolver_index: usize,
    #[cfg_attr(
        not(any(feature = "transport-quic", feature = "transport-xhttp-h3")),
        allow(
            unused_variables,
            reason = "QUIC general plan is only consumed when transport-quic or transport-xhttp-h3 is enabled"
        )
    )]
    quic: weneed_config_adapter::NativeQuicGeneralPlan,
    #[cfg_attr(
        not(any(feature = "transport-quic", feature = "transport-xhttp-h3")),
        allow(
            unused_variables,
            reason = "QUIC limits are only consumed when transport-quic or transport-xhttp-h3 is enabled"
        )
    )]
    quic_limits: weneed_config_adapter::GeneralQuicLimits,
    #[cfg_attr(
        not(feature = "transport-xhttp-h3"),
        allow(
            unused_variables,
            reason = "default User-Agent is only consumed by DoH3 when transport-xhttp-h3 is enabled"
        )
    )]
    default_user_agent: &str,
) -> Result<Option<(PreparedDnsTransport, u16, Option<PreparedClient>)>, ConfigDrivenDnsCapabilityError>
{
    match resolver {
        #[cfg(feature = "transport-xhttp-h3")]
        NativeDnsResolverKind::Http3(plan) => Ok(Some((
            PreparedDnsTransport::Doh3,
            plan.http.retries,
            Some(PreparedClient::Doh3(doh3::Prepared::new_with_quic_limits(
                plan,
                resolver_index,
                quic,
                quic_limits,
                default_user_agent,
            )?)),
        ))),
        #[cfg(not(feature = "transport-xhttp-h3"))]
        NativeDnsResolverKind::Http3(_) => {
            Err(ConfigDrivenDnsCapabilityError::NativeTransportUnavailable {
                resolver_index,
                transport: "HTTP/3",
            })
        }
        #[cfg(any(feature = "transport-quic", feature = "transport-xhttp-h3"))]
        NativeDnsResolverKind::Quic {
            retries,
            tls,
            padding,
            ..
        } => {
            let prepared =
                doq::Prepared::new_with_quic_limits(tls, *padding, quic, quic_limits).map_err(
                    |cause| ConfigDrivenDnsCapabilityError::NativeTls {
                        resolver_index,
                        cause,
                    },
                )?;
            Ok(Some((
                PreparedDnsTransport::Doq,
                *retries,
                Some(PreparedClient::Doq(prepared)),
            )))
        }
        #[cfg(not(any(feature = "transport-quic", feature = "transport-xhttp-h3")))]
        NativeDnsResolverKind::Quic { .. } => {
            Err(ConfigDrivenDnsCapabilityError::NativeTransportUnavailable {
                resolver_index,
                transport: "QUIC",
            })
        }
        _ => Ok(None),
    }
}

fn prepare_native_resolver_transport(
    resolver: &NativeDnsResolverKind,
    resolver_index: usize,
    quic: weneed_config_adapter::NativeQuicGeneralPlan,
    quic_limits: weneed_config_adapter::GeneralQuicLimits,
    default_user_agent: &str,
) -> Result<Option<(PreparedDnsTransport, u16, Option<PreparedClient>)>, ConfigDrivenDnsCapabilityError>
{
    match resolver {
        NativeDnsResolverKind::Udp { retries, .. } => {
            Ok(Some((PreparedDnsTransport::Classic, *retries, None)))
        }
        NativeDnsResolverKind::Tcp {
            retries,
            idle_timeout,
            ..
        } => Ok(Some((
            PreparedDnsTransport::TcpLocal,
            *retries,
            Some(PreparedClient::Tcp {
                idle_timeout: *idle_timeout,
                tls: None,
            }),
        ))),
        NativeDnsResolverKind::Tls {
            retries,
            idle_timeout,
            tls,
            padding,
            ..
        } => {
            let tls = tcp::Tls::prepare(tls, *padding).map_err(|cause| {
                ConfigDrivenDnsCapabilityError::NativeTls {
                    resolver_index,
                    cause,
                }
            })?;
            Ok(Some((
                PreparedDnsTransport::TcpLocal,
                *retries,
                Some(PreparedClient::Tcp {
                    idle_timeout: *idle_timeout,
                    tls: Some(tls),
                }),
            )))
        }
        NativeDnsResolverKind::Http(plan) => Ok(Some((
            PreparedDnsTransport::DohLocal,
            plan.retries,
            Some(PreparedClient::Http1(Box::new(http1::Client::new_cleartext(
                plan,
                resolver_index,
                default_user_agent,
            )?))),
        ))),
        NativeDnsResolverKind::Http2c(plan) => Ok(Some((
            PreparedDnsTransport::DohLocal,
            plan.retries,
            Some(PreparedClient::Http2(https::Prepared::new_cleartext(
                plan,
                resolver_index,
                default_user_agent,
            )?)),
        ))),
        NativeDnsResolverKind::Https(plan)
            if matches!(plan.tls.alpn(), [protocol] if protocol.as_ref() == "http/1.1") =>
        {
            Ok(Some((
                PreparedDnsTransport::DohLocal,
                plan.http.retries,
                Some(PreparedClient::Http1(Box::new(http1::Client::new_secure(
                    plan,
                    resolver_index,
                    default_user_agent,
                )?))),
            )))
        }
        NativeDnsResolverKind::Https(plan) => Ok(Some((
            PreparedDnsTransport::DohLocal,
            plan.http.retries,
            Some(PreparedClient::Http2(https::Prepared::new(
                plan,
                resolver_index,
                default_user_agent,
            )?)),
        ))),
        NativeDnsResolverKind::Http3(_) | NativeDnsResolverKind::Quic { .. } => {
            prepare_quic_resolver_transport(
                resolver,
                resolver_index,
                quic,
                quic_limits,
                default_user_agent,
            )
        }
        _ => Ok(None),
    }
}

fn build_prepared_native_server(
    native: &NativeDnsPlan,
    resolver_index: usize,
    resolver: &NativeDnsResolverKind,
    transport: PreparedDnsTransport,
    retries: u16,
    server_slot: usize,
) -> Result<PreparedServer, ConfigDrivenDnsCapabilityError> {
    let server = resolver
        .server()
        .ok_or(ConfigDrivenDnsCapabilityError::NameserverScheme)?;
    let policy_id = u32::try_from(server_slot).map_err(|_| {
        ConfigDrivenDnsCapabilityError::TooManyServers {
            actual: server_slot,
        }
    })?;
    let unix_path = server.unix_path().map(Box::from);
    let detour_domain = match (&server.address, server.detour_index) {
        (AddressPlan::Domain(domain), Some(_)) if server.bootstrap.is_none() => {
            Some((domain.clone().into_boxed_str(), server.port))
        }
        _ => None,
    };
    let address = if unix_path.is_some() || detour_domain.is_some() {
        PreparedServerAddress::Literal(SocketAddr::from(([0, 0, 0, 0], server.port)))
    } else {
        match &server.address {
            AddressPlan::Ip(ip) => {
                PreparedServerAddress::Literal(SocketAddr::new(*ip, server.port))
            }
            AddressPlan::Domain(domain) => PreparedServerAddress::Domain {
                host: domain.clone().into_boxed_str(),
                port: server.port,
            },
        }
    };
    let identity_digest = native
        .resolver_identity_digest(resolver_index)
        .unwrap_or([0; 32]);
    let trusted_peer = resolver.trusted_peer();
    Ok(PreparedServer {
        address,
        transport,
        family_mask: FamilyMask::BOTH,
        timeout: native.timeout_limit(),
        retries,
        policy_id,
        routing_table: server.routing_table,
        detour_index: server.detour_index,
        unix_path,
        detour_domain,
        identity_digest,
        trusted_peer,
        native_server: Some(server.clone()),
        domains: Arc::from([]),
        expected_ips: Arc::from([]),
        unexpected_ips: Arc::from([]),
        flags: PreparedServerFlags::default().with(PreparedServerFlags::CACHE_NEGATIVE, true),
    })
}

pub(super) fn prepare_with_quic_limits(
    native: &NativeDnsPlan,
    quic: weneed_config_adapter::NativeQuicGeneralPlan,
    quic_limits: weneed_config_adapter::GeneralQuicLimits,
) -> Result<PreparedDnsPlan, ConfigDrivenDnsCapabilityError> {
    let mut servers = Vec::new();
    let mut server_indices = Vec::with_capacity(native.resolvers().len());
    let mut clients = Vec::new();
    #[cfg(target_os = "linux")]
    let resolved_roots = Arc::new(crate::live_reload::current_registry().map_or_else(
        || {
            let mut store = rustls::RootCertStore::empty();
            store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
            store
        },
        |r| (*r.default_roots_snapshot()).clone(),
    ));
    #[cfg(target_os = "linux")]
    let mut resolved_states: Vec<Option<Arc<super::resolved::ResolvedState>>> =
        Vec::with_capacity(native.resolvers().len());
    for (resolver_index, resolver) in native.resolvers().enumerate() {
        #[cfg(target_os = "linux")]
        if let NativeDnsResolverKind::Resolved(resolved_plan) = resolver {
            resolved_states.push(Some(Arc::new(super::resolved::ResolvedState::new(
                resolved_plan.clone(),
                native.local_dns_ingress_endpoints().to_vec().into_boxed_slice(),
                Arc::clone(&resolved_roots),
            ))));
        } else {
            resolved_states.push(None);
        }
        let Some((transport, retries, client)) = prepare_native_resolver_transport(
            resolver,
            resolver_index,
            quic,
            quic_limits,
            native.user_agent(),
        )?
        else {
            server_indices.push(None);
            continue;
        };
        let prepared_server = build_prepared_native_server(
            native,
            resolver_index,
            resolver,
            transport,
            retries,
            servers.len(),
        )?;
        server_indices.push(Some(servers.len()));
        clients.push(client);
        servers.push(prepared_server);
        if servers.len() > MAX_DNS_SERVERS {
            return Err(ConfigDrivenDnsCapabilityError::TooManyServers {
                actual: servers.len(),
            });
        }
    }
    let bootstraps = vec![None; servers.len()];
    let live_reload = crate::live_reload::current_registry();
    let ntp_clock = live_reload.as_ref().map(|reg| reg.ntp_clock());
    crate::process_info::ensure_shared_route_env_wired(
        native.shared_route_env(),
        ntp_clock.as_ref(),
    );
    let fake_ip = super::fake_ip::FakeIpRegistry::from_plan(native);
    #[cfg(not(any(feature = "transport-quic", feature = "transport-xhttp-h3")))]
    let _ = quic_limits;
    Ok(PreparedDnsPlan {
        effective: true,
        servers: Arc::from(servers),
        bootstraps: Arc::from(bootstraps),
        #[cfg(any(feature = "transport-quic", feature = "transport-xhttp-h3"))]
        quic_limits,
        resource_budgets: crate::connection_budget::current_resource_budgets(),
        live_reload,
        native: Some(Arc::new(PreparedNativeDns {
            plan: native.clone(),
            server_indices: server_indices.into_boxed_slice(),
            clients: clients.into_boxed_slice(),
            fake_ip,
            #[cfg(target_os = "linux")]
            resolved_states: resolved_states.into_boxed_slice(),
        })),
        ..PreparedDnsPlan::inactive()
    })
}

pub(super) struct LocalResolverRuntime<'a> {
    pub(super) platform: &'a PlatformNetwork,
    pub(super) network_cancellation: &'a CancellationToken,
    pub(super) resolver_scope: Option<crate::ResolverScope>,
    pub(super) random: &'a SystemRandom,
    pub(super) counters: &'a Arc<SharedCounters>,
}

pub(super) struct NativeLookupCall<'a> {
    pub(super) domain: &'a str,
    pub(super) query: ResolveQuery,
    pub(super) route: LookupRoute,
    pub(super) deadline: Instant,
    pub(super) resolver_scope: Option<crate::ResolverScope>,
    pub(super) cancellation: watch::Receiver<bool>,
}

#[derive(Clone, Copy)]
struct NativeRequestMode {
    capture_response: bool,
    bootstrap: bool,
}

#[derive(Clone)]
pub(super) struct NativeRequest {
    pub(super) domain: DomainName,
    pub(super) ingress: Option<DnsIngress>,
    pub(super) is_external_client_query: bool,
    pub(super) query: ResolveQuery,
    pub(super) options: DnsQueryOptions,
    pub(super) sniff_protocol: Option<weneed_routing_core::SniffProtocol>,
    pub(super) force_refresh: bool,
    pub(super) query_type: Option<u16>,
    pub(super) record: Option<wire_records::RecordQuestion>,
    pub(super) deadline: Instant,
    root_deadline: Option<Instant>,
    pub(super) cancellation: watch::Receiver<bool>,
    seen: HashSet<String>,
    pub(super) disable_cache: bool,
    mode: NativeRequestMode,
    probe: ProbeMode,
}

impl NativeRequest {
    pub(super) fn query_class(&self) -> u16 {
        self.record.as_ref().map_or(1, |r| r.class)
    }

    fn is_non_address_record(&self) -> bool {
        self.record.as_ref().is_some_and(|record| record.address_family().is_none())
    }

    pub(super) fn effective_client_subnet(&self, policy: NativeDnsQueryPolicy) -> Option<IpPrefix> {
        let incoming = self.ingress.as_ref().and_then(|ingress| ingress.client_subnet);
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

    pub(super) fn record_for_subnet(&self, sent: Option<IpPrefix>) -> Option<wire_records::RecordQuestion> {
        let question = self.record.as_ref()?;
        if sent.is_none() && self.ingress.as_ref().is_none_or(|ingress| ingress.client_subnet.is_none())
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
        Some(wire_records::RecordQuestion { client_subnet: sent, ..question.clone() })
    }
}

#[derive(Clone, Copy, Eq, PartialEq)]
enum ProbeMode {
    Ungrouped,
    Member,
    Recovering,
}

enum NativeStep<'a> {
    Complete(LookupOutcome),
    Group(GroupAttempt<'a>),
}

struct GroupAttempt<'a> {
    plan: &'a NativeDnsGroupPlan,
    parent: NativeDnsResolverPath,
    request: NativeRequest,
    aliases: Vec<FrontendCname>,
    start: usize,
    tried: usize,
    all_cooling: bool,
    force_probe: bool,
}

impl GroupAttempt<'_> {
    fn next(&mut self, dns: &NativeDnsPlan) -> Option<(NativeRequest, Option<NativeDnsSelection>)> {
        const MINIMUM_PAIR_BUDGET: Duration = Duration::from_millis(500);
        let members = self.plan.members();
        let now = Instant::now();
        let remaining = self.request.deadline.saturating_duration_since(now);
        let discovery = self.request.is_external_client_query
            && self
                .request
                .query_type
                .is_some_and(|kind| is_ddr_query(self.request.domain.as_str(), kind));
        let member = loop {
            if members.is_empty() || self.tried == members.len() || remaining.is_zero() {
                return None;
            }
            let &member = members.get((self.start + self.tried) % members.len())?;
            self.tried += 1;
            if !discovery || dns.supports_record_queries(member.index()) {
                break member;
            }
        };
        let selection = dns.select_group_member(self.parent, member)?;
        let NativeDnsSelection::Resolver(path) = selection else {
            return None;
        };
        let mut request = self.request.clone();
        request.probe = if self.force_probe {
            ProbeMode::Recovering
        } else {
            ProbeMode::Member
        };
        if !self.plan.races()
            && self.tried < members.len()
            && !path.has_own_timeout()
            && remaining >= MINIMUM_PAIR_BUDGET
        {
            let reserve = Duration::from_secs(2).min(remaining / 2);
            request.deadline -= reserve;
        }
        Some((request, Some(selection)))
    }

    fn merge(self, outcome: &mut LookupOutcome) {
        normalize_addresses(
            outcome,
            self.request.query,
            self.parent.policy().ip_strategy,
            self.aliases,
        );
    }

    fn record_result(&mut self, outcome: &LookupOutcome) {
        self.all_cooling &= outcome.result == Err(LookupFailure::ResolverCooling);
    }

    fn start_probe_round(&mut self) -> bool {
        if !self.all_cooling || self.force_probe || self.tried != self.plan.members().len() {
            return false;
        }
        self.force_probe = true;
        self.tried = 0;
        true
    }
}

impl OwnerState {
    pub(super) fn lookup_native(
        &self,
        prepared: &PreparedNativeDns,
        call: NativeLookupCall<'_>,
    ) -> Pin<Box<dyn Future<Output = LookupOutcome> + Send>> {
        let NativeLookupCall {
            domain,
            query,
            mut route,
            deadline,
            resolver_scope,
            cancellation,
        } = call;
        let Some(native) = self.plan.native.clone() else {
            return Box::pin(std::future::ready(LookupOutcome::failure(
                LookupFailure::UnknownResolver,
            )));
        };
        let has_raw_record_lookup = route.record.is_some();
        let record = route
            .record
            .take()
            .or_else(|| route.ingress.as_mut().and_then(|ingress| ingress.record.take()));
        let disable_cache = record.as_ref().is_some_and(|record| record.non_simple);
        let domain = if record.is_some() && domain == "." { ".".to_owned() } else { normalize_query_domain(domain) };
        let Ok(domain) = DomainName::new(domain) else {
            return Box::pin(std::future::ready(LookupOutcome::failure(LookupFailure::InvalidDomain)));
        };
        let selection = match route.resolver {
            None => route.selected.map(NativeDnsSelection::Resolver),
            Some(resolver) => match prepared.plan.select_named_with_options(resolver, route.options) {
                Some(selection) => Some(selection),
                None => return Box::pin(std::future::ready(LookupOutcome::failure(LookupFailure::UnknownResolver))),
            },
        };
        let executor = Arc::new(NativeExecutor {
            prepared: native,
            view: self.execution_view(resolver_scope),
            clients: Arc::clone(&self.native_clients),
            group_positions: Arc::clone(&self.native_group_positions),
            path_health: Arc::clone(&self.native_path_health),
            counters: Arc::clone(&self.counters),
        });
        let sniff_protocol = route
            .sniff_protocol
            .or_else(|| route.ingress.as_ref().and_then(|i| i.sniff_protocol));
        executor
            .execute(
                NativeRequest {
                    domain,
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
            )
    }
}

struct NativeExecutor {
    prepared: Arc<PreparedNativeDns>,
    view: ExecutionView,
    clients: Arc<[Option<Client>]>,
    group_positions: Arc<Mutex<HashMap<usize, usize>>>,
    path_health: Arc<health::PathHealth>,
    counters: Arc<SharedCounters>,
}

enum HostsAddressStep {
    Normalize(LookupOutcome),
    Return(LookupOutcome),
    FollowAlias { keep_selection: bool },
}

enum NativeLeafStep {
    Normalize(LookupOutcome),
    Return(LookupOutcome),
    FollowAlias { keep_selection: bool },
}

fn bootstrap_native_request(domain: DomainName, parent: &NativeRequest) -> NativeRequest {
    NativeRequest {
        domain,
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

impl NativeExecutor {
    fn prepared(&self) -> &PreparedNativeDns {
        &self.prepared
    }

    /// Computes the canonical dynamic cache generation for `system` / `dhcp` / `mdns` / `resolved`
    /// so both leaf execution and `group fastest` warm-cache short-circuit share identical
    /// invalidation semantics when DHCP or systemd-resolved upstreams rotate.
    pub(super) fn dynamic_resolver_generation(
        &self,
        index: usize,
        resolver: &NativeDnsResolverKind,
    ) -> u64 {
        let base_scope_gen = || {
            self.view
                .resolver_scope
                .map_or(0, |s| s.resolver_version() ^ s.path_version())
        };
        match resolver {
            NativeDnsResolverKind::Dhcp(dhcp_plan) => {
                base_scope_gen()
                    ^ super::dhcp::upstream_snapshot_gen(
                        dhcp_plan,
                        &self.view.platform,
                        &self.view.local_ingress,
                    )
            }
            #[cfg(target_os = "linux")]
            NativeDnsResolverKind::Resolved(_) => {
                let state_gen = self
                    .prepared()
                    .resolved_states
                    .get(index)
                    .and_then(Option::as_ref)
                    .map_or(0, |s| s.current_generation());
                base_scope_gen() ^ state_gen
            }
            #[cfg(not(target_os = "linux"))]
            NativeDnsResolverKind::Resolved(_) => {
                let _ = index;
                base_scope_gen()
            }
            NativeDnsResolverKind::System(_) => {
                let effective_scope = self
                    .view
                    .resolver_scope
                    .unwrap_or_else(|| self.view.platform.network_authority().resolver_scope());
                effective_scope.resolver_version() ^ effective_scope.path_version()
            }
            _ => base_scope_gen(),
        }
    }

    fn execute(
        self: Arc<Self>,
        request: NativeRequest,
        selection: Option<NativeDnsSelection>,
    ) -> Pin<Box<dyn Future<Output = LookupOutcome> + Send>> {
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
            && !(request.is_external_client_query && request.query_type.is_some_and(|kind| {
                is_ddr_query(request.domain.as_str(), kind)
            }))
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
            let mut outcome = match Box::pin(self.resolve_native_step(prepared, input.0, input.1)).await {
                NativeStep::Complete(outcome) => outcome,
                NativeStep::Group(group) if group.plan.races() => self.race_group(group).await,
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
            outcome.metadata.records =
                Some(Arc::new(wire_records::RecordResponse::from_predefined(predefined)));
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

    fn extract_resolver_path(
        prepared: &PreparedNativeDns,
        selection: NativeDnsSelection,
        request: &NativeRequest,
        aliases: &mut Vec<FrontendCname>,
    ) -> Result<NativeDnsResolverPath, Box<LookupOutcome>> {
        match selection {
            NativeDnsSelection::Resolver(path) => Ok(path),
            NativeDnsSelection::Drop => {
                Err(Box::new(LookupOutcome::failure(LookupFailure::PolicyDiscarded)))
            }
            NativeDnsSelection::Reject(0) => {
                Err(Box::new(LookupOutcome::failure(LookupFailure::EmptyResponse)))
            }
            NativeDnsSelection::Reject(code) => Err(Box::new(LookupOutcome::failure(
                LookupFailure::ResponseCode(code),
            ))),
            NativeDnsSelection::Predefined(index, policy) => {
                let taken_aliases = std::mem::take(aliases);
                Err(Box::new(Self::resolve_predefined_selection(
                    prepared,
                    index,
                    policy,
                    request,
                    taken_aliases,
                )))
            }
        }
    }

    fn resolve_hosts_cname(
        prepared: &PreparedNativeDns,
        idx: usize,
        table: &weneed_config_adapter::LiveHostsTable,
        request: &NativeRequest,
    ) -> LookupOutcome {
        let hosts_tag: Box<str> = Box::from(prepared.plan.resolver_tag(idx));
        let hosts_digest = prepared.plan.resolver_identity_digest(idx).unwrap_or([0; 32]);
        let hosts_gen = table.generation();
        let ttl = table.ttl_secs();
        let entries = table.snapshot();
        match entries.get(request.domain.as_str()) {
            Some(NativeHostEntry::Alias(alias)) => {
                let mut out = if request.record.is_some() {
                    let mut owner_wire = Vec::new();
                    let mut rdata_wire = Vec::new();
                    if encode_name(request.domain.as_str(), &mut owner_wire).is_err()
                        || encode_name(alias, &mut rdata_wire).is_err()
                    {
                        return LookupOutcome::failure(LookupFailure::InvalidDomain);
                    }
                    let rec = weneed_config_adapter::NativeDnsRecord {
                        owner: owner_wire.into_boxed_slice(),
                        kind: 5,
                        class: 1,
                        ttl,
                        rdata: rdata_wire.into_boxed_slice(),
                    };
                    let mut out = address_answer(Vec::new());
                    out.metadata.records = Some(Arc::new(wire_records::RecordResponse::from_hosts(
                        Vec::new(),
                        [vec![rec], Vec::new(), Vec::new()],
                        ttl,
                    )));
                    out
                } else {
                    LookupOutcome::failure(LookupFailure::EmptyResponse)
                };
                out.observed_expiry = Some(Instant::now() + Duration::from_secs(u64::from(ttl)));
                out.metadata.raw_observed_expiry = out.observed_expiry;
                out.metadata.reverse_leaf = Some((hosts_tag, hosts_digest, hosts_gen));
                out.metadata.source = FrontendDnsSource::StaticHosts;
                out.metadata.cnames.push(FrontendCname {
                    owner: request.domain.as_str().to_owned(),
                    target: alias.clone(),
                    ttl,
                });
                out
            }
            Some(NativeHostEntry::Addresses(_)) => {
                if request.record.is_some() {
                    let mut out = address_answer(Vec::new());
                    out.metadata.records = Some(Arc::new(wire_records::RecordResponse::from_hosts(
                        Vec::new(),
                        [Vec::new(), Vec::new(), Vec::new()],
                        ttl,
                    )));
                    out.observed_expiry =
                        Some(Instant::now() + Duration::from_secs(u64::from(ttl)));
                    out.metadata.source = FrontendDnsSource::StaticHosts;
                    out
                } else {
                    LookupOutcome::failure(LookupFailure::EmptyResponse)
                }
            }
            None => LookupOutcome::failure(LookupFailure::ResponseCode(3)),
        }
    }

    fn resolve_hosts_non_address(
        table: &weneed_config_adapter::LiveHostsTable,
        request: &mut NativeRequest,
        aliases: &mut Vec<FrontendCname>,
    ) -> Option<LookupOutcome> {
        let entries = table.snapshot();
        match entries.get(request.domain.as_str()) {
            Some(NativeHostEntry::Alias(alias)) if !entries.contains_key(alias) => {
                let Ok(target) = DomainName::new(alias.clone()) else {
                    return Some(LookupOutcome::failure(LookupFailure::InvalidDomain));
                };
                if request.mode.bootstrap {
                    return Some(LookupOutcome::failure(LookupFailure::BootstrapExhausted));
                }
                let ttl = table.ttl_secs();
                aliases.push(FrontendCname {
                    owner: request.domain.as_str().to_owned(),
                    target: alias.clone(),
                    ttl,
                });
                if let Some(ref mut rec) = request.record {
                    let mut wire = Vec::new();
                    if encode_name(target.as_str(), &mut wire).is_err() {
                        return Some(LookupOutcome::failure(LookupFailure::InvalidDomain));
                    }
                    rec.name = wire.into_boxed_slice();
                }
                request.domain = target;
                None
            }
            Some(_) => Some(LookupOutcome::failure(LookupFailure::EmptyResponse)),
            None => Some(LookupOutcome::failure(LookupFailure::ResponseCode(3))),
        }
    }

    fn build_hosts_record_answer(
        domain: &str,
        addresses: &[IpAddr],
        query: ResolveQuery,
        ttl: u32,
    ) -> Result<LookupOutcome, LookupFailure> {
        let filtered: Vec<IpAddr> = addresses
            .iter()
            .map(IpAddr::to_canonical)
            .filter(|ip| {
                (ip.is_ipv4() && query.wants_ipv4()) || (ip.is_ipv6() && query.wants_ipv6())
            })
            .collect();
        let mut owner_wire = Vec::new();
        if encode_name(domain, &mut owner_wire).is_err() {
            return Err(LookupFailure::InvalidDomain);
        }
        let owner_box: Box<[u8]> = owner_wire.into_boxed_slice();
        let rrs: Vec<weneed_config_adapter::NativeDnsRecord> = filtered
            .iter()
            .map(|ip| match ip {
                IpAddr::V4(v4) => weneed_config_adapter::NativeDnsRecord {
                    owner: owner_box.clone(),
                    kind: 1,
                    class: 1,
                    ttl,
                    rdata: v4.octets().to_vec().into_boxed_slice(),
                },
                IpAddr::V6(v6) => weneed_config_adapter::NativeDnsRecord {
                    owner: owner_box.clone(),
                    kind: 28,
                    class: 1,
                    ttl,
                    rdata: v6.octets().to_vec().into_boxed_slice(),
                },
            })
            .collect();
        let mut out = address_answer(filtered.clone());
        out.metadata.records = Some(Arc::new(wire_records::RecordResponse::from_hosts(
            filtered,
            [rrs, Vec::new(), Vec::new()],
            ttl,
        )));
        Ok(out)
    }

    fn resolve_hosts_address(
        prepared: &PreparedNativeDns,
        idx: usize,
        table: &weneed_config_adapter::LiveHostsTable,
        request: &mut NativeRequest,
        aliases: &mut Vec<FrontendCname>,
    ) -> HostsAddressStep {
        let hosts_tag: Box<str> = Box::from(prepared.plan.resolver_tag(idx));
        let hosts_digest = prepared.plan.resolver_identity_digest(idx).unwrap_or([0; 32]);
        let hosts_gen = table.generation();
        let ttl = table.ttl_secs();
        let entries = table.snapshot();
        match entries.get(request.domain.as_str()) {
            Some(NativeHostEntry::Addresses(addresses)) => {
                let mut out = if request.record.is_some() {
                    match Self::build_hosts_record_answer(
                        request.domain.as_str(),
                        addresses,
                        request.query,
                        ttl,
                    ) {
                        Ok(out) => out,
                        Err(err) => return HostsAddressStep::Return(LookupOutcome::failure(err)),
                    }
                } else {
                    address_answer(addresses.to_vec())
                };
                out.observed_expiry = Some(Instant::now() + Duration::from_secs(u64::from(ttl)));
                out.metadata.raw_observed_expiry = out.observed_expiry;
                out.metadata.reverse_leaf = Some((hosts_tag, hosts_digest, hosts_gen));
                out.metadata.source = FrontendDnsSource::StaticHosts;
                HostsAddressStep::Normalize(out)
            }
            Some(NativeHostEntry::Alias(alias)) => {
                let Ok(target) = DomainName::new(alias.clone()) else {
                    return HostsAddressStep::Return(LookupOutcome::failure(
                        LookupFailure::InvalidDomain,
                    ));
                };
                let keep_selection = entries.contains_key(alias);
                if !keep_selection && request.mode.bootstrap {
                    return HostsAddressStep::Return(LookupOutcome::failure(
                        LookupFailure::BootstrapExhausted,
                    ));
                }
                aliases.push(FrontendCname {
                    owner: request.domain.as_str().to_owned(),
                    target: alias.clone(),
                    ttl,
                });
                if let Some(ref mut rec) = request.record {
                    let mut wire = Vec::new();
                    if encode_name(target.as_str(), &mut wire).is_err() {
                        return HostsAddressStep::Return(LookupOutcome::failure(
                            LookupFailure::InvalidDomain,
                        ));
                    }
                    rec.name = wire.into_boxed_slice();
                }
                request.domain = target;
                HostsAddressStep::FollowAlias { keep_selection }
            }
            None => HostsAddressStep::Return(LookupOutcome::failure(LookupFailure::ResponseCode(3))),
        }
    }

    fn resolve_fake_ip(
        prepared: &PreparedNativeDns,
        resolver_idx: usize,
        fake_plan: &weneed_config_adapter::NativeFakeIpPlan,
        request: &NativeRequest,
        policy: NativeDnsQueryPolicy,
    ) -> LookupOutcome {
        if request.query_class() != 1 || !matches!(request.query_type, None | Some(1 | 28)) {
            return LookupOutcome::failure(LookupFailure::ResponseCode(3));
        }
        let Some(registry) = prepared.fake_ip.as_ref() else {
            return LookupOutcome::failure(LookupFailure::UnknownResolver);
        };
        let effective_ttl = policy.rewrite_ttl.unwrap_or(fake_plan.ttl_secs);
        let mut outcome = match registry.allocate(
            resolver_idx,
            &request.domain,
            request.query,
            effective_ttl,
            Instant::now(),
        ) {
            Ok((addresses, ttl_secs)) => {
                let mut out = address_answer(addresses);
                out.observed_expiry =
                    Some(Instant::now() + Duration::from_secs(u64::from(ttl_secs)));
                out.metadata.rewrite_ttl = Some(ttl_secs);
                out
            }
            Err(err) => LookupOutcome::failure(err),
        };
        outcome.metadata.source = FrontendDnsSource::Policy;
        outcome.metadata.ip_strategy = policy.ip_strategy;
        outcome
    }

    async fn resolve_dhcp(
        &self,
        prepared: &PreparedNativeDns,
        idx: usize,
        resolver: &NativeDnsResolverKind,
        dhcp_plan: &weneed_config_adapter::NativeDhcpDnsPlan,
        request: &NativeRequest,
        policy: NativeDnsQueryPolicy,
    ) -> LookupOutcome {
        let tag: Box<str> = Box::from(prepared.plan.resolver_tag(idx));
        let digest = prepared.plan.resolver_identity_digest(idx).unwrap_or([0; 32]);
        let dhcp_gen = self.dynamic_resolver_generation(idx, resolver);
        let dhcp_plan = dhcp_plan.clone();
        let req_owned = request.clone();
        let platform_owned = self.view.platform.clone();
        let cancel_owned = self.view.network_cancellation.clone();
        let scope_opt = self.view.resolver_scope;
        let random_owned = Arc::clone(&self.view.random);
        let counters_owned = Arc::clone(&self.counters);
        let local_reg_owned = Arc::clone(&self.view.local_ingress);
        let tag_for_leaf = tag.clone();
        let effective_subnet = request.effective_client_subnet(policy);
        let mut out = execute_dynamic_with_cache(
            &self.view,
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
                let mut req_owned = req_owned;
                req_owned.deadline = deadline;
                req_owned.cancellation = cancellation;
                let runtime = LocalResolverRuntime {
                    platform: &platform_owned,
                    network_cancellation: &cancel_owned,
                    resolver_scope: scope_opt,
                    random: &random_owned,
                    counters: &counters_owned,
                };
                let mut res = super::dhcp::resolve(
                    &dhcp_plan,
                    &tag_for_leaf,
                    &local_reg_owned,
                    &req_owned,
                    policy,
                    &runtime,
                )
                .await;
                if let Some(exp) = res.observed_expiry {
                    res.metadata.raw_observed_expiry.get_or_insert(exp);
                }
                propagate_reverse_leaf(&mut res, (tag_for_leaf, digest, dhcp_gen));
                res
            },
        )
        .await;
        if let Some(exp) = out.observed_expiry {
            out.metadata.raw_observed_expiry.get_or_insert(exp);
        }
        propagate_reverse_leaf(&mut out, (tag, digest, dhcp_gen));
        out
    }

    async fn resolve_mdns(
        &self,
        prepared: &PreparedNativeDns,
        idx: usize,
        mdns_plan: &weneed_config_adapter::NativeMdnsPlan,
        request: &NativeRequest,
        policy: NativeDnsQueryPolicy,
    ) -> LookupOutcome {
        let tag: Box<str> = Box::from(prepared.plan.resolver_tag(idx));
        let digest = prepared.plan.resolver_identity_digest(idx).unwrap_or([0; 32]);
        let scope_gen = self
            .view
            .resolver_scope
            .map_or(0, |s| s.resolver_version() ^ s.path_version());
        let mdns_plan = mdns_plan.clone();
        let req_owned = request.clone();
        let platform_owned = self.view.platform.clone();
        let cancel_owned = self.view.network_cancellation.clone();
        let scope_opt = self.view.resolver_scope;
        let random_owned = Arc::clone(&self.view.random);
        let counters_owned = Arc::clone(&self.counters);
        let tag_for_leaf = tag.clone();
        let mut out = execute_dynamic_with_cache(
            &self.view,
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
                let runtime = LocalResolverRuntime {
                    platform: &platform_owned,
                    network_cancellation: &cancel_owned,
                    resolver_scope: scope_opt,
                    random: &random_owned,
                    counters: &counters_owned,
                };
                let mut res = super::mdns::resolve(&mdns_plan, &req_owned, policy, &runtime).await;
                if let Some(exp) = res.observed_expiry {
                    res.metadata.raw_observed_expiry.get_or_insert(exp);
                }
                propagate_reverse_leaf(&mut res, (tag_for_leaf, digest, scope_gen));
                res
            },
        )
        .await;
        if let Some(exp) = out.observed_expiry {
            out.metadata.raw_observed_expiry.get_or_insert(exp);
        }
        propagate_reverse_leaf(&mut out, (tag, digest, scope_gen));
        out
    }

    #[cfg(target_os = "linux")]
    async fn resolve_systemd_resolved(
        &self,
        prepared: &PreparedNativeDns,
        idx: usize,
        resolver: &NativeDnsResolverKind,
        resolved_plan: &weneed_config_adapter::NativeResolvedDnsPlan,
        request: &NativeRequest,
        policy: NativeDnsQueryPolicy,
    ) -> LookupOutcome {
        let Some(state) = prepared.resolved_states.get(idx).and_then(Option::as_ref) else {
            return LookupOutcome::failure(LookupFailure::UnknownResolver);
        };
        let tag: Box<str> = Box::from(prepared.plan.resolver_tag(idx));
        let digest = prepared.plan.resolver_identity_digest(idx).unwrap_or([0; 32]);
        let resolved_gen = self.dynamic_resolver_generation(idx, resolver);
        let resolved_plan = resolved_plan.clone();
        let state_owned = Arc::clone(state);
        let req_owned = request.clone();
        let platform_owned = self.view.platform.clone();
        let cancel_owned = self.view.network_cancellation.clone();
        let scope_opt = self.view.resolver_scope;
        let random_owned = Arc::clone(&self.view.random);
        let counters_owned = Arc::clone(&self.counters);
        let local_reg_owned = Arc::clone(&self.view.local_ingress);
        let tag_for_leaf = tag.clone();
        let effective_subnet = request.effective_client_subnet(policy);
        let mut out = execute_dynamic_with_cache(
            &self.view,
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
                let mut req_owned = req_owned;
                req_owned.deadline = deadline;
                req_owned.cancellation = cancellation;
                let runtime = LocalResolverRuntime {
                    platform: &platform_owned,
                    network_cancellation: &cancel_owned,
                    resolver_scope: scope_opt,
                    random: &random_owned,
                    counters: &counters_owned,
                };
                let mut res = super::resolved::resolve(
                    &resolved_plan,
                    &state_owned,
                    &req_owned,
                    policy,
                    &runtime,
                    &local_reg_owned,
                )
                .await;
                if let Some(exp) = res.observed_expiry {
                    res.metadata.raw_observed_expiry.get_or_insert(exp);
                }
                propagate_reverse_leaf(&mut res, (tag_for_leaf, digest, resolved_gen));
                res
            },
        )
        .await;
        if let Some(exp) = out.observed_expiry {
            out.metadata.raw_observed_expiry.get_or_insert(exp);
        }
        propagate_reverse_leaf(&mut out, (tag, digest, resolved_gen));
        out
    }

    async fn resolve_system(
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
                prepared.plan.resolver_identity_digest(idx).unwrap_or([0; 32]),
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
        let counters_owned = Arc::clone(&self.counters);
        let local_reg_owned = Arc::clone(&self.view.local_ingress);
        let route_env_owned = Arc::clone(prepared.plan.shared_route_env());
        let tag_for_leaf = tag.clone();
        let mut out = execute_dynamic_with_cache(
            &self.view,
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
                let mut res = super::system::lookup_system(
                    super::system::SystemQueryCtx {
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
                if let Some(exp) = res.observed_expiry {
                    res.metadata.raw_observed_expiry.get_or_insert(exp);
                }
                propagate_reverse_leaf(&mut res, (tag_for_leaf, digest, scope_gen));
                res
            },
        )
        .await;
        if let Some(exp) = out.observed_expiry {
            out.metadata.raw_observed_expiry.get_or_insert(exp);
        }
        propagate_reverse_leaf(&mut out, (tag, digest, scope_gen));
        out
    }

    fn resolve_group_step<'a>(
        &self,
        idx: usize,
        plan: &'a NativeDnsGroupPlan,
        path: NativeDnsResolverPath,
        mut request: NativeRequest,
        aliases: Vec<FrontendCname>,
    ) -> NativeStep<'a> {
        // Selecting another resolver for the same name is not an alias hop.
        request.seen.remove(request.domain.as_str());
        let start = match plan.strategy() {
            NativeDnsGroupStrategy::Fallback | NativeDnsGroupStrategy::Fastest => 0,
            NativeDnsGroupStrategy::RoundRobin => {
                let mut positions = self
                    .group_positions
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                let cursor = positions.entry(idx).or_default();
                let current = *cursor;
                if !plan.members().is_empty() {
                    *cursor = (current + 1) % plan.members().len();
                }
                current
            }
        };
        NativeStep::Group(GroupAttempt {
            plan,
            parent: path,
            request,
            aliases,
            start,
            tried: 0,
            all_cooling: true,
            force_probe: false,
        })
    }

    fn apply_step_policy_and_deadlines(
        request: &mut NativeRequest,
        policy: NativeDnsQueryPolicy,
        non_address_record: bool,
    ) -> Result<bool, LookupFailure> {
        if !non_address_record {
            let effective_query = constrain_query(request.query, policy.ip_strategy)
                .ok_or(LookupFailure::EmptyFamilyIntersection)?;
            request.query = effective_query;
        }
        let now = Instant::now();
        let leaf_deadline = now.checked_add(policy.timeout).unwrap_or(request.deadline);
        let leaf_timeout_is_limit = leaf_deadline < request.deadline
            && request
                .root_deadline
                .is_some_and(|root| leaf_deadline < root);
        request.deadline = request.deadline.min(leaf_deadline);
        request.root_deadline.get_or_insert(request.deadline);
        request.disable_cache |= policy.disable_cache;
        if *request.cancellation.borrow() {
            return Err(LookupFailure::Cancelled);
        }
        if Instant::now() >= request.deadline {
            return Err(LookupFailure::DeadlineExceeded);
        }
        Ok(leaf_timeout_is_limit)
    }

    async fn dispatch_network_resolver(
        self: &Arc<Self>,
        prepared: &PreparedNativeDns,
        resolver_idx: usize,
        resolver: &NativeDnsResolverKind,
        request: &NativeRequest,
        policy: NativeDnsQueryPolicy,
        leaf_timeout_is_limit: bool,
    ) -> NativeLeafStep {
        let Some(server) = prepared.server_indices.get(resolver_idx).copied().flatten() else {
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

    fn dispatch_hosts_leaf(
        prepared: &PreparedNativeDns,
        idx: usize,
        table: &weneed_config_adapter::LiveHostsTable,
        request: &mut NativeRequest,
        aliases: &mut Vec<FrontendCname>,
    ) -> NativeLeafStep {
        if request.query_class() != 1 {
            return NativeLeafStep::Normalize(LookupOutcome::failure(LookupFailure::ResponseCode(3)));
        }
        if request.query_type == Some(5) {
            return NativeLeafStep::Normalize(Self::resolve_hosts_cname(prepared, idx, table, request));
        }
        if request.is_non_address_record() {
            return Self::resolve_hosts_non_address(table, request, aliases).map_or(
                NativeLeafStep::FollowAlias {
                    keep_selection: false,
                },
                NativeLeafStep::Normalize,
            );
        }
        match Self::resolve_hosts_address(prepared, idx, table, request, aliases) {
            HostsAddressStep::Normalize(out) => NativeLeafStep::Normalize(out),
            HostsAddressStep::Return(out) => NativeLeafStep::Return(out),
            HostsAddressStep::FollowAlias { keep_selection } => {
                NativeLeafStep::FollowAlias { keep_selection }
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
            None | Some((_, NativeDnsResolverKind::System(_) | NativeDnsResolverKind::Hosts(_)))
                if request
                    .record
                    .as_ref()
                    .is_some_and(|record| record.edns_options.is_some()) =>
            {
                NativeLeafStep::Normalize(LookupOutcome::failure(LookupFailure::ResponseCode(4)))
            }
            Some((idx, NativeDnsResolverKind::Hosts(table))) => {
                Self::dispatch_hosts_leaf(prepared, idx, table, request, aliases)
            }
            Some((resolver_idx, NativeDnsResolverKind::FakeIp(fake_plan))) => {
                NativeLeafStep::Return(Self::resolve_fake_ip(
                    prepared,
                    resolver_idx,
                    fake_plan,
                    request,
                    policy,
                ))
            }
            Some((idx, resolver @ NativeDnsResolverKind::Dhcp(dhcp_plan))) => {
                NativeLeafStep::Normalize(
                    Box::pin(self.resolve_dhcp(prepared, idx, resolver, dhcp_plan, request, policy))
                        .await,
                )
            }
            Some((idx, NativeDnsResolverKind::Mdns(mdns_plan))) => NativeLeafStep::Normalize(
                Box::pin(self.resolve_mdns(prepared, idx, mdns_plan, request, policy)).await,
            ),
            #[cfg(target_os = "linux")]
            Some((idx, resolver @ NativeDnsResolverKind::Resolved(resolved_plan))) => {
                NativeLeafStep::Normalize(
                    Box::pin(self.resolve_systemd_resolved(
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
                    Box::pin(self.resolve_system(prepared, implicit_or_sys, request, policy)).await,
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
                Box::pin(self.dispatch_network_resolver(
                    prepared,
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
            if !request.seen.insert(request.domain.as_str().to_owned()) {
                return NativeStep::Complete(LookupOutcome::failure(LookupFailure::HostAliasCycle));
            }
            if request.seen.len() > MAX_ALIAS_DEPTH {
                return NativeStep::Complete(LookupOutcome::failure(LookupFailure::HostAliasDepth));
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
            let path = match Self::extract_resolver_path(prepared, selection, &request, &mut aliases) {
                Ok(path) => path,
                Err(outcome) => return NativeStep::Complete(*outcome),
            };
            let policy = path.policy();
            let is_non_address_record = request.is_non_address_record();
            let leaf_timeout_is_limit = match Self::apply_step_policy_and_deadlines(
                &mut request,
                policy,
                is_non_address_record,
            ) {
                Ok(is_limit) => is_limit,
                Err(failure) => return NativeStep::Complete(LookupOutcome::failure(failure)),
            };
            let resolver = path.index().map(|idx| (idx, prepared.plan.resolver(idx)));
            if let Some((idx, NativeDnsResolverKind::Group(plan))) = resolver {
                return self.resolve_group_step(idx, plan, path, request, aliases);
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
            Some(record) => race::cached_server_record(&self.view, server, plan, domain, record, now),
            None => race::cached_server(&self.view, server, plan, domain, request.query, client_subnet, now),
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
            Box::from(self.prepared().plan.resolver_tag(resolver_index)),
            server.identity_digest,
            rev_gen,
        )
    }

    async fn query_network(
        self: &Arc<Self>,
        resolver_index: usize,
        server: usize,
        bootstrap: Option<weneed_routing_core::DnsResolverId>,
        request: &NativeRequest,
        policy: NativeDnsQueryPolicy,
        leaf_timeout_is_limit: bool,
    ) -> LookupOutcome {
        let client_subnet = request.effective_client_subnet(policy);
        let record = request.record_for_subnet(client_subnet);
        let attempt = if request.probe == ProbeMode::Ungrouped {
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
                    Arc::clone(&self.counters),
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
        dial_surface: &super::loop_guard::UpstreamDialSurface<'_>,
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
                != super::loop_guard::EscapeProof::ProvenLocal
        });
        if endpoints.is_empty() {
            let mut failure = LookupOutcome::failure(LookupFailure::SelfLoop);
            failure.cache_actions = cache_actions;
            return Err(Box::new(failure));
        }
        Ok((endpoints, cache_actions))
    }

    async fn resolve_network_server(
        self: &Arc<Self>,
        server_plan: &PreparedServer,
        server_platform: &PlatformNetwork,
        bootstrap: Option<weneed_routing_core::DnsResolverId>,
        parent: &NativeRequest,
    ) -> Result<(ResolvedServer, Vec<CacheAction>), Box<LookupOutcome>> {
        let dial_surface = server_dial_surface(server_plan, server_platform);
        if let Some(unix_path) = server_plan.unix_path.as_deref() {
            if self.view.local_ingress.screen_unix_upstream(unix_path)
                == super::loop_guard::EscapeProof::ProvenLocal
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
                    == super::loop_guard::EscapeProof::ProvenLocal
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
        let selection = self
            .prepared()
            .plan
            .select_named(resolver)
            .ok_or_else(|| Box::new(LookupOutcome::failure(LookupFailure::BootstrapInvariant)))?;
        let request = bootstrap_native_request(domain, parent);
        saturating_increment(&self.counters.bootstrap_lookups);
        let outcome = Arc::clone(self).execute(request, Some(selection)).await;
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
        let force_probe = request.probe == ProbeMode::Recovering;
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

fn retry_group_member(outcome: &LookupOutcome) -> bool {
    outcome.metadata.records.as_ref().is_some_and(|records| matches!(records.rcode, 1 | 2 | 5)) || matches!(
        outcome.result,
        Err(LookupFailure::DeadlineExceeded
            | LookupFailure::Network
            | LookupFailure::ResolverCooling
            | LookupFailure::MalformedResponse
            | LookupFailure::BootstrapExhausted
            | LookupFailure::ResponseCode(1 | 2 | 5)
            | LookupFailure::EmptyFamilyIntersection)
    )
}

fn constrain_query(query: ResolveQuery, strategy: NativeDnsIpStrategy) -> Option<ResolveQuery> {
    match strategy {
        NativeDnsIpStrategy::Ipv4Only => query.wants_ipv4().then_some(ResolveQuery::IPV4),
        NativeDnsIpStrategy::Ipv6Only => query.wants_ipv6().then_some(ResolveQuery::IPV6),
        _ => Some(query),
    }
}

fn normalize_addresses(
    outcome: &mut LookupOutcome,
    query: ResolveQuery,
    strategy: NativeDnsIpStrategy,
    aliases: Vec<FrontendCname>,
) {
    if outcome.metadata.records.is_some() {
        if !aliases.is_empty() && outcome.result.is_ok() {
            if let Some(records_arc) = outcome.metadata.records.as_mut() {
                let mut cname_records = Vec::with_capacity(aliases.len());
                let mut ok = true;
                for alias in &aliases {
                    let mut owner_wire = Vec::new();
                    let mut rdata_wire = Vec::new();
                    if encode_name(&alias.owner, &mut owner_wire).is_ok()
                        && encode_name(&alias.target, &mut rdata_wire).is_ok()
                    {
                        cname_records.push(weneed_config_adapter::NativeDnsRecord {
                            owner: owner_wire.into_boxed_slice(),
                            kind: 5,
                            class: 1,
                            ttl: alias.ttl,
                            rdata: rdata_wire.into_boxed_slice(),
                        });
                    } else {
                        ok = false;
                    }
                }
                if ok {
                    Arc::make_mut(records_arc).prepend_cnames(&cname_records);
                }
            }
            outcome.metadata.cnames.splice(0..0, aliases);
        }
        return;
    }
    let Ok(addresses) = &mut outcome.result else {
        if !aliases.is_empty()
            && matches!(
                outcome.result,
                Err(LookupFailure::EmptyResponse | LookupFailure::ResponseCode(_))
            )
        {
            outcome.metadata.cnames.splice(0..0, aliases);
        }
        return;
    };
    let mut unique = HashSet::new();
    for address in addresses.iter_mut() {
        *address = address.to_canonical();
    }
    addresses.retain(|address| {
        let allowed = if address.is_ipv4() {
            query.wants_ipv4()
        } else {
            query.wants_ipv6()
        };
        allowed && unique.insert(*address)
    });
    if addresses.is_empty() {
        let evaluations = std::mem::take(&mut outcome.metadata.evaluations);
        let mut cnames = std::mem::take(&mut outcome.metadata.cnames);
        cnames.splice(0..0, aliases);
        *outcome = LookupOutcome::failure(LookupFailure::EmptyResponse);
        outcome.metadata.evaluations = evaluations;
        outcome.metadata.cnames = cnames;
        return;
    }
    match strategy {
        NativeDnsIpStrategy::PreferIpv4 => addresses.sort_by_key(IpAddr::is_ipv6),
        NativeDnsIpStrategy::PreferIpv6 => addresses.sort_by_key(IpAddr::is_ipv4),
        _ => {}
    }
    outcome.metadata.cnames.splice(0..0, aliases);
}

fn address_answer(addresses: Vec<IpAddr>) -> LookupOutcome {
    LookupOutcome {
        result: Ok(addresses),
        cache_actions: Vec::new(),
        bootstrap_actions: Vec::new(),
        observed_expiry: None,
        bootstrap_source: None,
        doh_publication: None,
        metadata: FrontendDnsMetadata::default(),
    }
}

fn predefined_addresses(response: &weneed_config_adapter::NativeDnsPredefined, domain: &DomainName) -> LookupOutcome {
    if response.rcode != 0 {
        return LookupOutcome::failure(LookupFailure::ResponseCode(
            u8::try_from(response.rcode).ok().filter(|rcode| *rcode <= 15).unwrap_or(2),
        ));
    }
    let mut query_name = Vec::new();
    if crate::tun_dns::write_name(&mut query_name, domain.as_str()).is_none() {
        return LookupOutcome::failure(LookupFailure::InvalidDomain);
    }
    let addresses = response.answer.iter().filter(|record| {
        record.class == 1 && record.owner_for(&query_name).eq_ignore_ascii_case(&query_name)
    }).filter_map(|record| match record.kind {
        1 => <[u8; 4]>::try_from(record.rdata.as_ref()).ok().map(|bytes| Ipv4Addr::from(bytes).into()),
        28 => <[u8; 16]>::try_from(record.rdata.as_ref()).ok().map(|bytes| Ipv6Addr::from(bytes).into()),
        _ => None,
    }).collect();
    address_answer(addresses)
}

fn propagate_reverse_leaf(outcome: &mut LookupOutcome, leaf: (Box<str>, [u8; 32], u64)) {
    for action in &mut outcome.cache_actions {
        if let CacheAction::InsertEntry { entry, .. } = action {
            if entry.metadata.reverse_leaf.is_none() {
                entry.metadata.reverse_leaf = Some(leaf.clone());
            }
            if let Some(exp) = outcome.metadata.raw_observed_expiry.or(outcome.observed_expiry) {
                entry.metadata.raw_observed_expiry.get_or_insert(exp);
            }
        }
    }
    if outcome.metadata.reverse_leaf.is_none() {
        outcome.metadata.reverse_leaf = Some(leaf);
    }
}

fn server_dial_surface<'a>(
    server: &'a PreparedServer,
    platform: &'a PlatformNetwork,
) -> super::loop_guard::UpstreamDialSurface<'a> {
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
    let linux_netns = server
        .native_server
        .as_ref()
        .and_then(|s| s.netns());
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
    super::loop_guard::UpstreamDialSurface {
        detour,
        bind_interface,
        routing_mark,
        routing_table,
        netns: linux_netns,
        auto_detect_interface,
        protect_verified,
    }
}

#[cfg(test)]
#[path = "../unit_tests/raw_record_lookup_tests.rs"]
mod raw_record_lookup_tests;
