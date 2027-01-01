// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Compile ordered resolver slots and keep client templates and persistent identities in sync.

use super::clients::{self, Client, PreparedClient, prepare_native_resolver_transport};
use crate::PlatformNetwork;
#[cfg(target_os = "linux")]
use crate::config_driven_dns::resolved;
use crate::config_driven_dns::{
    ConfigDrivenDnsCapabilityError, FamilyMask, MAX_DNS_SERVERS, PreparedDnsPlan,
    PreparedDnsTransport, PreparedServer, PreparedServerAddress, PreparedServerFlags, disk_cache,
    fake_ip,
};
use aws_lc_rs::rand::SystemRandom;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use weneed_config_adapter::{
    AddressPlan, NativeDnsCacheExpiry, NativeDnsPlan, NativeDnsResolverKind,
};
use weneed_reality_server_flight::CancellationToken;

pub(in crate::config_driven_dns) struct PreparedNativeDns {
    pub(in crate::config_driven_dns) plan: NativeDnsPlan,
    server_indices: Box<[Option<usize>]>,
    clients: Box<[Option<PreparedClient>]>,
    pub(in crate::config_driven_dns) fake_ip: Option<Arc<fake_ip::FakeIpRegistry>>,
    #[cfg(target_os = "linux")]
    pub(in crate::config_driven_dns) resolved_states: Box<[Option<Arc<resolved::ResolvedState>>]>,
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
    ) -> Option<Arc<resolved::ResolvedState>> {
        self.resolved_states.iter().flatten().next().cloned()
    }

    /// A resolver index includes groups and local lookups. A server slot does not.
    pub(super) fn server_slot(&self, index: usize) -> Option<usize> {
        self.server_indices.get(index).copied().flatten()
    }

    #[cfg(target_os = "linux")]
    pub(super) fn resolved_state(&self, index: usize) -> Option<&Arc<resolved::ResolvedState>> {
        self.resolved_states.get(index).and_then(Option::as_ref)
    }

    pub(in crate::config_driven_dns) fn timeout(&self) -> Duration {
        self.plan.timeout_limit()
    }

    pub(in crate::config_driven_dns) fn cache_capacity(&self) -> usize {
        self.plan.cache_capacity()
    }

    pub(in crate::config_driven_dns) fn cache_expiry(&self) -> NativeDnsCacheExpiry {
        self.plan.cache_expiry()
    }

    pub(in crate::config_driven_dns) fn state(
        &self,
    ) -> Option<&weneed_config_adapter::NativeStatePlan> {
        self.plan.state()
    }

    pub(in crate::config_driven_dns) fn persistent_resolvers(
        &self,
        servers: &[PreparedServer],
    ) -> Vec<disk_cache::ResolverStamp> {
        self.plan
            .resolvers()
            .enumerate()
            .filter_map(|(index, resolver)| {
                let tag = self.plan.resolver_tag(index);
                let Some(slot) = self.server_slot(index) else {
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
                let encrypt_stamp = |stamp: disk_cache::ResolverStamp| match resolver {
                    NativeDnsResolverKind::Tls {
                        tls: t, padding, ..
                    }
                    | NativeDnsResolverKind::Quic {
                        tls: t, padding, ..
                    } => Some(stamp.encrypted(tls()?, server.transport, *padding, !t.insecure())),
                    NativeDnsResolverKind::Https(p) | NativeDnsResolverKind::Http3(p) => {
                        Some(stamp.encrypted(
                            tls()?,
                            server.transport,
                            p.http.padding,
                            !p.tls.insecure(),
                        ))
                    }
                    _ => Some(stamp),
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
                            tag,
                            endpoint,
                            server.transport,
                            server.retries,
                            idle,
                            server.policy_id,
                        ))
                    }
                    NativeDnsResolverKind::Http(plan) => Some(disk_cache::ResolverStamp::http(
                        tag,
                        endpoint,
                        plan,
                        false,
                        server.policy_id,
                    )),
                    NativeDnsResolverKind::Http2c(plan) => Some(disk_cache::ResolverStamp::http(
                        tag,
                        endpoint,
                        plan,
                        true,
                        server.policy_id,
                    )),
                    NativeDnsResolverKind::Tls {
                        tls: tls_plan,
                        idle_timeout,
                        padding,
                        ..
                    } => Some(
                        disk_cache::ResolverStamp::new(
                            tag,
                            endpoint,
                            PreparedDnsTransport::TcpLocal,
                            server.retries,
                            *idle_timeout,
                            server.policy_id,
                        )
                        .encrypted(
                            tls()?,
                            server.transport,
                            *padding,
                            !tls_plan.insecure(),
                        ),
                    ),
                    NativeDnsResolverKind::Https(plan) | NativeDnsResolverKind::Http3(plan) => {
                        Some(
                            disk_cache::ResolverStamp::http(
                                tag,
                                endpoint,
                                &plan.http,
                                false,
                                server.policy_id,
                            )
                            .encrypted(
                                tls()?,
                                server.transport,
                                plan.http.padding,
                                !plan.tls.insecure(),
                            ),
                        )
                    }
                    NativeDnsResolverKind::Quic {
                        tls: tls_plan,
                        padding,
                        ..
                    } => Some(
                        disk_cache::ResolverStamp::new(
                            tag,
                            endpoint,
                            PreparedDnsTransport::Classic,
                            server.retries,
                            None,
                            server.policy_id,
                        )
                        .encrypted(
                            tls()?,
                            server.transport,
                            *padding,
                            !tls_plan.insecure(),
                        ),
                    ),
                    _ => None,
                }
            })
            .collect()
    }

    pub(in crate::config_driven_dns) fn clients(
        &self,
        servers: &[PreparedServer],
        random: &Arc<SystemRandom>,
        platform: &PlatformNetwork,
        network_cancellation: &CancellationToken,
        #[cfg(any(feature = "transport-quic", feature = "transport-xhttp-h3"))] native_quic: Option<
            &Arc<dyn crate::hooks::DnsQuicRegistry>,
        >,
    ) -> Box<[Option<Client>]> {
        clients::instantiate(
            &self.clients,
            servers,
            random,
            platform,
            network_cancellation,
            #[cfg(any(feature = "transport-quic", feature = "transport-xhttp-h3"))]
            native_quic,
        )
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
    let policy_id =
        u32::try_from(server_slot).map_err(|_| ConfigDrivenDnsCapabilityError::TooManyServers {
            actual: server_slot,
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

pub(in crate::config_driven_dns) fn prepare_with_quic_limits(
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
    let mut resolved_states: Vec<Option<Arc<resolved::ResolvedState>>> =
        Vec::with_capacity(native.resolvers().len());
    for (resolver_index, resolver) in native.resolvers().enumerate() {
        #[cfg(target_os = "linux")]
        if let NativeDnsResolverKind::Resolved(resolved_plan) = resolver {
            resolved_states.push(Some(Arc::new(resolved::ResolvedState::new(
                resolved_plan.clone(),
                native
                    .local_dns_ingress_endpoints()
                    .to_vec()
                    .into_boxed_slice(),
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
    let fake_ip = fake_ip::FakeIpRegistry::from_plan(native);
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
