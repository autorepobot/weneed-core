// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Transport-specific preparation and activation. Only a network slot has a client.

use aws_lc_rs::rand::SystemRandom;
use std::sync::Arc;
use std::time::Duration;
use weneed_config_adapter::NativeDnsResolverKind;
use weneed_reality_server_flight::CancellationToken;

#[cfg(feature = "transport-xhttp-h3")]
use super::doh3;
#[cfg(any(feature = "transport-quic", feature = "transport-xhttp-h3"))]
use super::doq;
use super::{http1, https};
use crate::PlatformNetwork;
use crate::config_driven_dns::{
    ConfigDrivenDnsCapabilityError, PreparedDnsTransport, PreparedServer,
    platform_with_native_server_dial, tcp,
};

pub(super) enum PreparedClient {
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
    pub(super) fn tls_identity(&self) -> Option<[u8; 32]> {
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
pub(in crate::config_driven_dns) enum Client {
    Tcp(Arc<tcp::Client>),
    Http2(Arc<https::Client>),
    Http1(Arc<http1::Client>),
    #[cfg(any(feature = "transport-quic", feature = "transport-xhttp-h3"))]
    Doq(Arc<doq::Client>),
    #[cfg(feature = "transport-xhttp-h3")]
    Doh3(Arc<doh3::Client>),
}

impl Client {
    pub(in crate::config_driven_dns) fn uses_authenticated_tls(&self) -> bool {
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

pub(super) fn instantiate(
    plans: &[Option<PreparedClient>],
    servers: &[PreparedServer],
    random: &Arc<SystemRandom>,
    platform: &PlatformNetwork,
    network_cancellation: &CancellationToken,
    #[cfg(any(feature = "transport-quic", feature = "transport-xhttp-h3"))] native_quic: Option<
        &Arc<dyn crate::hooks::DnsQuicRegistry>,
    >,
) -> Box<[Option<Client>]> {
    plans
        .iter()
        .enumerate()
        .map(|(slot, client)| {
            let server_platform = platform_with_native_server_dial(
                platform,
                servers.get(slot).and_then(|s| s.native_server.as_ref()),
                servers.get(slot).and_then(|s| s.routing_table),
                servers.get(slot).and_then(|s| s.detour_index),
            );
            let active = match client.as_ref()? {
                PreparedClient::Tcp { idle_timeout, tls } => Client::Tcp(Arc::new(
                    tcp::Client::new(*idle_timeout, tls.clone(), Arc::clone(random)),
                )),
                PreparedClient::Http2(options) => Client::Http2(Arc::new(
                    options.client(server_platform, network_cancellation.clone()),
                )),
                PreparedClient::Http1(plan) => Client::Http1(Arc::new((**plan).clone())),
                #[cfg(any(feature = "transport-quic", feature = "transport-xhttp-h3"))]
                PreparedClient::Doq(options) => {
                    Client::Doq(Arc::new(options.client(Arc::clone(native_quic?))))
                }
                #[cfg(feature = "transport-xhttp-h3")]
                PreparedClient::Doh3(options) => {
                    Client::Doh3(Arc::new(options.client(Arc::clone(native_quic?))))
                }
            };
            Some(active)
        })
        .collect()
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
) -> Result<
    Option<(PreparedDnsTransport, u16, Option<PreparedClient>)>,
    ConfigDrivenDnsCapabilityError,
> {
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
            let prepared = doq::Prepared::new_with_quic_limits(tls, *padding, quic, quic_limits)
                .map_err(|cause| ConfigDrivenDnsCapabilityError::NativeTls {
                    resolver_index,
                    cause,
                })?;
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

pub(super) fn prepare_native_resolver_transport(
    resolver: &NativeDnsResolverKind,
    resolver_index: usize,
    quic: weneed_config_adapter::NativeQuicGeneralPlan,
    quic_limits: weneed_config_adapter::GeneralQuicLimits,
    default_user_agent: &str,
) -> Result<
    Option<(PreparedDnsTransport, u16, Option<PreparedClient>)>,
    ConfigDrivenDnsCapabilityError,
> {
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
            Some(PreparedClient::Http1(Box::new(
                http1::Client::new_cleartext(plan, resolver_index, default_user_agent)?,
            ))),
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
        NativeDnsResolverKind::Https(plan) if matches!(plan.tls.alpn(), [protocol] if protocol.as_ref() == "http/1.1") => {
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
