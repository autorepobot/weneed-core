// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Validated server selection shared by outbound adapters and transport preparation.

use weneed_routing_core::DnsResolverId;

use crate::{AddressPlan, DirectDialSources, OutboundProtocolPlan, ServerDiscoveryPlan};

/// Validated outbound remote network or Unix domain socket endpoint.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum OutboundServerEndpointPlan {
    Tcp {
        address: AddressPlan,
        port: u16,
        discovery: Option<ServerDiscoveryPlan>,
    },
    Unix {
        path: Box<str>,
        is_abstract: bool,
    },
}

impl OutboundServerEndpointPlan {
    /// Returns the network destination when this server uses an IP address or domain.
    #[must_use]
    pub const fn network(&self) -> Option<(&AddressPlan, u16)> {
        match self {
            Self::Tcp { address, port, .. } => Some((address, *port)),
            Self::Unix { .. } => None,
        }
    }

    /// Returns `Some(path)` when configured with `server.unixPath`.
    #[must_use]
    pub fn unix_path(&self) -> Option<&str> {
        match self {
            Self::Unix { path, .. } => Some(path.as_ref()),
            Self::Tcp { .. } => None,
        }
    }

    /// Returns `Some(plan)` when `server.discovery` is enabled.
    #[must_use]
    pub const fn discovery(&self) -> Option<&ServerDiscoveryPlan> {
        match self {
            Self::Tcp { discovery, .. } => discovery.as_ref(),
            Self::Unix { .. } => None,
        }
    }

    /// Reports whether this endpoint dials a Unix domain socket.
    #[must_use]
    pub const fn is_unix(&self) -> bool {
        matches!(self, Self::Unix { .. })
    }
}

/// A stream proxy's physical destination and DNS context, borrowed from a single plan.
/// This describes its server, independent of inner TCP/UDP relay settings.
#[derive(Clone, Copy)]
pub struct StreamServer<'a> {
    pub endpoint: &'a OutboundServerEndpointPlan,
    pub resolver: Option<DnsResolverId>,
    pub sources: DirectDialSources,
}

impl OutboundProtocolPlan {
    /// The server for protocols that use a network destination or a Unix socket.
    /// QUIC proxies, reverse tunnels and network-layer endpoints have separate plans.
    #[must_use]
    pub const fn stream_server(&self) -> Option<StreamServer<'_>> {
        let (endpoint, resolver, sources) = match self {
            Self::Vless(p) => (p.endpoint(), p.physical_resolver(), p.physical_sources()),
            Self::Trojan(p) => (p.endpoint(), p.physical_resolver(), p.physical_sources()),
            Self::Vmess(p) => (p.endpoint(), p.physical_resolver(), p.dial_sources()),
            Self::Shadowsocks(p) => (p.endpoint(), p.physical_resolver(), p.physical_sources()),
            Self::AnyTls(p) => (p.endpoint(), p.domain_resolver(), p.dial_sources()),
            Self::Nowhere(p) if matches!(p.carrier(), crate::NowhereCarrier::Tls) => {
                (p.endpoint(), p.domain_resolver(), p.dial_sources())
            }
            Self::Http(p) => (p.endpoint(), p.domain_resolver(), p.dial_sources()),
            Self::Socks(p) => (p.endpoint(), p.domain_resolver(), p.dial_sources()),
            Self::Hysteria2(_)
            | Self::Tuic(_)
            | Self::Nowhere(_)
            | Self::VlessReverse(_)
            | Self::NowhereEgress(_)
            | Self::Wireguard(_)
            | Self::Group(_)
            | Self::Freedom(_)
            | Self::Blackhole => return None,
        };
        Some(StreamServer {
            endpoint,
            resolver,
            sources,
        })
    }
}
