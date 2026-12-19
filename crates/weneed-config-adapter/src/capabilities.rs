// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Configuration-level requirements for inbound and outbound protocol plans.
//!
//! Socket requirements (such as UDP for QUIC), feature availability, association
//! sharing, probe eligibility and live health are separate concerns.

use weneed_routing_core::{InboundProtocol, Network};

use crate::{InboundHandlerPlan, InboundProtocolPlan, OutboundHandlerPlan, OutboundProtocolPlan};

/// A pre-TLS dispatcher acquires its logical identity from the selected frontend.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct InboundDescriptor {
    pub protocol: Option<InboundProtocol>,
    pub capabilities: RelayCapabilities,
}

impl InboundHandlerPlan {
    /// Logical ingress and forwarded networks, independent of the outer listener.
    #[must_use]
    pub fn descriptor(&self) -> InboundDescriptor {
        use InboundProtocol as Id;
        use InboundProtocolPlan as Plan;

        let relay = RelayCapabilities::transport;
        let (protocol, capabilities) = match self.protocol() {
            Plan::Http(p) => (Id::Http, relay(true, p.udp_relay())),
            Plan::Socks(p) => (Id::Socks, relay(true, p.udp_relay())),
            Plan::Mixed(p) => (Id::Mixed, relay(true, p.udp_relay())),
            Plan::Vless(p) => (Id::Vless, relay(true, p.udp_relay())),
            Plan::Vmess(p) => (Id::Vmess, relay(true, p.udp_relay())),
            Plan::AnyTls(p) => (Id::AnyTls, relay(true, p.udp_relay())),
            Plan::Hysteria2(p) => (Id::Hysteria2, relay(true, p.udp_relay())),
            Plan::HysteriaRealm(_) => (Id::HysteriaRealm, relay(false, false)),
            Plan::Tuic(p) => (Id::Tuic, relay(true, p.udp_relay())),
            Plan::Nowhere(p) => (Id::Nowhere, relay(p.tcp_relay(), p.udp_relay())),
            Plan::Trojan(p) => (Id::Trojan, relay(true, p.udp_relay())),
            Plan::Shadowsocks(p) => (
                Id::Shadowsocks,
                relay(p.owns_tcp() || !self.has_listener(), p.udp_relay()),
            ),
            Plan::Direct(p) => (
                Id::Direct,
                relay(p.owns_tcp() || !self.has_listener(), p.owns_udp()),
            ),
            Plan::Tproxy(p) => (Id::Tproxy, relay(p.owns_tcp(), p.owns_udp())),
            Plan::Redirect(_) => (Id::Redirect, relay(true, false)),
            Plan::VlessReverse(_) => (Id::VlessReverse, relay(true, true)),
            Plan::NowhereEgress(_) => (Id::NowhereEgress, relay(true, true)),
            Plan::SniRouter(_) => {
                return InboundDescriptor {
                    protocol: None,
                    capabilities: RelayCapabilities::default(),
                };
            }
        };
        InboundDescriptor {
            protocol: Some(protocol),
            capabilities,
        }
    }

    /// Listenerless VLESS and `VMess` targets may receive a detoured session.
    #[must_use]
    pub fn requires_udp_dispatcher(&self) -> bool {
        self.descriptor().capabilities.udp
            || (!self.has_listener()
                && matches!(
                    self.protocol(),
                    InboundProtocolPlan::Vless(_) | InboundProtocolPlan::Vmess(_)
                ))
    }
}

impl crate::XhttpPlan {
    pub(crate) fn uses_http3_dial(&self) -> bool {
        matches!(
            self.native(),
            Some(crate::NativeXhttpPlan::Outbound {
                version: crate::XhttpHttpVersion::H3,
                ..
            })
        )
    }
}

impl OutboundHandlerPlan {
    /// The main physical transport. A second native UDP path and an
    /// independent download leg are evaluated separately.
    pub(crate) fn carrier_network(&self) -> Network {
        match self.protocol() {
            OutboundProtocolPlan::Hysteria2(_)
            | OutboundProtocolPlan::Tuic(_)
            | OutboundProtocolPlan::Wireguard(_) => Network::Udp,
            OutboundProtocolPlan::Nowhere(p)
                if p.carrier() == crate::NowhereCarrier::Quic =>
            {
                Network::Udp
            }
            _ if self.stream().is_some_and(|stream| {
                matches!(
                    stream.network(),
                    crate::StreamNetwork::Quic | crate::StreamNetwork::Mkcp
                ) || stream
                    .xhttp()
                    .is_some_and(crate::XhttpPlan::uses_http3_dial)
            }) =>
            {
                Network::Udp
            }
            _ => Network::Tcp,
        }
    }
}

/// Networks a validated plan permits, including resolved group fallbacks.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct RelayCapabilities {
    pub tcp: bool,
    pub udp: bool,
    pub icmp: bool,
}

impl RelayCapabilities {
    pub(crate) const fn transport(tcp: bool, udp: bool) -> Self {
        Self {
            tcp,
            udp,
            icmp: false,
        }
    }

    pub(crate) const fn union(self, other: Self) -> Self {
        Self {
            tcp: self.tcp || other.tcp,
            udp: self.udp || other.udp,
            icmp: self.icmp || other.icmp,
        }
    }
}

/// Non-secret identity and configured relay networks for an outbound.
/// Group selection, availability and runtime health remain independent.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct OutboundDescriptor {
    pub name: &'static str,
    pub capabilities: RelayCapabilities,
    pub forbids_detour: bool,
}

impl OutboundProtocolPlan {
    /// Returns `true` when this outbound protocol represents a reverse Portal pool
    /// (`vlessReverse` or `nowhereEgress`) that cannot serve `OpenPurpose::Detour` dials.
    #[must_use]
    pub const fn forbids_detour(&self) -> bool {
        matches!(self, Self::VlessReverse(_) | Self::NowhereEgress(_))
    }

    /// Project the canonical name and effective networks from the same validated variant.
    #[must_use]
    pub fn descriptor(&self) -> OutboundDescriptor {
        let transport = RelayCapabilities::transport;
        let forbids_detour = self.forbids_detour();
        let (name, capabilities) = match self {
            Self::Freedom(_) => (
                "direct",
                RelayCapabilities {
                    tcp: true,
                    udp: true,
                    icmp: true,
                },
            ),
            Self::Blackhole => ("blackhole", RelayCapabilities::default()),
            Self::Http(_) => ("http", transport(true, false)),
            Self::Vless(p) => ("vless", transport(p.tcp_relay(), p.udp_relay())),
            Self::VlessReverse(p) => ("vlessReverse", transport(p.tcp_relay(), p.udp_relay())),
            Self::Trojan(p) => ("trojan", transport(p.tcp_relay(), p.udp_relay())),
            Self::Vmess(p) => ("vmess", transport(p.tcp_relay(), p.udp_relay())),
            Self::Shadowsocks(p) => ("shadowsocks", transport(p.tcp_relay(), p.udp_relay())),
            Self::AnyTls(p) => ("anytls", transport(p.tcp_relay(), p.udp_relay())),
            Self::Hysteria2(p) => ("hysteria2", transport(p.tcp_relay(), p.udp_relay())),
            Self::Tuic(p) => ("tuic", transport(p.tcp_relay(), p.udp_relay())),
            Self::Nowhere(p) => ("nowhere", transport(p.tcp_relay(), p.udp_relay())),
            Self::NowhereEgress(p) => ("nowhereEgress", transport(p.tcp_relay(), p.udp_relay())),
            Self::Socks(p) => ("socks", transport(p.tcp_relay(), p.udp_relay())),
            Self::Wireguard(p) => (
                "wireguard",
                RelayCapabilities {
                    tcp: p.settings.tcp_relay,
                    udp: p.settings.udp_relay,
                    icmp: p.settings.icmp_relay,
                },
            ),
            Self::Group(group) => ("group", group.relay_capabilities()),
        };
        OutboundDescriptor {
            name,
            capabilities,
            forbids_detour,
        }
    }

    #[must_use]
    pub fn relay_capabilities(&self) -> RelayCapabilities {
        self.descriptor().capabilities
    }
}
