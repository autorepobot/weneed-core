// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Configuration-level requirements for inbound and outbound protocol plans.
//!
//! Socket requirements (such as UDP for QUIC), feature availability, association
//! sharing, probe eligibility and live health are separate concerns.

use crate::OutboundProtocolPlan;

impl crate::InboundHandlerPlan {
    /// Whether preparation needs a UDP dispatcher independently of packet frontends.
    /// A listenerless VLESS or `VMess` target can receive a detoured session.
    #[must_use]
    pub fn requires_udp_dispatcher(&self) -> bool {
        use crate::InboundProtocolPlan as Protocol;

        match self.protocol() {
            Protocol::Vless(p) => p.udp_relay() || !self.has_listener(),
            Protocol::Vmess(p) => p.udp_relay() || !self.has_listener(),
            Protocol::AnyTls(p) => p.udp_relay(),
            Protocol::Hysteria2(p) => p.udp_relay(),
            Protocol::Tuic(p) => p.udp_relay(),
            Protocol::Trojan(p) => p.udp_relay(),
            Protocol::Shadowsocks(p) => p.udp_relay(),
            Protocol::Http(p) => p.udp_relay(),
            Protocol::Socks(p) => p.udp_relay(),
            Protocol::Mixed(p) => p.udp_relay(),
            Protocol::Direct(p) => p.owns_udp(),
            Protocol::Tproxy(p) => p.owns_udp(),
            Protocol::VlessReverse(_) => true,
            Protocol::HysteriaRealm(_) | Protocol::SniRouter(_) | Protocol::Redirect(_) => false,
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
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct OutboundDescriptor {
    pub name: &'static str,
    pub capabilities: RelayCapabilities,
}

impl OutboundProtocolPlan {
    /// Project the canonical name and effective networks from the same validated variant.
    #[must_use]
    pub fn descriptor(&self) -> OutboundDescriptor {
        let transport = RelayCapabilities::transport;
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
        OutboundDescriptor { name, capabilities }
    }

    #[must_use]
    pub fn relay_capabilities(&self) -> RelayCapabilities {
        self.descriptor().capabilities
    }
}
