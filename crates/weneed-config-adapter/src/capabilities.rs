// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Configuration-level forwarding capabilities of an outbound.
//!
//! Socket requirements (such as UDP for QUIC), feature availability, association
//! sharing, probe eligibility and live health are separate concerns.

use crate::OutboundProtocolPlan;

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

impl OutboundProtocolPlan {
    /// Return the effective business networks, independent of endpoint readiness.
    /// This is the single leaf projection shared by group resolution and consumers.
    #[must_use]
    pub fn relay_capabilities(&self) -> RelayCapabilities {
        match self {
            Self::Freedom(_) => RelayCapabilities {
                tcp: true,
                udp: true,
                icmp: true,
            },
            Self::Blackhole => RelayCapabilities::default(),
            Self::Http(_) => RelayCapabilities::transport(true, false),
            Self::Vless(p) => RelayCapabilities::transport(p.tcp_relay(), p.udp_relay()),
            Self::VlessReverse(p) => RelayCapabilities::transport(p.tcp_relay(), p.udp_relay()),
            Self::Trojan(p) => RelayCapabilities::transport(p.tcp_relay(), p.udp_relay()),
            Self::Vmess(p) => RelayCapabilities::transport(p.tcp_relay(), p.udp_relay()),
            Self::Shadowsocks(p) => RelayCapabilities::transport(p.tcp_relay(), p.udp_relay()),
            Self::AnyTls(p) => RelayCapabilities::transport(p.tcp_relay(), p.udp_relay()),
            Self::Hysteria2(p) => RelayCapabilities::transport(p.tcp_relay(), p.udp_relay()),
            Self::Tuic(p) => RelayCapabilities::transport(p.tcp_relay(), p.udp_relay()),
            Self::Socks(p) => RelayCapabilities::transport(p.tcp_relay(), p.udp_relay()),
            Self::Wireguard(p) => RelayCapabilities {
                tcp: p.settings.tcp_relay,
                udp: p.settings.udp_relay,
                icmp: p.settings.icmp_relay,
            },
            Self::Group(group) => group.relay_capabilities(),
        }
    }
}
