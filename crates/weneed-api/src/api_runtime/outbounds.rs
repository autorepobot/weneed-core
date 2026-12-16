// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Immutable, credential-free views of configured outbound networks.
//! Both management transports use the same snapshot. Live health, selected
//! group members and per-session constraints are intentionally independent.

use std::sync::Arc;

use weneed_config_adapter::{
    CoreConfigPlan, NativeOutboundGroupKind, OutboundProtocolPlan, RelayCapabilities,
    SocksOutboundVersion,
};

/// One catalog per prepared generation, shared by ordinary and TUN hosts.
#[derive(Clone, Debug, Default)]
pub struct ApiOutboundCatalog(Arc<[OutboundInfo]>);

#[derive(Debug)]
pub(super) struct OutboundInfo {
    pub tag: Box<str>,
    pub origin: Origin,
    pub version: Option<&'static str>,
    pub capabilities: RelayCapabilities,
}

#[derive(Debug)]
pub(super) enum Origin {
    Protocol(&'static str),
    Group(NativeOutboundGroupKind),
    Endpoint(&'static str),
}

impl Origin {
    fn from_plan(protocol: &OutboundProtocolPlan) -> Self {
        match protocol {
            OutboundProtocolPlan::Freedom(_) => Self::Protocol("direct"),
            OutboundProtocolPlan::Blackhole => Self::Protocol("blackhole"),
            OutboundProtocolPlan::Vless(_) => Self::Protocol("vless"),
            OutboundProtocolPlan::AnyTls(_) => Self::Protocol("anytls"),
            OutboundProtocolPlan::Hysteria2(_) => Self::Protocol("hysteria2"),
            OutboundProtocolPlan::Tuic(_) => Self::Protocol("tuic"),
            OutboundProtocolPlan::Trojan(_) => Self::Protocol("trojan"),
            OutboundProtocolPlan::Shadowsocks(_) => Self::Protocol("shadowsocks"),
            OutboundProtocolPlan::Vmess(_) => Self::Protocol("vmess"),
            OutboundProtocolPlan::Http(_) => Self::Protocol("http"),
            OutboundProtocolPlan::Socks(_) => Self::Protocol("socks"),
            OutboundProtocolPlan::VlessReverse(_) => Self::Protocol("vlessReverse"),
            OutboundProtocolPlan::Group(group) => Self::Group(group.kind()),
            OutboundProtocolPlan::Wireguard(_) => Self::Endpoint("wireguard"),
        }
    }
}

impl ApiOutboundCatalog {
    #[must_use]
    pub fn from_config(config: &CoreConfigPlan) -> Self {
        Self(
            config
                .outbounds()
                .iter()
                .map(|node| {
                    let protocol = node.protocol();
                    let version = if let OutboundProtocolPlan::Socks(socks) = protocol {
                        Some(match socks.version() {
                            SocksOutboundVersion::V4 => "4",
                            SocksOutboundVersion::V4a => "4a",
                            SocksOutboundVersion::V5 => "5",
                        })
                    } else {
                        None
                    };
                    OutboundInfo {
                        tag: node.tag().into(),
                        origin: Origin::from_plan(protocol),
                        version,
                        capabilities: protocol.relay_capabilities(),
                    }
                })
                .collect(),
        )
    }

    pub(super) fn entries(&self) -> &[OutboundInfo] {
        &self.0
    }

    pub(super) fn find(&self, tag: &str) -> Option<&OutboundInfo> {
        self.0.iter().find(|node| node.tag.as_ref() == tag)
    }
}
