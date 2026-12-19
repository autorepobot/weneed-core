// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Runtime build gates independent of a node's configured relay networks.

use weneed_config_adapter::{
    CoreConfigPlan, InboundProtocolPlan, NowhereCarrier, OutboundProtocolPlan,
};

/// Order preserves the existing diagnostic priority for a mixed configuration.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub(crate) enum ProtocolFeature {
    AnyTls,
    Hysteria2,
    Tuic,
    Nowhere,
}

impl ProtocolFeature {
    const fn missing(self) -> Option<Self> {
        let compiled = match self {
            Self::AnyTls => cfg!(feature = "transport-anytls"),
            Self::Hysteria2 => cfg!(feature = "transport-hysteria2"),
            Self::Tuic => cfg!(feature = "transport-tuic"),
            Self::Nowhere => cfg!(feature = "transport-nowhere"),
        };
        if compiled { None } else { Some(self) }
    }

    const fn missing_nowhere(needs_quic: bool) -> Option<Self> {
        let compiled =
            cfg!(feature = "transport-nowhere") && (!needs_quic || cfg!(feature = "quic"));
        if compiled { None } else { Some(Self::Nowhere) }
    }

    pub(crate) fn missing_outbound(protocol: &OutboundProtocolPlan) -> Option<Self> {
        match protocol {
            OutboundProtocolPlan::AnyTls(_) => Self::AnyTls.missing(),
            OutboundProtocolPlan::Hysteria2(_) => Self::Hysteria2.missing(),
            OutboundProtocolPlan::Tuic(_) => Self::Tuic.missing(),
            OutboundProtocolPlan::Nowhere(plan) => {
                Self::missing_nowhere(plan.carrier() == NowhereCarrier::Quic)
            }
            OutboundProtocolPlan::NowhereEgress(_) => Self::Nowhere.missing(),
            OutboundProtocolPlan::Vless(_)
            | OutboundProtocolPlan::Vmess(_)
            | OutboundProtocolPlan::Trojan(_)
            | OutboundProtocolPlan::Shadowsocks(_)
            | OutboundProtocolPlan::Freedom(_)
            | OutboundProtocolPlan::Http(_)
            | OutboundProtocolPlan::Socks(_)
            | OutboundProtocolPlan::Blackhole
            | OutboundProtocolPlan::Group(_)
            | OutboundProtocolPlan::VlessReverse(_)
            | OutboundProtocolPlan::Wireguard(_) => None,
        }
    }

    pub(crate) fn first_missing(config: &CoreConfigPlan) -> Option<Self> {
        let inbound = config
            .inbounds()
            .iter()
            .filter_map(|plan| match plan.protocol() {
                InboundProtocolPlan::AnyTls(_) => Self::AnyTls.missing(),
                InboundProtocolPlan::Hysteria2(_) | InboundProtocolPlan::HysteriaRealm(_) => {
                    Self::Hysteria2.missing()
                }
                InboundProtocolPlan::Tuic(_) => Self::Tuic.missing(),
                InboundProtocolPlan::Nowhere(nowhere) => {
                    Self::missing_nowhere(nowhere.has_quic_carrier())
                }
                InboundProtocolPlan::NowhereEgress(_) => Self::Nowhere.missing(),
                InboundProtocolPlan::Vless(_)
                | InboundProtocolPlan::Vmess(_)
                | InboundProtocolPlan::Trojan(_)
                | InboundProtocolPlan::Shadowsocks(_)
                | InboundProtocolPlan::Http(_)
                | InboundProtocolPlan::Socks(_)
                | InboundProtocolPlan::Mixed(_)
                | InboundProtocolPlan::Direct(_)
                | InboundProtocolPlan::Tproxy(_)
                | InboundProtocolPlan::VlessReverse(_)
                | InboundProtocolPlan::SniRouter(_)
                | InboundProtocolPlan::Redirect(_) => None,
            });
        let outbound = config
            .outbounds()
            .iter()
            .filter_map(|plan| Self::missing_outbound(plan.protocol()));
        inbound.chain(outbound).min()
    }

    pub(crate) const fn disabled_message(self) -> &'static str {
        match self {
            Self::AnyTls => "AnyTLS transport is disabled",
            Self::Hysteria2 => "Hysteria 2 transport is disabled",
            Self::Tuic => "TUIC transport is disabled",
            Self::Nowhere => "Nowhere transport is disabled",
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use weneed_config_adapter::parse_native_config_json;

    #[test]
    fn relay_config_survives_feature_selection_and_reports_missing_transports() {
        for (protocol, settings, missing) in [
            (
                "tuic",
                json!({"uuid":"12345678-aaaa-4000-8000-000000000001"}),
                (!cfg!(feature = "transport-tuic")).then_some(ProtocolFeature::Tuic),
            ),
            (
                "hysteria2",
                json!({"password":"fixture"}),
                (!cfg!(feature = "transport-hysteria2")).then_some(ProtocolFeature::Hysteria2),
            ),
            (
                "anytls",
                json!({"password":"fixture"}),
                (!cfg!(feature = "transport-anytls")).then_some(ProtocolFeature::AnyTls),
            ),
            (
                "nowhere",
                json!({
                    "carrier": "tls",
                    "key": "0123456789abcdef0123456789abcdef"
                }),
                (!cfg!(feature = "transport-nowhere")).then_some(ProtocolFeature::Nowhere),
            ),
            (
                "nowhere",
                json!({
                    "carrier": "quic",
                    "key": "0123456789abcdef0123456789abcdef"
                }),
                (!(cfg!(feature = "transport-nowhere") && cfg!(feature = "quic")))
                    .then_some(ProtocolFeature::Nowhere),
            ),
        ] {
            let doc = json!({
                "general":{"schema":{"major":1,"minor":0}},
                "inbound":[{"tag":"local","protocol":"socks","listen":{"address":"127.0.0.1","port":1080}}],
                "outbound":[{"tag":"remote","protocol":protocol,
                    "server":{"address":"192.0.2.1","port":443},
                    "security":{"type":"tls","settings":{"serverName":"example.test"}},
                    "settings":settings
                }],
                "route":{"final":"remote"}
            });
            let plan = parse_native_config_json(&doc.to_string()).expect("valid protocol options");
            let outbound = plan.outbounds()[0].protocol();
            assert!(outbound.relay_capabilities().udp, "{protocol}");
            assert_eq!(ProtocolFeature::first_missing(&plan), missing, "{protocol}");
            assert_eq!(
                ProtocolFeature::missing_outbound(outbound),
                missing,
                "{protocol}"
            );
        }
    }

    #[test]
    fn nowhere_egress_roles_report_missing_transport_when_feature_disabled() {
        let expected = (!cfg!(feature = "transport-nowhere")).then_some(ProtocolFeature::Nowhere);
        let portal_doc = json!({
            "general": {"schema": {"major": 1, "minor": 0}},
            "inbound": [{
                "tag": "nw-portal",
                "protocol": "nowhere",
                "listen": {"address": "127.0.0.1", "port": 18443},
                "settings": {"key": "0123456789abcdef0123456789abcdef"},
                "security": {
                    "type": "tls",
                    "settings": {"certificates": [{"cert": "/tmp/p.crt", "key": "/tmp/p.key"}]}
                }
            }],
            "outbound": [{
                "tag": "egress-pool",
                "protocol": "nowhereEgress",
                "settings": {"inbound": "nw-portal"}
            }],
            "route": {"final": "egress-pool"}
        });
        let portal_plan =
            parse_native_config_json(&portal_doc.to_string()).expect("valid portal egress plan");
        assert_eq!(ProtocolFeature::first_missing(&portal_plan), expected);
        assert_eq!(
            ProtocolFeature::missing_outbound(portal_plan.outbounds()[0].protocol()),
            expected
        );

        let responder_doc = json!({
            "general": {"schema": {"major": 1, "minor": 0}},
            "inbound": [{
                "tag": "egress-worker",
                "protocol": "nowhereEgress",
                "settings": {"outbound": "nw-up"}
            }],
            "outbound": [
                {
                    "tag": "nw-up",
                    "protocol": "nowhere",
                    "server": {"address": "192.0.2.1", "port": 443},
                    "settings": {"carrier": "tls", "key": "0123456789abcdef0123456789abcdef"},
                    "security": {"type": "tls", "settings": {"serverName": "example.test"}}
                },
                {"tag": "direct", "protocol": "direct"}
            ],
            "route": {"final": "direct"}
        });
        let responder_plan = parse_native_config_json(&responder_doc.to_string())
            .expect("valid responder egress plan");
        assert_eq!(ProtocolFeature::first_missing(&responder_plan), expected);
    }
}
