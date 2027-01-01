// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Runtime build gates independent of a node's configured relay networks.

use weneed_config_adapter::{
    CoreConfigPlan, InboundProtocolPlan, NowhereCarrier, OutboundProtocolPlan, StreamNetwork,
    TunHostPlatform, creation::Requirement,
};

/// Both management discovery and runtime admission evaluate the host's
/// build. A library dependency by itself cannot infer the final feature set.
pub(crate) fn supported(requirement: Requirement) -> bool {
    match requirement {
        Requirement::Base => true,
        Requirement::Redirect | Requirement::Tproxy => {
            requirement.allowed_on(TunHostPlatform::current())
        }
        Requirement::Tun => cfg!(feature = "tun-tcp"),
        Requirement::AnyTls => cfg!(feature = "transport-anytls"),
        Requirement::Hysteria2 => cfg!(feature = "transport-hysteria2"),
        Requirement::Tuic => cfg!(feature = "transport-tuic"),
        Requirement::Nowhere => cfg!(feature = "transport-nowhere"),
        Requirement::NowhereQuic => cfg!(all(feature = "transport-nowhere", feature = "quic")),
        Requirement::DnsQuic => cfg!(any(
            feature = "transport-quic",
            feature = "transport-xhttp-h3"
        )),
        Requirement::DnsHttp3 | Requirement::XhttpH3 => cfg!(feature = "transport-xhttp-h3"),
        Requirement::Stream(network) => supports_stream(network),
    }
}

pub(crate) const fn supports_stream(network: StreamNetwork) -> bool {
    match network {
        StreamNetwork::Tcp => true,
        StreamNetwork::Ws => cfg!(feature = "transport-ws"),
        StreamNetwork::HttpUpgrade => cfg!(feature = "transport-httpupgrade"),
        StreamNetwork::Grpc => cfg!(feature = "transport-grpc"),
        StreamNetwork::Http1 | StreamNetwork::H2 => cfg!(feature = "transport-legacy-http"),
        StreamNetwork::Mkcp => cfg!(feature = "transport-mkcp"),
        StreamNetwork::Quic => cfg!(feature = "transport-quic"),
        StreamNetwork::Xhttp => cfg!(feature = "transport-xhttp"),
    }
}

/// Order preserves the existing diagnostic priority for a mixed configuration.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub(crate) enum ProtocolFeature {
    AnyTls,
    Hysteria2,
    Tuic,
    Nowhere,
}

impl ProtocolFeature {
    fn missing(self) -> Option<Self> {
        let requirement = match self {
            Self::AnyTls => Requirement::AnyTls,
            Self::Hysteria2 => Requirement::Hysteria2,
            Self::Tuic => Requirement::Tuic,
            Self::Nowhere => Requirement::Nowhere,
        };
        if supported(requirement) {
            None
        } else {
            Some(self)
        }
    }

    fn missing_nowhere(needs_quic: bool) -> Option<Self> {
        let compiled = supported(if needs_quic {
            Requirement::NowhereQuic
        } else {
            Requirement::Nowhere
        });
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
        let mut portal_doc = json!({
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
        // The portal defaults to both carriers. The paired egress has no
        // carrier of its own and only depends on the protocol feature.
        let InboundProtocolPlan::Nowhere(portal) = portal_plan.inbounds()[0].protocol() else {
            panic!("expected a Nowhere portal")
        };
        assert_eq!(portal.carriers(), &[NowhereCarrier::Tls, NowhereCarrier::Quic]);
        assert_eq!(
            ProtocolFeature::first_missing(&portal_plan),
            (!cfg!(all(feature = "transport-nowhere", feature = "quic")))
                .then_some(ProtocolFeature::Nowhere)
        );
        assert_eq!(
            ProtocolFeature::missing_outbound(portal_plan.outbounds()[0].protocol()),
            expected
        );
        portal_doc["inbound"][0]["settings"]["carriers"] = json!(["tls"]);
        let tls_only = parse_native_config_json(&portal_doc.to_string())
            .expect("explicit TLS-only portal");
        assert_eq!(ProtocolFeature::first_missing(&tls_only), expected);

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
