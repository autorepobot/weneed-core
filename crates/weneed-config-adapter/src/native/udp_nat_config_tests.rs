// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use serde_json::{Value, json};
use weneed_routing_core::{NativeRouteAction, UdpNatOverride};

use crate::{
    NativeTunUdpNatPlan, NativeTunUdpNatPolicy, TunHostPlatform, UdpAssociationMode,
    parse_native_config_json, parse_native_config_json_for_platform,
};

const TEST_UUID: &str = "b831381d-6324-4d53-ad4f-8cda48b30811";
const TEST_WG_PRIV: &str = "oC7wV1sB7V6xG6u3mW1k7V6xG6u3mW1k7V6xG6u3mVk=";
const TEST_WG_PUB: &str = "2o2H8T2uL2xW2o2H8T2uL2xW2o2H8T2uL2xW2o2H8TU=";

fn tls_server_security() -> Value {
    json!({
        "type": "tls",
        "settings": {
            "certificates": [{
                "cert": "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n",
                "key": "-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n"
            }]
        }
    })
}

fn tls_client_security() -> Value {
    json!({
        "type": "tls",
        "settings": {
            "serverName": "example.test"
        }
    })
}

#[test]
fn physical_ports_and_forwarded_udp_are_independent() {
    use weneed_routing_core::InboundProtocol;

    for (kind, protocol, user, outer_udp) in [
        ("anytls", InboundProtocol::AnyTls, json!({"password":"local"}), false),
        ("trojan", InboundProtocol::Trojan, json!({"password":"local"}), false),
        ("hysteria2", InboundProtocol::Hysteria2, json!({"name":"user","password":"local"}), true),
        ("tuic", InboundProtocol::Tuic, json!({"name":"user","uuid":TEST_UUID,"password":"local"}), true),
    ] {
        for relay in [true, false] {
            let doc = json!({
                "general":{"schema":{"major":1,"minor":0}},
                "inbound":[{
                    "tag":"entry","protocol":kind,
                    "listen":{"address":"127.0.0.1","port":1080},
                    "settings":{"users":[user],"udpRelay":relay},
                    "security":tls_server_security()
                }],
                "outbound":[{"tag":"exit","protocol":"direct"}],
                "route":{"final":"exit"}
            });
            let plan = parse_native_config_json(&doc.to_string()).expect("valid inbound");
            let node = &plan.inbounds()[0];
            let identity = node.descriptor();
            assert_eq!(identity.protocol, Some(protocol), "{kind}");
            assert!(identity.capabilities.tcp, "{kind}");
            assert_eq!(identity.capabilities.udp, relay, "{kind}");
            assert_eq!(node.requires_udp_dispatcher(), relay, "{kind}");
            assert_eq!(super::inbound_detour_source_l4(node), (true, relay), "{kind}");
            assert_eq!(node.has_tcp_listener(), !outer_udp, "{kind}");
            assert_eq!(node.has_udp_listener(), outer_udp, "{kind}");
            let expected = if outer_udp {
                weneed_routing_core::Network::Udp
            } else {
                weneed_routing_core::Network::Tcp
            };
            assert_eq!(
                super::listen::listener_networks(node.protocol(), node.stream()),
                &[expected],
                "{kind}"
            );
        }
    }
}

#[test]
#[allow(clippy::too_many_lines, reason = "defaults.inbound.udpNat inheritance and Rule-4 skip matrix")]
fn defaults_inbound_udp_nat_inheritance_reset_and_rule4_skip() {
    // Global default: ADM / APDF / maxSessions = 128.
    let cfg = json!({
        "general": {
            "schema": {"major": 1, "minor": 0},
            "defaults": {
                "inbound": {
                    "udpNat": {
                        "mapping": "addressDependent",
                        "filtering": "addressAndPortDependent",
                        "maxSessions": 128
                    }
                }
            }
        },
        "inbound": [
            // Inheriting inbounds (all supported UDP-NAT protocols)
            {
                "tag": "tun-inherit",
                "protocol": "tun",
                "settings": {"address": ["198.18.0.1/24"]}
            },
            {
                "tag": "tun-reset",
                "protocol": "tun",
                "settings": {"address": ["198.19.0.1/24"], "udpNat": {}}
            },
            {
                "tag": "tun-override",
                "protocol": "tun",
                "settings": {
                    "address": ["198.20.0.1/24"],
                    "udpNat": {"filtering": "addressDependent"}
                }
            },
            {
                "tag": "tproxy-inherit",
                "protocol": "tproxy",
                "listen": {"address": "127.0.0.1", "port": 21001}
            },
            {
                "tag": "tproxy-reset",
                "protocol": "tproxy",
                "listen": {"address": "127.0.0.1", "port": 21002},
                "settings": {"udpNat": {}}
            },
            {
                "tag": "mixed-inherit",
                "protocol": "mixed",
                "listen": {"address": "127.0.0.1", "port": 21003},
                "settings": {"versions": ["4"]}
            },
            {
                "tag": "vless-inherit",
                "protocol": "vless",
                "listen": {"address": "127.0.0.1", "port": 21004},
                "settings": {"users": [{"uuid": TEST_UUID}]}
            },
            {
                "tag": "vless-reset",
                "protocol": "vless",
                "listen": {"address": "127.0.0.1", "port": 21005},
                "settings": {"users": [{"uuid": TEST_UUID}], "udpNat": {}}
            },
            {
                "tag": "vmess-inherit",
                "protocol": "vmess",
                "listen": {"address": "127.0.0.1", "port": 21006},
                "settings": {"users": [{"uuid": TEST_UUID}]}
            },
            {
                "tag": "trojan-inherit",
                "protocol": "trojan",
                "listen": {"address": "127.0.0.1", "port": 21007},
                "settings": {"users": [{"password": "pw1"}]},
                "security": tls_server_security()
            },
            {
                "tag": "ss-inherit",
                "protocol": "shadowsocks",
                "listen": {"address": "127.0.0.1", "port": 21008},
                "settings": {"method": "aes-128-gcm", "password": "pw1"}
            },
            {
                "tag": "anytls-inherit",
                "protocol": "anytls",
                "listen": {"address": "127.0.0.1", "port": 21009},
                "settings": {"users": [{"password": "pw1"}]},
                "security": tls_server_security()
            },
            {
                "tag": "hy2-inherit",
                "protocol": "hysteria2",
                "listen": {"address": "127.0.0.1", "port": 21010},
                "settings": {"users": [{"name": "u1", "password": "pw1"}]},
                "security": tls_server_security()
            },
            {
                "tag": "tuic-inherit",
                "protocol": "tuic",
                "listen": {"address": "127.0.0.1", "port": 21011},
                "settings": {"users": [{"name": "u1", "uuid": TEST_UUID, "password": "pw1"}]},
                "security": tls_server_security()
            },
            // Non-UDP-NAT inbounds & UDP-disabled inbounds: Iron Law 4 silent skip (no error, no warning!)
            {
                "tag": "http-skip",
                "protocol": "http",
                "listen": {"address": "127.0.0.1", "port": 21012}
            },
            {
                "tag": "direct-skip",
                "protocol": "direct",
                "listen": {"address": "127.0.0.1", "port": 21013},
                "settings": {"overrideTargets": ["127.0.0.1:9999"]}
            },
            {
                "tag": "redirect-skip",
                "protocol": "redirect",
                "listen": {"address": "127.0.0.1", "port": 21014}
            },
            {
                "tag": "dns-skip",
                "protocol": "dns",
                "listen": {"address": "127.0.0.1", "port": 21015}
            },
            {
                "tag": "ss-relay-skip",
                "protocol": "shadowsocks",
                "listen": {"address": "127.0.0.1", "port": 21016},
                "settings": {
                    "method": "2022-blake3-aes-128-gcm",
                    "serverPassword": "AAAAAAAAAAAAAAAAAAAAAA==",
                    "destinations": [{
                        "name": "r1",
                        "password": "BBBBBBBBBBBBBBBBBBBBBA==",
                        "address": "127.0.0.1",
                        "port": 9998
                    }]
                }
            },
            {
                "tag": "tun-no-udp-skip",
                "protocol": "tun",
                "settings": {"address": ["198.21.0.1/24"], "udpEnabled": false}
            },
            {
                "tag": "tproxy-tcp-only-skip",
                "protocol": "tproxy",
                "listen": {"address": "127.0.0.1", "port": 21017, "networks": ["tcp"]}
            },
            {
                "tag": "socks-no-udp-skip",
                "protocol": "socks",
                "listen": {"address": "127.0.0.1", "port": 21018},
                "settings": {"versions": ["5"], "udpRelay": false}
            },
            {
                "tag": "vless-no-udp-skip",
                "protocol": "vless",
                "listen": {"address": "127.0.0.1", "port": 21019},
                "settings": {"users": [{"uuid": TEST_UUID}], "udpRelay": false}
            },
            {
                "tag": "rev-bridge-skip",
                "protocol": "vlessReverse",
                "settings": {"outbound": "rev-vless-out"}
            }
        ],
        "endpoints": [
            {
                "tag": "wg-inherit",
                "type": "wireguard",
                "settings": {
                    "address": ["10.77.0.1/24"],
                    "privateKey": TEST_WG_PRIV,
                    "listen": {"address": "127.0.0.1", "port": 21020},
                    "acceptInbound": true,
                    "peers": [{"publicKey": TEST_WG_PUB, "allowedIps": ["10.77.0.2/32"]}]
                }
            },
            {
                "tag": "wg-reset",
                "type": "wireguard",
                "settings": {
                    "address": ["10.78.0.1/24"],
                    "privateKey": TEST_WG_PRIV,
                    "listen": {"address": "127.0.0.1", "port": 21021},
                    "acceptInbound": true,
                    "udpNat": {},
                    "peers": [{"publicKey": TEST_WG_PUB, "allowedIps": ["10.78.0.2/32"]}]
                }
            },
            {
                "tag": "wg-no-in-skip",
                "type": "wireguard",
                "settings": {
                    "address": ["10.79.0.2/24"],
                    "privateKey": TEST_WG_PRIV,
                    "acceptInbound": false,
                    "peers": [{
                        "publicKey": TEST_WG_PUB,
                        "endpoint": {"address": "127.0.0.1", "port": 51820},
                        "allowedIps": ["0.0.0.0/0"]
                    }]
                }
            }
        ],
        "outbound": [
            {"tag": "direct", "protocol": "direct"},
            {
                "tag": "rev-vless-out",
                "protocol": "vless",
                "server": {"address": "127.0.0.1", "port": 21099},
                "settings": {"uuid": TEST_UUID}
            }
        ],
        "route": {"final": "direct"}
    });

    let plan = parse_native_config_json_for_platform(&cfg.to_string(), None, TunHostPlatform::Linux)
.expect("udpNat inheritance & Rule 4 skip config should parse cleanly");

    let expected_inherited = NativeTunUdpNatPlan {
        mapping: NativeTunUdpNatPolicy::AddressDependent,
        filtering: NativeTunUdpNatPolicy::AddressAndPortDependent,
        max_sessions: Some(128),
    };
    let expected_builtin = NativeTunUdpNatPlan::default();

    // Check TUNs
    let tun_by_tag = |tag: &str| {
        plan.tuns()
            .iter()
            .find(|t| t.tag() == tag)
            .expect("tun tag")
    };
    assert_eq!(tun_by_tag("tun-inherit").udp_nat(), Some(&expected_inherited));
    assert_eq!(tun_by_tag("tun-reset").udp_nat(), Some(&expected_builtin));
    assert_eq!(
        tun_by_tag("tun-override").udp_nat(),
        Some(&NativeTunUdpNatPlan {
            mapping: NativeTunUdpNatPolicy::EndpointIndependent,
            filtering: NativeTunUdpNatPolicy::AddressDependent,
            max_sessions: None,
        })
    );
    assert_eq!(tun_by_tag("tun-no-udp-skip").udp_nat(), None);

    // Check proxy & tproxy inbounds
    let in_by_tag = |tag: &str| {
        plan.inbounds()
            .iter()
            .find(|i| i.tag() == tag)
            .expect("inbound tag")
    };
    for tag in [
        "tproxy-inherit",
        "mixed-inherit",
        "vless-inherit",
        "vmess-inherit",
        "trojan-inherit",
        "ss-inherit",
        "anytls-inherit",
        "hy2-inherit",
        "tuic-inherit",
    ] {
        assert_eq!(
            in_by_tag(tag).protocol().udp_nat(),
            Some(expected_inherited),
            "inbound `{tag}` should inherit general.defaults.inbound.udpNat"
        );
    }
    assert_eq!(
        in_by_tag("tproxy-reset").protocol().udp_nat(),
        Some(expected_builtin)
    );
    assert_eq!(
        in_by_tag("vless-reset").protocol().udp_nat(),
        Some(expected_builtin)
    );
    assert_eq!(
        in_by_tag("socks-no-udp-skip").protocol().udp_nat(),
        Some(expected_builtin)
    );
    assert_eq!(
        in_by_tag("vless-no-udp-skip").protocol().udp_nat(),
        Some(expected_builtin)
    );
    assert_eq!(in_by_tag("ss-relay-skip").protocol().udp_nat(), None);

    // Check WireGuard endpoints
    let wg_by_tag = |tag: &str| {
        plan.wireguard_endpoints()
            .find(|w| w.tag.as_ref() == tag)
            .expect("wg tag")
    };
    assert_eq!(wg_by_tag("wg-inherit").settings.udp_nat, Some(expected_inherited));
    assert_eq!(wg_by_tag("wg-reset").settings.udp_nat, Some(expected_builtin));
    assert_eq!(wg_by_tag("wg-no-in-skip").settings.udp_nat, None);

    // Iron Law 4: NO warnings about udpNat from silent skip on any skipped inbound/endpoint!
    let udp_nat_warnings: Vec<_> = plan
        .warnings()
        .iter()
        .filter(|w| w.message.contains("udpNat") || w.path.contains("udpNat"))
        .collect();
    assert!(
        udp_nat_warnings.is_empty(),
        "Rule 4 silent skip must emit zero udpNat warnings, got: {udp_nat_warnings:?}"
    );
}

#[test]
#[allow(clippy::too_many_lines, reason = "UDP-inactive inbound udpNat warnings and Shadowsocks relay error matrix")]
fn explicit_udp_nat_on_udp_inactive_inbounds_warns_and_ignores_and_ss_relay_errors() {
    // 1. Explicit udpNat on UDP-inactive inbounds/endpoints produces warning and is ignored.
    let cfg = json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "inbound": [
            {
                "tag": "tun-off",
                "protocol": "tun",
                "settings": {
                    "address": ["198.18.0.1/24"],
                    "udpEnabled": false,
                    "udpNat": {"mapping": "addressDependent"}
                }
            },
            {
                "tag": "tproxy-tcp",
                "protocol": "tproxy",
                "listen": {"address": "127.0.0.1", "port": 21101, "networks": ["tcp"]},
                "settings": {
                    "udpNat": {"mapping": "addressDependent"}
                }
            },
            {
                "tag": "socks-off",
                "protocol": "socks",
                "listen": {"address": "127.0.0.1", "port": 21102},
                "settings": {
                    "versions": ["5"],
                    "udpRelay": false,
                    "udpNat": {"mapping": "addressDependent"}
                }
            },
            {
                "tag": "socks-v4",
                "protocol": "socks",
                "listen": {"address": "127.0.0.1", "port": 21103},
                "settings": {
                    "versions": ["4"],
                    "udpNat": {"mapping": "addressDependent"}
                }
            },
            {
                "tag": "mixed-off",
                "protocol": "mixed",
                "listen": {"address": "127.0.0.1", "port": 21104},
                "settings": {
                    "udpRelay": false,
                    "udpNat": {"mapping": "addressDependent"}
                }
            },
            {
                "tag": "vless-off",
                "protocol": "vless",
                "listen": {"address": "127.0.0.1", "port": 21105},
                "settings": {
                    "users": [{"uuid": TEST_UUID}],
                    "udpRelay": false,
                    "udpNat": {"mapping": "addressDependent"}
                }
            },
            {
                "tag": "vmess-off",
                "protocol": "vmess",
                "listen": {"address": "127.0.0.1", "port": 21106},
                "settings": {
                    "users": [{"uuid": TEST_UUID}],
                    "udpRelay": false,
                    "udpNat": {"mapping": "addressDependent"}
                }
            },
            {
                "tag": "trojan-off",
                "protocol": "trojan",
                "listen": {"address": "127.0.0.1", "port": 21107},
                "settings": {
                    "users": [{"password": "pw"}],
                    "udpRelay": false,
                    "udpNat": {"mapping": "addressDependent"}
                },
                "security": tls_server_security()
            },
            {
                "tag": "ss-off",
                "protocol": "shadowsocks",
                "listen": {"address": "127.0.0.1", "port": 21108},
                "settings": {
                    "method": "aes-128-gcm",
                    "password": "pw",
                    "udpRelay": false,
                    "udpNat": {"mapping": "addressDependent"}
                }
            },
            {
                "tag": "anytls-off",
                "protocol": "anytls",
                "listen": {"address": "127.0.0.1", "port": 21109},
                "settings": {
                    "users": [{"password": "pw"}],
                    "udpRelay": false,
                    "udpNat": {"mapping": "addressDependent"}
                },
                "security": tls_server_security()
            },
            {
                "tag": "hy2-off",
                "protocol": "hysteria2",
                "listen": {"address": "127.0.0.1", "port": 21110},
                "settings": {
                    "users": [{"name": "u1", "password": "pw"}],
                    "udpRelay": false,
                    "udpNat": {"mapping": "addressDependent"}
                },
                "security": tls_server_security()
            },
            {
                "tag": "tuic-off",
                "protocol": "tuic",
                "listen": {"address": "127.0.0.1", "port": 21111},
                "settings": {
                    "users": [{"name": "u1", "uuid": TEST_UUID, "password": "pw"}],
                    "udpRelay": false,
                    "udpNat": {"mapping": "addressDependent"}
                },
                "security": tls_server_security()
            }
        ],
        "endpoints": [
            {
                "tag": "wg-off",
                "type": "wireguard",
                "settings": {
                    "address": ["10.80.0.2/24"],
                    "privateKey": TEST_WG_PRIV,
                    "acceptInbound": false,
                    "udpNat": {"mapping": "addressDependent"},
                    "peers": [{
                        "publicKey": TEST_WG_PUB,
                        "endpoint": {"address": "127.0.0.1", "port": 51820},
                        "allowedIps": ["0.0.0.0/0"]
                    }]
                }
            }
        ],
        "outbound": [{"tag": "direct", "protocol": "direct"}],
        "route": {"final": "direct"}
    });

    let plan = parse_native_config_json_for_platform(&cfg.to_string(), None, TunHostPlatform::Linux)
        .expect("UDP-inactive explicit udpNat should warn, not fail");
    let udp_nat_warnings: Vec<_> = plan
        .warnings()
        .iter()
        .filter(|w| w.path.contains("udpNat"))
        .collect();
    assert_eq!(
        udp_nat_warnings.len(),
        13,
        "expected exactly 13 udpNat warnings (12 inbounds + 1 wireguard endpoint), got: {udp_nat_warnings:?}"
    );
    assert_eq!(plan.tuns()[0].udp_nat(), None);
    for inbound in plan.inbounds() {
        assert_eq!(
            inbound.protocol().udp_nat(),
            Some(NativeTunUdpNatPlan::default()),
            "inactive inbound `{}` should ignore explicit udpNat and keep default",
            inbound.tag()
        );
    }

    // 2. Shadowsocks destinations[] relay mode forbids explicit udpNat with a hard ConfigError!
    let ss_relay_err_cfg = json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "inbound": [{
            "tag": "ss-relay",
            "protocol": "shadowsocks",
            "listen": {"address": "127.0.0.1", "port": 21120},
            "settings": {
                "method": "2022-blake3-aes-128-gcm",
                "serverPassword": "AAAAAAAAAAAAAAAAAAAAAA==",
                "destinations": [{
                    "name": "r1",
                    "password": "BBBBBBBBBBBBBBBBBBBBBA==",
                    "address": "127.0.0.1",
                    "port": 9998
                }],
                "udpNat": {"mapping": "endpointIndependent"}
            }
        }],
        "outbound": [{"tag": "direct", "protocol": "direct"}],
        "route": {"final": "direct"}
    });
    let err = parse_native_config_json(&ss_relay_err_cfg.to_string()).unwrap_err();
    assert!(
        err.path().contains("udpNat") || err.to_string().contains("udpNat"),
        "expected udpNat error for shadowsocks relay mode, got: {err}"
    );

    // 3. Invalid values in udpNat fail even when UDP is disabled.
    let bad_val_cfg = json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "inbound": [{
            "tag": "vless-bad",
            "protocol": "vless",
            "listen": {"address": "127.0.0.1", "port": 21121},
            "settings": {
                "users": [{"uuid": TEST_UUID}],
                "udpRelay": false,
                "udpNat": {"mapping": "bogus"}
            }
        }],
        "outbound": [{"tag": "direct", "protocol": "direct"}],
        "route": {"final": "direct"}
    });
    assert!(parse_native_config_json(&bad_val_cfg.to_string()).is_err());

    // 4. Negative maxSessions in general.defaults.inbound.udpNat fails.
    let neg_cfg = json!({
        "general": {
            "schema": {"major": 1, "minor": 0},
            "defaults": {"inbound": {"udpNat": {"maxSessions": -1}}}
        },
        "outbound": [{"tag": "direct", "protocol": "direct"}],
        "route": {"final": "direct"}
    });
    assert!(parse_native_config_json(&neg_cfg.to_string()).is_err());
}

#[test]
#[allow(clippy::too_many_lines, reason = "route setOptions and bypass udpNat validation matrix")]
fn route_set_options_and_bypass_udp_nat_validation() {
    // Valid route / setOptions / bypass-with-outbound partial udpNat overrides.
    let ok_cfg = json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "inbound": [{
            "tag": "tun-in",
            "protocol": "tun",
            "settings": {"address": ["198.18.0.1/24"]}
        }],
        "outbound": [{"tag": "direct", "protocol": "direct"}],
        "route": {
            "rules": [
                {
                    "when": {"network": ["udp"]},
                    "action": {
                        "type": "setOptions",
                        "udpNat": {"mapping": "addressDependent"}
                    }
                },
                {
                    "when": {"dstPort": [3478]},
                    "action": {
                        "type": "route",
                        "outbound": "direct",
                        "udpNat": {"filtering": "addressAndPortDependent"}
                    }
                },
                {
                    "when": {"dstPort": [8443]},
                    "action": {
                        "type": "bypass",
                        "outbound": "direct",
                        "udpNat": {
                            "mapping": "addressAndPortDependent",
                            "filtering": "addressAndPortDependent"
                        }
                    }
                }
            ],
            "final": "direct"
        }
    });
    let plan = parse_native_config_json(&ok_cfg.to_string()).expect("valid route udpNat");
    let rules = plan.routing().unwrap().native_rules().unwrap();
    let mut set_opts_found = false;
    let mut route_found = false;
    let mut bypass_found = false;
    for rule in rules {
        match &rule.action {
            NativeRouteAction::SetOptions(opts)
                if opts.udp_nat
                    == Some(UdpNatOverride {
                        mapping: Some(NativeTunUdpNatPolicy::AddressDependent),
                        filtering: None,
                    }) =>
            {
                set_opts_found = true;
            }
            NativeRouteAction::Outbound { options, .. }
                if options.udp_nat
                    == Some(UdpNatOverride {
                        mapping: None,
                        filtering: Some(NativeTunUdpNatPolicy::AddressAndPortDependent),
                    }) =>
            {
                route_found = true;
            }
            NativeRouteAction::Outbound { options, .. }
                if options.udp_nat
                    == Some(UdpNatOverride {
                        mapping: Some(NativeTunUdpNatPolicy::AddressAndPortDependent),
                        filtering: Some(NativeTunUdpNatPolicy::AddressAndPortDependent),
                    }) =>
            {
                bypass_found = true;
            }
            _ => {}
        }
    }
    assert!(set_opts_found, "missing setOptions udpNat rule in {rules:?}");
    assert!(route_found, "missing route udpNat rule in {rules:?}");
    assert!(bypass_found, "missing bypass udpNat rule in {rules:?}");

    // Invalid route udpNat cases:
    let bad_rules = [
        // Empty {} on route
        json!({"action": {"type": "route", "outbound": "direct", "udpNat": {}}}),
        // Empty {} on setOptions
        json!({"action": {"type": "setOptions", "udpNat": {}}}),
        // maxSessions forbidden on route
        json!({"action": {"type": "route", "outbound": "direct", "udpNat": {"mapping": "endpointIndependent", "maxSessions": 64}}}),
        // maxSessions forbidden on setOptions
        json!({"action": {"type": "setOptions", "udpNat": {"maxSessions": 0}}}),
        // Unknown mapping value
        json!({"action": {"type": "route", "outbound": "direct", "udpNat": {"mapping": "fullCone"}}}),
        // bypass without outbound forbids udpNat
        json!({"action": {"type": "bypass", "udpNat": {"mapping": "addressAndPortDependent"}}}),
    ];
    for (idx, rule) in bad_rules.iter().enumerate() {
        let cfg = json!({
            "general": {"schema": {"major": 1, "minor": 0}},
            "inbound": [{
                "tag": "tun-in",
                "protocol": "tun",
                "settings": {"address": ["198.18.0.1/24"]}
            }],
            "outbound": [{"tag": "direct", "protocol": "direct"}],
            "route": {"rules": [rule], "final": "direct"}
        });
        assert!(
            parse_native_config_json(&cfg.to_string()).is_err(),
            "bad route rule #{idx} should have been rejected: {rule}"
        );
    }
}

#[test]
#[allow(clippy::too_many_lines, reason = "forward proxy outbound udpAssociationMode matrix")]
fn forward_proxy_outbounds_udp_association_mode_matrix() {
    // 1. All 8 forward proxy outbounds support auto / perDomain / perTarget + default auto.
    let ok_cfg = json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "inbound": [{
            "tag": "rev-in",
            "protocol": "vlessReverse",
            "settings": {"outbound": "vless-rev-out"}
        }],
        "outbound": [
            {"tag": "direct", "protocol": "direct"},
            {
                "tag": "socks-default",
                "protocol": "socks",
                "server": {"address": "127.0.0.1", "port": 22001},
                "settings": {"version": "5"}
            },
            {
                "tag": "socks-pd",
                "protocol": "socks",
                "server": {"address": "127.0.0.1", "port": 22002},
                "settings": {"version": "5", "udpAssociationMode": "perDomain"}
            },
            {
                "tag": "vless-pt",
                "protocol": "vless",
                "server": {"address": "127.0.0.1", "port": 22003},
                "settings": {"uuid": TEST_UUID, "udpAssociationMode": "perTarget"}
            },
            {
                "tag": "vmess-pd",
                "protocol": "vmess",
                "server": {"address": "127.0.0.1", "port": 22004},
                "settings": {"uuid": TEST_UUID, "udpAssociationMode": "perDomain"}
            },
            {
                "tag": "trojan-pd",
                "protocol": "trojan",
                "server": {"address": "127.0.0.1", "port": 22005},
                "settings": {"password": "pw", "udpAssociationMode": "perDomain"},
                "security": tls_client_security()
            },
            {
                "tag": "ss-pt",
                "protocol": "shadowsocks",
                "server": {"address": "127.0.0.1", "port": 22006},
                "settings": {"method": "aes-128-gcm", "password": "pw", "udpAssociationMode": "perTarget"}
            },
            {
                "tag": "anytls-pd",
                "protocol": "anytls",
                "server": {"address": "127.0.0.1", "port": 22007},
                "settings": {"password": "pw", "udpAssociationMode": "perDomain"},
                "security": tls_client_security()
            },
            {
                "tag": "hy2-auto",
                "protocol": "hysteria2",
                "server": {"address": "127.0.0.1", "port": 22008},
                "settings": {"password": "pw", "udpAssociationMode": "auto"},
                "security": tls_client_security()
            },
            {
                "tag": "tuic-pt",
                "protocol": "tuic",
                "server": {"address": "127.0.0.1", "port": 22009},
                "settings": {"uuid": TEST_UUID, "password": "pw", "udpAssociationMode": "perTarget"},
                "security": tls_client_security()
            },
            // Bound by vlessReverse inbound: explicit udpAssociationMode must warn & ignore -> Auto!
            {
                "tag": "vless-rev-out",
                "protocol": "vless",
                "server": {"address": "127.0.0.1", "port": 22010},
                "settings": {"uuid": TEST_UUID, "udpAssociationMode": "perDomain"}
            }
        ],
        "route": {"final": "direct"}
    });
    let plan = parse_native_config_json(&ok_cfg.to_string()).expect("valid udpAssociationMode");
    let mode_of = |tag: &str| {
        plan.outbounds()
            .iter()
            .find(|o| o.tag() == tag)
            .expect("outbound tag")
            .protocol()
            .udp_association_mode()
    };
    assert_eq!(mode_of("socks-default"), UdpAssociationMode::Auto);
    assert_eq!(mode_of("socks-pd"), UdpAssociationMode::PerDomain);
    assert_eq!(mode_of("vless-pt"), UdpAssociationMode::PerTarget);
    assert_eq!(mode_of("vmess-pd"), UdpAssociationMode::PerDomain);
    assert_eq!(mode_of("trojan-pd"), UdpAssociationMode::PerDomain);
    assert_eq!(mode_of("ss-pt"), UdpAssociationMode::PerTarget);
    assert_eq!(mode_of("anytls-pd"), UdpAssociationMode::PerDomain);
    assert_eq!(mode_of("hy2-auto"), UdpAssociationMode::Auto);
    assert_eq!(mode_of("tuic-pt"), UdpAssociationMode::PerTarget);
    assert_eq!(
        mode_of("vless-rev-out"),
        UdpAssociationMode::Auto,
        "vlessReverse-bound vless must ignore explicit udpAssociationMode"
    );
    assert!(
        plan.warnings()
            .iter()
            .any(|w| w.message.contains("udpAssociationMode")),
        "expected startup warning for vlessReverse-bound vless udpAssociationMode, got: {:?}",
        plan.warnings()
    );

    // 2. Hard errors: unknown value, general.defaults.outbound.udpAssociationMode,
    //    udpRelay: false, socks v4/v4a.
    let bad_configs = [
        // Unknown enum value
        json!({
            "general": {"schema": {"major": 1, "minor": 0}},
            "outbound": [{
                "tag": "t",
                "protocol": "trojan",
                "server": {"address": "127.0.0.1", "port": 22011},
                "settings": {"password": "pw", "udpAssociationMode": "perFlow"},
                "security": tls_client_security()
            }],
            "route": {"final": "t"}
        }),
        // Forbidden in general.defaults.outbound
        json!({
            "general": {
                "schema": {"major": 1, "minor": 0},
                "defaults": {"outbound": {"udpAssociationMode": "perDomain"}}
            },
            "outbound": [{"tag": "direct", "protocol": "direct"}],
            "route": {"final": "direct"}
        }),
        // udpRelay: false + explicit udpAssociationMode (trojan)
        json!({
            "general": {"schema": {"major": 1, "minor": 0}},
            "outbound": [{
                "tag": "t",
                "protocol": "trojan",
                "server": {"address": "127.0.0.1", "port": 22012},
                "settings": {"password": "pw", "udpRelay": false, "udpAssociationMode": "perDomain"},
                "security": tls_client_security()
            }],
            "route": {"final": "t"}
        }),
        // udpRelay: false + explicit udpAssociationMode (shadowsocks)
        json!({
            "general": {"schema": {"major": 1, "minor": 0}},
            "outbound": [{
                "tag": "ss",
                "protocol": "shadowsocks",
                "server": {"address": "127.0.0.1", "port": 22013},
                "settings": {"method": "aes-128-gcm", "password": "pw", "udpRelay": false, "udpAssociationMode": "perTarget"}
            }],
            "route": {"final": "ss"}
        }),
        // udpRelay: false + explicit udpAssociationMode (vless)
        json!({
            "general": {"schema": {"major": 1, "minor": 0}},
            "outbound": [{
                "tag": "vl",
                "protocol": "vless",
                "server": {"address": "127.0.0.1", "port": 22014},
                "settings": {"uuid": TEST_UUID, "udpRelay": false, "udpAssociationMode": "auto"}
            }],
            "route": {"final": "vl"}
        }),
        // udpRelay: false + explicit udpAssociationMode (vmess)
        json!({
            "general": {"schema": {"major": 1, "minor": 0}},
            "outbound": [{
                "tag": "vm",
                "protocol": "vmess",
                "server": {"address": "127.0.0.1", "port": 22015},
                "settings": {"uuid": TEST_UUID, "udpRelay": false, "udpAssociationMode": "auto"}
            }],
            "route": {"final": "vm"}
        }),
        // udpRelay: false + explicit udpAssociationMode (anytls)
        json!({
            "general": {"schema": {"major": 1, "minor": 0}},
            "outbound": [{
                "tag": "at",
                "protocol": "anytls",
                "server": {"address": "127.0.0.1", "port": 22016},
                "settings": {"password": "pw", "udpRelay": false, "udpAssociationMode": "perDomain"},
                "security": tls_client_security()
            }],
            "route": {"final": "at"}
        }),
        // udpRelay: false + explicit udpAssociationMode (hysteria2)
        json!({
            "general": {"schema": {"major": 1, "minor": 0}},
            "outbound": [{
                "tag": "h2",
                "protocol": "hysteria2",
                "server": {"address": "127.0.0.1", "port": 22017},
                "settings": {"password": "pw", "udpRelay": false, "udpAssociationMode": "perTarget"},
                "security": tls_client_security()
            }],
            "route": {"final": "h2"}
        }),
        // udpRelay: false + explicit udpAssociationMode (tuic)
        json!({
            "general": {"schema": {"major": 1, "minor": 0}},
            "outbound": [{
                "tag": "tc",
                "protocol": "tuic",
                "server": {"address": "127.0.0.1", "port": 22018},
                "settings": {"uuid": TEST_UUID, "password": "pw", "udpRelay": false, "udpAssociationMode": "perDomain"},
                "security": tls_client_security()
            }],
            "route": {"final": "tc"}
        }),
        // socks version 4 + explicit udpAssociationMode
        json!({
            "general": {"schema": {"major": 1, "minor": 0}},
            "outbound": [{
                "tag": "sk4",
                "protocol": "socks",
                "server": {"address": "127.0.0.1", "port": 22019},
                "settings": {"version": "4", "udpAssociationMode": "perDomain"}
            }],
            "route": {"final": "sk4"}
        }),
        // socks version 4a + explicit udpAssociationMode
        json!({
            "general": {"schema": {"major": 1, "minor": 0}},
            "outbound": [{
                "tag": "sk4a",
                "protocol": "socks",
                "server": {"address": "127.0.0.1", "port": 22020},
                "settings": {"version": "4a", "udpAssociationMode": "perTarget"}
            }],
            "route": {"final": "sk4a"}
        }),
        // socks version 5 + udpRelay: false + explicit udpAssociationMode
        json!({
            "general": {"schema": {"major": 1, "minor": 0}},
            "outbound": [{
                "tag": "sk5",
                "protocol": "socks",
                "server": {"address": "127.0.0.1", "port": 22021},
                "settings": {"version": "5", "udpRelay": false, "udpAssociationMode": "auto"}
            }],
            "route": {"final": "sk5"}
        }),
    ];
    for (idx, cfg) in bad_configs.iter().enumerate() {
        assert!(
            parse_native_config_json(&cfg.to_string()).is_err(),
            "bad udpAssociationMode config #{idx} should have been rejected: {cfg}"
        );
    }
}
