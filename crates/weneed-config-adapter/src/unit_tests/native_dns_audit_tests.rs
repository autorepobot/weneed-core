// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::net::{IpAddr, Ipv4Addr, SocketAddr};

use serde_json::json;

use super::peer::{
    LocalDnsIngressEndpoint, LocalDnsIngressEntry, LocalDnsIngressProtocol, LocalDnsSniFilter,
    LocalDnsIngressSnapshot, NativeRemoteDnsDialPlan, static_self_loop_error_with_ingress,
};
use super::{NativeDnsServer, parse};
use crate::native::api::canonical_unix_socket_key;
use crate::native::sni_router::SniPattern;
use crate::{
    AddressPlan, TunHostPlatform, parse_native_config_json,
    parse_native_config_json_for_platform,
};

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "covers full B-01 positive opt-out matrix and negative conflict cases in one table"
)]
fn b01_dns_dial_rejects_auto_detect_with_netns_and_allows_default_network_selection_opt_out() {
    let base_in = json!([{
        "tag": "s",
        "protocol": "socks",
        "listen": {"address": "127.0.0.1", "port": 18951},
        "settings": {"versions": ["5"], "udpRelay": false}
    }]);

    // Negative: same-level autoDetectInterface: true + netns must be rejected.
    let bad_cfg = json!({
        "general": {
            "schema": {"major": 1, "minor": 0},
            "networkNamespaces": [{"tag": "ns1", "type": "existing", "settings": {"path": "/run/netns/ns1"}}]
        },
        "inbound": base_in,
        "outbound": [{"tag": "direct", "protocol": "direct"}],
        "dns": {
            "resolvers": [{
                "tag": "r",
                "type": "udp",
                "server": {"address": "1.1.1.1"},
                "dial": {"autoDetectInterface": true, "netns": "ns1"}
            }],
            "final": "r"
        },
        "route": {"final": "direct"}
    });
    let err = parse_native_config_json_for_platform(
        &bad_cfg.to_string(),
        None,
        TunHostPlatform::Linux,
    )
    .expect_err("autoDetectInterface: true + netns on DNS resolver must fail");
    assert!(err.to_string().contains("autoDetectInterface"), "{err}");

    // Positive: explicit networkSelection: {"strategy": "default"} opt-out allowed with
    // bindInterface, netns, bindAddress4, autoDetectInterface, and FreeBSD routingTable.
    for (platform, dial) in [
        (
            TunHostPlatform::Linux,
            json!({"bindInterface": "eth0", "networkSelection": {"strategy": "default"}}),
        ),
        (
            TunHostPlatform::Linux,
            json!({"netns": "ns1", "networkSelection": {"strategy": "default"}}),
        ),
        (
            TunHostPlatform::Linux,
            json!({"bindAddress4": "192.0.2.10", "networkSelection": {"strategy": "default"}}),
        ),
        (
            TunHostPlatform::Linux,
            json!({"autoDetectInterface": true, "networkSelection": {"strategy": "default"}}),
        ),
        (
            TunHostPlatform::FreeBsd,
            json!({"routingTable": 1, "networkSelection": {"strategy": "default"}}),
        ),
    ] {
        let mut general_cfg = json!({"schema": {"major": 1, "minor": 0}});
        if platform == TunHostPlatform::Linux {
            general_cfg["networkNamespaces"] =
                json!([{"tag": "ns1", "type": "existing", "settings": {"path": "/run/netns/ns1"}}]);
        }
        let ok_cfg = json!({
            "general": general_cfg,
            "inbound": base_in,
            "outbound": [{"tag": "direct", "protocol": "direct"}],
            "dns": {
                "resolvers": [{
                    "tag": "r",
                    "type": "udp",
                    "server": {"address": "1.1.1.1"},
                    "dial": dial
                }],
                "final": "r"
            },
            "route": {"final": "direct"}
        });
        parse_native_config_json_for_platform(&ok_cfg.to_string(), None, platform)
            .unwrap_or_else(|e| panic!("expected default networkSelection opt-out to succeed on {platform:?}: {e}"));
    }

    // Negative: non-default networkSelection (fallback) still conflicts with bindInterface/netns.
    let bad_fallback = json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "inbound": base_in,
        "outbound": [{"tag": "direct", "protocol": "direct"}],
        "dns": {
            "resolvers": [{
                "tag": "r",
                "type": "udp",
                "server": {"address": "1.1.1.1"},
                "dial": {
                    "bindInterface": "eth0",
                    "networkSelection": {"strategy": "fallback", "types": ["wifi"]}
                }
            }],
            "final": "r"
        },
        "route": {"final": "direct"}
    });
    assert!(
        parse_native_config_json_for_platform(
            &bad_fallback.to_string(),
            None,
            TunHostPlatform::Linux
        )
        .is_err()
    );
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "verifies A-42 static self-loop matrix across Unix/abstract sockets, netns, sniRouter SNI rules, DoH paths, and dualStack"
)]
fn a42_static_self_loop_detects_unix_path_and_discriminates_protocol_sni_and_doh_path() {
    let unix_server = |path: &str, netns: Option<&str>| {
        let mut dial = NativeRemoteDnsDialPlan::default();
        dial.outbound.netns = netns.map(Box::<str>::from);
        NativeDnsServer {
            address: AddressPlan::Ip(IpAddr::V4(Ipv4Addr::LOCALHOST)),
            port: 0,
            unix_path: Some(path.into()),
            bootstrap: None,
            detour: None,
            detour_index: None,
            detour_path: None,
            routing_table: None,
            dial,
        }
    };
    let ip_server = |ip: &str, port: u16| NativeDnsServer {
        address: AddressPlan::Ip(ip.parse().unwrap()),
        port,
        unix_path: None,
        bootstrap: None,
        detour: None,
        detour_index: None,
        detour_path: None,
        routing_table: None,
        dial: NativeRemoteDnsDialPlan::default(),
    };

    let entries = vec![
        // Local filesystem Unix DoH inbound on /dns-query
        LocalDnsIngressEntry {
            endpoint: LocalDnsIngressEndpoint::Unix {
                canonical_key: canonical_unix_socket_key("/run/weneed-doh.sock", false)
                    .into_boxed_slice(),
                is_abstract: false,
                netns: None,
            },
            protocol: LocalDnsIngressProtocol::Doh {
                path: "/dns-query".into(),
                tls: false,
            },
            sni_filter: LocalDnsSniFilter::Any,
        },
        // Local abstract Unix DoT inbound in netns "ns1"
        LocalDnsIngressEntry {
            endpoint: LocalDnsIngressEndpoint::Unix {
                canonical_key: canonical_unix_socket_key("@weneed-dot", true)
                    .into_boxed_slice(),
                is_abstract: true,
                netns: Some("ns1".into()),
            },
            protocol: LocalDnsIngressProtocol::Dot,
            sni_filter: LocalDnsSniFilter::Any,
        },
        // sniRouter on 127.0.0.1:8443 forwarding dns.local.example -> DoT, other SNIs external
        LocalDnsIngressEntry {
            endpoint: LocalDnsIngressEndpoint::Ip {
                address: "127.0.0.1:8443".parse::<SocketAddr>().unwrap(),
                dual_stack: false,
                netns: None,
            },
            protocol: LocalDnsIngressProtocol::Dot,
            sni_filter: LocalDnsSniFilter::Matches(Box::new([SniPattern::Exact(
                "dns.local.example".into(),
            )])),
        },
        // sniRouter on 127.0.0.1:8444 with default -> DoH(/dns-query) excluding ext.example
        LocalDnsIngressEntry {
            endpoint: LocalDnsIngressEndpoint::Ip {
                address: "127.0.0.1:8444".parse::<SocketAddr>().unwrap(),
                dual_stack: false,
                netns: None,
            },
            protocol: LocalDnsIngressProtocol::Doh {
                path: "/dns-query".into(),
                tls: true,
            },
            sni_filter: LocalDnsSniFilter::DefaultExcluding(Box::new([SniPattern::Exact(
                "ext.example".into(),
            )])),
        },
        // Pure-IPv6 non-dualStack [::]:5353 UDP DNS inbound
        LocalDnsIngressEntry {
            endpoint: LocalDnsIngressEndpoint::Ip {
                address: "[::]:5353".parse::<SocketAddr>().unwrap(),
                dual_stack: false,
                netns: None,
            },
            protocol: LocalDnsIngressProtocol::PlainUdp,
            sni_filter: LocalDnsSniFilter::Any,
        },
    ];

    let ingress = LocalDnsIngressSnapshot {
        local_endpoints: &[],
        tun_overlays: &[],
        structured_entries: &entries,
    };

    // 1. Unix DoH exact path loops; different path or different socket does NOT loop.
    assert!(static_self_loop_error_with_ingress(
        0,
        &unix_server("/run/weneed-doh.sock", None),
        "http",
        Some("/dns-query"),
        None,
        &ingress,
    )
    .is_some());
    assert!(static_self_loop_error_with_ingress(
        0,
        &unix_server("/run/weneed-doh.sock", None),
        "http",
        Some("/other-path"),
        None,
        &ingress,
    )
    .is_none());
    assert!(static_self_loop_error_with_ingress(
        0,
        &unix_server("/run/external-unbound.sock", None),
        "http",
        Some("/dns-query"),
        None,
        &ingress,
    )
    .is_none());

    // 2. Abstract Unix DoT loops in same netns ("ns1"), allowed in different netns or @@name.
    assert!(static_self_loop_error_with_ingress(
        0,
        &unix_server("@weneed-dot", Some("ns1")),
        "tls",
        None,
        Some("dot.test"),
        &ingress,
    )
    .is_some());
    assert!(static_self_loop_error_with_ingress(
        0,
        &unix_server("@weneed-dot", None),
        "tls",
        None,
        Some("dot.test"),
        &ingress,
    )
    .is_none());
    assert!(static_self_loop_error_with_ingress(
        0,
        &unix_server("@@weneed-dot", Some("ns1")),
        "tls",
        None,
        Some("dot.test"),
        &ingress,
    )
    .is_none());

    // 3. sniRouter SNI discrimination: matching SNI loops, external SNI passes, wrong protocol passes.
    assert!(static_self_loop_error_with_ingress(
        0,
        &ip_server("127.0.0.1", 8443),
        "tls",
        None,
        Some("DNS.LOCAL.EXAMPLE."),
        &ingress,
    )
    .is_some());
    assert!(static_self_loop_error_with_ingress(
        0,
        &ip_server("127.0.0.1", 8443),
        "tls",
        None,
        Some("external.example"),
        &ingress,
    )
    .is_none());
    assert!(static_self_loop_error_with_ingress(
        0,
        &ip_server("127.0.0.1", 8443),
        "https",
        Some("/dns-query"),
        Some("dns.local.example"),
        &ingress,
    )
    .is_none());

    // 4. sniRouter default excluding ext.example -> DoH(/dns-query).
    assert!(static_self_loop_error_with_ingress(
        0,
        &ip_server("127.0.0.1", 8444),
        "https",
        Some("/dns-query"),
        Some("ext.example"),
        &ingress,
    )
    .is_none());
    assert!(static_self_loop_error_with_ingress(
        0,
        &ip_server("127.0.0.1", 8444),
        "https",
        Some("/dns-query"),
        Some("other.example"),
        &ingress,
    )
    .is_some());
    assert!(static_self_loop_error_with_ingress(
        0,
        &ip_server("127.0.0.1", 8444),
        "https",
        Some("/different-path"),
        Some("other.example"),
        &ingress,
    )
    .is_none());

    // 5. Protocol & dualStack discrimination on [::]:5353 (dualStack=false, PlainUdp).
    assert!(static_self_loop_error_with_ingress(
        0,
        &ip_server("::1", 5353),
        "udp",
        None,
        None,
        &ingress,
    )
    .is_some());
    assert!(static_self_loop_error_with_ingress(
        0,
        &ip_server("127.0.0.1", 5353),
        "udp",
        None,
        None,
        &ingress,
    )
    .is_none());
    assert!(static_self_loop_error_with_ingress(
        0,
        &ip_server("::1", 5353),
        "tcp",
        None,
        None,
        &ingress,
    )
    .is_none());

    // 6. Unix-only structured_entries must NOT suppress legacy local_endpoints IP fallback.
    let unix_only = &entries[..2];
    let legacy_ip = ["127.0.0.1:15353".parse::<SocketAddr>().unwrap()];
    let legacy_ingress = LocalDnsIngressSnapshot {
        local_endpoints: &legacy_ip,
        tun_overlays: &[],
        structured_entries: unix_only,
    };
    assert!(static_self_loop_error_with_ingress(
        0,
        &ip_server("127.0.0.1", 15353),
        "udp",
        None,
        None,
        &legacy_ingress,
    )
    .is_some());
}

#[test]
fn c12_dns_ddr_dead_rule_check_excludes_respond_action() {
    // 1. A DDR `respond` rule placed AFTER an unconditional catch-all rule MUST emit
    //    an unreachable dead-rule warning (because DDR pre-gate does not accept `respond`).
    let cfg = json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "inbound": [{
            "tag": "s",
            "protocol": "socks",
            "listen": {"address": "127.0.0.1", "port": 18952},
            "settings": {"versions": ["5"], "udpRelay": false}
        }],
        "outbound": [{"tag": "direct", "protocol": "direct"}],
        "dns": {
            "resolvers": [{"tag": "r", "type": "udp", "server": {"address": "1.1.1.1"}}],
            "rules": [
                {"action": {"type": "evaluate", "resolver": "r", "resultTag": "e1"}},
                {"action": {"type": "route", "resolver": "r"}},
                {
                    "when": {"domain": ["_dns.resolver.arpa"]},
                    "action": {"type": "respond", "resultTag": "e1"}
                }
            ],
            "final": "r"
        },
        "route": {"final": "direct"}
    });
    let plan = parse_native_config_json(&cfg.to_string()).unwrap();
    assert!(
        plan.warnings().iter().any(|w| {
            w.path == "$.dns.rules[2]" && w.message.contains("unreachable")
        }),
        "expected DDR respond rule after catch-all to warn as unreachable, got {:?}",
        plan.warnings()
    );

    // 2. Conversely, a DDR `respond` rule before a real DDR `reject` rule must NOT
    //    falsely mark the real DDR `reject` rule as unreachable!
    let cfg2 = json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "inbound": [{
            "tag": "s",
            "protocol": "socks",
            "listen": {"address": "127.0.0.1", "port": 18953},
            "settings": {"versions": ["5"], "udpRelay": false}
        }],
        "outbound": [{"tag": "direct", "protocol": "direct"}],
        "dns": {
            "resolvers": [{"tag": "r", "type": "udp", "server": {"address": "1.1.1.1"}}],
            "rules": [
                {"action": {"type": "evaluate", "resolver": "r", "resultTag": "e1"}},
                {
                    "when": {"domain": ["_dns.resolver.arpa"]},
                    "action": {"type": "respond", "resultTag": "e1"}
                },
                {
                    "when": {"domain": ["_dns.resolver.arpa"]},
                    "action": {"type": "reject", "method": "rcode", "rcode": "nodata"}
                }
            ],
            "final": "r"
        },
        "route": {"final": "direct"}
    });
    let plan2 = parse_native_config_json(&cfg2.to_string()).unwrap();
    assert!(
        !plan2
            .warnings()
            .iter()
            .any(|w| w.message.contains("DDR rule is unreachable")),
        "respond rule must not shadow real DDR reject rule, got {:?}",
        plan2.warnings()
    );
    let _ = parse;
}
