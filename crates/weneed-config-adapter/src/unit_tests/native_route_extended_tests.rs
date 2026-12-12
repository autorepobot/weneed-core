// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use serde_json::json;
use weneed_routing_core::{
    Destination, DomainName, FindNeighborMode, Host, HttpRequestAttrs, IngressContext,
    MatchTarget, Network, RejectMethod, RouteNetwork, RouteStepDriver, RouteStepOutcome,
    SniffProtocol, TcpFragmentMode, TlsSpoofMethod, UdpNoiseApplyTo,
};

use super::super::{TunHostPlatform, parse_native_config_json, parse_native_config_json_for_platform};

fn base_inbounds_and_outbounds() -> (serde_json::Value, serde_json::Value) {
    (
        json!([
            {
                "tag": "mixed-in",
                "protocol": "socks",
                "listen": {"address": "127.0.0.1", "port": 1080},
                "settings": {"udpRelay": false}
            }
        ]),
        json!([
            {"tag": "proxy", "protocol": "socks", "server": {"address": "127.0.0.1", "port": 1088}},
            {"tag": "g", "group": "selector", "settings": {"members": ["direct", "proxy"]}},
            {"tag": "direct", "protocol": "direct"}
        ]),
    )
}

#[test]
fn find_neighbor_and_dhcp_lease_files_validation_and_warnings() {
    let (inb, outb) = base_inbounds_and_outbounds();
    let tmp_dir = std::env::temp_dir().join(format!("gap_b_route_leases_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp_dir);
    std::fs::create_dir_all(&tmp_dir).unwrap();

    let lease_file = tmp_dir.join("dnsmasq.leases");
    std::fs::write(&lease_file, "1700000000 aa:bb:cc:dd:ee:01 192.168.1.50 laptop *\n").unwrap();

    // Relative paths resolve against config_directory; missing file emits warning without error.
    let cfg = json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "inbound": inb,
        "outbound": outb,
        "dns": {
            "resolvers": [{"tag": "sys", "type": "system", "settings": {"neighborDomain": "lan"}}],
            "final": "sys"
        },
        "route": {
            "findNeighbor": "off",
            "dhcpLeaseFiles": ["dnsmasq.leases", "missing.leases"],
            "rules": [
                {"when": {"sourceHostname": ["laptop"]}, "action": {"type": "route", "outbound": "direct"}}
            ],
            "final": "proxy"
        }
    });
    let plan = parse_native_config_json_for_platform(
        &cfg.to_string(),
        Some(&tmp_dir),
        TunHostPlatform::Linux,
    )
    .unwrap();
    let rules = plan.routing().unwrap().native_rules().unwrap();
    let env = weneed_routing_core::NativeRouteRule::find_shared_route_env(rules).unwrap();
    assert_eq!(env.find_neighbor_mode(), FindNeighborMode::Off);
    assert_eq!(env.dhcp_lease_files().as_ref(), &[lease_file.clone(), tmp_dir.join("missing.leases")]);
    assert!(plan.warnings().iter().any(|w| w.message.contains("missing.leases")));
    assert!(plan.warnings().iter().any(|w| w.message.contains("findNeighbor is off")));

    // Invalid findNeighbor and empty lease file string must fail closed.
    let mut bad_mode = cfg.clone();
    bad_mode["route"]["findNeighbor"] = json!("never");
    assert!(parse_native_config_json(&bad_mode.to_string()).is_err());

    let mut bad_lease = cfg.clone();
    bad_lease["route"]["dhcpLeaseFiles"] = json!([""]);
    assert!(parse_native_config_json(&bad_lease.to_string()).is_err());

    // always / auto modes resolve neighbor entry from lease file.
    let mut auto_cfg = cfg;
    auto_cfg["route"]["findNeighbor"] = json!("auto");
    let auto_plan = parse_native_config_json_for_platform(
        &auto_cfg.to_string(),
        Some(&tmp_dir),
        TunHostPlatform::Linux,
    )
    .unwrap();
    let auto_rules = auto_plan.routing().unwrap().native_rules().unwrap();
    let auto_env = weneed_routing_core::NativeRouteRule::find_shared_route_env(auto_rules).unwrap();
    assert_eq!(auto_env.find_neighbor_mode(), FindNeighborMode::Auto);
    assert!(auto_env.is_neighbor_collection_active());
    let found = auto_env.neighbor_resolver().lookup_ip("192.168.1.50".parse().unwrap());
    assert_eq!(found.hostname.as_deref(), Some("laptop"));

    let _ = std::fs::remove_dir_all(&tmp_dir);
}

#[test]
fn sniff_action_exclude_rule_sets_and_validation() {
    let (inb, outb) = base_inbounds_and_outbounds();
    let cfg = json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "inbound": inb,
        "outbound": outb,
        "ruleSets": [
            {"tag": "local-domains", "type": "inline", "settings": {"rules": [{"domainSuffix": ["local.lan"]}]}},
            {"tag": "pure-ip", "type": "inline", "settings": {"rules": [{"ip": ["10.0.0.0/8"]}]}}
        ],
        "route": {
            "rules": [
                {
                    "when": {"network": ["tcp"]},
                    "action": {
                        "type": "sniff",
                        "overrideDest": true,
                        "timeoutMs": 150,
                        "protocols": ["tls", "http", "quic"],
                        "excludeRuleSets": ["local-domains", "pure-ip"]
                    }
                },
                {"when": {"domain": ["public.example"]}, "action": {"type": "route", "outbound": "proxy"}}
            ],
            "final": "direct"
        }
    });
    let plan = parse_native_config_json(&cfg.to_string()).unwrap();
    assert!(plan.warnings().iter().any(|w| w.path.contains("excludeRuleSets")));
    let rules = plan.routing().unwrap().native_rules().unwrap();
    let dst = Destination::new(Network::Tcp, Host::Ip("1.2.3.4".parse().unwrap()), 443);
    let mut drv = RouteStepDriver::new(rules, plan.routing().unwrap().final_outbound());
    match drv.step(&MatchTarget::flow(&dst)) {
        RouteStepOutcome::NeedSniff(sniff) => {
            assert!(sniff.override_dest);
            assert_eq!(sniff.timeout_ms, 150);
            assert!(sniff.protocols.contains(SniffProtocol::Tls));
            assert!(sniff.protocols.contains(SniffProtocol::Http));
            assert!(sniff.protocols.contains(SniffProtocol::Quic));
            assert!(sniff.is_domain_excluded(&DomainName::new("nas.local.lan").unwrap()));
            assert!(!sniff.is_domain_excluded(&DomainName::new("public.example").unwrap()));
        }
        other => panic!("expected NeedSniff, got {other:?}"),
    }

    // timeoutMs == 0, duplicate protocols, unknown protocol, unknown excludeRuleSets fail.
    for bad_action in [
        json!({"type": "sniff", "timeoutMs": 0}),
        json!({"type": "sniff", "protocols": ["tls", "tls"]}),
        json!({"type": "sniff", "protocols": ["gopher"]}),
        json!({"type": "sniff", "excludeRuleSets": ["no-such-set"]}),
    ] {
        let mut bad = cfg.clone();
        bad["route"]["rules"][0]["action"] = bad_action;
        assert!(parse_native_config_json(&bad.to_string()).is_err());
    }
}

#[test]
fn bypass_and_reject_reply_and_icmp_static_rules() {
    let (inb, outb) = base_inbounds_and_outbounds();

    // bypass without outbound: warns when no tun autoRedirect, rejects option fields.
    let cfg_bypass_warn = json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "inbound": inb,
        "outbound": outb,
        "route": {
            "rules": [
                {"when": {"network": ["tcp"]}, "action": {"type": "bypass"}},
                {"when": {"network": ["icmp"]}, "action": {"type": "reject", "method": "reply"}},
                {"when": {"network": ["udp"]}, "action": {"type": "reject", "method": "drop"}}
            ],
            "final": "direct"
        }
    });
    let p = parse_native_config_json(&cfg_bypass_warn.to_string()).unwrap();
    assert!(p.warnings().iter().any(|w| w.message.contains("autoRedirect")));

    let mut bad_bypass_opts = cfg_bypass_warn.clone();
    bad_bypass_opts["route"]["rules"][0]["action"] = json!({"type": "bypass", "udpConnect": true});
    assert!(parse_native_config_json(&bad_bypass_opts.to_string()).is_err());

    // bypass WITH outbound allows options and routes as BypassWithOutbound.
    let mut ok_bypass_outbound = cfg_bypass_warn.clone();
    ok_bypass_outbound["route"]["rules"][0]["action"] =
        json!({"type": "bypass", "outbound": "direct", "udpConnect": true});
    let p_ob = parse_native_config_json(&ok_bypass_outbound.to_string()).unwrap();
    let rules = p_ob.routing().unwrap().native_rules().unwrap();
    let dst = Destination::new(Network::Tcp, Host::Ip("9.9.9.9".parse().unwrap()), 80);
    let mut drv = RouteStepDriver::new(rules, p_ob.routing().unwrap().final_outbound());
    match drv.step(&MatchTarget::flow(&dst)) {
        RouteStepOutcome::Outbound { tag, is_bypass_outbound, options, .. } => {
            assert_eq!(tag, "direct");
            assert!(is_bypass_outbound);
            assert_eq!(options.udp_connect, Some(true));
        }
        other => panic!("expected BypassWithOutbound, got {other:?}"),
    }

    // Top-level reject(reply) on TCP-only rule must be rejected statically.
    let mut bad_reply_top = cfg_bypass_warn.clone();
    bad_reply_top["route"]["rules"][1] =
        json!({"when": {"network": ["tcp"]}, "action": {"type": "reject", "method": "reply"}});
    assert!(parse_native_config_json(&bad_reply_top.to_string()).is_err());

    // subRules DAG: all callers exclude ICMP -> reject(reply) inside subRule rejected!
    let bad_sub_reply = json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "inbound": inb,
        "outbound": outb,
        "route": {
            "subRules": {
                "sub-check": [
                    {"action": {"type": "reject", "method": "reply"}}
                ]
            },
            "rules": [
                {"when": {"network": ["tcp", "udp"]}, "action": {"type": "subRule", "target": "sub-check"}}
            ],
            "final": "direct"
        }
    });
    let sub_err = parse_native_config_json(&bad_sub_reply.to_string()).unwrap_err();
    assert!(format!("{sub_err:?}").contains("ICMP"), "unexpected subRule err: {sub_err:?}");

    // subRules DAG: at least one caller path can carry ICMP -> accepted!
    let mut ok_sub_reply = bad_sub_reply;
    ok_sub_reply["route"]["rules"] = json!([
        {"when": {"network": ["tcp"]}, "action": {"type": "subRule", "target": "sub-check"}},
        {"when": {"network": ["icmp"]}, "action": {"type": "subRule", "target": "sub-check"}}
    ]);
    assert!(parse_native_config_json(&ok_sub_reply.to_string()).is_ok());

    // Check Reject(Reply) fires cleanly at StepDriver for RouteNetwork::Icmp.
    let mut icmp_drv = RouteStepDriver::new(rules, p_ob.routing().unwrap().final_outbound());
    let icmp_dst = Destination::new(Network::Udp, Host::Ip("8.8.4.4".parse().unwrap()), 0);
    let icmp_target = MatchTarget::flow(&icmp_dst).with_ingress(IngressContext {
        route_network: Some(RouteNetwork::Icmp),
        ..Default::default()
    });
    assert!(matches!(
        icmp_drv.step(&icmp_target),
        RouteStepOutcome::Rejected { method: RejectMethod::Reply, .. }
    ));
}

#[test]
#[allow(clippy::too_many_lines, reason = "route setOptions seven-field and non-direct warning test matrix")]
fn route_set_options_seven_fields_and_non_direct_warning() {
    let (inb, outb) = base_inbounds_and_outbounds();
    let cfg = json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "inbound": inb,
        "outbound": outb,
        "route": {
            "rules": [
                {
                    "when": {"domain": ["direct.example"]},
                    "auditTag": "audit-dir",
                    "action": {
                        "type": "route",
                        "outbound": "direct",
                        "udpTimeoutSecs": 90,
                        "udpDisableDomainUnmapping": true,
                        "udpConnect": true,
                        "tcpFragment": {"enabled": true, "mode": "tlsSni", "splitPacket": false, "splitRecord": true, "ackFallbackMs": 400},
                        "tlsSpoof": {"enabled": true, "serverName": "decoy.example", "method": "wrongChecksum"},
                        "udpNoise": {"enabled": true, "packets": [{"type": "random", "payload": {"min": 16, "max": 32}, "delayMs": {"min": 5, "max": 10}, "applyTo": "both"}]},
                        "networkSelection": {"strategy": "fallback", "types": ["wifi"], "fallbackTypes": ["ethernet"], "fallbackDelayMs": 200}
                    }
                },
                {
                    "when": {"domain": ["grp.example"]},
                    "action": {
                        "type": "route",
                        "outbound": "g",
                        "tcpFragment": {"enabled": true, "mode": "tcpSegment", "lengthBytes": {"min": 10, "max": 20}, "intervalMs": {"min": 2, "max": 5}}
                    }
                },
                {
                    "when": {"domain": ["socks.example"]},
                    "action": {
                        "type": "route",
                        "outbound": "proxy",
                        "udpTimeoutSecs": 45,
                        "tcpFragment": {"enabled": true, "mode": "tlsSni"},
                        "tlsSpoof": {"enabled": true, "serverName": "decoy.example", "method": "wrongTimestamp"},
                        "udpNoise": {"enabled": true, "packets": [{"type": "random", "payload": 8}]},
                        "networkSelection": {"strategy": "default"}
                    }
                },
                {
                    "when": {"httpAttrs": {":method": "^GET$", "User-Agent": "Custom"}},
                    "action": {"type": "route", "outbound": "direct"}
                }
            ],
            "final": "direct"
        }
    });
    let plan = parse_native_config_json_for_platform(&cfg.to_string(), None, TunHostPlatform::Linux).unwrap();
    // Single proxy outbound `proxy` warns & strips the 4 direct-only overrides (keep udpTimeoutSecs);
    // `direct` and `group` preserve all 7 overrides.
    let warn_count = plan
        .warnings()
        .iter()
        .filter(|w| w.message.contains("non-direct outbound 'proxy'"))
        .count();
    assert_eq!(warn_count, 1);

    let rules = plan.routing().unwrap().native_rules().unwrap();

    let run_for = |host: &str| {
        let d = Destination::new(Network::Tcp, Host::Domain(DomainName::new(host).unwrap()), 443);
        let mut drv = RouteStepDriver::new(rules, plan.routing().unwrap().final_outbound());
        drv.step(&MatchTarget::flow(&d))
    };

    match run_for("direct.example") {
        RouteStepOutcome::Outbound { tag, options, audit_tags, .. } => {
            assert_eq!(tag, "direct");
            assert_eq!(audit_tags.as_ref(), &[Box::from("audit-dir")]);
            assert_eq!(options.udp_timeout_secs, Some(90));
            assert_eq!(options.udp_disable_domain_unmapping, Some(true));
            assert_eq!(options.udp_connect, Some(true));
            assert_eq!(
                options.tcp_fragment.as_ref().unwrap().mode,
                TcpFragmentMode::TlsSni { split_packet: false, split_record: true, ack_fallback_ms: 400 }
            );
            assert_eq!(options.tls_spoof.as_ref().unwrap().method, TlsSpoofMethod::WrongChecksum);
            assert_eq!(options.udp_noise.as_ref().unwrap().packets[0].apply_to, UdpNoiseApplyTo::Both);
            assert!(options.network_selection.is_some());
        }
        other => panic!("unexpected outcome: {other:?}"),
    }

    match run_for("grp.example") {
        RouteStepOutcome::Outbound { tag, options, .. } => {
            assert_eq!(tag, "g");
            assert!(options.tcp_fragment.is_some());
        }
        other => panic!("unexpected outcome: {other:?}"),
    }

    match run_for("socks.example") {
        RouteStepOutcome::Outbound { tag, options, .. } => {
            assert_eq!(tag, "proxy");
            assert_eq!(options.udp_timeout_secs, Some(45));
            assert!(options.tcp_fragment.is_none());
            assert!(options.tls_spoof.is_none());
            assert!(options.udp_noise.is_none());
            assert!(options.network_selection.is_none());
        }
        other => panic!("unexpected outcome: {other:?}"),
    }

    // SharedRouteEnv automatically enables http_attrs capture when route rule uses `httpAttrs`.
    let env = weneed_routing_core::NativeRouteRule::find_shared_route_env(rules).unwrap();
    assert!(env.is_http_attrs_enabled());
    let attrs = HttpRequestAttrs::from_pairs(vec![
        (":method".into(), "GET".into()),
        ("user-agent".into(), "Custom/1.0".into()),
    ]);
    let http_dst = Destination::new(Network::Tcp, Host::Ip("93.184.216.34".parse().unwrap()), 80);
    let mut drv = RouteStepDriver::new(rules, plan.routing().unwrap().final_outbound());
    match drv.step(&MatchTarget::flow(&http_dst).with_ingress(IngressContext {
        http_attrs: Some(&attrs),
        ..Default::default()
    })) {
        RouteStepOutcome::Outbound { tag, .. } => assert_eq!(tag, "direct"),
        other => panic!("expected httpAttrs rule match, got {other:?}"),
    }
}
