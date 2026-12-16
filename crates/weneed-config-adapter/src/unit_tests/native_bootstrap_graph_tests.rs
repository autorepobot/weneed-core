// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use serde_json::json;

use crate::load_core_config_json;

fn dummy_inbound() -> serde_json::Value {
    json!([{"tag": "in-s", "protocol": "socks", "listen": {"address": "127.0.0.1", "port": 10808}, "settings": {"udpRelay": false}}])
}

#[test]
fn quic_carriers_still_require_udp_for_tcp_only_relays() {
    let server = json!({"address":"192.0.2.1","port":443});
    let tls = json!({"type":"tls","settings":{"serverName":"test.example"}});
    let config = json!({
        "general":{"schema":{"major":1,"minor":0}},
        "inbound":dummy_inbound(),
        "outbound":[
            {"tag":"a","protocol":"anytls","server":server,"security":tls,
             "settings":{"password":"fixture","udpRelay":false}},
            {"tag":"h","protocol":"hysteria2","server":server,"security":tls,
             "settings":{"password":"fixture","udpRelay":false}},
            {"tag":"t","protocol":"tuic","server":server,"security":tls,
             "settings":{"uuid":"12345678-aaaa-4000-8000-000000000001","udpRelay":false}}
        ],
        "route":{"final":"a"}
    });
    let plan = load_core_config_json(&config.to_string()).expect("valid TCP-only relays");
    let nodes = plan.outbounds();
    assert_eq!(nodes.len(), 3);
    for node in nodes {
        let caps = node.protocol().relay_capabilities();
        assert!(caps.tcp && !caps.udp && !caps.icmp, "{}", node.tag());
        let transport = match node.tag() {
            "a" => super::L4Need::Tcp,
            "h" | "t" => super::L4Need::Udp,
            unexpected => panic!("unexpected outbound {unexpected}"),
        };
        assert_eq!(super::outbound_outer_l4(node), transport, "{}", node.tag());
    }
}

#[test]
fn dynamic_ech_without_detour_requires_domain_resolver() {
    let missing = json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "inbound": dummy_inbound(),
        "dns": {
            "resolvers": [
                {"tag": "boot", "type": "udp", "server": {"address": "223.5.5.5", "port": 53}},
                {
                    "tag": "doh",
                    "type": "https",
                    "server": {"address": "1.1.1.1", "port": 443},
                    "tls": {
                        "serverName": "cloudflare-dns.com",
                        "ech": {"enabled": true, "queryServerName": "cloudflare-dns.com"}
                    }
                }
            ],
            "final": "doh"
        },
        "outbound": [{"tag": "direct", "protocol": "direct"}],
        "route": {"final": "direct"}
    });
    let err = load_core_config_json(&missing.to_string()).unwrap_err();
    assert!(
        err.path().contains("ech.domainResolver") || err.to_string().contains("domainResolver"),
        "unexpected error for L1831 missing domainResolver: {err}"
    );

    let fixed = json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "inbound": dummy_inbound(),
        "dns": {
            "resolvers": [
                {"tag": "boot", "type": "udp", "server": {"address": "223.5.5.5", "port": 53}},
                {
                    "tag": "doh",
                    "type": "https",
                    "server": {"address": "1.1.1.1", "port": 443},
                    "tls": {
                        "serverName": "cloudflare-dns.com",
                        "ech": {
                            "enabled": true,
                            "queryServerName": "cloudflare-dns.com",
                            "domainResolver": "boot"
                        }
                    }
                }
            ],
            "final": "doh"
        },
        "outbound": [{"tag": "direct", "protocol": "direct"}],
        "route": {"final": "direct"}
    });
    load_core_config_json(&fixed.to_string()).expect("explicit ECH domainResolver must pass");
}

#[test]
#[allow(clippy::too_many_lines, reason = "bootstrap graph cycle-rejection test matrix")]
fn bootstrap_graph_rejects_cycles_across_detour_forced_local_dns_and_sni_router() {
    // 1. doh(detour=direct) with domain server and omitted domainResolver
    let doh_direct = json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "inbound": dummy_inbound(),
        "dns": {
            "resolvers": [{
                "tag": "doh",
                "type": "https",
                "server": {"address": "dns.google", "port": 443},
                "dial": {"detour": "direct"}
            }],
            "final": "doh"
        },
        "outbound": [{"tag": "direct", "protocol": "direct"}],
        "route": {"final": "direct"}
    });
    let err = load_core_config_json(&doh_direct.to_string()).unwrap_err();
    assert!(err.to_string().contains("bootstrap dependency cycle"), "unexpected: {err}");

    // 2. doh(detour=socks4) with domain server and IP socks4 proxy
    let doh_socks4 = json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "inbound": dummy_inbound(),
        "dns": {
            "resolvers": [{
                "tag": "doh",
                "type": "https",
                "server": {"address": "dns.google", "port": 443},
                "dial": {"detour": "s4"}
            }],
            "final": "doh"
        },
        "outbound": [{
            "tag": "s4",
            "protocol": "socks",
            "server": {"address": "127.0.0.1", "port": 1080},
            "settings": {"version": "4"}
        }],
        "route": {"final": "s4"}
    });
    let err = load_core_config_json(&doh_socks4.to_string()).unwrap_err();
    assert!(err.to_string().contains("bootstrap dependency cycle"), "unexpected: {err}");

    // 3. quic(detour=vless packetAddr) with domain server and IP vless proxy
    let quic_packet_addr = json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "inbound": dummy_inbound(),
        "dns": {
            "resolvers": [{
                "tag": "doq",
                "type": "quic",
                "server": {"address": "dns.quad9.net", "port": 853},
                "dial": {"detour": "vl"}
            }],
            "final": "doq"
        },
        "outbound": [{
            "tag": "vl",
            "protocol": "vless",
            "server": {"address": "127.0.0.1", "port": 443},
            "settings": {
                "uuid": "11111111-1111-1111-1111-111111111111",
                "udpRelay": true,
                "udpEncoding": "packetAddr"
            }
        }],
        "route": {"final": "vl"}
    });
    let err = load_core_config_json(&quic_packet_addr.to_string()).unwrap_err();
    assert!(err.to_string().contains("bootstrap dependency cycle"), "unexpected: {err}");

    // 4. doh(detour=urlTest) where fallbackOutbound is direct (conservative expansion)
    let doh_group_fallback = json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "inbound": dummy_inbound(),
        "dns": {
            "resolvers": [{
                "tag": "doh",
                "type": "https",
                "server": {"address": "dns.google", "port": 443},
                "dial": {"detour": "auto"}
            }],
            "final": "doh"
        },
        "outbound": [
            {
                "tag": "s5",
                "protocol": "socks",
                "server": {"address": "127.0.0.1", "port": 1080},
                "settings": {"version": "5"}
            },
            {"tag": "direct", "protocol": "direct"},
            {
                "tag": "auto",
                "group": "urlTest",
                "settings": {"members": ["s5"], "fallbackOutbound": "direct"}
            }
        ],
        "route": {"final": "auto"}
    });
    let err = load_core_config_json(&doh_group_fallback.to_string()).unwrap_err();
    assert!(err.to_string().contains("bootstrap dependency cycle"), "unexpected: {err}");

    // 5. dot -> local 127.0.0.1:18443 sniRouter -> domain dest -> implicit dns.final (dot)
    let dot_sni_loop = json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "dns": {
            "resolvers": [{
                "tag": "dot",
                "type": "tls",
                "server": {"address": "127.0.0.1", "port": 18443},
                "tls": {"serverName": "dot.example"}
            }],
            "final": "dot"
        },
        "inbound": [{
            "tag": "sni",
            "protocol": "sniRouter",
            "listen": {"address": "127.0.0.1", "port": 18443},
            "settings": {
                "rules": [{"sni": ["dot.example"], "dest": "upstream.example:853"}]
            }
        }]
    });
    let err = load_core_config_json(&dot_sni_loop.to_string()).unwrap_err();
    assert!(err.to_string().contains("bootstrap dependency cycle"), "unexpected: {err}");

    // 6. Multi-hop remote ruleSet -> doh(detour=direct with egressFilter referencing self)
    let multi_hop_rs = json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "inbound": dummy_inbound(),
        "ruleSets": [{
            "tag": "rem",
            "type": "remote",
            "settings": {
                "url": "https://cdn.example/ip.txt",
                "format": "textIp",
                "domainResolver": "doh"
            }
        }],
        "dns": {
            "resolvers": [{
                "tag": "doh",
                "type": "https",
                "server": {"address": "1.1.1.1", "port": 443},
                "dial": {"detour": "direct-egress"}
            }],
            "final": "doh"
        },
        "outbound": [{
            "tag": "direct-egress",
            "protocol": "direct",
            "settings": {
                "egressFilter": {
                    "rules": [{"action": "deny", "ruleSets": ["rem"]}]
                }
            }
        }],
        "route": {"final": "direct-egress"}
    });
    let err = load_core_config_json(&multi_hop_rs.to_string()).unwrap_err();
    assert!(err.to_string().contains("bootstrap dependency cycle"), "unexpected: {err}");
}

#[test]
#[allow(clippy::too_many_lines, reason = "bootstrap graph literal-IP non-edge and pass-through acceptance matrix")]
fn bootstrap_graph_skips_literal_ip_dependencies_and_accepts_pass_through_outbounds() {
    // 1. Literal-IP Non-Edge: doh(1.1.1.1, detour=socks5(127.0.0.1)) inheriting defaults.domainResolver="doh"
    let literal_ip_non_edge = json!({
        "general": {
            "schema": {"major": 1, "minor": 0},
            "defaults": {"outbound": {"domainResolver": "doh"}}
        },
        "inbound": dummy_inbound(),
        "dns": {
            "resolvers": [{
                "tag": "doh",
                "type": "https",
                "server": {"address": "1.1.1.1", "port": 443},
                "dial": {"detour": "s5"}
            }],
            "final": "doh"
        },
        "outbound": [{
            "tag": "s5",
            "protocol": "socks",
            "server": {"address": "127.0.0.1", "port": 1080},
            "settings": {"version": "5"}
        }],
        "route": {"final": "s5"}
    });
    load_core_config_json(&literal_ip_non_edge.to_string())
        .expect("literal-IP proxy with inherited defaults domainResolver must not cycle");

    // 2. dns.rules references remote ruleSet whose fetch resolves via dns.final
    let l16_01 = json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "inbound": dummy_inbound(),
        "ruleSets": [{
            "tag": "geo-cn",
            "type": "remote",
            "settings": {"url": "https://cdn.example/domains.txt", "format": "textDomain"}
        }],
        "dns": {
            "resolvers": [{"tag": "boot", "type": "udp", "server": {"address": "223.5.5.5", "port": 53}}],
            "rules": [{"when": {"ruleSet": ["geo-cn"]}, "action": {"type": "route", "resolver": "boot"}}],
            "final": "boot"
        },
        "outbound": [{"tag": "direct", "protocol": "direct"}],
        "route": {"final": "direct"}
    });
    load_core_config_json(&l16_01.to_string())
        .expect("dns.rules remote ruleSet reference must resolve without static cycle");

    // 3. socks4a / socks5 pass-through domains without forced local DNS
    for ver in ["4a", "5"] {
        let cfg = json!({
            "general": {"schema": {"major": 1, "minor": 0}},
            "inbound": dummy_inbound(),
            "dns": {
                "resolvers": [{
                    "tag": "doh",
                    "type": "https",
                    "server": {"address": "dns.google", "port": 443},
                    "dial": {"detour": "proxy"}
                }],
                "final": "doh"
            },
            "outbound": [{
                "tag": "proxy",
                "protocol": "socks",
                "server": {"address": "127.0.0.1", "port": 1080},
                "settings": {"version": ver}
            }],
            "route": {"final": "proxy"}
        });
        load_core_config_json(&cfg.to_string())
            .unwrap_or_else(|e| panic!("socks v{ver} must pass: {e}"));
    }

    // 4. vless with udpEncoding: "xudp" passes domain UDP DoQ through detour
    let xudp_ok = json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "inbound": dummy_inbound(),
        "dns": {
            "resolvers": [{
                "tag": "doq",
                "type": "quic",
                "server": {"address": "dns.quad9.net", "port": 853},
                "dial": {"detour": "vl"}
            }],
            "final": "doq"
        },
        "outbound": [{
            "tag": "vl",
            "protocol": "vless",
            "server": {"address": "127.0.0.1", "port": 443},
            "settings": {
                "uuid": "11111111-1111-1111-1111-111111111111",
                "udpRelay": true,
                "udpEncoding": "xudp"
            }
        }],
        "route": {"final": "vl"}
    });
    load_core_config_json(&xudp_ok.to_string()).expect("vless xudp must pass");

    // 5. External sniRouter with literal IP dest and omitted top-level route
    let sni_literal_ok = json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "dns": {
            "resolvers": [{
                "tag": "dot",
                "type": "tls",
                "server": {"address": "127.0.0.1", "port": 18443},
                "tls": {"serverName": "dot.example"}
            }],
            "final": "dot"
        },
        "inbound": [{
            "tag": "sni",
            "protocol": "sniRouter",
            "listen": {"address": "127.0.0.1", "port": 18443},
            "settings": {
                "rules": [{"sni": ["dot.example"], "dest": "1.1.1.1:853"}]
            }
        }]
    });
    load_core_config_json(&sni_literal_ok.to_string())
        .expect("external sniRouter with literal IP dest must pass");
}

#[test]
fn general_limits_and_defaults_iron_laws() {
    let cfg = json!({
        "general": {
            "schema": {"major": 1, "minor": 0},
            "limits": {
                "maxConnections": 100,
                "maxInboundConnections": 50,
                "maxConnectionsPerIp": 10,
                "maxOutboundConnections": 40,
                "maxStreams": 200,
                "maxStreamsPerConnection": 16,
                "maxUdpSessions": 250,
                "maxUdpDestinationsPerSession": 16,
                "maxMemoryBytes": 5_000_000_000u64
            },
            "defaults": {
                "outbound": {
                    "tcpKeepAlive": {"enabled": true, "idleSecs": 30, "intervalSecs": 10},
                    "udpFragment": false,
                    "routingMark": 255
                }
            }
        },
        "inbound": dummy_inbound(),
        "outbound": [
            {"tag": "h", "protocol": "http", "server": {"address": "127.0.0.1", "port": 8080}},
            {"tag": "hy", "protocol": "hysteria2", "server": {"address": "127.0.0.1", "port": 8443}, "settings": {"password": "pw"}, "security": {"type": "tls", "settings": {"insecure": true}}},
            {"tag": "direct", "protocol": "direct"}
        ],
        "route": {"final": "direct"}
    });
    let plan = load_core_config_json(&cfg.to_string()).expect("limits + defaults must parse");
    assert_eq!(plan.limits().max_connections, 100);
    assert_eq!(plan.limits().max_inbound_connections, 50);
    assert_eq!(plan.limits().max_connections_per_ip, 10);
    assert_eq!(plan.limits().max_outbound_connections, 40);
    assert_eq!(plan.limits().max_streams, 200);
    assert_eq!(plan.limits().max_streams_per_connection, 16);
    assert_eq!(plan.limits().max_udp_sessions, 250);
    assert_eq!(plan.limits().max_udp_destinations_per_session, 16);
    assert_eq!(plan.limits().max_memory_bytes, 5_000_000_000u64);
    assert!(
        plan.warnings().iter().all(|w| {
            !w.path.starts_with("$.outbound[0]") && !w.path.starts_with("$.outbound[1].dial")
        }),
        "defaults 4 Iron Laws must suppress spurious mismatch warnings on inherited outbound dials: {:?}",
        plan.warnings()
    );
}
