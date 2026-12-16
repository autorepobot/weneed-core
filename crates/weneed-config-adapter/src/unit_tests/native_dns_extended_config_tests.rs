// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use serde_json::json;
use weneed_routing_core::{
    NetworkSelectionStrategy, TcpFragmentMode, TlsSpoofMethod, UdpNoiseApplyTo,
};

use super::peer::{parse_group_gid, parse_passwd_uid};
use super::*;
use crate::native::{parse_native_config_json, parse_native_config_json_for_platform};

fn dummy_inbound() -> Value {
    json!([{"tag": "socks-in", "protocol": "socks", "listen": {"address": "127.0.0.1", "port": 10820}, "settings": {"udpRelay": false}}])
}

#[test]
fn reverse_mapping_tracks_only_the_explicit_dns_option() {
    for configured in [None, Some(false), Some(true)] {
        let mut doc = json!({
            "general": {"schema":{"major":1,"minor":0}},
            "inbound":dummy_inbound(),
            "outbound":[{"tag":"direct","protocol":"direct"}],
            "dns":{
                "resolvers":[{"tag":"h","type":"hosts","settings":{"entries":{"lookup.test":"192.0.2.5"}}}],
                "final":"h"
            },
            "route":{"final":"direct"}
        });
        if let Some(enabled) = configured {
            doc["dns"]["reverseMapping"] = Value::Bool(enabled);
        }
        let plan = parse_native_config_json(&doc.to_string()).expect("valid DNS switch");
        let dns = plan.dns().and_then(|d| d.native()).expect("native DNS");
        assert_eq!(dns.reverse_mapping_enabled(), configured.unwrap_or(false));
    }
}

#[test]
fn system_hosts_udp_and_client_subnet_rules() {
    let dir = std::env::temp_dir().join(format!("gap_b_dns_hosts_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let hosts_file = dir.join("custom.hosts");
    std::fs::write(&hosts_file, "10.10.0.2 fromfile.lan\n10.10.0.3 overridden.lan\n").unwrap();

    let cfg = json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "inbound": dummy_inbound(),
        "dns": {
            "clientSubnet": "203.0.113.0/24",
            "reverseMapping": true,
            "resolvers": [
                {
                    "tag": "sys",
                    "type": "system",
                    "settings": {"nativeCacheSecs": 45, "neighborDomain": ".Corp.LAN."},
                    "dial": {"bindInterface": "eth0", "routingMark": 7}
                },
                {
                    "tag": "h",
                    "type": "hosts",
                    "settings": {
                        "useSystemHosts": true,
                        "ttlSecs": 120,
                        "files": [hosts_file],
                        "entries": {"overridden.lan": "10.10.0.9"}
                    }
                },
                {
                    "tag": "u",
                    "type": "udp",
                    "server": {"address": "9.9.9.9"},
                    "settings": {}
                },
                {"tag": "dh", "type": "dhcp"},
                {"tag": "m", "type": "mdns"}
            ],
            "rules": [
                {"when": {"domainSuffix": ["lan"]}, "action": {"type": "route", "resolver": "h"}},
                {"when": {"domainSuffix": ["local"]}, "action": {"type": "route", "resolver": "m"}},
                {"when": {"domain": ["dhcp.example"]}, "action": {"type": "route", "resolver": "dh"}}
            ],
            "final": "sys"
        },
        "outbound": [{"tag": "direct", "protocol": "direct"}],
        "route": {"final": "direct"}
    });

    let plan =
        parse_native_config_json_for_platform(&cfg.to_string(), None, TunHostPlatform::Linux)
            .unwrap();
    let dns = plan.dns().and_then(|d| d.native()).unwrap();
    assert!(dns.reverse_mapping_enabled());

    let (cache_secs, nd, dial) = dns.resolver(0).system_settings().unwrap();
    assert_eq!(cache_secs, 45);
    assert_eq!(nd, Some("corp.lan"));
    assert_eq!(dial.bind_interface.as_deref(), Some("eth0"));
    assert_eq!(dial.routing_mark, 7);

    let NativeDnsResolverKind::Hosts(table) = dns.resolver(1) else {
        panic!("expected hosts");
    };
    assert_eq!(table.ttl_secs(), 120);
    assert!(table.use_system_hosts());
    assert!(table.auto_reload());
    let snap = table.snapshot();
    assert_eq!(
        snap.get("overridden.lan"),
        Some(&NativeHostEntry::Addresses(Box::new(["10.10.0.9".parse().unwrap()])))
    );
    assert_eq!(
        snap.get("fromfile.lan"),
        Some(&NativeHostEntry::Addresses(Box::new(["10.10.0.2".parse().unwrap()])))
    );

    let NativeDnsSelection::Resolver(sys_path) = dns.select_final(QueryOptions::default()) else {
        panic!("expected final sys");
    };
    assert_eq!(sys_path.policy().client_subnet, None);
    let mdns_q = DomainName::from_hostname("printer.local").unwrap();
    let NativeDnsSelection::Resolver(mdns_path) = dns.select(&mdns_q) else {
        panic!("expected mdns");
    };
    assert_eq!(mdns_path.policy().client_subnet, None);
    let dhcp_q = DomainName::from_hostname("dhcp.example").unwrap();
    let NativeDnsSelection::Resolver(dhcp_path) = dns.select(&dhcp_q) else {
        panic!("expected dhcp");
    };
    assert!(dhcp_path.policy().client_subnet.is_some());

    // Hosts pure-entries autoReload: true must be rejected.
    let bad_hosts = json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "inbound": dummy_inbound(),
        "dns": {
            "resolvers": [{"tag": "h", "type": "hosts", "settings": {"autoReload": true, "entries": {"a.test": "1.2.3.4"}}}],
            "final": "h"
        },
        "outbound": [{"tag": "direct", "protocol": "direct"}],
        "route": {"final": "direct"}
    });
    assert!(parse_native_config_json(&bad_hosts.to_string()).is_err());
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn http_cleartext_padding_public_domain_warning_and_unix_localhost() {
    // Cleartext http forbids padding even if false.
    let bad_pad = json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "inbound": dummy_inbound(),
        "dns": {
            "resolvers": [{"tag": "h", "type": "http", "server": {"address": "127.0.0.1", "port": 8080}, "padding": false}],
            "final": "h"
        },
        "outbound": [{"tag": "direct", "protocol": "direct"}],
        "route": {"final": "direct"}
    });
    let err = parse_native_config_json(&bad_pad.to_string()).unwrap_err();
    assert!(err.path().contains("padding"), "unexpected err: {err:?}");

    // Public domain without detour on plaintext http must emit warning.
    let warn_domain = json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "inbound": dummy_inbound(),
        "dns": {
            "resolvers": [
                {"tag": "b", "type": "udp", "server": {"address": "127.0.0.1", "port": 5353}},
                {"tag": "h", "type": "http", "server": {"address": "plain.example.com"}, "dial": {"domainResolver": "b"}}
            ],
            "final": "h"
        },
        "outbound": [{"tag": "direct", "protocol": "direct"}],
        "route": {"final": "direct"}
    });
    let plan = parse_native_config_json(&warn_domain.to_string()).unwrap();
    assert!(plan.warnings().iter().any(|w| w.message.contains("cleartext DoH")));

    // unixPath cleartext http defaults Authority to "localhost" and allows trustedPeer on Linux.
    let unix_http = json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "inbound": dummy_inbound(),
        "dns": {
            "resolvers": [{
                "tag": "hu",
                "type": "http",
                "server": {"unixPath": "/run/dns/doh.sock"},
                "settings": {"httpVersion": "h2c", "trustedPeer": {"uid": 1000, "gid": 100}}
            }],
            "final": "hu"
        },
        "outbound": [{"tag": "direct", "protocol": "direct"}],
        "route": {"final": "direct"}
    });
    let plan =
        parse_native_config_json_for_platform(&unix_http.to_string(), None, TunHostPlatform::Linux)
            .unwrap();
    let dns = plan.dns().and_then(|d| d.native()).unwrap();
    let NativeDnsResolverKind::Http2c(http_plan) = dns.resolver(0) else {
        panic!("expected Http2c");
    };
    assert_eq!(http_plan.authority, "localhost");
    assert_eq!(http_plan.server.unix_path(), Some("/run/dns/doh.sock"));
    assert_eq!(http_plan.trusted_peer().map(|(u, g, _)| (u, g)), Some((Some(1000), Some(100))));

    // Windows must reject server.unixPath.
    assert!(parse_native_config_json_for_platform(&unix_http.to_string(), None, TunHostPlatform::Windows).is_err());

    // Reject invalid trustedPeer variants (empty, abstract unix, tls/https/network address, uid+user).
    for bad_res in [
        json!({"tag": "x", "type": "tcp", "server": {"unixPath": "/run/a.sock"}, "settings": {"trustedPeer": {}}}),
        json!({"tag": "x", "type": "tcp", "server": {"unixPath": "@abstract"}, "settings": {"trustedPeer": {"uid": 0}}}),
        json!({"tag": "x", "type": "tcp", "server": {"address": "127.0.0.1"}, "settings": {"trustedPeer": {"uid": 0}}}),
        json!({"tag": "x", "type": "tls", "server": {"unixPath": "/run/a.sock"}, "tls": {"serverName": "a.test"}, "settings": {"trustedPeer": {"uid": 0}}}),
        json!({"tag": "x", "type": "https", "server": {"unixPath": "/run/a.sock"}, "tls": {"serverName": "a.test"}, "settings": {"trustedPeer": {"uid": 0}}}),
        json!({"tag": "x", "type": "tcp", "server": {"unixPath": "/run/a.sock"}, "settings": {"trustedPeer": {"uid": 0, "user": "root"}}}),
    ] {
        let doc = json!({
            "general": {"schema": {"major": 1, "minor": 0}},
            "inbound": dummy_inbound(),
            "dns": {"resolvers": [bad_res], "final": "x"},
            "outbound": [{"tag": "direct", "protocol": "direct"}],
            "route": {"final": "direct"}
        });
        assert!(
            parse_native_config_json_for_platform(&doc.to_string(), None, TunHostPlatform::Linux).is_err(),
            "should reject {bad_res}"
        );
    }

    // Verify /etc/passwd and /etc/group line parsing helpers directly.
    assert_eq!(parse_passwd_uid("root:x:0:0:root:/root:/bin/bash\nunbound:x:998:998::/:/sbin/nologin\n", "unbound"), Some(998));
    assert_eq!(parse_group_gid("root:x:0:\n_dns:x:123:unbound\n", "_dns"), Some(123));
}

#[test]
#[allow(clippy::too_many_lines, reason = "remote DNS dial detour exemption and override test matrix")]
fn remote_dial_detour_exemption_and_dial_overrides() {
    let cfg = json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "inbound": dummy_inbound(),
        "outbound": [
            {"tag": "proxy", "protocol": "socks", "server": {"address": "127.0.0.1", "port": 1080}},
            {"tag": "direct", "protocol": "direct"}
        ],
        "dns": {
            "resolvers": [
                {
                    "tag": "detour-doh",
                    "type": "https",
                    "server": {"address": "dns.remote.example"},
                    "dial": {"detour": "proxy", "ipStrategy": "preferIpv6", "happyEyeballs": {"delayMs": 150, "interleave": 2, "maxConcurrentTry": 3}}
                },
                {
                    "tag": "tls-frag-spoof",
                    "type": "tls",
                    "server": {"address": "1.0.0.1"},
                    "tls": {"serverName": "one.one.one.one"},
                    "dial": {
                        "networkSelection": {"strategy": "fallback", "types": ["ethernet"], "fallbackTypes": ["wifi"], "fallbackDelayMs": 200},
                        "tcpFragment": {"enabled": true, "mode": "tlsSni", "splitPacket": false, "splitRecord": true},
                        "tlsSpoof": {"enabled": true, "serverName": "decoy.example", "method": "wrongTimestamp"}
                    }
                },
                {
                    "tag": "udp-noise",
                    "type": "udp",
                    "server": {"address": "8.8.4.4"},
                    "dial": {
                        "udpNoise": {
                            "enabled": true,
                            "resetSecs": {"min": 5, "max": 10},
                            "packets": [
                                {"type": "random", "payload": {"min": 4, "max": 8}, "byteRange": {"min": 32, "max": 126}, "delayMs": 5, "applyTo": "ipv4"},
                                {"type": "hex", "payload": "deadbeef", "applyTo": "ipv6"}
                            ]
                        }
                    }
                }
            ],
            "rules": [
                {"when": {"domain": ["spoof.test"]}, "action": {"type": "route", "resolver": "tls-frag-spoof"}},
                {"when": {"domain": ["noise.test"]}, "action": {"type": "route", "resolver": "udp-noise"}}
            ],
            "final": "detour-doh"
        },
        "route": {"final": "direct"}
    });

    let plan =
        parse_native_config_json_for_platform(&cfg.to_string(), None, TunHostPlatform::Linux)
            .unwrap();
    let dns = plan.dns().and_then(|d| d.native()).unwrap();
    let d0 = dns.resolver(0).server().unwrap();
    assert_eq!(d0.detour.as_deref(), Some("proxy"));
    assert_eq!(d0.bootstrap, None);
    assert_eq!(d0.dial_ip_strategy(), Some(NativeDnsIpStrategy::PreferIpv6));
    assert_eq!(d0.happy_eyeballs(), Some((true, 150, 2, 3)));

    let d1 = dns.resolver(1).server().unwrap();
    assert_eq!(d1.network_selection().unwrap().strategy, NetworkSelectionStrategy::Fallback);
    assert_eq!(
        d1.tcp_fragment().unwrap().mode,
        TcpFragmentMode::TlsSni {
            split_packet: false,
            split_record: true,
            ack_fallback_ms: 500
        }
    );
    let spoof = d1.tls_spoof().unwrap();
    assert_eq!(spoof.method, TlsSpoofMethod::WrongTimestamp);

    let d2 = dns.resolver(2).server().unwrap();
    let noise = d2.udp_noise().unwrap();
    assert!(noise.enabled);
    assert_eq!(noise.packets.len(), 2);
    assert_eq!(noise.packets[0].apply_to, UdpNoiseApplyTo::Ipv4);

    // macOS and FreeBSD must reject tlsSpoof.method: "wrongTimestamp".
    assert!(
        parse_native_config_json_for_platform(&cfg.to_string(), None, TunHostPlatform::MacOs)
            .is_err()
    );
    assert!(
        parse_native_config_json_for_platform(&cfg.to_string(), None, TunHostPlatform::FreeBsd)
            .is_err()
    );

    // Reject detour + physical param, plaintext tlsSni, same SNI tlsSpoof, pure UDP tlsSpoof.
    for bad_resolver in [
        json!({"tag": "x", "type": "udp", "server": {"address": "1.1.1.1"}, "dial": {"detour": "proxy", "routingMark": 1}}),
        json!({"tag": "x", "type": "tcp", "server": {"address": "1.1.1.1"}, "dial": {"tcpFragment": {"enabled": true, "mode": "tlsSni"}}}),
        json!({"tag": "x", "type": "tls", "server": {"address": "1.1.1.1"}, "tls": {"serverName": "same.test"}, "dial": {"tlsSpoof": {"enabled": true, "serverName": "SAME.TEST"}}}),
        json!({"tag": "x", "type": "udp", "server": {"address": "1.1.1.1"}, "dial": {"tlsSpoof": {"enabled": true, "serverName": "decoy.test"}}}),
    ] {
        let doc = json!({
            "general": {"schema": {"major": 1, "minor": 0}},
            "inbound": dummy_inbound(),
            "outbound": [
                {"tag": "proxy", "protocol": "socks", "server": {"address": "127.0.0.1", "port": 1080}},
                {"tag": "direct", "protocol": "direct"}
            ],
            "dns": {"resolvers": [bad_resolver], "final": "x"},
            "route": {"final": "direct"}
        });
        assert!(
            parse_native_config_json_for_platform(&doc.to_string(), None, TunHostPlatform::Linux).is_err(),
            "should reject {bad_resolver}"
        );
    }
}

#[test]
fn static_self_loop_and_split_ddr_warnings() {
    // Loop into protocol: dns inbound must fail.
    let dns_loop = json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "inbound": [
            {"tag": "dns-in", "protocol": "dns", "listen": {"address": "127.0.0.1", "port": 15353}}
        ],
        "dns": {
            "resolvers": [{"tag": "loop", "type": "udp", "server": {"address": "127.0.0.1", "port": 15353}}],
            "final": "loop"
        },
        "outbound": [{"tag": "direct", "protocol": "direct"}],
        "route": {"final": "direct"}
    });
    assert!(parse_native_config_json(&dns_loop.to_string()).is_err());

    // Loop via direct -> hijackDns must also fail.
    let hijack_loop = json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "inbound": [
            {"tag": "dir-in", "protocol": "direct", "listen": {"address": "0.0.0.0", "port": 15354}, "settings": {"networks": ["udp"], "destination": {"address": "8.8.8.8", "port": 53}}}
        ],
        "dns": {
            "resolvers": [{"tag": "loop", "type": "udp", "server": {"address": "127.0.0.1", "port": 15354}}],
            "final": "loop"
        },
        "outbound": [{"tag": "direct", "protocol": "direct"}],
        "route": {
            "rules": [{"when": {"inbound": ["dir-in"]}, "action": {"type": "hijackDns"}}],
            "final": "direct"
        }
    });
    assert!(parse_native_config_json(&hijack_loop.to_string()).is_err());

    // Normal unconditional rule followed by explicit DDR rule must NOT emit dead-rule warning,
    // whereas duplicate unconditional DDR rule DOES emit DDR warning.
    let ddr_cfg = json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "inbound": dummy_inbound(),
        "dns": {
            "resolvers": [{"tag": "sys", "type": "system"}],
            "rules": [
                {"action": {"type": "route", "resolver": "sys"}},
                {"when": {"domain": ["_dns.resolver.arpa"]}, "action": {"type": "reject", "rcode": "nxdomain"}},
                {"when": {"domain": ["_dns.resolver.arpa"]}, "action": {"type": "reject", "rcode": "refused"}}
            ],
            "final": "sys"
        },
        "outbound": [{"tag": "direct", "protocol": "direct"}],
        "route": {"final": "direct"}
    });
    let plan = parse_native_config_json(&ddr_cfg.to_string()).unwrap();
    assert_eq!(
        plan.warnings()
            .iter()
            .filter(|w| w.message.contains("unreachable"))
            .count(),
        1
    );
    assert!(
        plan.warnings()
            .iter()
            .any(|w| w.path == "$.dns.rules[2]" && w.message.contains("DDR"))
    );
}

#[test]
fn store_dns_cache_digest_tun_three_state_loop_and_preferred_by() {
    let state_dir =
        std::env::temp_dir().join(format!("gap_b_dns_digest_{}", std::process::id()));
    let make_cfg = |secret: &str, path: &str, nd: &str| {
        json!({
            "general": {
                "schema": {"major": 1, "minor": 0},
                "state": {"enabled": true, "dir": state_dir, "storeDnsCache": true}
            },
            "inbound": dummy_inbound(),
            "outbound": [{"tag": "direct", "protocol": "direct"}],
            "dns": {
                "resolvers": [
                    {
                        "tag": "doh-plain",
                        "type": "http",
                        "server": {"address": "127.0.0.1", "port": 8080},
                        "settings": {"path": path, "headers": {"Authorization": secret}}
                    },
                    {"tag": "sys", "type": "system", "settings": {"neighborDomain": nd}}
                ],
                "rules": [
                    {"when": {"domain": ["local.lan"]}, "action": {"type": "route", "resolver": "sys"}}
                ],
                "final": "doh-plain"
            },
            "route": {"final": "direct"}
        })
    };
    let p1 = parse_native_config_json(&make_cfg("Bearer sec-1", "/dns-query", "home.lan").to_string()).unwrap();
    let p2 = parse_native_config_json(&make_cfg("Bearer sec-2", "/dns-query", "home.lan").to_string()).unwrap();
    let p3 = parse_native_config_json(&make_cfg("Bearer sec-1", "/dns-v2", "home.lan").to_string()).unwrap();
    let p4 = parse_native_config_json(&make_cfg("Bearer sec-1", "/dns-query", "corp.lan").to_string()).unwrap();

    let d1 = p1.dns().unwrap().native().unwrap();
    let d2 = p2.dns().unwrap().native().unwrap();
    let d3 = p3.dns().unwrap().native().unwrap();
    let d4 = p4.dns().unwrap().native().unwrap();
    assert_ne!(d1.resolver_identity_digest(0), d2.resolver_identity_digest(0));
    assert_ne!(d1.resolver_identity_digest(0), d3.resolver_identity_digest(0));
    assert_ne!(d1.resolver_identity_digest(1), d4.resolver_identity_digest(1));

    // Static self-loop against TUN hijackOnly rejects TUN IP/gateway, while routingMark/detour bypasses pass.
    let bare_tun_cfg = json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "inbound": [
            {
                "tag": "tun-in",
                "protocol": "tun",
                "settings": {"address": ["198.18.0.1/30"], "dns": {"mode": "hijackOnly"}}
            }
        ],
        "outbound": [
            {"tag": "proxy", "protocol": "socks", "server": {"address": "127.0.0.1", "port": 1080}},
            {"tag": "direct", "protocol": "direct"}
        ],
        "dns": {
            "resolvers": [{"tag": "ext", "type": "udp", "server": {"address": "198.18.0.1"}}],
            "final": "ext"
        },
        "route": {"final": "direct"}
    });
    assert!(parse_native_config_json_for_platform(&bare_tun_cfg.to_string(), None, TunHostPlatform::Linux).is_err());

    let mut bypass_mark = bare_tun_cfg.clone();
    bypass_mark["dns"]["resolvers"][0]["server"] = json!({"address": "8.8.8.8"});
    bypass_mark["dns"]["resolvers"][0]["dial"] = json!({"routingMark": 255});
    assert!(parse_native_config_json_for_platform(&bypass_mark.to_string(), None, TunHostPlatform::Linux).is_ok());

    let mut bypass_detour = bare_tun_cfg;
    bypass_detour["dns"]["resolvers"][0]["server"] = json!({"address": "8.8.8.8"});
    bypass_detour["dns"]["resolvers"][0]["dial"] = json!({"detour": "proxy"});
    assert!(parse_native_config_json_for_platform(&bypass_detour.to_string(), None, TunHostPlatform::Linux).is_ok());

    // preferredBy must reject remote resolver tags.
    let bad_pref = json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "inbound": dummy_inbound(),
        "outbound": [{"tag": "direct", "protocol": "direct"}],
        "dns": {
            "resolvers": [{"tag": "u", "type": "udp", "server": {"address": "9.9.9.9"}}],
            "rules": [{"when": {"preferredBy": ["u"]}, "action": {"type": "route", "resolver": "u"}}],
            "final": "u"
        },
        "route": {"final": "direct"}
    });
    assert!(parse_native_config_json(&bad_pref.to_string()).is_err());
}
