// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use serde_json::{Value, json};
use weneed_config_adapter::{
    RealityPlan, RealityTargetPlan, StreamSecurityPlan, TunHostPlatform,
    parse_native_config_json_for_platform,
};

const REALITY_KEY: &str = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
const UUID: &str = "11111111-2222-4333-8444-555555555555";
const SS_PSK: &str = "AAAAAAAAAAAAAAAAAAAAAA==";

fn server_reality() -> Value {
    json!({
        "type": "reality",
        "settings": {
            "dest": "127.0.0.1:8443",
            "serverNames": ["example.com"],
            "privateKey": REALITY_KEY,
            "shortIds": ["0102030405060708"]
        }
    })
}

fn client_reality() -> Value {
    json!({
        "type": "reality",
        "settings": {
            "serverName": "example.com",
            "publicKey": REALITY_KEY,
            "shortId": "0102030405060708"
        }
    })
}

fn parse_linux(doc: &Value) -> Result<weneed_config_adapter::CoreConfigPlan, weneed_config_adapter::ConfigError> {
    parse_native_config_json_for_platform(&doc.to_string(), None, TunHostPlatform::Linux)
}

fn wrap_inbound(inbound: Value) -> Value {
    let mut root = serde_json::Map::new();
    root.insert("general".to_owned(), json!({"schema": {"major": 1, "minor": 0}}));
    root.insert("inbound".to_owned(), Value::Array(vec![inbound]));
    root.insert("outbound".to_owned(), json!([{"tag": "direct", "protocol": "direct"}]));
    root.insert("route".to_owned(), json!({"final": "direct"}));
    Value::Object(root)
}

fn wrap_outbound(outbound: Value) -> Value {
    let mut root = serde_json::Map::new();
    root.insert("general".to_owned(), json!({"schema": {"major": 1, "minor": 0}}));
    root.insert(
        "inbound".to_owned(),
        json!([{
            "tag": "socks-in",
            "protocol": "socks",
            "listen": {"address": "127.0.0.1", "port": 1080},
            "settings": {"versions": ["5"], "udpRelay": false}
        }]),
    );
    root.insert("outbound".to_owned(), Value::Array(vec![outbound]));
    root.insert("route".to_owned(), json!({"final": "target-out"}));
    Value::Object(root)
}

fn transport_for(net: &str, is_inbound: bool) -> Value {
    match (net, is_inbound) {
        ("tcp", _) => json!({"type": "tcp"}),
        ("ws", _) => json!({"type": "ws", "settings": {"path": "/ws"}}),
        ("httpupgrade", _) => json!({"type": "httpupgrade", "settings": {"path": "/hu"}}),
        ("http", true) => json!({"type": "http", "settings": {"path": "/h"}}),
        ("http", false) => json!({"type": "http", "settings": {"host": "example.com", "path": "/h"}}),
        ("grpc", true) => json!({"type": "grpc", "settings": {"serviceName": "svc"}}),
        ("grpc", false) => json!({"type": "grpc", "settings": {"serviceName": "svc", "authority": "example.com"}}),
        ("xhttp", true) => json!({"type": "xhttp", "settings": {"mode": "stream-one", "path": "/xh"}}),
        ("xhttp", false) => json!({"type": "xhttp", "settings": {"mode": "stream-one", "host": "example.com", "path": "/xh"}}),
        _ => json!({"type": net}),
    }
}

#[test]
#[allow(clippy::too_many_lines, reason = "D32b REALITY protocol-x-transport acceptance and rejection matrix")]
fn reality_protocol_transport_matrix_accepts_and_rejects() {
    // 1. Accepted: http / socks / mixed inbound over tcp + REALITY; http / socks outbound + REALITY.
    for (idx, proto) in ["http", "socks", "mixed"].into_iter().enumerate() {
        let port = 18100 + u16::try_from(idx).unwrap();
        let settings = match proto {
            "socks" => json!({"versions": ["5"], "udpRelay": false}),
            "mixed" => json!({"udpRelay": false}),
            _ => json!({}),
        };
        let doc = wrap_inbound(json!({
            "tag": format!("{proto}-in"),
            "protocol": proto,
            "listen": {"address": "127.0.0.1", "port": port},
            "security": server_reality(),
            "settings": settings
        }));
        let plan = parse_linux(&doc).unwrap_or_else(|e| panic!("{proto} inbound REALITY failed: {e}"));
        assert!(matches!(
            plan.inbounds()[0].stream().unwrap().security(),
            StreamSecurityPlan::Reality(RealityPlan::Server(_))
        ));
    }
    for (idx, proto) in ["http", "socks"].into_iter().enumerate() {
        let mut out = json!({
            "tag": "target-out",
            "protocol": proto,
            "server": {"address": "127.0.0.1", "port": 18200 + u16::try_from(idx).unwrap()},
            "security": client_reality()
        });
        if proto == "socks" {
            out["settings"] = json!({"udpRelay": false});
        }
        let doc = wrap_outbound(out);
        let plan = parse_linux(&doc).unwrap_or_else(|e| panic!("{proto} outbound REALITY failed: {e}"));
        assert!(matches!(
            plan.outbounds()[0].stream().unwrap().security(),
            StreamSecurityPlan::Reality(RealityPlan::Client(_))
        ));
    }

    // 2. Accepted: anytls inbound & outbound over tcp + REALITY; rejected over ws + REALITY.
    let anytls_in_ok = wrap_inbound(json!({
        "tag": "any-in",
        "protocol": "anytls",
        "listen": {"address": "127.0.0.1", "port": 18210},
        "security": server_reality(),
        "settings": {"users": [{"password": "pw"}]}
    }));
    parse_linux(&anytls_in_ok).expect("anytls inbound tcp+REALITY");

    let anytls_out_ok = wrap_outbound(json!({
        "tag": "target-out",
        "protocol": "anytls",
        "server": {"address": "127.0.0.1", "port": 18211},
        "security": client_reality(),
        "settings": {"password": "pw"}
    }));
    parse_linux(&anytls_out_ok).expect("anytls outbound tcp+REALITY");

    let anytls_in_ws_bad = wrap_inbound(json!({
        "tag": "any-in-ws",
        "protocol": "anytls",
        "listen": {"address": "127.0.0.1", "port": 18212},
        "transport": {"type": "ws", "settings": {"path": "/ws"}},
        "security": server_reality(),
        "settings": {"users": [{"password": "pw"}]}
    }));
    assert!(parse_linux(&anytls_in_ws_bad).is_err());

    // 3. Accepted: vless, vmess, trojan, shadowsocks x (tcp, ws, httpupgrade, http, grpc, xhttp) + REALITY.
    let mut next_port = 18300u16;
    for proto in ["vless", "vmess", "trojan", "shadowsocks"] {
        for net in ["tcp", "ws", "httpupgrade", "http", "grpc", "xhttp"] {
            next_port += 1;
            let in_settings = match proto {
                "vless" | "vmess" => json!({"users": [{"uuid": UUID}]}),
                "trojan" => json!({"users": [{"password": "pw"}]}),
                "shadowsocks" => json!({"method": "2022-blake3-aes-128-gcm", "password": SS_PSK}),
                _ => unreachable!(),
            };
            let in_doc = wrap_inbound(json!({
                "tag": "in-node",
                "protocol": proto,
                "listen": {"address": "127.0.0.1", "port": next_port},
                "transport": transport_for(net, true),
                "security": server_reality(),
                "settings": in_settings
            }));
            let plan = parse_linux(&in_doc)
                .unwrap_or_else(|e| panic!("inbound {proto}+{net}+REALITY failed: {e}"));
            assert!(matches!(
                plan.inbounds()[0].stream().unwrap().security(),
                StreamSecurityPlan::Reality(RealityPlan::Server(_))
            ));

            let out_settings = match proto {
                "vless" | "vmess" => json!({"uuid": UUID}),
                "trojan" => json!({"password": "pw"}),
                "shadowsocks" => json!({"method": "2022-blake3-aes-128-gcm", "password": SS_PSK}),
                _ => unreachable!(),
            };
            let out_doc = wrap_outbound(json!({
                "tag": "target-out",
                "protocol": proto,
                "server": {"address": "127.0.0.1", "port": next_port},
                "transport": transport_for(net, false),
                "security": client_reality(),
                "settings": out_settings
            }));
            let plan = parse_linux(&out_doc)
                .unwrap_or_else(|e| panic!("outbound {proto}+{net}+REALITY failed: {e}"));
            assert!(matches!(
                plan.outbounds()[0].stream().unwrap().security(),
                StreamSecurityPlan::Reality(RealityPlan::Client(_))
            ));
        }
    }

    // 4. vlessReverse portal (over REALITY inbound) and bridge (over REALITY outbound) accepted.
    let vless_reverse_ok = json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "inbound": [
            {
                "tag": "vless-in",
                "protocol": "vless",
                "listen": {"address": "127.0.0.1", "port": 18401},
                "transport": {"type": "tcp"},
                "security": server_reality(),
                "settings": {"users": [{"uuid": UUID}]}
            },
            {
                "tag": "bridge-in",
                "protocol": "vlessReverse",
                "settings": {"outbound": "vless-out"}
            }
        ],
        "outbound": [
            {"tag": "direct", "protocol": "direct"},
            {
                "tag": "portal-out",
                "protocol": "vlessReverse",
                "settings": {"inbound": "vless-in", "users": [UUID]}
            },
            {
                "tag": "vless-out",
                "protocol": "vless",
                "server": {"address": "127.0.0.1", "port": 18402},
                "transport": {"type": "tcp"},
                "security": client_reality(),
                "settings": {"uuid": UUID}
            }
        ],
        "route": {"final": "direct"}
    });
    parse_linux(&vless_reverse_ok).expect("vlessReverse bound to REALITY vless");

    // 5. Rejected unsupported combinations: mkcp, quic, xhttp h3, plus QUIC/local/tun/group protocols.
    for net in ["mkcp", "quic"] {
        let bad = wrap_inbound(json!({
            "tag": "bad-net",
            "protocol": "vless",
            "listen": {"address": "127.0.0.1", "port": 18410},
            "transport": {"type": net},
            "security": server_reality(),
            "settings": {"users": [{"uuid": UUID}]}
        }));
        assert!(parse_linux(&bad).is_err(), "{net}+REALITY should be rejected");
    }

    let xhttp_h3_bad = wrap_outbound(json!({
        "tag": "target-out",
        "protocol": "vless",
        "server": {"address": "127.0.0.1", "port": 18411},
        "transport": {
            "type": "xhttp",
            "settings": {"mode": "stream-one", "host": "example.com", "path": "/xh", "httpVersions": ["h3"]}
        },
        "security": client_reality(),
        "settings": {"uuid": UUID}
    }));
    assert!(parse_linux(&xhttp_h3_bad).is_err(), "xhttp h3 + REALITY must be rejected");

    let rejected_inbounds = vec![
        json!({"tag":"hy2","protocol":"hysteria2","listen":{"address":"127.0.0.1","port":18420},"security":server_reality(),"settings":{"users":[{"name":"u","password":"p"}]}}),
        json!({"tag":"tuic","protocol":"tuic","listen":{"address":"127.0.0.1","port":18421},"security":server_reality(),"settings":{"users":[{"uuid":UUID,"password":"p"}]}}),
        json!({"tag":"direct-in","protocol":"direct","listen":{"address":"127.0.0.1","port":18422},"security":server_reality()}),
        json!({"tag":"dns-in","protocol":"dns","listen":{"address":"127.0.0.1","port":18423},"security":server_reality(),"settings":{"mode":"dot"}}),
        json!({"tag":"tun-in","protocol":"tun","security":server_reality(),"settings":{"address":"10.0.0.1/24","stack":"weneed"}}),
        json!({"tag":"redir-in","protocol":"redirect","listen":{"address":"127.0.0.1","port":18424},"security":server_reality()}),
        json!({"tag":"tp-in","protocol":"tproxy","listen":{"address":"127.0.0.1","port":18425},"security":server_reality()}),
        json!({"tag":"sr-in","protocol":"sniRouter","listen":{"address":"127.0.0.1","port":18426},"security":server_reality(),"settings":{"rules":[{"sni":["example.com"],"dest":"127.0.0.1:443"}]}}),
    ];
    for case in rejected_inbounds {
        assert!(parse_linux(&wrap_inbound(case)).is_err());
    }

    for proto in ["direct", "blackhole", "dns"] {
        let bad_out = wrap_outbound(json!({
            "tag": "target-out",
            "protocol": proto,
            "security": client_reality()
        }));
        assert!(parse_linux(&bad_out).is_err(), "{proto} outbound must reject REALITY");
    }

    let wg_bad_endpoint = json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "inbound": [{
            "tag": "socks-in",
            "protocol": "socks",
            "listen": {"address": "127.0.0.1", "port": 18430},
            "settings": {"versions": ["5"], "udpRelay": false}
        }],
        "endpoints": [{
            "tag": "wg-main",
            "type": "wireguard",
            "security": client_reality(),
            "settings": {
                "privateKey": REALITY_KEY,
                "address": ["10.0.0.2/24"],
                "peers": [{"publicKey": REALITY_KEY, "allowedIps": ["0.0.0.0/0"]}]
            }
        }],
        "outbound": [{"tag": "direct", "protocol": "direct"}],
        "route": {"final": "direct"}
    });
    assert!(parse_linux(&wg_bad_endpoint).is_err(), "wireguard endpoint must reject security");
}

#[test]
#[allow(clippy::too_many_lines, reason = "D32b REALITY dest, proxyProtocol, fallbackLimits, routing, and spiderX matrix")]
fn reality_dest_proxy_protocol_fallback_limits_routing_and_spider_x() {
    let make_in = |dest: &str, extra: Value| {
        let mut settings = json!({
            "dest": dest,
            "serverNames": ["example.com"],
            "privateKey": REALITY_KEY,
            "shortIds": ["0102030405060708"]
        });
        if let Value::Object(extra_map) = extra {
            settings.as_object_mut().unwrap().extend(extra_map);
        }
        wrap_inbound(json!({
            "tag": "v-in",
            "protocol": "vless",
            "listen": {"address": "127.0.0.1", "port": 18500},
            "security": {"type": "reality", "settings": settings},
            "settings": {"users": [{"uuid": UUID}]}
        }))
    };

    // 1. dest variants: IPv4:port, [IPv6]:port, domain:port accepted; missing port rejected.
    for ok_dest in ["127.0.0.1:8443", "[::1]:8443", "origin.example:443"] {
        parse_linux(&make_in(ok_dest, json!({}))).expect("valid TCP dest");
    }
    assert!(parse_linux(&make_in("origin.example", json!({}))).is_err());

    // Unix / abstract Unix dest platform gates.
    let fs_plan = parse_linux(&make_in("/tmp/fallback.sock", json!({}))).expect("linux unix dest");
    let StreamSecurityPlan::Reality(RealityPlan::Server(srv)) =
        fs_plan.inbounds()[0].stream().unwrap().security()
    else {
        panic!();
    };
    assert!(matches!(
        srv.target(),
        RealityTargetPlan::Unix { path, is_abstract: false } if path.as_ref() == "/tmp/fallback.sock"
    ));
    parse_native_config_json_for_platform(
        &make_in("/tmp/fallback.sock", json!({})).to_string(),
        None,
        TunHostPlatform::MacOs,
    )
    .expect("macos unix dest");
    assert!(
        parse_native_config_json_for_platform(
            &make_in("/tmp/fallback.sock", json!({})).to_string(),
            None,
            TunHostPlatform::Windows,
        )
        .is_err()
    );
    for abs in ["@fallback", "@@padded"] {
        let abs_plan = parse_linux(&make_in(abs, json!({}))).expect("linux abstract dest");
        let StreamSecurityPlan::Reality(RealityPlan::Server(abs_srv)) =
            abs_plan.inbounds()[0].stream().unwrap().security()
        else {
            panic!();
        };
        assert!(matches!(
            abs_srv.target(),
            RealityTargetPlan::Unix { is_abstract: true, .. }
        ));
        assert!(
            parse_native_config_json_for_platform(
                &make_in(abs, json!({})).to_string(),
                None,
                TunHostPlatform::MacOs,
            )
            .is_err()
        );
    }

    // 2. proxyProtocol 0..=2 accepted, 3 rejected.
    for pp in [0u8, 1, 2] {
        let plan = parse_linux(&make_in("127.0.0.1:8443", json!({"proxyProtocol": pp}))).unwrap();
        let StreamSecurityPlan::Reality(RealityPlan::Server(r)) =
            plan.inbounds()[0].stream().unwrap().security()
        else {
            panic!();
        };
        assert_eq!(r.proxy_protocol(), pp);
    }
    assert!(parse_linux(&make_in("127.0.0.1:8443", json!({"proxyProtocol": 3}))).is_err());

    // 3. fallbackLimits validation.
    let fl_doc = make_in(
        "127.0.0.1:8443",
        json!({
            "fallbackLimits": {
                "upload": {"afterBytes": 1024, "bytesPerSec": 8192, "burstBytes": 16384},
                "download": {"afterBytes": 0, "bytesPerSec": 4096, "burstBytes": 4096}
            }
        }),
    );
    let fallback_plan = parse_linux(&fl_doc).expect("valid fallbackLimits");
    let StreamSecurityPlan::Reality(RealityPlan::Server(fl_srv)) =
        fallback_plan.inbounds()[0].stream().unwrap().security()
    else {
        panic!();
    };
    assert_eq!(fl_srv.fallback_limits().upload.unwrap().after_bytes, 1024);
    assert_eq!(fl_srv.fallback_limits().download.unwrap().bytes_per_sec, 4096);
    assert_eq!(fl_srv.fallback_limits().max_connections, None);

    // Explicit maxConnections (both 0 = unlimited and positive exact cap).
    for (raw_max, expected) in [(0_u64, Some(0_u32)), (2048_u64, Some(2048_u32))] {
        let doc = make_in(
            "127.0.0.1:8443",
            json!({"fallbackLimits": {"maxConnections": raw_max}}),
        );
        let plan = parse_linux(&doc).expect("valid fallbackLimits.maxConnections");
        let StreamSecurityPlan::Reality(RealityPlan::Server(srv)) =
            plan.inbounds()[0].stream().expect("stream plan").security()
        else {
            panic!("expected REALITY server plan");
        };
        assert_eq!(srv.fallback_limits().max_connections, expected);
    }

    for bad_fl in [
        json!({"fallbackLimits": {"download": {"bytesPerSec": 0}}}),
        json!({"fallbackLimits": {"download": {"bytesPerSec": 8192, "burstBytes": 4096}}}),
        json!({"fallbackLimits": {"download": {"bytesPerSec": 4096, "extra": 1}}}),
        json!({"fallbackLimits": {"maxConnections": -1}}),
        json!({"fallbackLimits": {"maxConnections": 4_294_967_296_u64}}),
        json!({"fallbackLimits": {"maxConnections": "512"}}),
    ] {
        assert!(parse_linux(&make_in("127.0.0.1:8443", bad_fl)).is_err());
    }

    // 4. reality.detour + reality.domainResolver + bootstrap cycle rejection + unix conflict.
    let detour_ok = json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "dns": {
            "resolvers": [{"tag": "dns-local", "type": "udp", "server": {"address": "127.0.0.1", "port": 5353}}],
            "final": "dns-local"
        },
        "inbound": [{
            "tag": "v-in",
            "protocol": "vless",
            "listen": {"address": "127.0.0.1", "port": 18510},
            "security": {
                "type": "reality",
                "settings": {
                    "dest": "camo.example:443",
                    "serverNames": ["example.com"],
                    "privateKey": REALITY_KEY,
                    "shortIds": ["0102030405060708"],
                    "detour": "socks-hop",
                    "domainResolver": "dns-local"
                }
            },
            "settings": {"users": [{"uuid": UUID}]}
        }],
        "outbound": [
            {"tag": "direct", "protocol": "direct"},
            {"tag": "socks-hop", "protocol": "socks", "server": {"address": "127.0.0.1", "port": 18511}}
        ],
        "route": {"final": "direct"}
    });
    let detour_plan = parse_linux(&detour_ok).expect("valid reality detour + domainResolver");
    let StreamSecurityPlan::Reality(RealityPlan::Server(d_srv)) =
        detour_plan.inbounds()[0].stream().unwrap().security()
    else {
        panic!();
    };
    assert_eq!(d_srv.detour_index(), Some(1));
    assert!(d_srv.domain_resolver().is_some());

    // Unix dest + detour / domainResolver rejected.
    assert!(parse_linux(&make_in("/tmp/fb.sock", json!({"detour": "direct"}))).is_err());
    assert!(parse_linux(&make_in("/tmp/fb.sock", json!({"domainResolver": "missing"}))).is_err());

    // Bootstrap cycle via reality.detour -> socks-hop (domain) -> dns-loop (detour: socks-hop).
    let cycle_doc = json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "dns": {
            "resolvers": [{
                "tag": "dns-loop",
                "type": "udp",
                "server": {"address": "127.0.0.1", "port": 5353},
                "detour": "socks-hop"
            }],
            "final": "dns-loop"
        },
        "inbound": [{
            "tag": "v-in",
            "protocol": "vless",
            "listen": {"address": "127.0.0.1", "port": 18512},
            "security": {
                "type": "reality",
                "settings": {
                    "dest": "127.0.0.1:8443",
                    "serverNames": ["example.com"],
                    "privateKey": REALITY_KEY,
                    "shortIds": ["0102030405060708"],
                    "detour": "socks-hop"
                }
            },
            "settings": {"users": [{"uuid": UUID}]}
        }],
        "outbound": [
            {"tag": "direct", "protocol": "direct"},
            {
                "tag": "socks-hop",
                "protocol": "socks",
                "server": {"address": "proxy.example", "port": 18513},
                "dial": {"domainResolver": "dns-loop"}
            }
        ],
        "route": {"final": "direct"}
    });
    assert!(parse_linux(&cycle_doc).is_err(), "bootstrap cycle via reality.detour must fail");

    // 5. Client spiderX validation.
    for (spider, ok) in [("/", true), ("/health?x=1", true), ("no-slash", false), ("/bad\npath", false)] {
        let doc = wrap_outbound(json!({
            "tag": "target-out",
            "protocol": "vless",
            "server": {"address": "127.0.0.1", "port": 18520},
            "security": {
                "type": "reality",
                "settings": {
                    "serverName": "example.com",
                    "publicKey": REALITY_KEY,
                    "shortId": "0102030405060708",
                    "spiderX": spider
                }
            },
            "settings": {"uuid": UUID}
        }));
        assert_eq!(parse_linux(&doc).is_ok(), ok, "spiderX={spider:?}");
    }
}
