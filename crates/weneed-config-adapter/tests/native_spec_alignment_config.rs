// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Native JSON protocol spec alignment & wire defaults configuration tests.

#![forbid(unsafe_code)]

use serde_json::json;
use weneed_config_adapter::{
    ConfigErrorKind, GrpcPlan, NativeApiListenEndpoint, OutboundProtocolPlan, TunHostPlatform,
    parse_native_config_json, parse_native_config_json_for_platform,
};

const TEST_UUID: &str = "b831381d-6324-4d53-ad4f-8cda48b30811";

#[test]
fn tcp_and_xudp_idle_settings_are_independent_and_accept_zero() {
    for protocol in ["smux", "yamux", "h2mux", "muxCool"] {
        let mut doc = json!({
            "general": {"schema": {"major": 1, "minor": 0}},
            "inbound": [{"tag": "s", "protocol": "socks",
                "listen": {"address": "127.0.0.1", "port": 1080}}],
            "outbound": [{"tag": "v", "protocol": "vless",
                "server": {"address": "127.0.0.1", "port": 443},
                "multiplex": {"enabled": true, "onlyTcp": true, "protocol": protocol},
                "settings": {"uuid": TEST_UUID, "xudpMux": {"enabled": true}}}],
            "route": {"final": "v"}
        });
        for (tcp, udp) in [(None, None), (Some(0), Some(50)), (Some(7), Some(0))] {
            if let Some(secs) = tcp {
                doc["outbound"][0]["multiplex"]["idleTimeoutSecs"] = json!(secs);
            }
            if let Some(secs) = udp {
                doc["outbound"][0]["settings"]["xudpMux"]["idleTimeoutSecs"] = json!(secs);
            }
            let plan = parse_native_config_json(&doc.to_string()).expect("valid mux policy");
            let OutboundProtocolPlan::Vless(v) = plan.outbounds()[0].protocol() else {
                panic!("expected VLESS");
            };
            assert_eq!(v.multiplex().expect("TCP pool").idle_timeout_secs, tcp.unwrap_or(30));
            assert_eq!(v.xudp_mux().expect("UDP pool").idle_timeout_secs, udp.unwrap_or(30));
        }
        for bad in [json!(-1), json!(4_294_967_296_u64), json!(0.25), json!("30")] {
            for tcp in [true, false] {
                let mut invalid = doc.clone();
                let node = &mut invalid["outbound"][0];
                let pool = if tcp { &mut node["multiplex"] } else { &mut node["settings"]["xudpMux"] };
                pool["idleTimeoutSecs"] = bad.clone();
                assert!(parse_native_config_json(&invalid.to_string()).is_err());
            }
        }
    }
}

const TEST_CERT_PEM: &str = "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n";
const TEST_KEY_PEM: &str = "-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n";

#[test]
fn dns_top_level_and_resolver_rewrite_ttl_rejected_while_rule_resolve_allowed() {
    for bad_dns in [
        json!({
            "rewriteTtlSecs": 600,
            "resolvers": [{"tag": "sys", "type": "system"}],
            "final": "sys"
        }),
        json!({
            "resolvers": [{"tag": "u", "type": "udp", "server": {"address": "1.1.1.1", "port": 53}, "rewriteTtlSecs": 60}],
            "final": "u"
        }),
        json!({
            "resolvers": [{"tag": "h", "type": "hosts", "settings": {"entries": {"a.test": ["127.0.0.1"]}}, "rewriteTtlSecs": 60}],
            "final": "h"
        }),
        json!({
            "resolvers": [{"tag": "f", "type": "fakeIp", "settings": {"ipv4Range": "198.18.0.0/24"}, "rewriteTtlSecs": 60}],
            "final": "f"
        }),
        json!({
            "resolvers": [
                {"tag": "sys", "type": "system"},
                {"tag": "g", "type": "group", "settings": {"members": ["sys"]}, "rewriteTtlSecs": 60}
            ],
            "final": "g"
        }),
    ] {
        let doc = json!({
            "general": {"schema": {"major": 1, "minor": 0}},
            "dns": bad_dns,
            "inbound": [{
                "tag": "socks-in", "protocol": "socks",
                "listen": {"address": "127.0.0.1", "port": 1080},
                "settings": {"udpRelay": false}
            }],
            "outbound": [{"tag": "d", "protocol": "direct"}],
            "route": {"final": "d"}
        });
        let err = parse_native_config_json(&doc.to_string()).unwrap_err();
        assert!(
            matches!(err.kind(), ConfigErrorKind::UnsupportedField { field } if field == "rewriteTtlSecs"),
            "expected UnsupportedField(rewriteTtlSecs), got {err:?}"
        );
    }

    let ok_doc = json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "dns": {
            "resolvers": [{"tag": "u", "type": "udp", "server": {"address": "1.1.1.1", "port": 53}}],
            "rules": [
                {"when": {"domain": ["opt.test"]}, "action": {"type": "setOptions", "rewriteTtlSecs": 120}},
                {"when": {"domain": ["ev.test"]}, "action": {"type": "evaluate", "resolver": "u", "rewriteTtlSecs": 90, "resultTag": "r1"}},
                {"when": {"domain": ["rt.test"]}, "action": {"type": "route", "resolver": "u", "rewriteTtlSecs": 45}}
            ],
            "final": "u"
        },
        "inbound": [{
            "tag": "socks-in", "protocol": "socks",
            "listen": {"address": "127.0.0.1", "port": 1080},
            "settings": {"udpRelay": false}
        }],
        "route": {
            "rules": [
                {"when": {"domain": ["resolve.test"]}, "action": {"type": "resolve", "resolver": "u", "rewriteTtlSecs": 30}}
            ],
            "final": "d"
        },
        "outbound": [{"tag": "d", "protocol": "direct"}]
    });
    parse_native_config_json(&ok_doc.to_string()).unwrap();
}

#[test]
fn defaults_detour_and_api_tls_alpn() {
    let bad_detour = json!({
        "general": {
            "schema": {"major": 1, "minor": 0},
            "defaults": {"outbound": {"detour": "upstream"}}
        },
        "inbound": [{
            "tag": "socks-in", "protocol": "socks",
            "listen": {"address": "127.0.0.1", "port": 1080},
            "settings": {"udpRelay": false}
        }],
        "outbound": [{"tag": "d", "protocol": "direct"}],
        "route": {"final": "d"}
    });
    let err = parse_native_config_json(&bad_detour.to_string()).unwrap_err();
    assert!(
        matches!(err.kind(), ConfigErrorKind::UnsupportedField { field } if field == "detour"),
        "expected UnsupportedField(detour), got {err:?}"
    );

    let api_ok = json!({
        "general": {
            "schema": {"major": 1, "minor": 0},
            "api": {
                "enabled": true,
                "secret": "0123456789abcdef",
                "listen": [
                    {
                        "address": "127.0.0.1", "port": 19110,
                        "protocols": ["weneedHttp"],
                        "tls": {"certificates": [{"cert": TEST_CERT_PEM, "key": TEST_KEY_PEM}]}
                    },
                    {
                        "address": "127.0.0.1", "port": 19111,
                        "protocols": ["grpc", "weneedHttp"],
                        "tls": {"alpn": ["h2", "http/1.1"], "sessionTickets": false, "certificates": [{"cert": TEST_CERT_PEM, "key": TEST_KEY_PEM}]}
                    }
                ]
            }
        }
    });
    let plan = parse_native_config_json(&api_ok.to_string()).unwrap();
    let NativeApiListenEndpoint::Tcp { tls: Some(tls0), .. } = &plan.api().listeners[0].endpoint else {
        panic!("expected TCP TLS listener 0");
    };
    let NativeApiListenEndpoint::Tcp { tls: Some(tls1), .. } = &plan.api().listeners[1].endpoint else {
        panic!("expected TCP TLS listener 1");
    };
    assert!(tls0.options().session_tickets);
    assert!(!tls1.options().session_tickets);

    for (protocols, alpn) in [
        (json!(["grpc"]), json!(["http/1.1"])),
        (json!(["weneedHttp"]), json!(["h2"])),
        (json!(["weneedHttp"]), json!(["http/1.1", "h2"])),
        (json!(["grpc"]), json!([])),
    ] {
        let bad_api = json!({
            "general": {
                "schema": {"major": 1, "minor": 0},
                "api": {
                    "enabled": true,
                    "secret": "0123456789abcdef",
                    "listen": [{
                        "address": "127.0.0.1", "port": 19112,
                        "protocols": protocols,
                        "tls": {"alpn": alpn, "certificates": [{"cert": TEST_CERT_PEM, "key": TEST_KEY_PEM}]}
                    }]
                }
            }
        });
        assert!(parse_native_config_json(&bad_api.to_string()).is_err());
    }
}

#[test]
fn transport_role_scoping_and_grpc_user_agent() {
    let xhttp_in_bad = json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "inbound": [{
            "tag": "xh-in", "protocol": "vless",
            "listen": {"address": "127.0.0.1", "port": 18443},
            "transport": {"type": "xhttp", "settings": {"path": "/x", "noGrpcHeader": true}},
            "settings": {"users": [{"uuid": TEST_UUID}]}
        }],
        "outbound": [{"tag": "d", "protocol": "direct"}],
        "route": {"final": "d"}
    });
    assert!(parse_native_config_json(&xhttp_in_bad.to_string()).is_err());

    let xhttp_out_bad = json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "outbound": [{
            "tag": "xh-out", "protocol": "vless",
            "server": {"address": "127.0.0.1", "port": 18443},
            "transport": {"type": "xhttp", "settings": {"path": "/x", "noSseHeader": true}},
            "settings": {"uuid": TEST_UUID}
        }],
        "route": {"final": "xh-out"}
    });
    assert!(parse_native_config_json(&xhttp_out_bad.to_string()).is_err());

    for bad_grpc_in_settings in [
        json!({"serviceName": "s", "multiMode": false}),
        json!({"serviceName": "s", "pingTimeoutSecs": 0}),
        json!({"serviceName": "s", "initialWindowBytes": 0}),
        json!({"serviceName": "s", "permitWithoutStream": false}),
        json!({"serviceName": "s", "authority": ""}),
        json!({"serviceName": "s", "userAgent": ""}),
    ] {
        let doc = json!({
            "general": {"schema": {"major": 1, "minor": 0}},
            "inbound": [{
                "tag": "g-in", "protocol": "vless",
                "listen": {"address": "127.0.0.1", "port": 18444},
                "transport": {"type": "grpc", "settings": bad_grpc_in_settings},
                "settings": {"users": [{"uuid": TEST_UUID}]}
            }],
            "outbound": [{"tag": "d", "protocol": "direct"}],
            "route": {"final": "d"}
        });
        assert!(parse_native_config_json(&doc.to_string()).is_err());
    }

    // Outbound gRPC userAgent removes "golang" magic sentinel (sent literally) and accepts empty "" & literals ("chrome", "firefox", "edge")
    for ua in ["chrome", "firefox", "edge", "golang", ""] {
        let doc = json!({
            "general": {"schema": {"major": 1, "minor": 0}},
            "inbound": [{
                "tag": "socks-in", "protocol": "socks",
                "listen": {"address": "127.0.0.1", "port": 1080},
                "settings": {"udpRelay": false}
            }],
            "outbound": [{
                "tag": "g-out", "protocol": "vless",
                "server": {"address": "127.0.0.1", "port": 18444},
                "transport": {"type": "grpc", "settings": {"serviceName": "s", "userAgent": ua}},
                "settings": {"uuid": TEST_UUID}
            }],
            "route": {"final": "g-out"}
        });
        let plan = parse_native_config_json(&doc.to_string()).unwrap();
        assert_eq!(plan.outbounds()[0].stream().unwrap().grpc().unwrap().user_agent(), ua);
    }

    // The default native gRPC user agent is grpc-go/1.68.0.
    let default_ua_doc = json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "inbound": [{
            "tag": "socks-in", "protocol": "socks",
            "listen": {"address": "127.0.0.1", "port": 1080},
            "settings": {"udpRelay": false}
        }],
        "outbound": [{
            "tag": "g-out", "protocol": "vless",
            "server": {"address": "127.0.0.1", "port": 18444},
            "transport": {"type": "grpc", "settings": {"serviceName": "svc"}},
            "settings": {"uuid": TEST_UUID}
        }],
        "route": {"final": "g-out"}
    });
    let default_ua_plan = parse_native_config_json(&default_ua_doc.to_string()).unwrap();
    let grpc: &GrpcPlan = default_ua_plan.outbounds()[0].stream().unwrap().grpc().unwrap();
    assert_eq!(grpc.user_agent(), "grpc-go/1.68.0");
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "end-to-end protocol alignment regression test suite"
)]
fn native_config_validates_mux_listener_and_capacity_limits_and_defaults_user_agent() {
    // Capacity options on the independent XUDP pool use session units.
    for bad_field in [json!({"enabled": true, "scaleUpStreams": 2}), json!({"enabled": true, "maxStreamsPerConnection": 8})] {
        let doc = json!({
            "general": {"schema": {"major": 1, "minor": 0}},
            "inbound": [{
                "tag": "socks-in", "protocol": "socks",
                "listen": {"address": "127.0.0.1", "port": 1080},
                "settings": {"udpRelay": false}
            }],
            "outbound": [{
                "tag": "v", "protocol": "vless",
                "server": {"address": "127.0.0.1", "port": 443},
                "settings": {"uuid": TEST_UUID, "xudpMux": bad_field}
            }],
            "route": {"final": "v"}
        });
        assert!(parse_native_config_json(&doc.to_string()).is_err());
    }

    let doc_xm = json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "inbound": [{
            "tag": "socks-in", "protocol": "socks",
            "listen": {"address": "127.0.0.1", "port": 1080},
            "settings": {"udpRelay": false}
        }],
        "outbound": [
            {
                "tag": "v-def", "protocol": "vless",
                "server": {"address": "127.0.0.1", "port": 443},
                "settings": {"uuid": TEST_UUID, "xudpMux": {"enabled": true}}
            },
            {
                "tag": "v-custom", "protocol": "vless",
                "server": {"address": "127.0.0.1", "port": 443},
                "settings": {"uuid": TEST_UUID, "xudpMux": {"enabled": true, "maxConnections": 3, "maxSessionsPerConnection": 32}}
            }
        ],
        "route": {"final": "v-def"}
    });
    let plan_xm = parse_native_config_json(&doc_xm.to_string()).unwrap();
    let OutboundProtocolPlan::Vless(v0) = plan_xm.outbounds()[0].protocol() else { panic!() };
    assert_eq!(
        (v0.xudp_mux().unwrap().max_connections, v0.xudp_mux().unwrap().max_sessions_per_connection),
        (0, 16)
    );
    let OutboundProtocolPlan::Vless(v1) = plan_xm.outbounds()[1].protocol() else { panic!() };
    assert_eq!(
        (v1.xudp_mux().unwrap().max_connections, v1.xudp_mux().unwrap().max_sessions_per_connection),
        (3, 32)
    );
    // The default general.userAgent is "curl/8.12.1".
    assert_eq!(plan_xm.user_agent(), "curl/8.12.1");

    // socks/mixed bind.port rejects array & overlapping ranges
    for bad_port in [json!([19000, "19002-19004"]), json!("19000-19002,19002"), json!("")] {
        for proto in ["socks", "mixed"] {
            let doc = json!({
                "general": {"schema": {"major": 1, "minor": 0}},
                "inbound": [{
                    "tag": "in", "protocol": proto,
                    "listen": {"address": "127.0.0.1", "port": 1080},
                    "settings": {"udpRelay": false, "bind": {"enabled": true, "port": bad_port}}
                }],
                "outbound": [{"tag": "d", "protocol": "direct"}],
                "route": {"final": "d"}
            });
            assert!(parse_native_config_json(&doc.to_string()).is_err());
        }
    }

    // listen.unixPath strictly mutually exclusive with networks
    let unix_with_net = json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "inbound": [{
            "tag": "u", "protocol": "vless",
            "listen": {"unixPath": "/tmp/weneed-c224-unix.sock", "networks": ["tcp"]},
            "settings": {"users": [{"uuid": TEST_UUID}]}
        }],
        "outbound": [{"tag": "d", "protocol": "direct"}],
        "route": {"final": "d"}
    });
    assert!(parse_native_config_json_for_platform(&unix_with_net.to_string(), None, TunHostPlatform::Linux).is_err());

    // dead bootstrap / tcpKeepAliveSecs rejected; "endpoints" module root allowed without unknown-root warning
    let doc_modules = json!({
        "general": {
            "schema": {"major": 1, "minor": 0},
            "log": {"runtime": {"modules": {"endpoints": "debug", "endpoints.tailscale": "info"}}}
        },
        "inbound": [{
            "tag": "socks-in", "protocol": "socks",
            "listen": {"address": "127.0.0.1", "port": 1080},
            "settings": {"udpRelay": false}
        }],
        "outbound": [{"tag": "d", "protocol": "direct"}],
        "route": {"final": "d"}
    });
    let mod_plan = parse_native_config_json(&doc_modules.to_string()).unwrap();
    assert!(
        !mod_plan.warnings().iter().any(|w| {
            let s = w.to_string();
            s.contains("unknown") || s.contains("modules")
        }),
        "unexpected module warning: {:?}",
        mod_plan.warnings()
    );

    let doc_bootstrap = json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "inbound": [{
            "tag": "v", "protocol": "vless",
            "listen": {"address": "127.0.0.1", "port": 18445},
            "settings": {"bootstrap": {}, "users": [{"uuid": TEST_UUID}]}
        }],
        "outbound": [{"tag": "d", "protocol": "direct"}],
        "route": {"final": "d"}
    });
    assert!(parse_native_config_json(&doc_bootstrap.to_string()).is_err());

    // capacity bounds raised cleanly (>64 outbounds, >32 DNS resolvers, maxEarlyDataBytes=65535 on outbound httpupgrade)
    let mut outbounds_many: Vec<_> = (0..70)
        .map(|i| json!({"tag": format!("d-{i}"), "protocol": "direct"}))
        .collect();
    outbounds_many.push(json!({
        "tag": "hu-out", "protocol": "vless",
        "server": {"address": "127.0.0.1", "port": 18446},
        "transport": {"type": "httpupgrade", "settings": {"path": "/hu", "maxEarlyDataBytes": 65535}},
        "settings": {"uuid": TEST_UUID}
    }));
    let resolvers_40: Vec<_> = (0..40)
        .map(|i| json!({"tag": format!("r-{i}"), "type": "hosts", "settings": {"entries": {"a.test": ["127.0.0.1"]}}}))
        .collect();
    let large_caps = json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "dns": {"resolvers": resolvers_40, "final": "r-0"},
        "inbound": [{
            "tag": "socks-in", "protocol": "socks",
            "listen": {"address": "127.0.0.1", "port": 1080},
            "settings": {"udpRelay": false}
        }],
        "outbound": outbounds_many,
        "route": {"final": "d-0"}
    });
    parse_native_config_json(&large_caps.to_string()).unwrap();
}
