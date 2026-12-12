// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use serde_json::{Value, json};
use weneed_config_adapter::{
    ConfigErrorKind, TunHostPlatform, parse_native_config_json_for_platform,
};

const UUID: &str = "11111111-2222-4333-8444-555555555555";
const REALITY_KEY: &str = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";

fn parse(doc: &Value) -> Result<weneed_config_adapter::CoreConfigPlan, weneed_config_adapter::ConfigError> {
    parse_native_config_json_for_platform(&doc.to_string(), None, TunHostPlatform::Windows)
}

fn inbound_doc(protocol: &str, settings: Value, transport: Value, security: Option<Value>) -> Value {
    let mut ib = serde_json::Map::new();
    ib.insert("tag".to_owned(), json!("in-0"));
    ib.insert("protocol".to_owned(), json!(protocol));
    ib.insert("listen".to_owned(), json!({"address": "127.0.0.1", "port": 18080}));
    ib.insert("settings".to_owned(), settings);
    ib.insert("transport".to_owned(), transport);
    if let Some(sec) = security {
        ib.insert("security".to_owned(), sec);
    }
    json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "inbound": [Value::Object(ib)],
        "outbound": [{"tag": "direct", "protocol": "direct"}],
        "route": {"final": "direct"}
    })
}

fn outbound_doc(protocol: &str, settings: Value, transport: Value, security: Option<Value>) -> Value {
    let mut ob = serde_json::Map::new();
    ob.insert("tag".to_owned(), json!("out-0"));
    ob.insert("protocol".to_owned(), json!(protocol));
    ob.insert("server".to_owned(), json!({"address": "127.0.0.1", "port": 18081}));
    ob.insert("settings".to_owned(), settings);
    ob.insert("transport".to_owned(), transport);
    if let Some(sec) = security {
        ob.insert("security".to_owned(), sec);
    }
    json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "inbound": [{
            "tag": "socks-in",
            "protocol": "socks",
            "listen": {"address": "127.0.0.1", "port": 18080},
            "settings": {"versions": ["5"], "udpRelay": false}
        }],
        "outbound": [Value::Object(ob)],
        "route": {"final": "out-0"}
    })
}

#[test]
#[allow(clippy::too_many_lines, reason = "D41 TCP HTTP header config and cross-layer validation matrix")]
fn tcp_http_header_config_and_cross_layer_matrix() {
    // 1. Valid inbound + outbound tcp header.type = "http" with Constraint (3) allowed Proxy-Authorization.
    let ib = inbound_doc(
        "vless",
        json!({"users": [{"uuid": UUID}]}),
        json!({
            "type": "tcp",
            "settings": {
                "header": {
                    "type": "http",
                    "request": {
                        "version": "1.1",
                        "method": "GET",
                        "path": ["/a", "/b"],
                        "host": ["cdn1.example", "CDN2.example"],
                        "headers": {
                            "X-Custom": ["one", "two"],
                            "Proxy-Authorization": "Basic abc=="
                        }
                    },
                    "response": {
                        "version": "1.1",
                        "status": "200",
                        "reason": "OK",
                        "headers": {
                            "Set-Cookie": ["a=1", "b=2"],
                            "Proxy-Authenticate": "Basic realm=\"proxy\""
                        }
                    }
                }
            }
        }),
        None,
    );
    let parsed = parse(&ib).unwrap();
    let hdr = parsed.inbounds()[0].stream().unwrap().tcp_header().unwrap();
    assert_eq!(hdr.request().method(), "GET");
    assert_eq!(hdr.request().paths(), &["/a", "/b"]);
    assert_eq!(hdr.request().hosts(), &["cdn1.example", "cdn2.example"]);
    assert_eq!(hdr.response().status(), 200);
    assert_eq!(
        hdr.response()
            .headers()
            .iter()
            .find(|(k, _)| k == "Set-Cookie")
            .unwrap()
            .1,
        vec!["a=1", "b=2"]
    );

    // 2. Single >4096 B warning per request (no duplicates!).
    let long_hdr = "x".repeat(4500);
    let warn_doc = outbound_doc(
        "vless",
        json!({"uuid": UUID}),
        json!({
            "type": "tcp",
            "settings": {
                "header": {
                    "type": "http",
                    "request": {
                        "path": ["/ok"],
                        "headers": {"X-Long": long_hdr}
                    }
                }
            }
        }),
        None,
    );
    let report = parse(&warn_doc).unwrap();
    let h1_warns: Vec<_> = report
        .warnings()
        .iter()
        .filter(|w| w.to_string().contains("4096"))
        .collect();
    assert_eq!(h1_warns.len(), 1, "expected single >4096 warning, got: {:?}", report.warnings());

    // 3. Reject single line > 8192 B, > 64 header lines, and forbidden Host/Transfer-Encoding.
    let too_long = "x".repeat(8200);
    assert!(parse(&outbound_doc(
        "vless",
        json!({"uuid": UUID}),
        json!({"type": "tcp", "settings": {"header": {"type": "http", "request": {"headers": {"X-Huge": too_long}}}}}),
        None,
    )).is_err());

    let mut map_65 = serde_json::Map::new();
    for i in 0..64 {
        map_65.insert(format!("X-H{i}"), Value::String("v".into()));
    }
    assert!(parse(&outbound_doc(
        "vless",
        json!({"uuid": UUID}),
        json!({"type": "tcp", "settings": {"header": {"type": "http", "request": {"headers": Value::Object(map_65)}}}}),
        None,
    )).is_err());

    for bad_hdr in ["Host", "hOsT", "Connection", "Transfer-Encoding", "Upgrade"] {
        assert!(parse(&inbound_doc(
            "vless",
            json!({"users": [{"uuid": UUID}]}),
            json!({"type": "tcp", "settings": {"header": {"type": "http", "request": {"headers": {bad_hdr: "v"}}}}}),
            None,
        )).is_err(), "{bad_hdr}");
    }

    // 4. Cross-layer prohibitions: TLS, REALITY, VLESS vision, Shadowsocks with none-tls? Wait: SS is bare=false on tcp+http.
    let tls_doc = outbound_doc(
        "vless",
        json!({"uuid": UUID}),
        json!({"type": "tcp", "settings": {"header": {"type": "http"}}}),
        Some(json!({"type": "tls", "settings": {"serverName": "example.com"}})),
    );
    assert!(parse(&tls_doc).is_err());

    let reality_doc = outbound_doc(
        "vless",
        json!({"uuid": UUID}),
        json!({"type": "tcp", "settings": {"header": {"type": "http"}}}),
        Some(json!({"type": "reality", "settings": {"serverName": "example.com", "publicKey": REALITY_KEY, "shortId": "0102"}})),
    );
    assert!(parse(&reality_doc).is_err());

    let vless_vision = outbound_doc(
        "vless",
        json!({"uuid": UUID, "flow": "vision"}),
        json!({"type": "tcp", "settings": {"header": {"type": "http"}}}),
        None,
    );
    assert!(parse(&vless_vision).is_err());

    let ss_tcp_http_ok = outbound_doc(
        "shadowsocks",
        json!({"method": "aes-128-gcm", "password": "secret"}),
        json!({"type": "tcp", "settings": {"header": {"type": "http"}}}),
        None,
    );
    let ss_plan = parse(&ss_tcp_http_ok).unwrap();
    if let weneed_config_adapter::OutboundProtocolPlan::Shadowsocks(ss) = ss_plan.outbounds()[0].protocol() {
        assert_eq!(ss.udp_encoding(), weneed_config_adapter::ShadowsocksUdpEncoding::SingUotV2);
    } else {
        panic!("expected Shadowsocks outbound");
    }

    let ss_tcp_http_native_udp = outbound_doc(
        "shadowsocks",
        json!({"method": "aes-128-gcm", "password": "secret", "udpEncoding": "native"}),
        json!({"type": "tcp", "settings": {"header": {"type": "http"}}}),
        None,
    );
    let ss_warn = parse(&ss_tcp_http_native_udp).unwrap();
    assert!(
        ss_warn
            .warnings()
            .iter()
            .any(|w| w.to_string().contains("non-bare")),
        "expected non-bare warning, got: {:?}",
        ss_warn.warnings()
    );

    let trojan_fallbacks = inbound_doc(
        "trojan",
        json!({"users": [{"password": "pw"}], "fallbacks": [{"dest": "127.0.0.1:80"}]}),
        json!({"type": "tcp", "settings": {"header": {"type": "http"}}}),
        None,
    );
    assert!(parse(&trojan_fallbacks).is_err());

    // Allowed: bare Shadowsocks method "none" or wait - native SS requires encryption? Wait: VMess is allowed over tcp header http!
    let vmess_ok = outbound_doc(
        "vmess",
        json!({"uuid": UUID}),
        json!({"type": "tcp", "settings": {"header": {"type": "http"}}}),
        None,
    );
    assert!(parse(&vmess_ok).is_ok());
}

#[test]
#[allow(clippy::too_many_lines, reason = "D41 WebSocket native spec validation matrix")]
fn ws_native_spec_rules() {
    // 1. Multi-host, requestHeaders OR, responseHeaders, path with ?ed= kept literal, emptyFrame heartbeat.
    let ib = inbound_doc(
        "vless",
        json!({"users": [{"uuid": UUID}]}),
        json!({
            "type": "ws",
            "settings": {
                "path": "/chat?ed=99&mode=1",
                "host": ["ws1.example", "WS2.example:8443"],
                "requestHeaders": {
                    "X-Auth": ["t1", "t2"],
                    "Proxy-Authorization": "Bearer xyz"
                },
                "responseHeaders": {
                    "X-Srv": ["a", "b"]
                },
                "maxEarlyDataBytes": 512,
                "earlyDataHeaderName": "X-Early-Ws",
                "heartbeatIntervalSecs": 5,
                "heartbeatType": "emptyFrame"
            }
        }),
        None,
    );
    let plan = parse(&ib).unwrap();
    let ws = plan.inbounds()[0].stream().unwrap().ws().unwrap();
    assert!(ws.is_native());
    assert_eq!(ws.path(), "/chat?ed=99&mode=1");
    assert_eq!(ws.hosts(), &["ws1.example", "ws2.example:8443"]);
    assert_eq!(ws.early_data_header(), Some("X-Early-Ws"));
    assert_eq!(ws.max_early_data(), 512);
    assert!(ws.heartbeat_empty_frame());
    assert_eq!(ws.heartbeat_period(), 5);

    // 2. responseHeaders permanently forbids Sec-WebSocket-Protocol (L03-04).
    assert!(parse(&inbound_doc(
        "vless",
        json!({"users": [{"uuid": UUID}]}),
        json!({
            "type": "ws",
            "settings": {
                "responseHeaders": {"Sec-WebSocket-Protocol": "chat"}
            }
        }),
        None,
    )).is_err());

    // 3. Literal Sec-WebSocket-Protocol in requestHeaders: allowed when maxEarlyDataBytes omitted (disables 0-RTT),
    // rejected when maxEarlyDataBytes > 0 explicitly set, and rejects multi-token string with comma/space.
    let sub_ok = parse(&inbound_doc(
        "vless",
        json!({"users": [{"uuid": UUID}]}),
        json!({
            "type": "ws",
            "settings": {
                "requestHeaders": {"Sec-WebSocket-Protocol": ["proto-a", "proto-b"]}
            }
        }),
        None,
    )).unwrap();
    let ws_sub = sub_ok.inbounds()[0].stream().unwrap().ws().unwrap();
    assert_eq!(ws_sub.max_early_data(), 0);
    assert_eq!(ws_sub.literal_subprotocols(), &["proto-a", "proto-b"]);

    assert!(parse(&inbound_doc(
        "vless",
        json!({"users": [{"uuid": UUID}]}),
        json!({
            "type": "ws",
            "settings": {
                "maxEarlyDataBytes": 128,
                "requestHeaders": {"Sec-WebSocket-Protocol": "proto-a"}
            }
        }),
        None,
    )).is_err());

    assert!(parse(&inbound_doc(
        "vless",
        json!({"users": [{"uuid": UUID}]}),
        json!({
            "type": "ws",
            "settings": {
                "requestHeaders": {"Sec-WebSocket-Protocol": "proto-a, proto-b"}
            }
        }),
        None,
    )).is_err());

    // 4. earlyDataHeaderName: "" path-suffix mode forbids '?' in path when early > 0.
    assert!(parse(&outbound_doc(
        "vless",
        json!({"uuid": UUID}),
        json!({
            "type": "ws",
            "settings": {
                "path": "/ws?v=1",
                "maxEarlyDataBytes": 64,
                "earlyDataHeaderName": ""
            }
        }),
        None,
    )).is_err());

    assert!(parse(&outbound_doc(
        "vless",
        json!({"uuid": UUID}),
        json!({
            "type": "ws",
            "settings": {
                "path": "/ws/",
                "maxEarlyDataBytes": 64,
                "earlyDataHeaderName": ""
            }
        }),
        None,
    )).is_ok());

    // 5. heartbeatIntervalSecs: 0 + heartbeatType: "emptyFrame" warns and ignores.
    let r = parse(&inbound_doc(
        "vless",
        json!({"users": [{"uuid": UUID}]}),
        json!({
            "type": "ws",
            "settings": {
                "heartbeatIntervalSecs": 0,
                "heartbeatType": "emptyFrame"
            }
        }),
        None,
    )).unwrap();
    assert!(!r.inbounds()[0].stream().unwrap().ws().unwrap().heartbeat_empty_frame());
    assert!(r.warnings().iter().any(|w| w.to_string().contains("heartbeatType")));
}

#[test]
fn httpupgrade_native_spec_rules() {
    // 1. Outbound omitted earlyDataHeaderName + maxEarlyDataBytes = 65535 uses pipelining (exempt from header budget).
    let ob_pipe = parse(&outbound_doc(
        "vless",
        json!({"uuid": UUID}),
        json!({
            "type": "httpupgrade",
            "settings": {
                "path": "/up",
                "maxEarlyDataBytes": 65535
            }
        }),
        None,
    )).unwrap();
    let hu_pipe = ob_pipe.outbounds()[0].stream().unwrap().http_upgrade().unwrap();
    assert!(hu_pipe.is_native());
    assert!(hu_pipe.early_data().is_none());
    assert_eq!(hu_pipe.pipelined_early_data_max(), 65535);

    // 2. > 65535 is rejected; earlyDataHeaderName: "Sec-WebSocket-Protocol" with 7000 exceeds 8192 B wire header limit!
    let over = parse(&outbound_doc(
        "vless",
        json!({"uuid": UUID}),
        json!({"type": "httpupgrade", "settings": {"maxEarlyDataBytes": 65536}}),
        None,
    ));
    assert!(matches!(over.unwrap_err().kind(), ConfigErrorKind::InvalidValue { .. }));

    assert!(parse(&outbound_doc(
        "vless",
        json!({"uuid": UUID}),
        json!({
            "type": "httpupgrade",
            "settings": {
                "maxEarlyDataBytes": 7000,
                "earlyDataHeaderName": "Sec-WebSocket-Protocol"
            }
        }),
        None,
    )).is_err());

    // 3. earlyDataHeaderName: "" rejected on both inbound and outbound; responseHeaders forbids Sec-WebSocket-Protocol.
    for is_ib in [false, true] {
        let doc = if is_ib {
            inbound_doc(
                "vless",
                json!({"users": [{"uuid": UUID}]}),
                json!({"type": "httpupgrade", "settings": {"maxEarlyDataBytes": 16, "earlyDataHeaderName": ""}}),
                None,
            )
        } else {
            outbound_doc(
                "vless",
                json!({"uuid": UUID}),
                json!({"type": "httpupgrade", "settings": {"maxEarlyDataBytes": 16, "earlyDataHeaderName": ""}}),
                None,
            )
        };
        assert!(parse(&doc).is_err());
    }

    assert!(parse(&inbound_doc(
        "vless",
        json!({"users": [{"uuid": UUID}]}),
        json!({
            "type": "httpupgrade",
            "settings": {"responseHeaders": {"Sec-WebSocket-Protocol": "x"}}
        }),
        None,
    )).is_err());
}
