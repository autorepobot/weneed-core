// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use serde_json::{Value, json};
use weneed_config_adapter::{
    ConfigErrorKind, GrpcMode, GrpcPoolPlan, LegacyHttpVersions, StreamNetwork, TunHostPlatform,
    parse_native_config_json_for_platform,
};

const UUID: &str = "11111111-2222-4333-8444-555555555555";
const CERT_PEM: &str = "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----";
const KEY_PEM: &str = "-----BEGIN PRIVATE KEY-----\nMC4C\n-----END PRIVATE KEY-----";

fn parse(
    doc: &Value,
) -> Result<weneed_config_adapter::CoreConfigPlan, weneed_config_adapter::ConfigError> {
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

fn outbound_doc(
    protocol: &str,
    settings: Value,
    transport: Value,
    security: Option<Value>,
) -> Value {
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

fn tls_server() -> Value {
    json!({
        "type": "tls",
        "settings": {"certificates": [{"cert": CERT_PEM, "key": KEY_PEM}]}
    })
}

fn tls_client() -> Value {
    json!({
        "type": "tls",
        "settings": {"serverName": "example.test", "trust": {"systemRoots": true}}
    })
}

#[test]
#[allow(clippy::too_many_lines, reason = "D42a HTTP native spec and ALPN validation matrix")]
fn http_native_spec_rules_and_alpn() {
    // Inbound: omitted method -> inbound_method_any=true, host list, requestHeaders, responseHeaders, h2 idleTimeoutSecs.
    let ib_ok = inbound_doc(
        "vless",
        json!({"users": [{"uuid": UUID}]}),
        json!({
            "type": "http",
            "settings": {
                "path": "/api",
                "host": ["cdn1.example", "cdn2.example:8443"],
                "requestHeaders": {"X-Auth": ["alpha", "beta"]},
                "responseHeaders": {"Set-Cookie": ["a=1", "b=2"]},
                "httpVersions": ["h1", "h2"],
                "idleTimeoutSecs": 25
            }
        }),
        None,
    );
    let plan = parse(&ib_ok).expect("valid native inbound http");
    let http_in = plan.inbounds()[0].stream().unwrap().legacy_http().unwrap();
    assert!(http_in.is_native());
    assert!(http_in.inbound_method_any());
    assert_eq!(http_in.path().as_str(), "/api");
    assert_eq!(
        http_in.inbound_hosts(),
        &["cdn1.example".to_owned(), "cdn2.example:8443".to_owned()]
    );
    assert_eq!(http_in.request_headers().len(), 1);
    assert_eq!(http_in.response_headers().len(), 2);
    assert_eq!(http_in.idle_timeout_secs(), 25);

    // Outbound: custom extension method case preserved, standard method case-normalized, host array, headers, idle/ping warnings.
    let ob_custom = outbound_doc(
        "vless",
        json!({"uuid": UUID}),
        json!({
            "type": "http",
            "settings": {
                "path": "/pipe",
                "host": ["a.test", "b.test:8080"],
                "method": "xCusTom",
                "headers": {"X-Trace": ["v1", "v2"]},
                "httpVersion": "h2",
                "idleTimeoutSecs": 0,
                "pingTimeoutSecs": 15
            }
        }),
        None,
    );
    let ob_plan = parse(&ob_custom).unwrap();
    let http_out = ob_plan.outbounds()[0].stream().unwrap().legacy_http().unwrap();
    assert_eq!(http_out.method().as_str(), "xCusTom");
    assert_eq!(http_out.outbound_authorities().len(), 2);
    assert_eq!(http_out.ordered_headers().len(), 2);
    assert!(
        ob_plan
            .warnings()
            .iter()
            .any(|w| w.to_string().contains("pingTimeoutSecs"))
    );

    // Outbound httpVersion: "auto" + TLS alpn: [] allowed (falls back to H1 on empty negotiated ALPN).
    let mut tls_auto = tls_client();
    tls_auto["settings"]["alpn"] = json!([]);
    assert!(parse(&outbound_doc(
        "vless",
        json!({"uuid": UUID}),
        json!({"type": "http", "settings": {"httpVersion": "auto"}}),
        Some(tls_auto),
    ))
    .is_ok());

    // Inbound httpVersions: ["h1", "h2"] + TLS alpn: [] or foreign token MUST error;
    // valid single-token subsets ["h2"] and ["http/1.1"] are allowed per spec.
    for bad_alpn in [json!([]), json!(["h3"]), json!(["h2", "h3"])] {
        let mut tls = tls_server();
        tls["settings"]["alpn"] = bad_alpn;
        assert!(parse(&inbound_doc(
            "vless",
            json!({"users": [{"uuid": UUID}]}),
            json!({"type": "http", "settings": {"httpVersions": ["h1", "h2"]}}),
            Some(tls),
        ))
        .is_err());
    }
    for ok_alpn in [json!(["h2"]), json!(["http/1.1"])] {
        let mut tls = tls_server();
        tls["settings"]["alpn"] = ok_alpn;
        assert!(parse(&inbound_doc(
            "vless",
            json!({"users": [{"uuid": UUID}]}),
            json!({"type": "http", "settings": {"httpVersions": ["h1", "h2"]}}),
            Some(tls),
        ))
        .is_ok());
    }

    // Forbidden methods (HEAD/TRACE/CONNECT), direction-mismatched fields, empty host/header arrays.
    for bad_settings in [
        json!({"method": "head"}),
        json!({"method": "Trace"}),
        json!({"method": "CONNECT"}),
        json!({"host": []}),
        json!({"host": ["a.test", "A.TEST"]}),
        json!({"headers": {"Host": "evil.test"}}),
        json!({"headers": {"X-Empty": []}}),
        json!({"requestHeaders": {"X-Wrong-Role": "1"}}),
        json!({"pingTimeoutSecs": 0}),
    ] {
        assert!(
            parse(&outbound_doc(
                "vless",
                json!({"uuid": UUID}),
                json!({"type": "http", "settings": bad_settings}),
                None,
            ))
            .is_err(),
            "outbound bad settings accepted: {bad_settings}"
        );
    }
    for bad_in in [
        json!({"method": "HEAD"}),
        json!({"headers": {"X-Wrong-Role": "1"}}),
        json!({"pingTimeoutSecs": 20}),
        json!({"httpVersions": ["h1", "h2"], "idleTimeoutSecs": -1}),
    ] {
        assert!(
            parse(&inbound_doc(
                "vless",
                json!({"users": [{"uuid": UUID}]}),
                json!({"type": "http", "settings": bad_in}),
                None,
            ))
            .is_err(),
            "inbound bad settings accepted: {bad_in}"
        );
    }

    // Inbound H1 wire budget > 32768 B rejected.
    let huge = "a".repeat(8100);
    assert!(
        parse(&inbound_doc(
            "vless",
            json!({"users": [{"uuid": UUID}]}),
            json!({
                "type": "http",
                "settings": {
                    "httpVersions": ["h1"],
                    "responseHeaders": {
                        "X-1": huge,
                        "X-2": "a".repeat(8100),
                        "X-3": "a".repeat(8100),
                        "X-4": "a".repeat(8100),
                        "X-5": "a".repeat(1000)
                    }
                }
            }),
            None,
        ))
        .is_err()
    );
    let _ = LegacyHttpVersions::H1Only;
}

#[test]
#[allow(clippy::too_many_lines, reason = "gRPC pool and wire alignment validation matrix")]
fn grpc_native_pool_and_rules() {
    // 1. Plaintext gRPC (security: none) allowed on both roles; default UA is "grpc-go/1.68.0".
    let plain_out = parse(&outbound_doc(
        "vless",
        json!({"uuid": UUID}),
        json!({"type": "grpc"}),
        None,
    ))
    .expect("plaintext outbound gRPC allowed");
    let grpc_out = plain_out.outbounds()[0].stream().unwrap().grpc().unwrap();
    assert!(grpc_out.is_native());
    assert_eq!(plain_out.outbounds()[0].stream().unwrap().network(), StreamNetwork::Grpc);
    assert_eq!(grpc_out.path(), "/GunService/Tun");
    assert_eq!(grpc_out.user_agent(), "grpc-go/1.68.0");
    assert_eq!(grpc_out.authority(), Some("127.0.0.1:18081"));

    // Explicit "" serviceName emits mild warning and maps to //Tun and //TunMulti.
    let empty_svc = parse(&outbound_doc(
        "vless",
        json!({"uuid": UUID}),
        json!({"type": "grpc", "settings": {"serviceName": "", "multiMode": true, "userAgent": ""}}),
        None,
    ))
    .unwrap();
    let empty_grpc = empty_svc.outbounds()[0].stream().unwrap().grpc().unwrap();
    assert_eq!(empty_grpc.path(), "//TunMulti");
    assert_eq!(empty_grpc.user_agent(), "");
    assert!(
        empty_svc
            .warnings()
            .iter()
            .any(|w| w.to_string().contains("serviceName"))
    );

    // Browser words ("chrome"/"firefox"/"edge"/"golang") are sent literally on native outbound.
    for literal in ["chrome", "firefox", "edge", "golang"] {
        let p = parse(&outbound_doc(
            "vless",
            json!({"uuid": UUID}),
            json!({"type": "grpc", "settings": {"userAgent": literal}}),
            None,
        ))
        .unwrap();
        assert_eq!(
            p.outbounds()[0].stream().unwrap().grpc().unwrap().user_agent(),
            literal
        );
    }

    // 2. Four inbound gRPC path modes:
    // (a) Single absolute path "/api/v1/stream" -> binds Tun only, rejects TunMulti.
    let single = parse(&inbound_doc(
        "vless",
        json!({"users": [{"uuid": UUID}]}),
        json!({"type": "grpc", "settings": {"serviceName": "/api/v1/stream"}}),
        None,
    ))
    .unwrap();
    let s_grpc = single.inbounds()[0].stream().unwrap().grpc().unwrap();
    assert_eq!(s_grpc.tun_path_opt(), Some("/api/v1/stream"));
    assert_eq!(s_grpc.tun_multi_path_opt(), None);

    // (b) Dual shorthand "/api/v1/stream|batch" -> binds distinct paths.
    let dual = parse(&inbound_doc(
        "trojan",
        json!({"users": [{"password": "pw"}]}),
        json!({"type": "grpc", "settings": {"serviceName": "/api/v1/stream|batch"}}),
        None,
    ))
    .unwrap();
    let d_grpc = dual.inbounds()[0].stream().unwrap().grpc().unwrap();
    assert_eq!(d_grpc.tun_path_opt(), Some("/api/v1/stream"));
    assert_eq!(d_grpc.tun_multi_path_opt(), Some("/api/v1/batch"));

    // (c) Structured object pure TunMulti {"tunMulti": "/b/y"} and dual {"tun": "/a/x", "tunMulti": "/b/y"}.
    let pure_multi = parse(&inbound_doc(
        "vmess",
        json!({"users": [{"uuid": UUID}]}),
        json!({"type": "grpc", "settings": {"serviceName": {"tunMulti": "/b/y"}}}),
        None,
    ))
    .unwrap();
    let pm_grpc = pure_multi.inbounds()[0].stream().unwrap().grpc().unwrap();
    assert_eq!(pm_grpc.tun_path_opt(), None);
    assert_eq!(pm_grpc.tun_multi_path_opt(), Some("/b/y"));

    // Invalid gRPC paths (coincident paths, empty method around '|', single segment, trailing '/', outbound '|', empty {}).
    for bad_svc in [
        json!("/"),
        json!("/single"),
        json!("//empty"),
        json!("/a/b/"),
        json!("/a/m|m"),
        json!("/a/|b"),
        json!("/a/b|c|d"),
        json!({"tun": "/a/x", "tunMulti": "/a/x"}),
        json!({"tun": "/a/x|y"}),
        json!({"tun": "relative"}),
        json!({}),
    ] {
        assert!(
            parse(&inbound_doc(
                "vless",
                json!({"users": [{"uuid": UUID}]}),
                json!({"type": "grpc", "settings": {"serviceName": bad_svc}}),
                None,
            ))
            .is_err(),
            "bad inbound serviceName accepted: {bad_svc}"
        );
    }
    assert!(
        parse(&outbound_doc(
            "vless",
            json!({"uuid": UUID}),
            json!({"type": "grpc", "settings": {"serviceName": "/a/b|c"}}),
            None,
        ))
        .is_err()
    );

    // 3. Inbound gRPC rejects multiMode & all outbound-only fields EVEN at zero/false/"".
    for (k, v) in [
        ("multiMode", json!(false)),
        ("authority", json!("")),
        ("permitWithoutStream", json!(false)),
        ("userAgent", json!("")),
        ("initialWindowBytes", json!(0)),
        ("pool", json!({"maxConnections": 2})),
    ] {
        let mut settings = serde_json::Map::new();
        settings.insert(k.to_owned(), v);
        let err = parse(&inbound_doc(
            "vless",
            json!({"users": [{"uuid": UUID}]}),
            json!({"type": "grpc", "settings": Value::Object(settings)}),
            None,
        ))
        .unwrap_err();
        assert!(
            matches!(err.kind(), ConfigErrorKind::UnsupportedField { .. }),
            "expected UnsupportedField for inbound.{k}: {err}"
        );
    }

    // 4. Outbound gRPC pool validation + vlessReverse solver integration.
    let pooled = parse(&outbound_doc(
        "vless",
        json!({"uuid": UUID}),
        json!({
            "type": "grpc",
            "settings": {
                "pool": {
                    "maxConnections": 3,
                    "maxStreamsPerConnection": 6
                }
            }
        }),
        None,
    ))
    .unwrap();
    assert_eq!(
        pooled.outbounds()[0].stream().unwrap().grpc().unwrap().pool(),
        Some(GrpcPoolPlan {
            max_connections: 3,
            scale_up_streams: 6,
            max_streams_per_connection: 6,
        })
    );

    // Invalid pools: {}, scaleUpStreams == 0, scaleUpStreams > maxStreamsPerConnection.
    for bad_pool in [
        json!({}),
        json!({"scaleUpStreams": 0}),
        json!({"scaleUpStreams": 5, "maxStreamsPerConnection": 4}),
    ] {
        assert!(
            parse(&outbound_doc(
                "vless",
                json!({"uuid": UUID}),
                json!({"type": "grpc", "settings": {"pool": bad_pool}}),
                None,
            ))
            .is_err()
        );
    }

    // vlessReverse honors grpc.pool.maxConnections & maxStreamsPerConnection.
    let reverse_ok = json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "inbound": [{
            "tag": "rev-in",
            "protocol": "vlessReverse",
            "settings": {
                "outbound": "grpc-out",
                "minWorkers": 4
            }
        }],
        "outbound": [{
            "tag": "grpc-out",
            "protocol": "vless",
            "server": {"address": "127.0.0.1", "port": 18081},
            "transport": {"type": "grpc", "settings": {"pool": {"maxConnections": 2, "maxStreamsPerConnection": 2}}},
            "settings": {"uuid": UUID}
        }, {
            "tag": "direct",
            "protocol": "direct"
        }],
        "route": {"final": "direct"}
    });
    assert!(parse(&reverse_ok).is_ok());

    let mut reverse_bad = reverse_ok;
    reverse_bad["outbound"][0]["transport"]["settings"]["pool"]["maxConnections"] = json!(1);
    assert!(parse(&reverse_bad).is_err());
    let _ = GrpcMode::Tun;
}
