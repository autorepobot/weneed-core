// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use serde_json::json;
use weneed_config_adapter::{
    NativeXhttpPlan, NativeXmuxCapacity, XhttpHttpVersion, parse_native_config_json,
};

const TEST_UUID: &str = "11111111-1111-4111-8111-111111111111";

fn test_cert_and_key() -> (String, String) {
    (
        "-----BEGIN CERTIFICATE-----\nCERT\n-----END CERTIFICATE-----".to_owned(),
        "-----BEGIN PRIVATE KEY-----\nKEY\n-----END PRIVATE KEY-----".to_owned(),
    )
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "end-to-end XHTTP directionality, headers, limits, and host array validation matrix"
)]
fn xhttp_directionality_multivalue_headers_dual_header_limits_and_host_array() {
    let (cert_pem, key_pem) = test_cert_and_key();

    // 1. Valid native inbound & outbound with host[], streamUpKeepAliveSecs: 0, limits, multi-value headers, empty UA
    let cfg = json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "inbound": [
            {
                "tag": "xhttp-in",
                "protocol": "vless",
                "listen": {"address": "127.0.0.1", "port": 14450},
                "transport": {
                    "type": "xhttp",
                    "settings": {
                        "path": "/xhttp/",
                        "host": ["a.example", "::1", "[::1]:8443"],
                        "noSseHeader": false,
                        "streamUpKeepAliveSecs": 0,
                        "limits": {
                            "maxEachPostBytes": 65536,
                            "maxBufferedPosts": 16,
                            "maxHeaderBytes": 32768,
                            "maxRequestsPerConnection": 150,
                            "maxPendingSessions": 128,
                            "pendingTimeoutSecs": 12,
                            "maxBufferedBytes": 1_048_576,
                            "maxSessions": 64,
                            "maxSessionBufferedBytes": 131_072
                        }
                    }
                },
                "security": {
                    "type": "tls",
                    "settings": {"certificates": [{"cert": cert_pem, "key": key_pem}]}
                },
                "settings": {"users": [{"uuid": TEST_UUID}]}
            }
        ],
        "outbound": [
            {
                "tag": "xhttp-out",
                "protocol": "vless",
                "server": {"address": "127.0.0.1", "port": 14450},
                "transport": {
                    "type": "xhttp",
                    "settings": {
                        "path": "/xhttp/",
                        "httpVersion": "h2",
                        "noGrpcHeader": true,
                        "maxHeaderBytes": 8192,
                        "headers": {
                            "User-Agent": "",
                            "X-Tag": ["alpha", "beta"]
                        },
                        "placement": {
                            "session": {
                                "in": "header",
                                "key": "X-Session",
                                "table": "Base62",
                                "length": {"min": 8, "max": 16}
                            }
                        },
                        "xmux": {
                            "maxConnections": 2,
                            "maxStreamsPerConnection": 8,
                            "keepAliveSecs": 25
                        }
                    }
                },
                "security": {
                    "type": "tls",
                    "settings": {"serverName": "a.example", "insecure": true}
                },
                "settings": {"uuid": TEST_UUID}
            }
        ],
        "route": {"final": "xhttp-out"}
    });
    let plan = parse_native_config_json(&cfg.to_string()).unwrap();

    let in_xhttp = plan.inbounds()[0].stream().unwrap().xhttp().unwrap();
    assert_eq!(in_xhttp.inbound_hosts(), &["a.example", "[::1]", "[::1]:8443"]);
    assert_eq!(in_xhttp.native_stream_up_keep_alive().unwrap().bounds(), (0, 0));
    let lim = in_xhttp.native_inbound_limits().unwrap();
    assert_eq!(lim.max_pending_sessions.get(), 128);
    assert_eq!(lim.pending_timeout_secs.get(), 12);
    assert_eq!(lim.max_buffered_bytes.get(), 1_048_576);
    assert_eq!(lim.max_sessions.map(std::num::NonZero::get), Some(64));
    assert_eq!(lim.max_session_buffered_bytes.map(std::num::NonZero::get), Some(131_072));
    match in_xhttp.native().unwrap() {
        NativeXhttpPlan::Inbound { headers, max_requests_per_connection, .. } => {
            assert_eq!(headers.application, 32768);
            assert_eq!(headers.protocol, 40960);
            assert_eq!(max_requests_per_connection.get(), 150);
        }
        other => panic!("unexpected inbound xhttp plan: {other:?}"),
    }

    let out_xhttp = plan.outbounds()[0].stream().unwrap().xhttp().unwrap();
    assert_eq!(
        out_xhttp.outbound_header_fields(),
        vec![("User-Agent", ""), ("X-Tag", "alpha"), ("X-Tag", "beta")]
    );
    let out_hdr = out_xhttp.outbound_header_limits().unwrap();
    assert_eq!(out_hdr.application, 8192);
    assert_eq!(out_hdr.protocol, 16384);
    match out_xhttp.native().unwrap() {
        NativeXhttpPlan::Outbound { version, xmux } => {
            assert_eq!(version, XhttpHttpVersion::H2);
            assert_eq!(xmux.configured_keep_alive_secs, Some(25));
            assert!(matches!(xmux.capacity, NativeXmuxCapacity::Multiplexed { .. }));
        }
        other => panic!("unexpected outbound xhttp plan: {other:?}"),
    }

    // 2. Directional errors: inbound rejects noGrpcHeader (even false), outbound rejects noSseHeader (even false)
    let mut bad_in = cfg.clone();
    bad_in["inbound"][0]["transport"]["settings"]["noGrpcHeader"] = json!(false);
    let err = parse_native_config_json(&bad_in.to_string()).unwrap_err();
    assert!(
        err.to_string().contains("noGrpcHeader"),
        "unexpected error: {err}"
    );

    let mut bad_out = cfg.clone();
    bad_out["outbound"][0]["transport"]["settings"]["noSseHeader"] = json!(false);
    let err = parse_native_config_json(&bad_out.to_string()).unwrap_err();
    assert!(
        err.to_string().contains("noSseHeader"),
        "unexpected error: {err}"
    );

    // 3. xmux.keepAliveSecs is accepted on H3 (carries H3 QUIC PING keepalive),
    //    whereas settings.quic.keepAliveSecs is rejected to avoid duplicate fields.
    let mut ok_h3_ka = cfg.clone();
    ok_h3_ka["inbound"][0]["transport"]["settings"]["httpVersions"] = json!(["h3"]);
    ok_h3_ka["outbound"][0]["transport"]["settings"]["httpVersion"] = json!("h3");
    ok_h3_ka["outbound"][0]["transport"]["settings"]["xmux"] = json!({"keepAliveSecs": 15});
    if !cfg!(feature = "experimental-h3") {
        let error = parse_native_config_json(&ok_h3_ka.to_string())
            .expect_err("a build without H3 must reject an explicit H3 carrier");
        assert_eq!(
            error.path(),
            "$.inbound[0].transport.settings.httpVersions[0]"
        );
        return;
    }
    let h3_plan = parse_native_config_json(&ok_h3_ka.to_string()).expect("H3 is enabled");
    match h3_plan.outbounds()[0].stream().unwrap().xhttp().unwrap().native().unwrap() {
        NativeXhttpPlan::Outbound { version, xmux } => {
            assert_eq!(version, XhttpHttpVersion::H3);
            assert_eq!(xmux.configured_keep_alive_secs, Some(15));
        }
        other => panic!("unexpected H3 outbound xhttp plan: {other:?}"),
    }
    for configured in [None, Some(0), Some(7)] {
        let mut options = ok_h3_ka.clone();
        let xmux = &mut options["outbound"][0]["transport"]["settings"]["xmux"];
        *xmux = configured.map_or_else(|| json!({}), |interval| json!({"keepAliveSecs": interval}));
        let plan = parse_native_config_json(&options.to_string()).expect("valid HTTP/3 keepalive");
        let value = plan.outbounds()[0].stream().and_then(|stream| stream.xhttp())
            .and_then(weneed_config_adapter::XhttpPlan::native)
            .and_then(|native| native.xmux_for(XhttpHttpVersion::H3))
            .expect("HTTP/3 policy");
        assert_eq!(value.configured_keep_alive_secs, configured);
    }
    let mut bad_h3_quic_ka = ok_h3_ka;
    bad_h3_quic_ka["outbound"][0]["transport"]["settings"]["quic"] = json!({"keepAliveSecs": 15});
    assert!(parse_native_config_json(&bad_h3_quic_ka.to_string()).is_err());
}

#[test]
fn xhttp_download_client_cert_identity_boundary_auto_reload_and_hopping_strip() {
    let (cert_pem, key_pem) = test_cert_and_key();
    let dummy_inbound = json!([{
        "tag": "socks-in",
        "protocol": "socks",
        "listen": {"address": "127.0.0.1", "port": 14449},
        "settings": {"versions": ["5"], "udpRelay": false}
    }]);

    // 1. Different download server while main has mTLS clientCert & omitted download.security -> must reject
    let bad_mtls_split = json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "inbound": dummy_inbound,
        "outbound": [
            {
                "tag": "xhttp-mtls-bad",
                "protocol": "vless",
                "server": {"address": "127.0.0.1", "port": 14451},
                "transport": {
                    "type": "xhttp",
                    "settings": {
                        "path": "/xhttp/",
                        "httpVersion": "h2",
                        "download": {
                            "server": {"address": "127.0.0.1", "port": 14452},
                            "host": "dl.example"
                        }
                    }
                },
                "security": {
                    "type": "tls",
                    "settings": {
                        "serverName": "up.example",
                        "clientCert": {"cert": cert_pem, "key": key_pem}
                    }
                },
                "settings": {"uuid": TEST_UUID}
            }
        ],
        "route": {"final": "xhttp-mtls-bad"}
    });
    let err = parse_native_config_json(&bad_mtls_split.to_string()).unwrap_err();
    assert!(
        err.to_string().contains("download security must be explicit"),
        "unexpected error: {err}"
    );

    // 2. Inherited trust with autoReload: true when download.security is omitted on same target is allowed,
    //    and quic.hopping is stripped when download overrides server + dial.detour.
    let valid_download = json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "inbound": dummy_inbound,
        "outbound": [
            {
                "tag": "parent-detour",
                "protocol": "direct"
            },
            {
                "tag": "xhttp-h3-dl",
                "protocol": "vless",
                "server": {"address": "127.0.0.1"},
                "transport": {
                    "type": "xhttp",
                    "settings": {
                        "path": "/xhttp/",
                        "httpVersion": "h3",
                        "quic": {
                            "hopping": {
                                "ports": ["20000-20010"],
                                "intervalSecs": 30
                            }
                        },
                        "download": {
                            "server": {"address": "127.0.0.1", "port": 14454},
                            "httpVersion": "h3",
                            "dial": {"detour": "parent-detour"},
                            "security": {
                                "type": "tls",
                                "settings": {"serverName": "dl.example", "insecure": true}
                            }
                        }
                    }
                },
                "security": {
                    "type": "tls",
                    "settings": {"serverName": "up.example", "insecure": true}
                },
                "settings": {"uuid": TEST_UUID}
            }
        ],
        "route": {"final": "xhttp-h3-dl"}
    });
    if !cfg!(feature = "experimental-h3") {
        let error = parse_native_config_json(&valid_download.to_string())
            .expect_err("a build without H3 must reject an explicit H3 carrier");
        assert_eq!(error.path(), "$.outbound[1].transport.settings.httpVersion");
        return;
    }
    let plan = parse_native_config_json(&valid_download.to_string()).expect("H3 is enabled");
    let dl = plan.outbounds()[1].stream().unwrap().xhttp_download().unwrap();
    assert!(!dl.shares_main_target);
    assert_eq!(dl.dial_options.detour_index, Some(0));
    let dl_quic = dl.transport.native_quic().unwrap();
    assert!(dl_quic.hopping.is_none(), "hopping must be stripped when download overrides server or dial.detour");
}
