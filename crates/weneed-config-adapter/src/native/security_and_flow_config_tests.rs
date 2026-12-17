// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use serde_json::json;

use crate::{AddressPlan, InboundProtocolPlan, TlsVersions, parse_native_config_json};

const UUID: &str = "11111111-1111-4111-8111-111111111111";
const CERT_PEM: &str = "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n";
const KEY_PEM: &str = "-----BEGIN PRIVATE KEY-----\nBBBB\n-----END PRIVATE KEY-----\n";

fn tls_server_sec(extra: serde_json::Value) -> serde_json::Value {
    let mut settings = json!({
        "certificates": [{"cert": CERT_PEM, "key": KEY_PEM}]
    });
    if let (Some(dst), serde_json::Value::Object(src)) = (settings.as_object_mut(), extra) {
        dst.extend(src);
    }
    json!({"type": "tls", "settings": settings})
}

fn minimal_doc(inbounds: serde_json::Value, outbounds: serde_json::Value) -> String {
    let final_tag = outbounds[0]["tag"].clone();
    let mut root = serde_json::Map::new();
    root.insert("general".to_owned(), json!({"schema": {"major": 1, "minor": 0}}));
    root.insert("inbound".to_owned(), inbounds);
    root.insert("outbound".to_owned(), outbounds);
    root.insert("route".to_owned(), json!({"final": final_tag}));
    serde_json::Value::Object(root).to_string()
}

#[test]
#[allow(clippy::too_many_lines, reason = "VLESS Vision flow TCP/TLS1.3 validation matrix")]
fn vless_validate_flow_enforces_tcp_transport_and_tls13_max_version() {
    // Positive: pure TCP + TLS 1.3 (default) + Vision succeeds on both inbound and outbound.
    let ok = minimal_doc(
        json!([{
            "tag": "v-in",
            "protocol": "vless",
            "listen": {"address": "127.0.0.1", "port": 24001},
            "transport": {"type": "tcp"},
            "security": tls_server_sec(json!({})),
            "settings": {"flow": "vision", "users": [{"uuid": UUID}]}
        }]),
        json!([{
            "tag": "v-out",
            "protocol": "vless",
            "server": {"address": "127.0.0.1", "port": 24001},
            "transport": {"type": "tcp"},
            "security": {"type": "tls", "settings": {"serverName": "example.com"}},
            "settings": {"uuid": UUID, "flow": "vision"}
        }]),
    );
    let plan = parse_native_config_json(&ok).expect("TCP + TLS 1.3 + Vision must succeed");
    assert!(plan.inbounds()[0].vless().unwrap().allows_vision());

    // Positive: WS transport with empty flow succeeds, but allows_vision is false for live adds.
    let ok_ws_no_vision = minimal_doc(
        json!([{
            "tag": "v-ws-in",
            "protocol": "vless",
            "listen": {"address": "127.0.0.1", "port": 24002},
            "transport": {"type": "ws", "settings": {"path": "/ws"}},
            "security": tls_server_sec(json!({})),
            "settings": {"users": [{"uuid": UUID}]}
        }]),
        json!([{"tag": "d", "protocol": "direct"}]),
    );
    let plan_ws = parse_native_config_json(&ok_ws_no_vision).expect("WS + empty flow succeeds");
    assert!(!plan_ws.inbounds()[0].vless().unwrap().allows_vision());

    // Positive: TLS maxVersion 1.2 with empty flow succeeds, allows_vision is false.
    let ok_tls12_no_vision = minimal_doc(
        json!([{
            "tag": "v-12-in",
            "protocol": "vless",
            "listen": {"address": "127.0.0.1", "port": 24003},
            "transport": {"type": "tcp"},
            "security": tls_server_sec(json!({"minVersion": "1.2", "maxVersion": "1.2"})),
            "settings": {"users": [{"uuid": UUID}]}
        }]),
        json!([{"tag": "d", "protocol": "direct"}]),
    );
    let plan_12 = parse_native_config_json(&ok_tls12_no_vision).expect("TLS 1.2 + empty flow succeeds");
    assert!(!plan_12.inbounds()[0].vless().unwrap().allows_vision());

    // Negative: non-TCP transport (ws / grpc) with Vision without encryption rejected on inbound & outbound.
    for transport in [
        json!({"type": "ws", "settings": {"path": "/v"}}),
        json!({"type": "grpc", "settings": {"serviceName": "svc"}}),
    ] {
        let bad_in = minimal_doc(
            json!([{
                "tag": "v-in",
                "protocol": "vless",
                "listen": {"address": "127.0.0.1", "port": 24004},
                "transport": transport,
                "security": tls_server_sec(json!({})),
                "settings": {"users": [{"uuid": UUID, "flow": "vision"}]}
            }]),
            json!([{"tag": "d", "protocol": "direct"}]),
        );
        assert!(
            parse_native_config_json(&bad_in).is_err(),
            "inbound Vision over non-TCP transport must fail"
        );

        let bad_in_default = minimal_doc(
            json!([{
                "tag": "v-in",
                "protocol": "vless",
                "listen": {"address": "127.0.0.1", "port": 24005},
                "transport": transport,
                "security": tls_server_sec(json!({})),
                "settings": {"flow": "vision", "users": []}
            }]),
            json!([{"tag": "d", "protocol": "direct"}]),
        );
        assert!(
            parse_native_config_json(&bad_in_default).is_err(),
            "inbound default flow Vision over non-TCP transport must fail even with empty users"
        );

        let bad_out = minimal_doc(
            json!([{"tag": "s", "protocol": "socks", "listen": {"address": "127.0.0.1", "port": 24006}}]),
            json!([{
                "tag": "v-out",
                "protocol": "vless",
                "server": {"address": "127.0.0.1", "port": 24443},
                "transport": transport,
                "security": {"type": "tls", "settings": {"serverName": "example.com"}},
                "settings": {"uuid": UUID, "flow": "vision"}
            }]),
        );
        assert!(
            parse_native_config_json(&bad_out).is_err(),
            "outbound Vision over non-TCP transport must fail"
        );
    }

    // Negative: TLS maxVersion "1.2" with Vision without encryption rejected on inbound & outbound.
    let bad_tls12_in = minimal_doc(
        json!([{
            "tag": "v-in",
            "protocol": "vless",
            "listen": {"address": "127.0.0.1", "port": 24007},
            "transport": {"type": "tcp"},
            "security": tls_server_sec(json!({"minVersion": "1.2", "maxVersion": "1.2"})),
            "settings": {"users": [{"uuid": UUID, "flow": "vision"}]}
        }]),
        json!([{"tag": "d", "protocol": "direct"}]),
    );
    assert!(parse_native_config_json(&bad_tls12_in).is_err());

    let bad_tls12_out = minimal_doc(
        json!([{"tag": "s", "protocol": "socks", "listen": {"address": "127.0.0.1", "port": 24008}}]),
        json!([{
            "tag": "v-out",
            "protocol": "vless",
            "server": {"address": "127.0.0.1", "port": 24443},
            "transport": {"type": "tcp"},
            "security": {"type": "tls", "settings": {"serverName": "example.com", "minVersion": "1.2", "maxVersion": "1.2"}},
            "settings": {"uuid": UUID, "flow": "vision"}
        }]),
    );
    assert!(parse_native_config_json(&bad_tls12_out).is_err());
}

#[test]
fn security_none_forbids_handshake_timeout_across_all_8_inbound_types() {
    let cases = [
        json!({"tag": "in-http", "protocol": "http", "listen": {"address": "127.0.0.1", "port": 24101}, "security": {"type": "none", "handshakeTimeoutSecs": 5}}),
        json!({"tag": "in-socks", "protocol": "socks", "listen": {"address": "127.0.0.1", "port": 24102}, "security": {"type": "none", "handshakeTimeoutSecs": 5}}),
        json!({"tag": "in-mixed", "protocol": "mixed", "listen": {"address": "127.0.0.1", "port": 24103}, "security": {"type": "none", "handshakeTimeoutSecs": 5}}),
        json!({"tag": "in-anytls", "protocol": "anytls", "listen": {"address": "127.0.0.1", "port": 24104}, "security": {"type": "none", "handshakeTimeoutSecs": 5}, "settings": {"users": [{"password": "pw"}]}}),
        json!({"tag": "in-vless", "protocol": "vless", "listen": {"address": "127.0.0.1", "port": 24105}, "security": {"type": "none", "handshakeTimeoutSecs": 5}, "settings": {"users": [{"uuid": UUID}]}}),
        json!({"tag": "in-vmess", "protocol": "vmess", "listen": {"address": "127.0.0.1", "port": 24106}, "security": {"type": "none", "handshakeTimeoutSecs": 5}, "settings": {"users": [{"uuid": UUID}]}}),
        json!({"tag": "in-realm", "protocol": "hysteriaRealm", "listen": {"address": "127.0.0.1", "port": 24107}, "security": {"type": "none", "handshakeTimeoutSecs": 5}, "settings": {"users": [{"name": "u1", "token": "secret"}]}}),
        json!({"tag": "in-doh", "protocol": "dns", "listen": {"address": "127.0.0.1", "port": 24108}, "security": {"type": "none", "handshakeTimeoutSecs": 5}, "settings": {"mode": "doh"}}),
        json!({"tag": "in-dns-plain", "protocol": "dns", "listen": {"address": "127.0.0.1", "port": 24110}, "security": {"type": "none", "handshakeTimeoutSecs": 5}, "settings": {"mode": "plain"}}),
    ];
    for inbound in cases {
        let tag = inbound["tag"].as_str().unwrap().to_owned();
        let doc = minimal_doc(json!([inbound]), json!([{"tag": "d", "protocol": "direct"}]));
        let err = parse_native_config_json(&doc)
            .expect_err(&format!("{tag} must reject handshakeTimeoutSecs with security.type: none"));
        assert!(
            err.path().ends_with("handshakeTimeoutSecs"),
            "{tag}: unexpected error path: {err:?}"
        );
    }

    // Positive: TLS security allows handshakeTimeoutSecs.
    let ok_tls = minimal_doc(
        json!([{
            "tag": "in-http-tls",
            "protocol": "http",
            "listen": {"address": "127.0.0.1", "port": 24109},
            "security": {
                "type": "tls",
                "handshakeTimeoutSecs": 6,
                "settings": {"certificates": [{"cert": CERT_PEM, "key": KEY_PEM}]}
            }
        }]),
        json!([{"tag": "d", "protocol": "direct"}]),
    );
    let plan = parse_native_config_json(&ok_tls).expect("TLS with handshakeTimeoutSecs must succeed");
    assert_eq!(plan.inbounds()[0].handshake_timeout_secs(), Some(6));
}

#[test]
fn quic_h3_min_version_12_and_legacy_http_alpn_subsets() {
    // Positive: QUIC outbound & inbound accept minVersion "1.2" with omitted or "1.3" maxVersion.
    let ok_quic = minimal_doc(
        json!([{
            "tag": "q-in",
            "protocol": "vless",
            "listen": {"address": "127.0.0.1", "port": 24201},
            "transport": {"type": "quic"},
            "security": tls_server_sec(json!({"minVersion": "1.2", "maxVersion": "1.3"})),
            "settings": {"users": [{"uuid": UUID}]}
        }]),
        json!([{
            "tag": "q-out",
            "protocol": "vless",
            "server": {"address": "127.0.0.1", "port": 24201},
            "transport": {"type": "quic"},
            "security": {"type": "tls", "settings": {"serverName": "q.example", "minVersion": "1.2"}},
            "settings": {"uuid": UUID}
        }]),
    );
    let qplan = parse_native_config_json(&ok_quic).expect("QUIC with minVersion 1.2 must succeed");
    let crate::StreamSecurityPlan::Tls(tls) = qplan.outbounds()[0].stream().unwrap().security()
    else {
        panic!("expected TLS security");
    };
    assert_eq!(
        tls.raw_client().unwrap().options().versions,
        TlsVersions::Tls13
    );

    // Negative: QUIC with maxVersion "1.2" still rejected.
    let bad_quic_max = minimal_doc(
        json!([{"tag": "s", "protocol": "socks", "listen": {"address": "127.0.0.1", "port": 24202}}]),
        json!([{
            "tag": "q-out",
            "protocol": "vless",
            "server": {"address": "127.0.0.1", "port": 24201},
            "transport": {"type": "quic"},
            "security": {"type": "tls", "settings": {"serverName": "q.example", "minVersion": "1.2", "maxVersion": "1.2"}},
            "settings": {"uuid": UUID}
        }]),
    );
    assert!(parse_native_config_json(&bad_quic_max).is_err());

    // Legacy HTTP retains its separate subset policy.
    for alpn in [json!(["h2"]), json!(["http/1.1"]), json!(["h2", "http/1.1"])] {
        let valid_http_doc = minimal_doc(
            json!([{
                "tag": "http-in",
                "protocol": "vless",
                "listen": {"address": "127.0.0.1", "port": 24204},
                "transport": {"type": "http", "settings": {"httpVersions": ["h1", "h2"]}},
                "security": tls_server_sec(json!({"alpn": alpn})),
                "settings": {"users": [{"uuid": UUID}]}
            }]),
            json!([{"tag": "d", "protocol": "direct"}]),
        );
        parse_native_config_json(&valid_http_doc)
            .unwrap_or_else(|e| panic!("mixed H1+H2 HTTP inbound must accept alpn={alpn}: {e}"));
    }

}

fn xhttp_listener_alpn_doc(transport: &serde_json::Value, tls: serde_json::Value) -> String {
    minimal_doc(
        json!([{
            "tag": "xhttp-listener",
            "protocol": "vless",
            "listen": {"address": "127.0.0.1", "port": 24205},
            "transport": {"type": "xhttp", "settings": transport},
            "security": tls_server_sec(tls),
            "settings": {"users": [{"uuid": UUID}]}
        }]),
        json!([{"tag": "direct", "protocol": "direct"}]),
    )
}

#[test]
fn xhttp_listener_alpn_keeps_configured_order_and_default_versions() {
    for (versions, tls, expected) in [
        (json!({}), json!({}), vec!["h2", "http/1.1"]),
        (json!({"httpVersions": ["h1"]}), json!({"alpn": []}), vec![]),
        (json!({}), json!({"alpn": ["http/1.1", "h2"]}), vec!["http/1.1", "h2"]),
    ] {
        let doc = xhttp_listener_alpn_doc(&versions, tls);
        let plan = parse_native_config_json(&doc).expect("valid XHTTP ALPN");
        let stream = plan.inbounds()[0].stream().expect("XHTTP stream");
        let crate::StreamSecurityPlan::Tls(tls) = stream.security() else {
            panic!("expected XHTTP TLS");
        };
        assert_eq!(
            tls.alpn().iter().map(AsRef::as_ref).collect::<Vec<&str>>(),
            expected
        );
    }
}

#[test]
fn xhttp_listener_alpn_cannot_add_or_drop_http_versions() {
    for alpn in [json!([]), json!(["h2"]), json!(["http/1.1"]), json!(["h3"]),
        json!(["h2", "h3"]), json!(["h2", "h2"])] {
        let doc = xhttp_listener_alpn_doc(&json!({}), json!({"alpn": alpn}));
        let error = parse_native_config_json(&doc).expect_err("invalid XHTTP ALPN");
        assert!(error.to_string().contains("httpVersions"), "{error}");
    }
}

#[cfg(feature = "experimental-h3")]
#[test]
fn xhttp_listener_mixed_h3_alpn_covers_every_enabled_version() {
    let versions = json!({"httpVersions": ["h1", "h2", "h3"]});
    let good = xhttp_listener_alpn_doc(&versions, json!({"alpn": ["http/1.1", "h3", "h2"]}));
    let plan = parse_native_config_json(&good).expect("complete mixed ALPN");
    let stream = plan.inbounds()[0].stream().expect("XHTTP stream");
    let crate::StreamSecurityPlan::Tls(tls) = stream.security() else {
        panic!("expected XHTTP TLS");
    };
    assert_eq!(
        tls.alpn().iter().map(AsRef::as_ref).collect::<Vec<&str>>(),
        ["http/1.1", "h3", "h2"]
    );
    let bad = xhttp_listener_alpn_doc(&versions, json!({"alpn": ["h3", "h2"]}));
    let error = parse_native_config_json(&bad).expect_err("incomplete mixed ALPN");
    assert!(error.to_string().contains("httpVersions"), "{error}");
}

fn xhttp_auto_alpn_doc(tls: &serde_json::Value) -> String {
    minimal_doc(
        json!([{"tag": "socks", "protocol": "socks",
            "listen": {"address": "127.0.0.1", "port": 24206}}]),
        json!([{
            "tag": "xhttp-peer",
            "protocol": "vless",
            "server": {"address": "127.0.0.1", "port": 24207},
            "transport": {"type": "xhttp", "settings": {"httpVersion": "auto"}},
            "security": {"type": "tls", "settings": tls},
            "settings": {"uuid": UUID}
        }]),
    )
}

#[test]
fn xhttp_auto_alpn_is_limited_to_tcp_negotiation() {
    for (settings, expected) in [
        (json!({}), vec!["h2", "http/1.1"]),
        (json!({"alpn": []}), vec![]),
        (json!({"alpn": ["http/1.1", "h2"]}), vec!["http/1.1", "h2"]),
    ] {
        let doc = xhttp_auto_alpn_doc(&settings);
        let plan = parse_native_config_json(&doc).expect("valid XHTTP auto ALPN");
        let stream = plan.outbounds()[0].stream().expect("XHTTP stream");
        let crate::StreamSecurityPlan::Tls(tls) = stream.security() else {
            panic!("expected XHTTP TLS");
        };
        assert_eq!(
            tls.alpn().iter().map(AsRef::as_ref).collect::<Vec<&str>>(),
            expected
        );
    }
    for (alpn, diagnostic) in [
        (json!(["h3"]), "set httpVersion to"),
        (json!(["unknown"]), "unique"),
        (json!(["h2", "h2"]), "unique"),
    ] {
        let doc = xhttp_auto_alpn_doc(&json!({"alpn": alpn}));
        let error = parse_native_config_json(&doc).expect_err("invalid XHTTP auto ALPN");
        assert!(error.to_string().contains(diagnostic), "{error}");
    }
}

#[test]
fn socks_omitted_settings_and_domain_udp_advertise_address() {
    // Positive: socks allows omitting settings completely, and socks/mixed accept domain udpAdvertiseAddress.
    let ok = minimal_doc(
        json!([
            {
                "tag": "socks-bare",
                "protocol": "socks",
                "listen": {"address": "127.0.0.1", "port": 24301}
            },
            {
                "tag": "socks-dom",
                "protocol": "socks",
                "listen": {"address": "127.0.0.1", "port": 24302},
                "settings": {"udpRelay": true, "udpAdvertiseAddress": "relay.example.com"}
            },
            {
                "tag": "mixed-dom",
                "protocol": "mixed",
                "listen": {"address": "127.0.0.1", "port": 24303},
                "settings": {"udpRelay": true, "udpAdvertiseAddress": "udp.example.org"}
            }
        ]),
        json!([{"tag": "d", "protocol": "direct"}]),
    );
    let plan = parse_native_config_json(&ok).expect("omitted socks settings and domain udpAdvertiseAddress must succeed");
    assert!(plan.inbounds()[0].socks().is_some());
    assert_eq!(
        plan.inbounds()[1].socks().unwrap().udp_advertise_host(),
        Some(&AddressPlan::Domain("relay.example.com".to_owned()))
    );
    assert_eq!(plan.inbounds()[1].socks().unwrap().udp_advertise_address(), None);
    let InboundProtocolPlan::Mixed(mixed) = plan.inbounds()[2].protocol() else {
        panic!("expected mixed inbound");
    };
    assert_eq!(
        mixed.socks().udp_advertise_host(),
        Some(&AddressPlan::Domain("udp.example.org".to_owned()))
    );

    // Negative: invalid domain or unspecified IP in udpAdvertiseAddress is rejected.
    for bad_addr in ["0.0.0.0", "224.0.0.1", "bad host name", ""] {
        let bad = minimal_doc(
            json!([{
                "tag": "socks-bad",
                "protocol": "socks",
                "listen": {"address": "127.0.0.1", "port": 24304},
                "settings": {"udpRelay": true, "udpAdvertiseAddress": bad_addr}
            }]),
            json!([{"tag": "d", "protocol": "direct"}]),
        );
        assert!(
            parse_native_config_json(&bad).is_err(),
            "udpAdvertiseAddress={bad_addr:?} must fail"
        );
    }
}

#[test]
fn dns_plain_forbids_unix_path_and_direct_unix_only_forbids_port_map() {
    // Negative: dns plain forbids unixPath.
    let bad_dns = minimal_doc(
        json!([{
            "tag": "dns-unix",
            "protocol": "dns",
            "listen": {"unixPath": "/tmp/weneed-dns-plain.sock"},
            "settings": {"mode": "plain"}
        }]),
        json!([{"tag": "d", "protocol": "direct"}]),
    );
    let dns_err = parse_native_config_json(&bad_dns).unwrap_err();
    assert!(
        dns_err.path().contains("unixPath"),
        "dns plain unixPath rejection must point to unixPath, got: {dns_err:?}"
    );

    // Negative: direct unixPath-only forbids portMap.
    let bad_direct = minimal_doc(
        json!([{
            "tag": "direct-unix-pm",
            "protocol": "direct",
            "listen": {"unixPath": "/tmp/weneed-direct-pm.sock"},
            "settings": {
                "portMap": {"8080": "127.0.0.1:80"}
            }
        }]),
        json!([{"tag": "d", "protocol": "direct"}]),
    );
    let direct_err = parse_native_config_json(&bad_direct).unwrap_err();
    assert!(
        direct_err.path().contains("portMap") || direct_err.path().contains("unixPath"),
        "direct unixPath-only portMap rejection: {direct_err:?}"
    );

    // Positive: direct with TCP listen port allows portMap.
    let ok_direct = minimal_doc(
        json!([{
            "tag": "direct-tcp-pm",
            "protocol": "direct",
            "listen": {"address": "127.0.0.1", "port": 24401},
            "settings": {
                "portMap": {"24401": "127.0.0.1:80"}
            }
        }]),
        json!([{"tag": "d", "protocol": "direct"}]),
    );
    parse_native_config_json(&ok_direct).expect("direct with TCP port listener allows portMap");
}

#[test]
fn vless_reverse_detour_source_supports_udp() {
    let ok = json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "inbound": [
            {
                "tag": "rev-in",
                "protocol": "vlessReverse",
                "detour": "direct-target",
                "settings": {"outbound": "v-out", "minWorkers": 1}
            },
            {
                "tag": "direct-target",
                "protocol": "direct",
                "settings": {"overrideAddress": "127.0.0.1", "overridePort": 5353}
            }
        ],
        "outbound": [
            {
                "tag": "v-out",
                "protocol": "vless",
                "server": {"address": "127.0.0.1", "port": 24443},
                "settings": {"uuid": UUID}
            },
            {"tag": "d", "protocol": "direct"}
        ],
        "route": {"final": "d"}
    });
    let plan = parse_native_config_json(&ok.to_string())
        .expect("vlessReverse detouring to direct inbound must succeed");
    assert_eq!(super::inbound_detour_source_l4(&plan.inbounds()[0]), (true, true));
    assert_eq!(
        plan.inbounds()[0].vless_reverse().unwrap().detour_inbound_index(),
        Some(1)
    );
}

#[test]
fn shadowsocks_pure_udp_rejects_multiplex_only_tcp_and_allows_udp_mux() {
    // Negative: tcpRelay: false + multiplex enabled + onlyTcp: true
    // produces an empty/dead multiplex configuration and must fail.
    let bad_only_tcp = minimal_doc(
        json!([{"tag": "s", "protocol": "socks", "listen": {"address": "127.0.0.1", "port": 24501}}]),
        json!([{
            "tag": "ss-udp-mux-only-tcp",
            "protocol": "shadowsocks",
            "server": {"address": "127.0.0.1", "port": 8388},
            "multiplex": {"enabled": true, "onlyTcp": true},
            "settings": {"method": "aes-128-gcm", "password": "secret", "tcpRelay": false, "udpRelay": true}
        }]),
    );
    assert!(parse_native_config_json(&bad_only_tcp).is_err());

    // Positive: tcpRelay: false + multiplex enabled + onlyTcp: false (or omitted) carries
    // UDP over sing-mux cleanly.
    let ok_udp_mux = minimal_doc(
        json!([{"tag": "s", "protocol": "socks", "listen": {"address": "127.0.0.1", "port": 24502}}]),
        json!([{
            "tag": "ss-udp-mux-false",
            "protocol": "shadowsocks",
            "server": {"address": "127.0.0.1", "port": 8388},
            "multiplex": {"enabled": true, "onlyTcp": false},
            "settings": {"method": "aes-128-gcm", "password": "secret", "tcpRelay": false, "udpRelay": true}
        }]),
    );
    parse_native_config_json(&ok_udp_mux).expect("pure-UDP SS with multiplex(onlyTcp: false) succeeds");

    let ok_udp_mux_default = minimal_doc(
        json!([{"tag": "s", "protocol": "socks", "listen": {"address": "127.0.0.1", "port": 24505}}]),
        json!([{
            "tag": "ss-udp-mux-default",
            "protocol": "shadowsocks",
            "server": {"address": "127.0.0.1", "port": 8388},
            "multiplex": {"enabled": true},
            "settings": {"method": "aes-128-gcm", "password": "secret", "tcpRelay": false, "udpRelay": true}
        }]),
    );
    parse_native_config_json(&ok_udp_mux_default).expect("pure-UDP SS with multiplex(onlyTcp omitted) succeeds");

    // Positive: tcpRelay: false + multiplex disabled, or tcpRelay: true + multiplex enabled, succeeds.
    let ok_disabled = minimal_doc(
        json!([{"tag": "s", "protocol": "socks", "listen": {"address": "127.0.0.1", "port": 24503}}]),
        json!([{
            "tag": "ss-udp-nomux",
            "protocol": "shadowsocks",
            "server": {"address": "127.0.0.1", "port": 8388},
            "multiplex": {"enabled": false},
            "settings": {"method": "aes-128-gcm", "password": "secret", "tcpRelay": false, "udpRelay": true}
        }]),
    );
    parse_native_config_json(&ok_disabled).expect("pure-UDP SS with multiplex disabled succeeds");

    let ok_tcp = minimal_doc(
        json!([{"tag": "s", "protocol": "socks", "listen": {"address": "127.0.0.1", "port": 24504}}]),
        json!([{
            "tag": "ss-tcp-mux",
            "protocol": "shadowsocks",
            "server": {"address": "127.0.0.1", "port": 8388},
            "multiplex": {"enabled": true, "onlyTcp": false},
            "settings": {"method": "aes-128-gcm", "password": "secret", "tcpRelay": true, "udpRelay": true}
        }]),
    );
    parse_native_config_json(&ok_tcp).expect("TCP+UDP SS with multiplex succeeds");
}

#[test]
fn connection_policy_buffer_bytes_bounds_reject_out_of_range() {
    // Positive: 0 (default), 1024 (min), 4194304 (4 MiB max) are accepted.
    for valid in [0_u64, 1024, 16_384, 4_194_304] {
        let doc = json!({
            "general": {
                "schema": {"major": 1, "minor": 0},
                "connectionPolicy": {
                    "bufferBytes": valid,
                    "profiles": {"p1": {"bufferBytes": valid}}
                }
            },
            "inbound": [{"tag": "s", "protocol": "socks", "listen": {"address": "127.0.0.1", "port": 24601}}],
            "outbound": [{"tag": "d", "protocol": "direct", "policy": "p1"}],
            "route": {"final": "d"}
        });
        let plan = parse_native_config_json(&doc.to_string())
            .unwrap_or_else(|e| panic!("bufferBytes={valid} must be accepted: {e}"));
        assert_eq!(
            plan.connection_policy().global.buffer_bytes,
            usize::try_from(valid).unwrap()
        );
    }

    // Negative: explicit non-zero < 1024 or > 4 MiB rejected on global and profile.
    for invalid_val in [1_u64, 512, 1023, 4_194_305, 16_777_216] {
        let bad_global = json!({
            "general": {
                "schema": {"major": 1, "minor": 0},
                "connectionPolicy": {"bufferBytes": invalid_val}
            },
            "inbound": [{"tag": "s", "protocol": "socks", "listen": {"address": "127.0.0.1", "port": 24602}}],
            "outbound": [{"tag": "d", "protocol": "direct"}],
            "route": {"final": "d"}
        });
        let err = parse_native_config_json(&bad_global.to_string())
            .expect_err(&format!("global bufferBytes={invalid_val} must be rejected"));
        assert_eq!(err.path(), "$.general.connectionPolicy.bufferBytes");

        let bad_profile = json!({
            "general": {
                "schema": {"major": 1, "minor": 0},
                "connectionPolicy": {"profiles": {"p1": {"bufferBytes": invalid_val}}}
            },
            "inbound": [{"tag": "s", "protocol": "socks", "listen": {"address": "127.0.0.1", "port": 24603}}],
            "outbound": [{"tag": "d", "protocol": "direct", "policy": "p1"}],
            "route": {"final": "d"}
        });
        let err = parse_native_config_json(&bad_profile.to_string())
            .expect_err(&format!("profile bufferBytes={invalid_val} must be rejected"));
        assert_eq!(err.path(), "$.general.connectionPolicy.profiles.p1.bufferBytes");
    }
}
