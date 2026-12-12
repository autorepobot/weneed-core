// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

const ID: &str = "b820ce30-20e4-423e-8647-372a872d614f";

#[test]
fn d6a_native_allows_xhttp_shaping_and_negotiated_with_encryption() {
    let key = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
    let enc = serde_json::json!({
        "scheme": "mlkem768x25519plus",
        "mode": "native",
        "rtt": "1rtt",
        "publicKeys": [key]
    });
    let dec = serde_json::json!({
        "scheme": "mlkem768x25519plus",
        "mode": "native",
        "ticketSecs": 60,
        "privateKeys": [key]
    });
    let ok_xhttp = serde_json::json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "inbound": [{
            "tag": "xh-in",
            "protocol": "vless",
            "listen": {"address": "127.0.0.1", "port": 18501},
            "transport": {"type": "xhttp", "settings": {"path": "/x"}},
            "security": {"type": "none"},
            "settings": {"users": [{"uuid": ID}], "decryption": dec}
        }],
        "outbound": [
            {"tag": "d", "protocol": "direct"},
            {
                "tag": "xh-out-h2",
                "protocol": "vless",
                "server": {"address": "127.0.0.1", "port": 18501},
                "transport": {
                    "type": "xhttp",
                    "settings": {
                        "path": "/x",
                        "mode": "packet-up",
                        "httpVersion": "h2",
                        "maxHeaderBytes": 8192,
                        "packetUp": {"pipelineDepth": 4},
                        "placement": {"uplinkData": {"in": "header", "key": "X-Data"}}
                    }
                },
                "security": {"type": "none"},
                "settings": {"uuid": ID, "encryption": enc}
            },
            {
                "tag": "xh-out-auto",
                "protocol": "vless",
                "server": {"address": "127.0.0.1", "port": 18501},
                "transport": {
                    "type": "xhttp",
                    "settings": {"path": "/x", "mode": "packet-up", "httpVersion": "auto"}
                },
                "security": {"type": "none"},
                "settings": {"uuid": ID, "encryption": enc}
            }
        ],
        "route": {"final": "d"}
    })
    .to_string();
    let plan = crate::parse_native_config_json(&ok_xhttp)
        .expect("native XHTTP packetUp + shaping + negotiated + encryption must succeed");
    assert!(plan.inbounds()[0].vless().unwrap().allows_vision());
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "covers positive encrypted Vision/mKCP and negative unencrypted/HTTPUpgrade matrix in one fixture"
)]
fn d6a_native_enforces_vision_mkcp_and_httpupgrade_encryption_rules() {
    let key = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
    let enc = serde_json::json!({
        "scheme": "mlkem768x25519plus",
        "mode": "native",
        "rtt": "1rtt",
        "publicKeys": [key]
    });
    let dec = serde_json::json!({
        "scheme": "mlkem768x25519plus",
        "mode": "native",
        "ticketSecs": 60,
        "privateKeys": [key]
    });
    let doc = |inbounds: serde_json::Value, outbounds: serde_json::Value| {
        serde_json::json!({
            "general": {"schema": {"major": 1, "minor": 0}},
            "inbound": inbounds,
            "outbound": outbounds,
            "route": {"final": "d"}
        })
        .to_string()
    };

    // Positive (Step 9 G-12 / spec L1596): Vision + native encryption/decryption is accepted on
    // XHTTP, legacy HTTP, and mKCP; negative: unencrypted Vision is strictly rejected.
    for transport in [
        serde_json::json!({"type": "xhttp", "settings": {"path": "/x"}}),
        serde_json::json!({"type": "http", "settings": {"path": "/h"}}),
        serde_json::json!({"type": "mkcp"}),
    ] {
        let ok_in = doc(
            serde_json::json!([{
                "tag": "ok-in",
                "protocol": "vless",
                "listen": {"address": "127.0.0.1", "port": 18502},
                "transport": transport,
                "security": {"type": "none"},
                "settings": {"flow": "vision", "users": [{"uuid": ID}], "decryption": dec}
            }]),
            serde_json::json!([{"tag": "d", "protocol": "direct"}]),
        );
        let plan_in = crate::parse_native_config_json(&ok_in)
            .expect("native Vision + decryption must be accepted on xhttp/http/mkcp");
        assert!(plan_in.inbounds()[0].vless().unwrap().allows_vision());

        let ok_out = doc(
            serde_json::json!([{"tag": "s", "protocol": "socks", "listen": {"address": "127.0.0.1", "port": 18503}}]),
            serde_json::json!([
                {"tag": "d", "protocol": "direct"},
                {
                    "tag": "ok-out",
                    "protocol": "vless",
                    "server": {"address": "127.0.0.1", "port": 18502},
                    "transport": transport,
                    "security": {"type": "none"},
                    "settings": {"uuid": ID, "flow": "vision", "encryption": enc}
                }
            ]),
        );
        assert!(crate::parse_native_config_json(&ok_out).is_ok());

        let bad_plain_in = doc(
            serde_json::json!([{
                "tag": "bad-in",
                "protocol": "vless",
                "listen": {"address": "127.0.0.1", "port": 18502},
                "transport": transport,
                "security": {"type": "none"},
                "settings": {"flow": "vision", "users": []}
            }]),
            serde_json::json!([{"tag": "d", "protocol": "direct"}]),
        );
        assert!(crate::parse_native_config_json(&bad_plain_in).is_err());

        let bad_plain_out = doc(
            serde_json::json!([{"tag": "s", "protocol": "socks", "listen": {"address": "127.0.0.1", "port": 18503}}]),
            serde_json::json!([
                {"tag": "d", "protocol": "direct"},
                {
                    "tag": "bad-out",
                    "protocol": "vless",
                    "server": {"address": "127.0.0.1", "port": 18502},
                    "transport": transport,
                    "security": {"type": "none"},
                    "settings": {"uuid": ID, "flow": "vision"}
                }
            ]),
        );
        assert!(crate::parse_native_config_json(&bad_plain_out).is_err());
    }

    // Positive (Step 9 G-12): native mKCP accepts encryption/decryption.
    let ok_mkcp_in = doc(
        serde_json::json!([{
            "tag": "mkcp-in",
            "protocol": "vless",
            "listen": {"address": "127.0.0.1", "port": 18504},
            "transport": {"type": "mkcp"},
            "security": {"type": "none"},
            "settings": {"users": [{"uuid": ID}], "decryption": dec}
        }]),
        serde_json::json!([{"tag": "d", "protocol": "direct"}]),
    );
    assert!(crate::parse_native_config_json(&ok_mkcp_in).is_ok());

    let ok_mkcp_out = doc(
        serde_json::json!([{"tag": "s", "protocol": "socks", "listen": {"address": "127.0.0.1", "port": 18505}}]),
        serde_json::json!([
            {"tag": "d", "protocol": "direct"},
            {
                "tag": "mkcp-out",
                "protocol": "vless",
                "server": {"address": "127.0.0.1", "port": 18504},
                "transport": {"type": "mkcp"},
                "security": {"type": "none"},
                "settings": {"uuid": ID, "encryption": enc}
            }
        ]),
    );
    assert!(crate::parse_native_config_json(&ok_mkcp_out).is_ok());

    // Negative: native HTTPUpgrade fastOpen with encryption rejected.
    let bad_hu_out = doc(
        serde_json::json!([{"tag": "s", "protocol": "socks", "listen": {"address": "127.0.0.1", "port": 18506}}]),
        serde_json::json!([
            {"tag": "d", "protocol": "direct"},
            {
                "tag": "hu-out",
                "protocol": "vless",
                "server": {"address": "127.0.0.1", "port": 18504},
                "transport": {"type": "httpupgrade", "settings": {"path": "/up", "fastOpen": true}},
                "security": {"type": "none"},
                "settings": {"uuid": ID, "encryption": enc}
            }
        ]),
    );
    assert!(crate::parse_native_config_json(&bad_hu_out).is_err());
}
