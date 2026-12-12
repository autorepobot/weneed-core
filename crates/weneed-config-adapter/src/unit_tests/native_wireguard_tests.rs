// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::*;

fn b64(bytes: &[u8]) -> String {
    Base64::encode_string(bytes)
}

fn key_pair(seed: u8) -> (String, String) {
    let mut sk = [seed; 32];
    sk[0] = seed.max(1);
    let pk = derive_x25519_public_key(&sk);
    (b64(&sk), b64(&pk))
}

fn parse_one(json_obj: &str) -> Result<(StandaloneWireguardEndpointPlan, Vec<ConfigWarning>), ConfigError> {
    let wrapped = format!(r#"{{ "endpoint": {json_obj} }}"#);
    let (mut root, _) = crate::native::strict_json::parse(&wrapped).expect("valid json");
    let val = root.take_exact("endpoint").expect("endpoint");
    let mut rs = RuleSets::default();
    let mut warnings = Vec::new();
    let mut policies = PolicyReferences::default();
    let plan = parse_wireguard_endpoint_standalone(val, 0, &mut rs, &mut policies, &mut warnings)?;
    Ok((plan, warnings))
}

#[test]
fn rfc7748_x25519_kat_matches() {
    let mut scalar = [0u8; 32];
    hex_decode_into(
        "a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4",
        &mut scalar,
    );
    let mut u = [0u8; 32];
    hex_decode_into(
        "e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c",
        &mut u,
    );
    let mut expected = [0u8; 32];
    hex_decode_into(
        "c3da55379de9c6908e94ea4df28d084f32eccf03491c71f754b4075577a28552",
        &mut expected,
    );
    assert_eq!(x25519_scalarmult(&scalar, &u), expected);

    // RFC 7748 Section 6.1 second vector (alice private * basepoint = alice public)
    let mut alice_sk = [0u8; 32];
    hex_decode_into(
        "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a",
        &mut alice_sk,
    );
    let mut alice_pk_expected = [0u8; 32];
    hex_decode_into(
        "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a",
        &mut alice_pk_expected,
    );
    assert_eq!(derive_x25519_public_key(&alice_sk), alice_pk_expected);
}

fn hex_decode_into(hex: &str, out: &mut [u8]) {
    for (i, pair) in hex.as_bytes().as_chunks::<2>().0.iter().enumerate() {
        out[i] = u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap();
    }
}

#[test]
fn valid_standard_warp_and_amnezia_configs_and_secret_redaction() {
    let (sk_local, _) = key_pair(11);
    let (_, pk_peer1) = key_pair(22);
    let (_, pk_peer2) = key_pair(33);
    let psk = b64(&[0x9Eu8; 32]);
    let hpk = b64(&[0x7Du8; 32]);

    let json = format!(r#"{{
        "tag": "wg-main",
        "name": "Primary WG",
        "type": "wireguard",
        "settings": {{
            "privateKey": "{sk_local}",
            "address": ["10.0.0.2/24", "fd00::2/64"],
            "listen": [
                {{ "address": "::", "port": 51820, "dualStack": true }},
                {{ "address": "127.0.0.1", "port": 51821 }}
            ],
            "peers": [
                {{
                    "publicKey": "{pk_peer1}",
                    "preSharedKey": "{psk}",
                    "allowedIps": ["0.0.0.0/0", "::/0"],
                    "persistentKeepaliveSecs": {{ "min": 20, "max": 30 }},
                    "name": "gw"
                }},
                {{
                    "publicKey": "{pk_peer2}",
                    "allowedIps": ["10.20.0.0/16"]
                }}
            ],
            "amnezia": {{
                "junk": {{ "count": 4, "minBytes": 40, "maxBytes": 70 }},
                "paddings": {{ "initBytes": 16, "responseBytes": 16, "cookieBytes": 16, "transportBytes": 16 }},
                "headers": {{
                    "init": {{ "min": 1000, "max": 2000 }},
                    "response": 3000,
                    "cookie": 4000,
                    "transport": {{ "min": 5000, "max": 6000 }}
                }},
                "signaturePackets": ["<b 0xdeadbeef><r 8><rd 4><rc 4><t>"],
                "headerProtectionKey": "{hpk}",
                "contentPaddingBytes": {{ "min": 8, "max": 32 }},
                "randomTrailers": true,
                "disableCookies": true,
                "timings": {{
                    "rekeyAfterSecs": 100,
                    "rekeyTimeoutSecs": {{ "min": 4, "max": 6 }},
                    "rejectAfterSecs": 180,
                    "keepaliveTimeoutSecs": 10,
                    "maxHandshakeAttempts": 15
                }}
            }}
        }}
    }}"#);
    let (plan, warnings) = parse_one(&json).expect("valid AWG v3.1 endpoint");
    assert!(plan.settings.accept_inbound);
    assert_eq!(plan.settings.listen.len(), 2);
    assert_eq!(plan.settings.peers.len(), 2);
    assert!(plan.settings.peers[0].account_id.starts_with("wireguard:"));
    assert_eq!(plan.settings.peers[0].account_id.len(), 10 + 12);
    // Warning for disableCookies: true
    assert!(warnings.iter().any(|w| w.message.contains("disableCookies")));
    // Ensure secrets are redacted in Debug output.
    let dbg = format!("{plan:?}");
    assert!(!dbg.contains(&sk_local));
    assert!(!dbg.contains(&psk));
    assert!(!dbg.contains(&hpk));
}

#[test]
fn warp_amnezia_coexistence_vs_mutex_rules() {
    let (sk_local, _) = key_pair(5);
    let (_, pk_peer) = key_pair(6);

    // Client-only AWG options (junk, signaturePackets, contentPaddingBytes, timings, disableCookies)
    // MUST be allowed alongside non-zero WARP reserved.
    let allowed = format!(r#"{{
        "tag": "warp-awg",
        "type": "wireguard",
        "settings": {{
            "privateKey": "{sk_local}",
            "address": ["172.16.0.2/32"],
            "peers": [{{
                "publicKey": "{pk_peer}",
                "endpoint": {{ "address": "162.159.192.1", "port": 2408 }},
                "allowedIps": ["0.0.0.0/0", "::/0"],
                "reserved": [12, 34, 56]
            }}],
            "amnezia": {{
                "junk": {{ "count": 4, "minBytes": 20, "maxBytes": 40 }},
                "signaturePackets": ["<b 0xabcd><r 4>"],
                "contentPaddingBytes": 16,
                "disableCookies": true,
                "timings": {{ "rekeyAfterSecs": 90 }}
            }}
        }}
    }}"#);
    let (plan, _) = parse_one(&allowed).expect("WARP + AWG client preamble allowed");
    assert!(!plan.settings.accept_inbound);
    assert_eq!(plan.settings.peers[0].reserved, [12, 34, 56]);

    // Server-side header modification (e.g., paddings.initBytes > 0) MUST reject non-zero reserved.
    let base64_res = b64(&[1, 2, 3]);
    let mutex = format!(r#"{{
        "tag": "warp-mutex",
        "type": "wireguard",
        "settings": {{
            "privateKey": "{sk_local}",
            "address": ["172.16.0.2/32"],
            "peers": [{{
                "publicKey": "{pk_peer}",
                "endpoint": {{ "address": "162.159.192.1", "port": 2408 }},
                "allowedIps": ["0.0.0.0/0"],
                "reserved": "{base64_res}"
            }}],
            "amnezia": {{
                "paddings": {{ "initBytes": 4 }}
            }}
        }}
    }}"#);
    assert!(parse_one(&mutex).is_err());
}

#[test]
fn key_collision_allowedips_cps_header_and_validation_errors() {
    let (sk_local, pk_local) = key_pair(10);
    let (_, pk_peer1) = key_pair(20);
    let (_, pk_peer2) = key_pair(30);
    let zero_key = b64(&[0u8; 32]);
    let low_order_1 = b64(&RFC7748_LOW_ORDER_POINTS[1]);

    // Self-peer rejected
    assert!(parse_one(&format!(r#"{{
        "tag": "e", "type": "wireguard",
        "settings": {{
            "privateKey": "{sk_local}", "address": ["10.0.0.1/24"],
            "peers": [{{ "publicKey": "{pk_local}", "endpoint": {{ "address": "127.0.0.1", "port": 51820 }}, "allowedIps": ["0.0.0.0/0"] }}]
        }}
    }}"#)).is_err());

    // Low-order X25519 peer public key rejected
    assert!(parse_one(&format!(r#"{{
        "tag": "e", "type": "wireguard",
        "settings": {{
            "privateKey": "{sk_local}", "address": ["10.0.0.1/24"],
            "peers": [{{ "publicKey": "{low_order_1}", "endpoint": {{ "address": "127.0.0.1", "port": 51820 }}, "allowedIps": ["0.0.0.0/0"] }}]
        }}
    }}"#)).is_err());

    // All-zero privateKey and all-zero explicit preSharedKey rejected
    assert!(parse_one(&format!(r#"{{
        "tag": "e", "type": "wireguard",
        "settings": {{
            "privateKey": "{zero_key}", "address": ["10.0.0.1/24"],
            "peers": [{{ "publicKey": "{pk_peer1}", "endpoint": {{ "address": "127.0.0.1", "port": 51820 }}, "allowedIps": ["0.0.0.0/0"] }}]
        }}
    }}"#)).is_err());

    assert!(parse_one(&format!(r#"{{
        "tag": "e", "type": "wireguard",
        "settings": {{
            "privateKey": "{sk_local}", "address": ["10.0.0.1/24"],
            "peers": [{{ "publicKey": "{pk_peer1}", "preSharedKey": "{zero_key}", "endpoint": {{ "address": "127.0.0.1", "port": 51820 }}, "allowedIps": ["0.0.0.0/0"] }}]
        }}
    }}"#)).is_err());

    // Cross-peer exact normalized allowedIps collision rejected (10.10.5.9/16 == 10.10.0.1/16 -> 10.10.0.0/16)
    assert!(parse_one(&format!(r#"{{
        "tag": "e", "type": "wireguard",
        "settings": {{
            "privateKey": "{sk_local}", "address": ["10.0.0.1/24"],
            "peers": [
                {{ "publicKey": "{pk_peer1}", "endpoint": {{ "address": "127.0.0.1", "port": 51820 }}, "allowedIps": ["10.10.5.9/16"] }},
                {{ "publicKey": "{pk_peer2}", "endpoint": {{ "address": "127.0.0.1", "port": 51821 }}, "allowedIps": ["10.10.0.1/16"] }}
            ]
        }}
    }}"#)).is_err());

    // Empty allowedIps rejected even for single peer
    assert!(parse_one(&format!(r#"{{
        "tag": "e", "type": "wireguard",
        "settings": {{
            "privateKey": "{sk_local}", "address": ["10.0.0.1/24"],
            "peers": [{{ "publicKey": "{pk_peer1}", "endpoint": {{ "address": "127.0.0.1", "port": 51820 }}, "allowedIps": [] }}]
        }}
    }}"#)).is_err());

    // headerProtectionKey with padding < 12 rejected
    let hpk = b64(&[0x44u8; 32]);
    assert!(parse_one(&format!(r#"{{
        "tag": "e", "type": "wireguard",
        "settings": {{
            "privateKey": "{sk_local}", "address": ["10.0.0.1/24"],
            "peers": [{{ "publicKey": "{pk_peer1}", "endpoint": {{ "address": "127.0.0.1", "port": 51820 }}, "allowedIps": ["0.0.0.0/0"] }}],
            "amnezia": {{
                "paddings": {{ "initBytes": 12, "responseBytes": 12, "cookieBytes": 11, "transportBytes": 12 }},
                "headerProtectionKey": "{hpk}"
            }}
        }}
    }}"#)).is_err());

    // Overlapping headers rejected
    assert!(parse_one(&format!(r#"{{
        "tag": "e", "type": "wireguard",
        "settings": {{
            "privateKey": "{sk_local}", "address": ["10.0.0.1/24"],
            "peers": [{{ "publicKey": "{pk_peer1}", "endpoint": {{ "address": "127.0.0.1", "port": 51820 }}, "allowedIps": ["0.0.0.0/0"] }}],
            "amnezia": {{ "headers": {{ "init": {{ "min": 10, "max": 20 }}, "response": 20 }} }}
        }}
    }}"#)).is_err());

    // Invalid CPS tag (<d>, unclosed, odd hex) rejected
    for bad_cps in ["<d>", "<r 8", "<b 0xabc>", "raw<t>"] {
        assert!(parse_one(&format!(r#"{{
            "tag": "e", "type": "wireguard",
            "settings": {{
                "privateKey": "{sk_local}", "address": ["10.0.0.1/24"],
                "peers": [{{ "publicKey": "{pk_peer1}", "endpoint": {{ "address": "127.0.0.1", "port": 51820 }}, "allowedIps": ["0.0.0.0/0"] }}],
                "amnezia": {{ "signaturePackets": ["{bad_cps}"] }}
            }}
        }}"#)).is_err(), "expected CPS rejection for {bad_cps}");
    }
}

#[test]
#[allow(clippy::too_many_lines, reason = "end-to-end WireGuard cross-module wiring test matrix")]
fn endpoints_cross_module_wiring_constraints_and_decoupling() {
    use serde_json::json;
    let (sk1, _pk1) = key_pair(11);
    let (sk2, pk2) = key_pair(22);
    let (_, pk3) = key_pair(33);

    // 1. Endpoint projected into outbounds even when top-level `outbound` is omitted, plus stats/group/route/dns
    let cfg = json!({
        "general": {
            "schema": { "major": 1, "minor": 0 },
            "stats": {
                "enabled": true,
                "inbound": { "enabled": true, "includeTags": ["wg-s2s"] },
                "outbound": { "enabled": true, "includeTags": ["wg-s2s"] }
            }
        },
        "dns": {
            "resolvers": [
                { "tag": "boot-udp", "type": "udp", "server": { "address": "223.5.5.5", "port": 53 } },
                { "tag": "tun-dns", "type": "udp", "server": { "address": "10.0.0.1", "port": 53 }, "dial": { "detour": "wg-s2s" } }
            ],
            "final": "boot-udp"
        },
        "endpoints": [{
            "tag": "wg-s2s",
            "type": "wireguard",
            "dial": { "domainResolver": "boot-udp" },
            "settings": {
                "privateKey": sk1,
                "address": ["10.0.0.2/24"],
                "listen": { "address": "127.0.0.1", "port": 51820 },
                "domainResolver": "tun-dns",
                "peers": [{
                    "publicKey": pk2,
                    "endpoint": { "address": "peer.example.com", "port": 51820 },
                    "allowedIps": ["10.0.0.1/32"],
                    "name": "peer-one"
                }]
            }
        }],
        "route": {
            "rules": [{
                "when": {
                    "all": [
                        { "inbound": ["wg-s2s"] },
                        { "inboundProtocol": ["wireguard"] },
                        { "inboundUser": ["peer-one"] }
                    ]
                },
                "action": { "type": "route", "outbound": "wg-s2s" }
            }],
            "final": "wg-s2s"
        }
    });
    let plan = crate::parse_native_config_json(&cfg.to_string()).expect("valid endpoints config");
    assert_eq!(plan.endpoints().len(), 1);
    assert!(plan.endpoints()[0].accept_inbound());
    assert_eq!(plan.outbounds().len(), 1);
    assert!(plan.outbounds()[0].wireguard().is_some());
    assert!(plan.warnings().iter().all(|w| !w.message.contains("acceptInbound: false")));

    // 2. acceptInbound: false with when.inbound emits unreachable warning
    let client_cfg = json!({
        "general": { "schema": { "major": 1, "minor": 0 } },
        "inbound": [{ "tag": "socks-in", "protocol": "socks", "listen": { "address": "127.0.0.1", "port": 1080 }, "settings": { "udpRelay": false } }],
        "endpoints": [{
            "tag": "wg-cli",
            "type": "wireguard",
            "settings": {
                "privateKey": sk1,
                "address": ["10.0.0.2/32"],
                "peers": [{ "publicKey": pk2, "endpoint": { "address": "127.0.0.1", "port": 51820 }, "allowedIps": ["0.0.0.0/0"] }]
            }
        }],
        "route": {
            "rules": [{ "when": { "inbound": ["wg-cli"] }, "action": { "type": "route", "outbound": "wg-cli" } }],
            "final": "wg-cli"
        }
    });
    let cli_plan = crate::parse_native_config_json(&client_cfg.to_string()).expect("valid client wg");
    assert!(!cli_plan.endpoints()[0].accept_inbound());
    assert!(cli_plan.warnings().iter().any(|w| w.message.contains("acceptInbound: false")));

    // 3. Global tag collision checks (vs inbound, vs outbound, duplicate in endpoints)
    for bad in [
        json!({
            "general": { "schema": { "major": 1, "minor": 0 } },
            "inbound": [{ "tag": "dup", "protocol": "socks", "listen": { "address": "127.0.0.1", "port": 1081 }, "settings": { "udpRelay": false } }],
            "endpoints": [{ "tag": "dup", "type": "wireguard", "settings": { "privateKey": sk1, "address": ["10.0.0.2/32"], "peers": [{ "publicKey": pk2, "endpoint": { "address": "127.0.0.1", "port": 51820 }, "allowedIps": ["0.0.0.0/0"] }] } }],
            "route": { "final": "dup" }
        }),
        json!({
            "general": { "schema": { "major": 1, "minor": 0 } },
            "inbound": [{ "tag": "in1", "protocol": "socks", "listen": { "address": "127.0.0.1", "port": 1082 }, "settings": { "udpRelay": false } }],
            "outbound": [{ "tag": "dup", "protocol": "direct" }],
            "endpoints": [{ "tag": "dup", "type": "wireguard", "settings": { "privateKey": sk1, "address": ["10.0.0.2/32"], "peers": [{ "publicKey": pk2, "endpoint": { "address": "127.0.0.1", "port": 51820 }, "allowedIps": ["0.0.0.0/0"] }] } }],
            "route": { "final": "dup" }
        }),
    ] {
        let err = crate::parse_native_config_json(&bad.to_string()).unwrap_err();
        assert!(err.to_string().contains("duplicate tag"), "unexpected err: {err}");
    }

    // 4. UDP listener collision: inbound direct udp vs endpoints :: dualStack
    let udp_collision = json!({
        "general": { "schema": { "major": 1, "minor": 0 } },
        "inbound": [{ "tag": "d-in", "protocol": "direct", "listen": { "address": "127.0.0.1", "port": 51820, "networks": ["udp"] }, "settings": { "address": "1.1.1.1", "port": 53 } }],
        "outbound": [{ "tag": "d-out", "protocol": "direct" }],
        "endpoints": [{
            "tag": "wg-ds", "type": "wireguard",
            "settings": { "privateKey": sk1, "address": ["10.0.0.2/24"], "listen": { "port": 51820 }, "peers": [] }
        }],
        "route": { "final": "d-out" }
    });
    assert!(crate::parse_native_config_json(&udp_collision.to_string()).is_err());

    // 5. WG-in-WG MTU invariant & outer bootstrap DNS cycle rejection
    let wg_in_wg_bad_mtu = json!({
        "general": { "schema": { "major": 1, "minor": 0 } },
        "inbound": [{ "tag": "s-in", "protocol": "socks", "listen": { "address": "127.0.0.1", "port": 1083 }, "settings": { "udpRelay": false } }],
        "endpoints": [
            {
                "tag": "wg-outer", "type": "wireguard",
                "settings": {
                    "privateKey": sk1, "address": ["10.0.0.2/32"], "mtu": 1408,
                    "peers": [{ "publicKey": pk2, "endpoint": { "address": "127.0.0.1", "port": 51820 }, "allowedIps": ["0.0.0.0/0"] }]
                }
            },
            {
                "tag": "wg-inner", "type": "wireguard",
                "dial": { "detour": "wg-outer" },
                "settings": {
                    "privateKey": sk2, "address": ["10.1.0.2/32"], "mtu": 1360,
                    "peers": [{ "publicKey": pk3, "endpoint": { "address": "10.0.0.1", "port": 51821 }, "allowedIps": ["0.0.0.0/0"] }]
                }
            }
        ],
        "route": { "final": "wg-inner" }
    });
    assert!(crate::parse_native_config_json(&wg_in_wg_bad_mtu.to_string()).is_err());

    let wg_in_wg_ok_mtu = json!({
        "general": { "schema": { "major": 1, "minor": 0 } },
        "inbound": [{ "tag": "s-in", "protocol": "socks", "listen": { "address": "127.0.0.1", "port": 1084 }, "settings": { "udpRelay": false } }],
        "outbound": [{ "tag": "grp", "group": "selector", "settings": { "members": ["wg-outer", "wg-inner"] } }],
        "endpoints": [
            {
                "tag": "wg-outer", "type": "wireguard",
                "settings": {
                    "privateKey": sk1, "address": ["10.0.0.2/32"], "mtu": 1408,
                    "peers": [{ "publicKey": pk2, "endpoint": { "address": "127.0.0.1", "port": 51820 }, "allowedIps": ["0.0.0.0/0"] }]
                }
            },
            {
                "tag": "wg-inner", "type": "wireguard",
                "dial": { "detour": "wg-outer" },
                "settings": {
                    "privateKey": sk2, "address": ["10.1.0.2/32"], "mtu": 1328,
                    "peers": [{ "publicKey": pk3, "endpoint": { "address": "10.0.0.1", "port": 51821 }, "allowedIps": ["0.0.0.0/0"] }]
                }
            }
        ],
        "route": { "final": "grp" }
    });
    assert!(crate::parse_native_config_json(&wg_in_wg_ok_mtu.to_string()).is_ok());

    let bad_bootstrap = json!({
        "general": { "schema": { "major": 1, "minor": 0 } },
        "inbound": [{ "tag": "s-in", "protocol": "socks", "listen": { "address": "127.0.0.1", "port": 1085 }, "settings": { "udpRelay": false } }],
        "dns": {
            "resolvers": [{ "tag": "self-loop", "type": "udp", "server": { "address": "1.1.1.1", "port": 53 }, "dial": { "detour": "wg-cli" } }],
            "final": "self-loop"
        },
        "endpoints": [{
            "tag": "wg-cli", "type": "wireguard",
            "dial": { "domainResolver": "self-loop" },
            "settings": {
                "privateKey": sk1, "address": ["10.0.0.2/32"],
                "peers": [{ "publicKey": pk2, "endpoint": { "address": "ep.example", "port": 51820 }, "allowedIps": ["0.0.0.0/0"] }]
            }
        }],
        "route": { "final": "wg-cli" }
    });
    assert!(crate::parse_native_config_json(&bad_bootstrap.to_string()).is_err());

    // 6. Live API Peer create/patch validation + secret redaction
    let ep_plan = plan.endpoints()[0].wireguard();
    let req = crate::parse_api_user_create_request(
        format!(
            r#"{{"publicKey":"{pk3}","preSharedKey":"{}","allowedIps":["10.0.0.99/32"],"name":"api-peer"}}"#,
            b64(&[0x55u8; 32])
        )
        .as_bytes(),
    )
    .expect("parse create");
    assert!(format!("{req:?}").contains("has_pre_shared_key: true"));
    assert!(!format!("{req:?}").contains("VVVV"));
    let (peer, warns) = validate_wireguard_live_peer_create(
        &req,
        ep_plan,
        &ep_plan.settings.peers,
        &NativeConnectionPolicyPlan::default(),
    )
    .expect("valid live peer");
    assert_eq!(warns, Vec::<String>::new());
    assert!(peer.account_id.starts_with("wireguard:"));
}

#[test]
#[allow(clippy::too_many_lines, reason = "WireGuard dial extensions and detour resolver isolation test matrix")]
fn wireguard_dial_extensions_and_detour_resolver_isolation() {
    use serde_json::json;
    let (sk1, _pk1) = key_pair(11);
    let (sk2, pk2) = key_pair(22);
    let (_, pk3) = key_pair(33);

    // 1. networkSelection rejects string with WrongType, accepts full object,
    // udpNat.maxSessions: 0 accepted as unlimited, udpFragment & udpNoise stored cleanly.
    let string_ns_err = parse_one(&format!(
        r#"{{
            "tag": "wg", "type": "wireguard",
            "dial": {{ "networkSelection": "wifi" }},
            "settings": {{
                "privateKey": "{sk1}", "address": ["10.0.0.2/32"],
                "peers": [{{ "publicKey": "{pk2}", "endpoint": {{ "address": "127.0.0.1", "port": 51820 }}, "allowedIps": ["0.0.0.0/0"] }}]
            }}
        }}"#
    ))
    .unwrap_err();
    assert!(string_ns_err.to_string().contains("expected object"));

    let fallback_err = parse_one(&format!(
        r#"{{
            "tag": "wg", "type": "wireguard",
            "dial": {{ "networkSelection": {{ "strategy": "hybrid", "fallbackTypes": ["cellular"] }} }},
            "settings": {{
                "privateKey": "{sk1}", "address": ["10.0.0.2/32"],
                "peers": [{{ "publicKey": "{pk2}", "endpoint": {{ "address": "127.0.0.1", "port": 51820 }}, "allowedIps": ["0.0.0.0/0"] }}]
            }}
        }}"#
    ))
    .unwrap_err();
    assert!(fallback_err.to_string().contains("fallbackTypes"));

    let bad_byte_range_err = parse_one(&format!(
        r#"{{
            "tag": "wg", "type": "wireguard",
            "dial": {{
                "udpNoise": {{
                    "enabled": true,
                    "packets": [{{ "type": "string", "payload": "abc", "byteRange": {{ "min": 32, "max": 64 }} }}]
                }}
            }},
            "settings": {{
                "privateKey": "{sk1}", "address": ["10.0.0.2/32"],
                "peers": [{{ "publicKey": "{pk2}", "endpoint": {{ "address": "127.0.0.1", "port": 51820 }}, "allowedIps": ["0.0.0.0/0"] }}]
            }}
        }}"#
    ))
    .unwrap_err();
    assert!(bad_byte_range_err.to_string().contains("byteRange"));

    // 2. Full root parse verifies networkSelection, bindSourceMode, udpFragment, udpNoise,
    // overrideAndroidVpn warning on non-Android, udpNat.maxSessions: 0, and detour NOT inheriting
    // general.defaults.outbound.domainResolver.
    let full_cfg = json!({
        "general": {
            "schema": { "major": 1, "minor": 0 },
            "defaults": {
                "outbound": {
                    "domainResolver": "boot-udp",
                    "autoDetectInterface": false
                }
            }
        },
        "inbound": [{ "tag": "s-in", "protocol": "socks", "listen": { "address": "127.0.0.1", "port": 1086 }, "settings": { "udpRelay": false } }],
        "dns": {
            "resolvers": [
                { "tag": "boot-udp", "type": "udp", "server": { "address": "223.5.5.5", "port": 53 } }
            ],
            "final": "boot-udp"
        },
        "endpoints": [
            {
                "tag": "wg-direct",
                "type": "wireguard",
                "dial": {
                    "networkSelection": {
                        "strategy": "fallback",
                        "types": ["wifi"],
                        "fallbackTypes": ["cellular"],
                        "fallbackDelayMs": 250
                    },
                    "udpFragment": false,
                    "overrideAndroidVpn": true,
                    "udpNoise": {
                        "enabled": true,
                        "resetSecs": { "min": 10, "max": 20 },
                        "packets": [
                            { "type": "random", "payload": { "min": 8, "max": 12 }, "byteRange": { "min": 65, "max": 90 }, "delayMs": 2, "applyTo": "ipv4" },
                            { "type": "hex", "payload": "deadbeef", "applyTo": "both" }
                        ]
                    }
                },
                "settings": {
                    "privateKey": sk1,
                    "address": ["10.0.0.2/24"],
                    "acceptInbound": true,
                    "udpNat": { "mapping": "endpointIndependent", "filtering": "addressDependent", "maxSessions": 0 },
                    "peers": [{
                        "publicKey": pk2,
                        "endpoint": { "address": "peer.example.com", "port": 51820 },
                        "allowedIps": ["10.0.0.1/32"],
                        "persistentKeepaliveSecs": 15
                    }]
                }
            },
            {
                "tag": "wg-detour",
                "type": "wireguard",
                "dial": { "detour": "wg-direct" },
                "settings": {
                    "privateKey": sk2,
                    "address": ["10.1.0.2/32"],
                    "mtu": 1328,
                    "peers": [{
                        "publicKey": pk3,
                        "endpoint": { "address": "inner-peer.example.com", "port": 51821 },
                        "allowedIps": ["0.0.0.0/0"]
                    }]
                }
            }
        ],
        "route": { "final": "wg-detour" }
    });
    let parsed = crate::parse_native_config_json(&full_cfg.to_string()).expect("valid full config");
    let wg_direct = parsed.endpoints()[0].wireguard();
    assert_eq!(wg_direct.dial.udp_fragment(), Some(false));
    assert_eq!(wg_direct.dial.bind_source_mode_code(), 0);
    let ns = wg_direct.dial.network_selection_spec().expect("networkSelection parsed");
    assert_eq!(ns.0, "fallback");
    assert_eq!(ns.1.len(), 1);
    assert_eq!(ns.1[0].as_ref(), "wifi");
    assert_eq!(ns.2[0].as_ref(), "cellular");
    assert_eq!(ns.3, 250);
    assert!(wg_direct.dial.udp_noise_enabled());
    assert_eq!(wg_direct.dial.udp_noise_reset_secs_range(), (10, 20));
    assert_eq!(wg_direct.dial.udp_noise_packet_specs().len(), 2);
    assert_eq!(wg_direct.settings.udp_nat.expect("udpNat").max_sessions, None);
    assert!(wg_direct.dial.domain_resolver.is_some());

    let wg_detour = parsed.endpoints()[1].wireguard();
    assert!(
        wg_detour.dial.domain_resolver.is_none(),
        "dial.detour must skip inheriting general.defaults.outbound.domainResolver"
    );
    if cfg!(not(target_os = "android")) {
        assert!(
            parsed
                .warnings()
                .iter()
                .any(|w| w.message.contains("overrideAndroidVpn"))
        );
    }

    // 3. detour + physical dial option (e.g. udpFragment) rejected
    let detour_phys_err = json!({
        "general": { "schema": { "major": 1, "minor": 0 } },
        "inbound": [{ "tag": "s-in", "protocol": "socks", "listen": { "address": "127.0.0.1", "port": 1087 }, "settings": { "udpRelay": false } }],
        "outbound": [{ "tag": "direct", "protocol": "direct" }],
        "endpoints": [{
            "tag": "wg-bad",
            "type": "wireguard",
            "dial": { "detour": "direct", "udpFragment": false },
            "settings": {
                "privateKey": sk1, "address": ["10.0.0.2/32"],
                "peers": [{ "publicKey": pk2, "endpoint": { "address": "127.0.0.1", "port": 51820 }, "allowedIps": ["0.0.0.0/0"] }]
            }
        }],
        "route": { "final": "wg-bad" }
    });
    assert!(crate::parse_native_config_json(&detour_phys_err.to_string()).is_err());

    // 4. bindSourceMode mutual exclusion with bindAddress4 & networkSelection
    assert!(parse_one(&format!(
        r#"{{
            "tag": "wg", "type": "wireguard",
            "dial": {{ "bindSourceMode": "inboundLocal", "bindAddress4": "127.0.0.1" }},
            "settings": {{
                "privateKey": "{sk1}", "address": ["10.0.0.2/32"],
                "peers": [{{ "publicKey": "{pk2}", "endpoint": {{ "address": "127.0.0.1", "port": 51820 }}, "allowedIps": ["0.0.0.0/0"] }}]
            }}
        }}"#
    )).is_err());
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "B-33 test covers direct, proxy, group, explicit MTU, and WG-in-WG capacity error contracts"
)]
fn wireguard_dial_detour_defaults_mtu_to_1408_with_non_direct_warning() {
    use serde_json::json;
    let (sk1, _) = key_pair(0x31);
    let (sk2, pk2) = key_pair(0x32);
    let (_sk3, pk3) = key_pair(0x33);

    let cfg = json!({
        "general": { "schema": { "major": 1, "minor": 0 } },
        "inbound": [{
            "tag": "s-in",
            "protocol": "socks",
            "listen": { "address": "127.0.0.1", "port": 1087 },
            "settings": { "udpRelay": false }
        }],
        "outbound": [
            { "tag": "direct", "protocol": "direct" },
            {
                "tag": "socks-udp",
                "protocol": "socks",
                "server": { "address": "127.0.0.1", "port": 1088 },
                "settings": { "udpRelay": true }
            },
            {
                "tag": "direct-only-group",
                "group": "selector",
                "settings": { "members": ["direct"] }
            },
            {
                "tag": "proxy-group",
                "group": "selector",
                "settings": { "members": ["direct", "socks-udp"] }
            }
        ],
        "endpoints": [
            {
                "tag": "wg-no-detour",
                "type": "wireguard",
                "settings": {
                    "privateKey": sk1,
                    "address": ["10.0.0.2/32"],
                    "peers": [{ "publicKey": pk2, "endpoint": { "address": "127.0.0.1", "port": 51820 }, "allowedIps": ["0.0.0.0/0"] }]
                }
            },
            {
                "tag": "wg-detour-direct",
                "type": "wireguard",
                "dial": { "detour": "direct" },
                "settings": {
                    "privateKey": sk1,
                    "address": ["10.0.1.2/32"],
                    "peers": [{ "publicKey": pk2, "endpoint": { "address": "127.0.0.1", "port": 51821 }, "allowedIps": ["0.0.0.0/0"] }]
                }
            },
            {
                "tag": "wg-detour-direct-group",
                "type": "wireguard",
                "dial": { "detour": "direct-only-group" },
                "settings": {
                    "privateKey": sk1,
                    "address": ["10.0.2.2/32"],
                    "peers": [{ "publicKey": pk2, "endpoint": { "address": "127.0.0.1", "port": 51822 }, "allowedIps": ["0.0.0.0/0"] }]
                }
            },
            {
                "tag": "wg-detour-proxy-default",
                "type": "wireguard",
                "dial": { "detour": "socks-udp" },
                "settings": {
                    "privateKey": sk1,
                    "address": ["10.0.3.2/32"],
                    "peers": [{ "publicKey": pk2, "endpoint": { "address": "127.0.0.1", "port": 51823 }, "allowedIps": ["0.0.0.0/0"] }]
                }
            },
            {
                "tag": "wg-detour-proxy-group-default",
                "type": "wireguard",
                "dial": { "detour": "proxy-group" },
                "settings": {
                    "privateKey": sk1,
                    "address": ["10.0.4.2/32"],
                    "peers": [{ "publicKey": pk2, "endpoint": { "address": "127.0.0.1", "port": 51824 }, "allowedIps": ["0.0.0.0/0"] }]
                }
            },
            {
                "tag": "wg-detour-proxy-explicit",
                "type": "wireguard",
                "dial": { "detour": "socks-udp" },
                "settings": {
                    "privateKey": sk1,
                    "address": ["10.0.5.2/32"],
                    "mtu": 1360,
                    "peers": [{ "publicKey": pk3, "endpoint": { "address": "127.0.0.1", "port": 51825 }, "allowedIps": ["0.0.0.0/0"] }]
                }
            }
        ],
        "route": { "final": "wg-detour-proxy-default" }
    });
    let parsed = crate::parse_native_config_json(&cfg.to_string()).expect("valid wg mtu config");
    assert_eq!(parsed.endpoints()[0].wireguard().settings.mtu, 1408);
    assert_eq!(parsed.endpoints()[1].wireguard().settings.mtu, 1408);
    assert_eq!(parsed.endpoints()[2].wireguard().settings.mtu, 1408);
    assert_eq!(parsed.endpoints()[3].wireguard().settings.mtu, 1408);
    assert_eq!(parsed.endpoints()[4].wireguard().settings.mtu, 1408);
    assert_eq!(parsed.endpoints()[5].wireguard().settings.mtu, 1360);

    let mtu_warn_paths: Vec<&str> = parsed
        .warnings()
        .iter()
        .filter(|w| w.message.contains("mtu: 1280"))
        .map(|w| w.path.as_str())
        .collect();
    // Only endpoints[3] (proxy detour) and endpoints[4] (group containing proxy) warn;
    // direct / direct-only group / explicit mtu do not warn.
    assert_eq!(
        mtu_warn_paths,
        vec![
            "$.endpoints[3].settings.mtu",
            "$.endpoints[4].settings.mtu",
        ]
    );

    // WG-in-WG with omitted inner mtu (1408) over default outer mtu (1408) still fails capacity invariant.
    let wg_in_wg_omitted = json!({
        "general": { "schema": { "major": 1, "minor": 0 } },
        "inbound": [{ "tag": "s-in", "protocol": "socks", "listen": { "address": "127.0.0.1", "port": 1089 }, "settings": { "udpRelay": false } }],
        "endpoints": [
            {
                "tag": "wg-outer",
                "type": "wireguard",
                "settings": {
                    "privateKey": sk1,
                    "address": ["10.0.0.2/32"],
                    "peers": [{ "publicKey": pk2, "endpoint": { "address": "127.0.0.1", "port": 51820 }, "allowedIps": ["0.0.0.0/0"] }]
                }
            },
            {
                "tag": "wg-inner",
                "type": "wireguard",
                "dial": { "detour": "wg-outer" },
                "settings": {
                    "privateKey": sk2,
                    "address": ["10.1.0.2/32"],
                    "peers": [{ "publicKey": pk3, "endpoint": { "address": "10.0.0.1", "port": 51821 }, "allowedIps": ["0.0.0.0/0"] }]
                }
            }
        ],
        "route": { "final": "wg-inner" }
    });
    let err = crate::parse_native_config_json(&wg_in_wg_omitted.to_string()).unwrap_err();
    assert!(
        err.to_string().contains("WG-in-WG nested MTU"),
        "expected WG-in-WG capacity error, got: {err}"
    );

    // Standalone endpoint parsing with dial.detour also defaults MTU unconditionally to 1408.
    let (standalone_detour, _) = parse_one(&format!(
        r#"{{
            "tag": "wg-standalone-detour",
            "type": "wireguard",
            "dial": {{ "detour": "direct" }},
            "settings": {{
                "privateKey": "{sk1}",
                "address": ["10.0.3.2/32"],
                "peers": [{{ "publicKey": "{pk2}", "endpoint": {{ "address": "127.0.0.1", "port": 51823 }}, "allowedIps": ["0.0.0.0/0"] }}]
            }}
        }}"#
    ))
    .expect("valid standalone detour");
    assert_eq!(standalone_detour.settings.mtu, 1408);
}

#[test]
fn wireguard_address_rejects_non_unicast_and_duplicate_ip_across_prefixes() {
    let (sk1, _) = key_pair(0x41);
    let (_, pk2) = key_pair(0x42);

    for bad_addr in [
        "0.0.0.0/32",
        "127.0.0.1/32",
        "224.0.0.1/32",
        "255.255.255.255/32",
        "::/128",
        "::1/128",
        "ff02::1/128",
    ] {
        let err = parse_one(&format!(
            r#"{{
                "tag": "wg-bad-addr",
                "type": "wireguard",
                "settings": {{
                    "privateKey": "{sk1}",
                    "address": ["{bad_addr}"],
                    "peers": [{{ "publicKey": "{pk2}", "endpoint": {{ "address": "127.0.0.1", "port": 51820 }}, "allowedIps": ["0.0.0.0/0"] }}]
                }}
            }}"#
        ))
        .unwrap_err();
        assert!(
            err.to_string().contains("unicast"),
            "expected unicast rejection for {bad_addr}, got: {err}"
        );
    }

    // Same IP with different prefix length must be rejected as duplicate IP (matching tun.settings.address).
    let dup_err = parse_one(&format!(
        r#"{{
            "tag": "wg-dup-ip",
            "type": "wireguard",
            "settings": {{
                "privateKey": "{sk1}",
                "address": ["10.0.0.2/24", "10.0.0.2/32"],
                "peers": [{{ "publicKey": "{pk2}", "endpoint": {{ "address": "127.0.0.1", "port": 51820 }}, "allowedIps": ["0.0.0.0/0"] }}]
            }}
        }}"#
    ))
    .unwrap_err();
    assert!(
        dup_err.to_string().contains("duplicate IP"),
        "expected duplicate IP error, got: {dup_err}"
    );
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "B-32 test covers explicit/inherited dial.netns collision isolation across WireGuard and TCP/UDP listeners"
)]
fn wireguard_listen_collision_respects_effective_dial_netns() {
    use serde_json::json;
    let (sk1, _) = key_pair(0x51);
    let (sk2, _) = key_pair(0x52);

    // 1. Different netns (root vs "ns1") on same UDP port: allowed.
    let diff_ns = json!({
        "general": {
            "schema": { "major": 1, "minor": 0 },
            "networkNamespaces": [
                { "tag": "ns1", "type": "existing", "settings": { "path": "/run/netns/ns1" } }
            ]
        },
        "inbound": [{
            "tag": "d-in",
            "protocol": "direct",
            "listen": { "address": "127.0.0.1", "port": 51820, "networks": ["udp"] },
            "settings": { "overrideAddress": "1.1.1.1", "overridePort": 53 }
        }],
        "outbound": [{ "tag": "d-out", "protocol": "direct" }],
        "endpoints": [{
            "tag": "wg-ns1",
            "type": "wireguard",
            "dial": { "netns": "ns1" },
            "settings": {
                "privateKey": sk1,
                "address": ["10.0.0.2/24"],
                "listen": { "address": "127.0.0.1", "port": 51820 },
                "peers": []
            }
        }],
        "route": { "final": "d-out" }
    });
    crate::parse_native_config_json_for_platform(
        &diff_ns.to_string(),
        None,
        TunHostPlatform::Linux,
    )
    .expect("root vs ns1 UDP listener on same port must not collide");

    // 2. Same netns ("ns1") across inbound and WG endpoint: rejected.
    let same_ns_inbound = json!({
        "general": {
            "schema": { "major": 1, "minor": 0 },
            "networkNamespaces": [
                { "tag": "ns1", "type": "existing", "settings": { "path": "/run/netns/ns1" } }
            ]
        },
        "inbound": [{
            "tag": "d-in",
            "protocol": "direct",
            "listen": { "address": "127.0.0.1", "port": 51820, "networks": ["udp"], "netns": "ns1" },
            "settings": { "overrideAddress": "1.1.1.1", "overridePort": 53 }
        }],
        "outbound": [{ "tag": "d-out", "protocol": "direct" }],
        "endpoints": [{
            "tag": "wg-ns1",
            "type": "wireguard",
            "dial": { "netns": "ns1" },
            "settings": {
                "privateKey": sk1,
                "address": ["10.0.0.2/24"],
                "listen": { "address": "127.0.0.1", "port": 51820 },
                "peers": []
            }
        }],
        "route": { "final": "d-out" }
    });
    let err = crate::parse_native_config_json_for_platform(
        &same_ns_inbound.to_string(),
        None,
        TunHostPlatform::Linux,
    )
    .unwrap_err();
    assert!(
        err.to_string().contains("physical UDP listener"),
        "expected same-netns listener collision, got: {err}"
    );

    // 3. Same netns inherited via general.defaults.outbound.netns across two WG endpoints: rejected.
    let inherited_ns_collision = json!({
        "general": {
            "schema": { "major": 1, "minor": 0 },
            "networkNamespaces": [
                { "tag": "ns1", "type": "existing", "settings": { "path": "/run/netns/ns1" } }
            ],
            "defaults": {
                "outbound": { "netns": "ns1" }
            }
        },
        "outbound": [{ "tag": "d-out", "protocol": "direct" }],
        "endpoints": [
            {
                "tag": "wg-a",
                "type": "wireguard",
                "settings": {
                    "privateKey": sk1,
                    "address": ["10.0.0.2/24"],
                    "listen": { "address": "127.0.0.1", "port": 51820 },
                    "peers": []
                }
            },
            {
                "tag": "wg-b",
                "type": "wireguard",
                "dial": { "netns": "ns1" },
                "settings": {
                    "privateKey": sk2,
                    "address": ["10.0.1.2/24"],
                    "listen": { "address": "127.0.0.1", "port": 51820 },
                    "peers": []
                }
            }
        ],
        "route": { "final": "d-out" }
    });
    let err = crate::parse_native_config_json_for_platform(
        &inherited_ns_collision.to_string(),
        None,
        TunHostPlatform::Linux,
    )
    .unwrap_err();
    assert!(
        err.to_string().contains("physical UDP listener"),
        "expected inherited netns listener collision, got: {err}"
    );
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "6-platform TUN and WireGuard stack acceptance and fail-closed rejection matrix"
)]
fn wireguard_and_tun_stack_matrix_defaults_weneed_allows_smoltcp_and_rejects_retired() {
    use crate::{NativeTunStack, TunHostPlatform, parse_native_config_json_for_platform};
    use serde_json::json;

    let (sk_local, _) = key_pair(51);
    let (_, pk_peer) = key_pair(52);

    // 1. All 6 platforms default TUN stack to NativeTunStack::Weneed and accept both "weneed" and "smoltcp".
    for platform in [
        TunHostPlatform::Windows,
        TunHostPlatform::Linux,
        TunHostPlatform::MacOs,
        TunHostPlatform::FreeBsd,
        TunHostPlatform::Android,
        TunHostPlatform::Ios,
    ] {
        let mut base_settings = json!({ "address": ["172.19.0.1/30"] });
        if platform == TunHostPlatform::Android {
            base_settings["fileDescriptor"] = json!(7);
        }
        let default_cfg = json!({
            "general": { "schema": { "major": 1, "minor": 0 } },
            "inbound": [{ "tag": "tun-in", "protocol": "tun", "settings": base_settings }],
            "outbound": [{ "tag": "direct", "protocol": "direct" }],
            "route": { "final": "direct" }
        });
        let default_plan =
            parse_native_config_json_for_platform(&default_cfg.to_string(), None, platform)
                .expect("default TUN stack must parse on all platforms");
        assert_eq!(default_plan.tun().unwrap().stack(), NativeTunStack::Weneed);
        assert_eq!(default_plan.tun().unwrap().stack().as_str(), "weneed");

        for (token, expected) in [
            ("weneed", NativeTunStack::Weneed),
            ("smoltcp", NativeTunStack::Smoltcp),
        ] {
            let mut explicit = default_cfg.clone();
            explicit["inbound"][0]["settings"]["stack"] = json!(token);
            let plan = parse_native_config_json_for_platform(&explicit.to_string(), None, platform)
                .expect("explicit weneed/smoltcp stack must parse on all platforms");
            assert_eq!(plan.tun().unwrap().stack(), expected);
            assert_eq!(plan.tun().unwrap().stack().as_str(), token);
        }

        for retired in ["mixed", "system", "gvisor"] {
            let mut bad = default_cfg.clone();
            bad["inbound"][0]["settings"]["stack"] = json!(retired);
            let err = parse_native_config_json_for_platform(&bad.to_string(), None, platform)
                .expect_err("retired TUN stack must be rejected fail-closed");
            assert!(
                err.to_string().contains("retired"),
                "expected retired stack error for {retired} on {platform:?}, got: {err}"
            );
        }

        let mut unknown = default_cfg.clone();
        unknown["inbound"][0]["settings"]["stack"] = json!("lwip");
        assert!(
            parse_native_config_json_for_platform(&unknown.to_string(), None, platform).is_err()
        );
    }

    // 2. Symmetric WireGuard endpoints[type="wireguard"].settings.stack (L1724):
    //    omitted / "weneed" -> Weneed, "smoltcp" -> Smoltcp, retired / unknown -> Fail-Closed.
    let make_wg = |stack: Option<&str>| {
        let mut settings = json!({
            "privateKey": sk_local,
            "address": ["10.90.0.2/24"],
            "peers": [{
                "publicKey": pk_peer,
                "endpoint": { "address": "198.51.100.1", "port": 51820 },
                "allowedIps": ["0.0.0.0/0"]
            }]
        });
        if let Some(s) = stack {
            settings["stack"] = json!(s);
        }
        json!({
            "general": { "schema": { "major": 1, "minor": 0 } },
            "endpoints": [{
                "tag": "wg-c228",
                "type": "wireguard",
                "settings": settings
            }],
            "outbound": [{ "tag": "direct", "protocol": "direct" }],
            "route": { "final": "direct" }
        })
    };

    let wg_default = parse_native_config_json_for_platform(
        &make_wg(None).to_string(),
        None,
        TunHostPlatform::Linux,
    )
    .expect("default WireGuard stack");
    let ep_default = wg_default.wireguard_endpoints().next().expect("wg endpoint");
    assert_eq!(ep_default.stack(), NativeTunStack::Weneed);
    assert_eq!(ep_default.settings.stack, NativeTunStack::Weneed);
    assert_eq!(ep_default.tcp_congestion(), WireguardTcpCongestion::Bbr);
    assert_eq!(
        ep_default.settings.tcp_congestion,
        WireguardTcpCongestion::Bbr
    );

    let wg_weneed = parse_native_config_json_for_platform(
        &make_wg(Some("weneed")).to_string(),
        None,
        TunHostPlatform::Windows,
    )
    .expect("explicit weneed WireGuard stack");
    assert_eq!(
        wg_weneed.wireguard_endpoints().next().unwrap().stack(),
        NativeTunStack::Weneed
    );

    let wg_smoltcp = parse_native_config_json_for_platform(
        &make_wg(Some("smoltcp")).to_string(),
        None,
        TunHostPlatform::FreeBsd,
    )
    .expect("explicit smoltcp WireGuard stack");
    assert_eq!(
        wg_smoltcp.wireguard_endpoints().next().unwrap().stack(),
        NativeTunStack::Smoltcp
    );

    for retired in ["mixed", "system", "gvisor"] {
        let err = parse_native_config_json_for_platform(
            &make_wg(Some(retired)).to_string(),
            None,
            TunHostPlatform::Linux,
        )
        .expect_err("retired WireGuard stack must fail closed");
        assert!(
            err.to_string().contains("retired"),
            "expected retired stack error for WG stack {retired}, got: {err}"
        );
    }

    assert!(
        parse_native_config_json_for_platform(
            &make_wg(Some("unknown-stack")).to_string(),
            None,
            TunHostPlatform::Linux,
        )
        .is_err()
    );
}
