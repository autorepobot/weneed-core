// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::time::Duration;

use serde_json::{Value, json};
use weneed_routing_core::{InboundProtocol, Network};

use crate::{
    BrowserFingerprint, GeneralQuicLimits, InboundProtocolPlan, NativeLogLevel, NowhereCarrier,
    NowhereMorphCipher, NowhereMorphGrade, NowhereMorphPrelude, OutboundProtocolPlan,
    QuicDatagrams, TlsVersions, UdpAssociationMode, nowhere_account_id,
    nowhere_derived_handshake_timeout, parse_native_config_json,
    parse_native_config_json_for_platform,
};

const TEST_KEY: &str = "0123456789abcdef0123456789abcdef";
const TEST_PIN: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
const TEST_CERT_PEM: &str = "-----BEGIN CERTIFICATE-----\nAA==\n-----END CERTIFICATE-----";
const TEST_KEY_PEM: &str = "-----BEGIN PRIVATE KEY-----\nAA==\n-----END PRIVATE KEY-----";

fn server_tls_json() -> Value {
    json!({
        "type": "tls",
        "settings": {
            "certificates": [{
                "cert": TEST_CERT_PEM,
                "key": TEST_KEY_PEM
            }]
        }
    })
}

fn client_tls_pin_only_json() -> Value {
    json!({
        "type": "tls",
        "settings": {
            "trust": {
                "pinnedCertSha256Only": [TEST_PIN]
            }
        }
    })
}

fn base_doc(general_extra: Value, inbounds: Value, outbounds: Value) -> Value {
    let mut general = serde_json::Map::new();
    general.insert("schema".to_owned(), json!({"major": 1, "minor": 0}));
    if let Value::Object(src) = general_extra {
        general.extend(src);
    }
    let mut root = serde_json::Map::new();
    root.insert("general".to_owned(), Value::Object(general));
    root.insert("inbound".to_owned(), inbounds);
    root.insert("outbound".to_owned(), outbounds);
    root.insert(
        "route".to_owned(),
        json!({
            "rules": [{
                "when": {"inboundProtocol": ["nowhere"]},
                "action": {"type": "route", "outbound": "out-0"}
            }],
            "final": "out-0"
        }),
    );
    Value::Object(root)
}

#[test]
fn derived_handshake_timeout_and_account_id_match_nowhere_spec() {
    let mut key_ascii = [0_u8; 32];
    key_ascii.copy_from_slice(TEST_KEY.as_bytes());
    let derived = nowhere_derived_handshake_timeout(&key_ascii);
    assert_eq!(
        derived,
        Duration::from_millis(9100),
        "SharedKey 0123456789abcdef0123456789abcdef must derive 9100ms"
    );

    let acct = nowhere_account_id(TEST_KEY);
    assert!(acct.starts_with("nowhere:"), "account_id prefix: {acct}");
    let hex_part = acct.strip_prefix("nowhere:").expect("nowhere prefix");
    assert_eq!(hex_part.len(), 12);
    assert!(
        hex_part
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)),
        "account_id suffix must be 12 lowercase hex chars: {acct}"
    );
}

#[test]
fn portal_inbound_and_vector_outbound_defaults_and_debug_redaction() {
    let doc = base_doc(
        json!({}),
        json!([{
            "tag": "nw-in",
            "protocol": "nowhere",
            "listen": [
                {"address": "127.0.0.1", "port": 2000, "networks": ["tcp"]},
                {"address": "127.0.0.1", "port": "20000-20002", "networks": ["udp"]}
            ],
            "settings": {"key": TEST_KEY, "name": "edge-a"},
            "security": server_tls_json()
        }]),
        json!([{
            "tag": "out-0",
            "protocol": "nowhere",
            "server": {"address": "127.0.0.1", "port": 2000},
            "settings": {"carrier": "quic", "key": TEST_KEY},
            "security": client_tls_pin_only_json()
        }]),
    );
    let plan = parse_native_config_json(&doc.to_string()).expect("valid nowhere config");
    assert!(plan.warnings().is_empty(), "warnings: {:?}", plan.warnings());

    let inb_handler = &plan.inbounds()[0];
    assert_eq!(
        inb_handler.descriptor().protocol,
        Some(InboundProtocol::Nowhere)
    );
    let InboundProtocolPlan::Nowhere(inb) = inb_handler.protocol() else {
        panic!("expected Nowhere inbound");
    };
    assert_eq!(inb.carriers(), &[NowhereCarrier::Tls, NowhereCarrier::Quic]);
    assert_eq!(inb.listener_networks(), &[Network::Tcp, Network::Udp]);
    assert_eq!(inb.key(), TEST_KEY);
    assert_eq!(inb.name(), "edge-a");
    assert!(inb.tcp_relay() && inb.udp_relay());
    assert!(inb.morph().enabled);
    assert_eq!(inb.morph().grade, NowhereMorphGrade::Core);
    assert_eq!(inb.morph().cipher, NowhereMorphCipher::Aes128Ctr);
    assert_eq!(inb.tls().options().versions, TlsVersions::Tls13);
    assert_eq!(inb.tls().alpn()[0].as_ref(), "nw3");
    assert_eq!(inb.tcp_handshake_timeout(), Duration::from_millis(9100));
    assert_eq!(inb.quic_handshake_timeout(), Duration::from_secs(10));
    assert!(inb.uses_derived_tcp_handshake_timeout());
    let inb_debug = format!("{inb:?}");
    assert!(!inb_debug.contains(TEST_KEY), "inbound Debug leaked key");
    assert!(inb_debug.contains("[REDACTED]"));

    let diag = plan.nowhere_handshake_diagnostics();
    assert_eq!(diag.len(), 1);
    assert!(diag[0].1.contains("9.1s") && diag[0].1.contains("derived from SharedKey"));

    let out_handler = &plan.outbounds()[0];
    let OutboundProtocolPlan::Nowhere(out) = out_handler.protocol() else {
        panic!("expected Nowhere outbound");
    };
    assert_eq!(out.carrier(), NowhereCarrier::Quic);
    assert_eq!(out.udp_association_mode(), UdpAssociationMode::Auto);
    assert_eq!(out.morph().prelude, NowhereMorphPrelude::Fade);
    let quic = out.quic().expect("quic settings on quic carrier");
    assert_eq!(quic.max_idle_timeout_secs.get(), 120);
    assert_eq!(quic.configured_keep_alive_secs, None);
    assert_eq!(quic.keep_alive_secs(), 15);
    assert_eq!(quic.udp_queue_bytes, 1_048_576);
    assert_eq!(out.tls().fingerprint(), None);
    assert_eq!(out.handshake_timeout(), Duration::from_secs(10));
    let out_debug = format!("{out:?}");
    assert!(!out_debug.contains(TEST_KEY), "outbound Debug leaked key");
    assert!(out_debug.contains("[REDACTED]"));
}

#[test]
fn handshake_timeout_priority_order_and_non_morph_defaults() {
    let doc = base_doc(
        json!({
            "connectionPolicy": {
                "handshakeTimeoutSecs": 14,
                "profiles": {
                    "custom": {"handshakeTimeoutSecs": 22}
                }
            }
        }),
        json!([
            {
                "tag": "in-global-pol",
                "protocol": "nowhere",
                "listen": {"address": "127.0.0.1", "port": 2101},
                "settings": {"carriers": ["tls"], "key": TEST_KEY},
                "security": server_tls_json()
            },
            {
                "tag": "in-prof-pol",
                "protocol": "nowhere",
                "policy": "custom",
                "listen": {"address": "127.0.0.1", "port": 2102},
                "settings": {"carriers": ["tls"], "key": TEST_KEY},
                "security": server_tls_json()
            },
            {
                "tag": "in-sec-override",
                "protocol": "nowhere",
                "policy": "custom",
                "listen": {"address": "127.0.0.1", "port": 2103},
                "settings": {"carriers": ["tls"], "key": TEST_KEY},
                "security": {
                    "type": "tls",
                    "handshakeTimeoutSecs": 5,
                    "settings": {
                        "certificates": [{"cert": TEST_CERT_PEM, "key": TEST_KEY_PEM}]
                    }
                }
            }
        ]),
        json!([
            {
                "tag": "out-0",
                "protocol": "nowhere",
                "policy": "custom",
                "server": {"address": "127.0.0.1", "port": 2101},
                "settings": {"carrier": "tls", "key": TEST_KEY},
                "security": client_tls_pin_only_json()
            }
        ]),
    );
    let plan = parse_native_config_json(&doc.to_string()).expect("policy override config");
    let in0 = plan.inbounds()[0].nowhere().expect("in0");
    let in1 = plan.inbounds()[1].nowhere().expect("in1");
    let in2 = plan.inbounds()[2].nowhere().expect("in2");
    assert_eq!(in0.tcp_handshake_timeout(), Duration::from_secs(14));
    assert!(!in0.uses_derived_tcp_handshake_timeout());
    assert_eq!(in1.tcp_handshake_timeout(), Duration::from_secs(22));
    assert_eq!(in2.tcp_handshake_timeout(), Duration::from_secs(5));
    let out0 = plan.outbounds()[0].nowhere().expect("out0");
    assert_eq!(out0.handshake_timeout(), Duration::from_secs(22));

    // When morph.enabled == false and no explicit policy/security timeout is set, TCP defaults to 10s.
    let plain_doc = base_doc(
        json!({}),
        json!([{
            "tag": "in-plain",
            "protocol": "nowhere",
            "listen": {"address": "127.0.0.1", "port": 2104},
            "settings": {"carriers": ["tls"], "key": TEST_KEY, "morph": {"enabled": false}},
            "security": server_tls_json()
        }]),
        json!([{"tag": "out-0", "protocol": "direct"}]),
    );
    let plain_plan = parse_native_config_json(&plain_doc.to_string()).expect("morph off inbound");
    assert_eq!(
        plain_plan.inbounds()[0]
            .nowhere()
            .expect("plain inbound")
            .tcp_handshake_timeout(),
        Duration::from_secs(10)
    );
    assert_eq!(plain_plan.warnings().len(), 1);
    assert!(plain_plan.warnings()[0].to_string().contains("ALPN \"nw3\""));
}

#[test]
fn fingerprint_inheritance_quic_rustls_lock_and_morph_alpn_warning_suppression() {
    let doc = base_doc(
        json!({"defaults": {"outbound": {"fingerprint": "chrome"}}}),
        json!([{
            "tag": "socks-in",
            "protocol": "socks",
            "listen": {"address": "127.0.0.1", "port": 1080}
        }]),
        json!([
            {
                "tag": "out-0",
                "protocol": "nowhere",
                "server": {"address": "portal.example", "port": 443},
                "settings": {
                    "carrier": "tls",
                    "key": TEST_KEY,
                    "morph": {"enabled": true, "grade": "full", "cipher": "chacha20-ietf", "prelude": "low7"}
                },
                "security": {
                    "type": "tls",
                    "settings": {"alpn": ["nw3"]}
                }
            },
            {
                "tag": "out-quic",
                "protocol": "nowhere",
                "settings": {
                    "carrier": "quic",
                    "key": TEST_KEY,
                    "hopping": {"ips": ["198.51.100.10"], "ports": ["20000-20010"], "intervalSecs": 15}
                },
                "security": client_tls_pin_only_json()
            }
        ]),
    );
    let plan = parse_native_config_json(&doc.to_string()).expect("valid tls+quic outbounds");
    assert!(
        plan.warnings().is_empty(),
        "morph.enabled == true must suppress browser ALPN warnings, got: {:?}",
        plan.warnings()
    );
    let tls_out = plan.outbounds()[0].nowhere().expect("tls_out");
    assert_eq!(
        tls_out.tls().fingerprint(),
        Some(BrowserFingerprint::Chrome133),
        "TLS carrier must inherit general.defaults.outbound.fingerprint"
    );
    let quic_out = plan.outbounds()[1].nowhere().expect("quic_out");
    assert_eq!(
        quic_out.tls().fingerprint(),
        None,
        "QUIC carrier must stay on rustls and never inherit browser fingerprint"
    );
    assert!(quic_out.direct_endpoint().is_none());

    // Explicit non-rustls fingerprint on QUIC carrier must fail closed.
    let bad_quic_fp = base_doc(
        json!({}),
        json!([{"tag": "s", "protocol": "socks", "listen": {"address": "127.0.0.1", "port": 1080}}]),
        json!([{
            "tag": "out-0",
            "protocol": "nowhere",
            "server": {"address": "127.0.0.1", "port": 2000},
            "settings": {"carrier": "quic", "key": TEST_KEY},
            "security": {
                "type": "tls",
                "settings": {
                    "fingerprint": "chrome",
                    "trust": {"pinnedCertSha256Only": [TEST_PIN]}
                }
            }
        }]),
    );
    assert!(
        parse_native_config_json(&bad_quic_fp.to_string()).is_err(),
        "QUIC carrier must reject explicit non-rustls fingerprint"
    );
}

#[test]
fn quic_memory_budget_accounts_for_udp_queue_bytes_and_udp_relay_disabled() {
    let doc = base_doc(
        json!({"limits": {"quic": {"maxMemoryBytes": 34_603_007}}}),
        json!([
            {
                "tag": "nw-quic-default",
                "protocol": "nowhere",
                "listen": {"address": "127.0.0.1", "port": 2201, "networks": ["udp"]},
                "settings": {"carriers": ["quic"], "key": TEST_KEY},
                "security": server_tls_json()
            },
            {
                "tag": "nw-quic-noudp",
                "protocol": "nowhere",
                "listen": {"address": "127.0.0.1", "port": 2202, "networks": ["udp"]},
                "settings": {
                    "carriers": ["quic"],
                    "key": TEST_KEY,
                    "udpRelay": false,
                    "quic": {"udpQueueBytes": 4_194_304}
                },
                "security": server_tls_json()
            },
            {
                "tag": "nw-tls-only",
                "protocol": "nowhere",
                "listen": {"address": "127.0.0.1", "port": 2203, "networks": ["tcp"]},
                "settings": {"carriers": ["tls"], "key": TEST_KEY},
                "security": server_tls_json()
            }
        ]),
        json!([{
            "tag": "out-0",
            "protocol": "nowhere",
            "server": {"address": "127.0.0.1", "port": 2201},
            "settings": {
                "carrier": "quic",
                "key": TEST_KEY,
                "quic": {"udpQueueBytes": 4_194_304}
            },
            "security": client_tls_pin_only_json()
        }]),
    );
    let plan = parse_native_config_json(&doc.to_string()).expect("quic budget config");
    assert_eq!(plan.warnings().len(), 1);
    assert!(plan.warnings()[0].to_string().contains("udpQueueBytes"));

    let def_in = plan.inbounds()[0].nowhere().expect("def_in");
    let noudp_in = plan.inbounds()[1].nowhere().expect("noudp_in");
    let tls_in = plan.inbounds()[2].nowhere().expect("tls_in");
    let custom_out = plan.outbounds()[0].nowhere().expect("custom_out");

    let limits = GeneralQuicLimits::default();
    assert_eq!(def_in.datagram_queues(), QuicDatagrams::Relay);
    assert_eq!(def_in.quic_reservation(limits), Some(34_603_008)); // 33 MiB
    assert_eq!(noudp_in.datagram_queues(), QuicDatagrams::Disabled);
    assert_eq!(noudp_in.quic_reservation(limits), Some(31_457_280)); // 30 MiB
    assert_eq!(tls_in.quic_reservation(limits), None);
    assert_eq!(custom_out.quic_reservation(limits), Some(37_748_736)); // 36 MiB

    let diag = plan.quic_capacity_diagnostics();
    assert!(
        diag.iter().any(|(lvl, msg)| *lvl == NativeLogLevel::Warn
            && msg.contains("nw-quic-default")
            && msg.contains("34603008")),
        "34_603_007 bytes must warn for 33 MiB default Nowhere QUIC inbound: {diag:?}"
    );
}

#[test]
fn invalid_nowhere_inbound_and_outbound_combinations_fail_closed() {
    let invalid_inbounds = vec![
        // Missing security
        json!({
            "tag": "bad", "protocol": "nowhere",
            "listen": {"address": "127.0.0.1", "port": 2000},
            "settings": {"key": TEST_KEY}
        }),
        // security.type = reality
        json!({
            "tag": "bad", "protocol": "nowhere",
            "listen": {"address": "127.0.0.1", "port": 2000},
            "settings": {"key": TEST_KEY},
            "security": {"type": "reality", "settings": {}}
        }),
        // transport forbidden
        json!({
            "tag": "bad", "protocol": "nowhere",
            "listen": {"address": "127.0.0.1", "port": 2000},
            "transport": {"type": "ws"},
            "settings": {"key": TEST_KEY},
            "security": server_tls_json()
        }),
        // Uppercase hex key rejected
        json!({
            "tag": "bad", "protocol": "nowhere",
            "listen": {"address": "127.0.0.1", "port": 2000},
            "settings": {"key": "0123456789ABCDEF0123456789abcdef"},
            "security": server_tls_json()
        }),
        // Both tcpRelay and udpRelay false
        json!({
            "tag": "bad", "protocol": "nowhere",
            "listen": {"address": "127.0.0.1", "port": 2000},
            "settings": {"key": TEST_KEY, "tcpRelay": false, "udpRelay": false},
            "security": server_tls_json()
        }),
        // morph.prelude forbidden on inbound
        json!({
            "tag": "bad", "protocol": "nowhere",
            "listen": {"address": "127.0.0.1", "port": 2000},
            "settings": {"key": TEST_KEY, "morph": {"prelude": "fade"}},
            "security": server_tls_json()
        }),
        // morph.enabled: false with grade
        json!({
            "tag": "bad", "protocol": "nowhere",
            "listen": {"address": "127.0.0.1", "port": 2000},
            "settings": {"key": TEST_KEY, "morph": {"enabled": false, "grade": "core"}},
            "security": server_tls_json()
        }),
        // quic settings on TLS-only inbound
        json!({
            "tag": "bad", "protocol": "nowhere",
            "listen": {"address": "127.0.0.1", "port": 2000, "networks": ["tcp"]},
            "settings": {"carriers": ["tls"], "key": TEST_KEY, "quic": {"maxIdleTimeoutSecs": 60}},
            "security": server_tls_json()
        }),
        // Carrier/listen mismatch: carriers ["tls", "quic"] with TCP-only listener
        json!({
            "tag": "bad", "protocol": "nowhere",
            "listen": {"address": "127.0.0.1", "port": 2000, "networks": ["tcp"]},
            "settings": {"carriers": ["tls", "quic"], "key": TEST_KEY},
            "security": server_tls_json()
        }),
        // TLS 1.2 rejected
        json!({
            "tag": "bad", "protocol": "nowhere",
            "listen": {"address": "127.0.0.1", "port": 2000},
            "settings": {"key": TEST_KEY},
            "security": {
                "type": "tls",
                "settings": {
                    "minVersion": "1.2",
                    "certificates": [{"cert": TEST_CERT_PEM, "key": TEST_KEY_PEM}]
                }
            }
        }),
        // Explicit wrong ALPN rejected
        json!({
            "tag": "bad", "protocol": "nowhere",
            "listen": {"address": "127.0.0.1", "port": 2000},
            "settings": {"key": TEST_KEY},
            "security": {
                "type": "tls",
                "settings": {
                    "alpn": ["h2"],
                    "certificates": [{"cert": TEST_CERT_PEM, "key": TEST_KEY_PEM}]
                }
            }
        }),
        // ktls rejected
        json!({
            "tag": "bad", "protocol": "nowhere",
            "listen": {"address": "127.0.0.1", "port": 2000},
            "settings": {"carriers": ["tls"], "key": TEST_KEY},
            "security": {
                "type": "tls",
                "settings": {
                    "ktls": {"tx": true},
                    "certificates": [{"cert": TEST_CERT_PEM, "key": TEST_KEY_PEM}]
                }
            }
        }),
    ];

    for (idx, bad_in) in invalid_inbounds.into_iter().enumerate() {
        let doc = base_doc(
            json!({}),
            json!([bad_in]),
            json!([{"tag": "out-0", "protocol": "direct"}]),
        );
        assert!(
            parse_native_config_json(&doc.to_string()).is_err(),
            "invalid Nowhere inbound case #{idx} must fail"
        );
    }

    let invalid_outbounds = vec![
        // Missing carrier (no implicit default)
        json!({
            "tag": "out-0", "protocol": "nowhere",
            "server": {"address": "127.0.0.1", "port": 2000},
            "settings": {"key": TEST_KEY},
            "security": client_tls_pin_only_json()
        }),
        // hopping on TLS carrier rejected
        json!({
            "tag": "out-0", "protocol": "nowhere",
            "server": {"address": "127.0.0.1", "port": 2000},
            "settings": {
                "carrier": "tls", "key": TEST_KEY,
                "hopping": {"ports": ["20000-20010"]}
            },
            "security": client_tls_pin_only_json()
        }),
        // server.unixPath rejected
        json!({
            "tag": "out-0", "protocol": "nowhere",
            "server": {"unixPath": "/tmp/nw.sock"},
            "settings": {"carrier": "tls", "key": TEST_KEY},
            "security": client_tls_pin_only_json()
        }),
        // insecure: true rejected
        json!({
            "tag": "out-0", "protocol": "nowhere",
            "server": {"address": "127.0.0.1", "port": 2000},
            "settings": {"carrier": "tls", "key": TEST_KEY},
            "security": {"type": "tls", "settings": {"insecure": true}}
        }),
        // hopping.ips without serverName, verifyServerNames, or pinnedCertSha256Only
        json!({
            "tag": "out-0", "protocol": "nowhere",
            "server": {"port": 2000},
            "settings": {
                "carrier": "quic", "key": TEST_KEY,
                "hopping": {"ips": ["198.51.100.1"]}
            },
            "security": {"type": "tls", "settings": {}}
        }),
        // keepAliveSecs >= maxIdleTimeoutSecs
        json!({
            "tag": "out-0", "protocol": "nowhere",
            "server": {"address": "127.0.0.1", "port": 2000},
            "settings": {
                "carrier": "quic", "key": TEST_KEY,
                "quic": {"maxIdleTimeoutSecs": 20, "keepAliveSecs": 20}
            },
            "security": client_tls_pin_only_json()
        }),
        // udpQueueBytes out of range
        json!({
            "tag": "out-0", "protocol": "nowhere",
            "server": {"address": "127.0.0.1", "port": 2000},
            "settings": {
                "carrier": "quic", "key": TEST_KEY,
                "quic": {"udpQueueBytes": 32768}
            },
            "security": client_tls_pin_only_json()
        }),
    ];

    for (idx, bad_out) in invalid_outbounds.into_iter().enumerate() {
        let doc = json!({
            "general": {"schema": {"major": 1, "minor": 0}},
            "inbound": [{"tag": "s", "protocol": "socks", "listen": {"address": "127.0.0.1", "port": 1080}}],
            "outbound": [bad_out],
            "route": {"final": "out-0"}
        });
        assert!(
            parse_native_config_json_for_platform(
                &doc.to_string(),
                None,
                crate::TunHostPlatform::Linux,
            )
            .is_err(),
            "invalid Nowhere outbound case #{idx} must fail"
        );
    }
}

fn nowhere_inbound_contract_json(
    tag: &str,
    carriers: &[&str],
    morph_enabled: bool,
    listen: Option<Value>,
) -> Value {
    let mut obj = serde_json::Map::new();
    obj.insert("tag".to_owned(), json!(tag));
    obj.insert("protocol".to_owned(), json!("nowhere"));
    if let Some(listen_val) = listen {
        obj.insert("listen".to_owned(), listen_val);
    }
    obj.insert(
        "settings".to_owned(),
        json!({
            "carriers": carriers,
            "key": TEST_KEY,
            "morph": {"enabled": morph_enabled}
        }),
    );
    obj.insert("security".to_owned(), server_tls_json());
    Value::Object(obj)
}

fn nowhere_default_ip_listen_json(carriers: &[&str], port: u16) -> Value {
    let networks = match carriers {
        ["tls"] => json!(["tcp"]),
        ["quic"] => json!(["udp"]),
        _ => json!(["tcp", "udp"]),
    };
    json!({"address": "127.0.0.1", "port": port, "networks": networks})
}

#[test]
fn nowhere_inbound_rejects_unix_path_and_listenerless_across_windows_and_linux() {
    let carrier_sets: &[&[&str]] = &[&["tls"], &["quic"], &["tls", "quic"]];
    for platform in [crate::TunHostPlatform::Windows, crate::TunHostPlatform::Linux] {
        for &carriers in carrier_sets {
            for morph_enabled in [false, true] {
                let unix_doc = base_doc(
                    json!({}),
                    json!([nowhere_inbound_contract_json(
                        "nw-unix",
                        carriers,
                        morph_enabled,
                        Some(json!({"unixPath": "/tmp/nowhere-portal.sock"})),
                    )]),
                    json!([{"tag": "out-0", "protocol": "direct"}]),
                );
                let unix_err = parse_native_config_json_for_platform(
                    &unix_doc.to_string(),
                    None,
                    platform,
                )
                .expect_err("nowhere inbound must reject listen.unixPath on all platforms")
                .to_string();
                assert!(
                    unix_err.contains("nowhere inbound does not support unixPath"),
                    "{platform:?} carriers={carriers:?} morph={morph_enabled}: unexpected unixPath error: {unix_err}"
                );

                let listenerless_doc = base_doc(
                    json!({}),
                    json!([nowhere_inbound_contract_json(
                        "nw-nolisten",
                        carriers,
                        morph_enabled,
                        None,
                    )]),
                    json!([{"tag": "out-0", "protocol": "direct"}]),
                );
                let listenerless_err = parse_native_config_json_for_platform(
                    &listenerless_doc.to_string(),
                    None,
                    platform,
                )
                .expect_err("listenerless nowhere inbound must be rejected on all platforms")
                .to_string();
                assert!(
                    listenerless_err.contains("listen"),
                    "{platform:?} carriers={carriers:?} morph={morph_enabled}: expected missing listen error, got: {listenerless_err}"
                );
            }
        }
    }
}

#[test]
fn nowhere_inbound_rejects_detour_and_sni_router_injection_across_windows_and_linux() {
    let carrier_sets: &[&[&str]] = &[&["tls"], &["quic"], &["tls", "quic"]];
    for platform in [crate::TunHostPlatform::Windows, crate::TunHostPlatform::Linux] {
        for &carriers in carrier_sets {
            for morph_enabled in [false, true] {
                for with_listener in [true, false] {
                    let listen =
                        with_listener.then(|| nowhere_default_ip_listen_json(carriers, 32821));
                    let nw =
                        nowhere_inbound_contract_json("nw-target", carriers, morph_enabled, listen);

                    let detour_doc = base_doc(
                        json!({}),
                        json!([
                            {
                                "tag": "outer-direct",
                                "protocol": "direct",
                                "listen": {"address": "127.0.0.1", "port": 32822, "networks": ["tcp"]},
                                "detour": "nw-target"
                            },
                            nw.clone()
                        ]),
                        json!([{"tag": "out-0", "protocol": "direct"}]),
                    );
                    let detour_err = parse_native_config_json_for_platform(
                        &detour_doc.to_string(),
                        None,
                        platform,
                    )
                    .expect_err("inbound detour targeting nowhere must be rejected")
                    .to_string();
                    if with_listener {
                        assert!(
                            detour_err.contains("inbound detour cannot target")
                                && detour_err.contains("nowhere"),
                            "{platform:?} carriers={carriers:?} morph={morph_enabled}: unexpected detour error: {detour_err}"
                        );
                    } else {
                        assert!(
                            detour_err.contains("listen"),
                            "{platform:?} carriers={carriers:?} morph={morph_enabled}: expected missing listen error: {detour_err}"
                        );
                    }

                    let sni_rule_doc = base_doc(
                        json!({}),
                        json!([
                            {
                                "tag": "sni-front",
                                "protocol": "sniRouter",
                                "listen": {"address": "127.0.0.1", "port": 32823},
                                "settings": {
                                    "rules": [{"sni": ["portal.example"], "inbound": "nw-target"}]
                                }
                            },
                            nw.clone()
                        ]),
                        json!([{"tag": "out-0", "protocol": "direct"}]),
                    );
                    let sni_rule_err = parse_native_config_json_for_platform(
                        &sni_rule_doc.to_string(),
                        None,
                        platform,
                    )
                    .expect_err("sniRouter rule targeting nowhere must be rejected")
                    .to_string();

                    let sni_default_doc = base_doc(
                        json!({}),
                        json!([
                            {
                                "tag": "sni-front",
                                "protocol": "sniRouter",
                                "listen": {"address": "127.0.0.1", "port": 32824},
                                "settings": {
                                    "rules": [{"sni": ["other.example"], "dest": "127.0.0.1:38443"}],
                                    "default": {"inbound": "nw-target"}
                                }
                            },
                            nw
                        ]),
                        json!([{"tag": "out-0", "protocol": "direct"}]),
                    );
                    let sni_default_err = parse_native_config_json_for_platform(
                        &sni_default_doc.to_string(),
                        None,
                        platform,
                    )
                    .expect_err("sniRouter default targeting nowhere must be rejected")
                    .to_string();

                    if with_listener {
                        assert!(
                            sni_rule_err.contains("sniRouter cannot target nowhere inbound"),
                            "{platform:?} carriers={carriers:?} morph={morph_enabled}: unexpected sniRouter rule error: {sni_rule_err}"
                        );
                        assert!(
                            sni_default_err.contains("sniRouter cannot target nowhere inbound"),
                            "{platform:?} carriers={carriers:?} morph={morph_enabled}: unexpected sniRouter default error: {sni_default_err}"
                        );
                    } else {
                        assert!(sni_rule_err.contains("listen"), "{sni_rule_err}");
                        assert!(sni_default_err.contains("listen"), "{sni_default_err}");
                    }
                }
            }
        }
    }
}

#[test]
fn nowhere_inbound_positive_controls_and_proxy_protocol_rules_hold_across_windows_and_linux() {
    let carrier_sets: &[&[&str]] = &[&["tls"], &["quic"], &["tls", "quic"]];
    for platform in [crate::TunHostPlatform::Windows, crate::TunHostPlatform::Linux] {
        for &carriers in carrier_sets {
            for morph_enabled in [false, true] {
                let valid_doc = base_doc(
                    json!({}),
                    json!([nowhere_inbound_contract_json(
                        "nw-ok",
                        carriers,
                        morph_enabled,
                        Some(nowhere_default_ip_listen_json(carriers, 32900)),
                    )]),
                    json!([
                        {
                            "tag": "out-0",
                            "protocol": "nowhere",
                            "server": {"address": "127.0.0.1", "port": 32900},
                            "dial": {"detour": "socks-hop"},
                            "settings": {"carrier": "tls", "key": TEST_KEY},
                            "security": client_tls_pin_only_json()
                        },
                        {
                            "tag": "socks-hop",
                            "protocol": "socks",
                            "server": {"address": "127.0.0.1", "port": 1080}
                        }
                    ]),
                );
                parse_native_config_json_for_platform(&valid_doc.to_string(), None, platform)
                    .expect("valid nowhere inbound and outbound dial.detour must parse on both platforms");
            }
        }

        // TCP listen group on TLS-enabled nowhere allows acceptProxyProtocol, while pure-UDP
        // listen groups and QUIC-only nowhere reject acceptProxyProtocol: true.
        let tcp_pp_ok = base_doc(
            json!({}),
            json!([nowhere_inbound_contract_json(
                "nw-pp-ok",
                &["tls", "quic"],
                true,
                Some(json!([
                    {
                        "address": "127.0.0.1",
                        "port": 32910,
                        "networks": ["tcp"],
                        "acceptProxyProtocol": true,
                        "allowUntrustedProxyProtocol": true
                    },
                    {
                        "address": "127.0.0.1",
                        "port": 32910,
                        "networks": ["udp"]
                    }
                ])),
            )]),
            json!([{"tag": "out-0", "protocol": "direct"}]),
        );
        parse_native_config_json_for_platform(&tcp_pp_ok.to_string(), None, platform)
            .expect("TCP listen group on dual-carrier nowhere may use acceptProxyProtocol");

        let udp_group_pp_bad = base_doc(
            json!({}),
            json!([nowhere_inbound_contract_json(
                "nw-udp-pp-bad",
                &["tls", "quic"],
                true,
                Some(json!([
                    {"address": "127.0.0.1", "port": 32911, "networks": ["tcp"]},
                    {
                        "address": "127.0.0.1",
                        "port": 32911,
                        "networks": ["udp"],
                        "acceptProxyProtocol": true
                    }
                ])),
            )]),
            json!([{"tag": "out-0", "protocol": "direct"}]),
        );
        let udp_pp_err =
            parse_native_config_json_for_platform(&udp_group_pp_bad.to_string(), None, platform)
                .expect_err("pure-UDP listen group must reject acceptProxyProtocol: true")
                .to_string();
        assert!(
            udp_pp_err.contains("pure-UDP listen group does not support acceptProxyProtocol: true"),
            "{platform:?}: unexpected UDP group acceptProxyProtocol error: {udp_pp_err}"
        );

        let quic_only_pp_bad = base_doc(
            json!({}),
            json!([nowhere_inbound_contract_json(
                "nw-quic-pp-bad",
                &["quic"],
                true,
                Some(json!({
                    "address": "127.0.0.1",
                    "port": 32912,
                    "networks": ["udp"],
                    "acceptProxyProtocol": true
                })),
            )]),
            json!([{"tag": "out-0", "protocol": "direct"}]),
        );
        let quic_pp_err =
            parse_native_config_json_for_platform(&quic_only_pp_bad.to_string(), None, platform)
                .expect_err("QUIC-only nowhere must reject acceptProxyProtocol: true")
                .to_string();
        assert!(
            quic_pp_err.contains("QUIC-only nowhere inbound does not support acceptProxyProtocol"),
            "{platform:?}: unexpected QUIC-only acceptProxyProtocol error: {quic_pp_err}"
        );
    }
}
