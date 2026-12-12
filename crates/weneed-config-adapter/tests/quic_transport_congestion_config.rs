// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::num::{NonZeroU32, NonZeroU64};

use serde_json::{Value, json};
use weneed_config_adapter::{
    NativeBbrProfile, NativeQuicCongestion, QuicPlan, parse_native_config_json,
};

const TEST_UUID: &str = "11111111-1111-4111-8111-111111111111";
const SS_METHOD: &str = "aes-256-gcm";
const SS_PASSWORD: &str = "s19-shadowsocks-password";

fn test_cert_and_key() -> (String, String) {
    (
        "-----BEGIN CERTIFICATE-----\nCERT\n-----END CERTIFICATE-----".to_owned(),
        "-----BEGIN PRIVATE KEY-----\nKEY\n-----END PRIVATE KEY-----".to_owned(),
    )
}

fn inbound_entry(protocol: &str, tag: &str, port: u16, quic_settings: Option<Value>) -> Value {
    let (cert_pem, key_pem) = test_cert_and_key();
    let transport = match quic_settings {
        Some(settings) => json!({"type": "quic", "settings": settings}),
        None => json!({"type": "quic"}),
    };
    let settings = match protocol {
        "vless" | "vmess" => json!({"users": [{"uuid": TEST_UUID}]}),
        "trojan" => json!({"users": [{"password": "pw1"}]}),
        "shadowsocks" => json!({"method": SS_METHOD, "password": SS_PASSWORD}),
        other => panic!("unexpected protocol {other}"),
    };
    json!({
        "tag": tag,
        "protocol": protocol,
        "listen": {"address": "127.0.0.1", "port": port},
        "transport": transport,
        "security": {
            "type": "tls",
            "settings": {"certificates": [{"cert": cert_pem, "key": key_pem}]}
        },
        "settings": settings
    })
}

fn outbound_entry(
    protocol: &str,
    tag: &str,
    port: u16,
    quic_settings: Option<Value>,
    fingerprint: Option<&str>,
) -> Value {
    let transport = match quic_settings {
        Some(settings) => json!({"type": "quic", "settings": settings}),
        None => json!({"type": "quic"}),
    };
    let mut tls_settings = json!({"serverName": "quic.test", "insecure": true});
    if let Some(fp) = fingerprint {
        tls_settings["fingerprint"] = json!(fp);
    }
    let settings = match protocol {
        "vless" | "vmess" => json!({"uuid": TEST_UUID}),
        "trojan" => json!({"password": "pw1"}),
        "shadowsocks" => json!({"method": SS_METHOD, "password": SS_PASSWORD}),
        other => panic!("unexpected protocol {other}"),
    };
    json!({
        "tag": tag,
        "protocol": protocol,
        "server": {"address": "127.0.0.1", "port": port},
        "transport": transport,
        "security": {
            "type": "tls",
            "settings": tls_settings
        },
        "settings": settings
    })
}

fn doc_with_inbounds_and_outbounds(
    general: &Value,
    inbounds: &[Value],
    outbounds: &[Value],
) -> Value {
    let final_tag = outbounds
        .first()
        .and_then(|o| o.get("tag"))
        .and_then(Value::as_str)
        .unwrap_or("direct");
    json!({
        "general": general,
        "inbound": inbounds,
        "outbound": outbounds,
        "route": {"final": final_tag}
    })
}

fn socks_stub(port: u16) -> Value {
    json!({
        "tag": format!("socks-{port}"),
        "protocol": "socks",
        "listen": {"address": "127.0.0.1", "port": port},
        "settings": {"udpRelay": false}
    })
}

fn direct_stub() -> Value {
    json!({"tag": "direct", "protocol": "direct"})
}

#[test]
fn quic_plan_defaults_and_debug() {
    let def = QuicPlan::default();
    assert_eq!(
        def.congestion(),
        NativeQuicCongestion::Bbr {
            profile: NativeBbrProfile::Standard,
            initial_cwnd_packets: NonZeroU32::new(32).expect("32"),
        }
    );
    assert_eq!(def.initial_packet_size_bytes(), 1200);
    assert!(def.gso());
    assert!(!def.disable_stateless_reset());

    let dbg = format!("{def:?}");
    assert!(dbg.contains("congestion"), "{dbg}");
    assert!(dbg.contains("initial_packet_size_bytes: 1200"), "{dbg}");
    assert!(dbg.contains("gso: true"), "{dbg}");
    assert!(dbg.contains("disable_stateless_reset: false"), "{dbg}");
}

#[test]
fn all_four_tunnel_protocols_parse_quic_defaults_and_full_options() {
    let protocols = ["vless", "vmess", "trojan", "shadowsocks"];
    let inbounds: Vec<Value> = protocols
        .iter()
        .enumerate()
        .flat_map(|(i, proto)| {
            let base = 19100 + u16::try_from(i * 2).expect("port");
            [
                inbound_entry(proto, &format!("{proto}-in-default"), base, None),
                inbound_entry(
                    proto,
                    &format!("{proto}-in-tuned"),
                    base + 1,
                    Some(json!({
                        "congestion": {
                            "type": "brutal",
                            "upMbps": 150,
                            "disableLossCompensation": true
                        },
                        "initialPacketSizeBytes": 1452,
                        "gso": false,
                        "disableStatelessReset": true
                    })),
                ),
            ]
        })
        .collect();
    let outbounds: Vec<Value> = protocols
        .iter()
        .enumerate()
        .flat_map(|(i, proto)| {
            let base = 19100 + u16::try_from(i * 2).expect("port");
            [
                outbound_entry(proto, &format!("{proto}-out-default"), base, None, None),
                outbound_entry(
                    proto,
                    &format!("{proto}-out-tuned"),
                    base + 1,
                    Some(json!({
                        "congestion": {
                            "type": "bbr",
                            "bbrProfile": "aggressive",
                            "initialCwndPackets": 48
                        },
                        "initialPacketSizeBytes": 1350,
                        "gso": false
                    })),
                    None,
                ),
            ]
        })
        .collect();
    let doc = doc_with_inbounds_and_outbounds(
        &json!({"schema": {"major": 1, "minor": 0}}),
        &inbounds,
        &outbounds,
    );
    let plan = parse_native_config_json(&doc.to_string()).expect("parse all 4 protocols");

    for (i, proto) in protocols.iter().enumerate() {
        let in_def = plan.inbounds()[i * 2].stream().expect("stream").quic().expect("quic");
        assert_eq!(in_def.congestion(), NativeQuicCongestion::default(), "{proto} in default");
        assert_eq!(in_def.initial_packet_size_bytes(), 1200, "{proto} in default mtu");
        assert!(in_def.gso(), "{proto} in default gso");
        assert!(!in_def.disable_stateless_reset(), "{proto} in default dsr");

        let in_tuned = plan.inbounds()[i * 2 + 1].stream().expect("stream").quic().expect("quic");
        assert_eq!(
            in_tuned.congestion(),
            NativeQuicCongestion::Brutal {
                up_mbps: NonZeroU64::new(150).expect("150"),
                disable_loss_compensation: true,
            },
            "{proto} in tuned cc"
        );
        assert_eq!(in_tuned.initial_packet_size_bytes(), 1452, "{proto} in tuned mtu");
        assert!(!in_tuned.gso(), "{proto} in tuned gso");
        assert!(in_tuned.disable_stateless_reset(), "{proto} in tuned dsr");

        let out_def = plan.outbounds()[i * 2].stream().expect("stream").quic().expect("quic");
        assert_eq!(out_def.congestion(), NativeQuicCongestion::default(), "{proto} out default");
        assert_eq!(out_def.initial_packet_size_bytes(), 1200, "{proto} out default mtu");
        assert!(out_def.gso(), "{proto} out default gso");
        assert!(!out_def.disable_stateless_reset(), "{proto} out default dsr");

        let out_tuned = plan.outbounds()[i * 2 + 1].stream().expect("stream").quic().expect("quic");
        assert_eq!(
            out_tuned.congestion(),
            NativeQuicCongestion::Bbr {
                profile: NativeBbrProfile::Aggressive,
                initial_cwnd_packets: NonZeroU32::new(48).expect("48"),
            },
            "{proto} out tuned cc"
        );
        assert_eq!(out_tuned.initial_packet_size_bytes(), 1350, "{proto} out tuned mtu");
        assert!(!out_tuned.gso(), "{proto} out tuned gso");
        assert!(!out_tuned.disable_stateless_reset(), "{proto} out tuned dsr");
    }
}

#[test]
fn congestion_variants_and_initial_packet_size_bounds() {
    let cases = [
        (
            "empty-congestion-obj",
            json!({"congestion": {}}),
            NativeQuicCongestion::default(),
            1200_u16,
        ),
        (
            "bbr-conservative",
            json!({
                "congestion": {
                    "type": "bbr",
                    "bbrProfile": "conservative",
                    "initialCwndPackets": 16
                },
                "initialPacketSizeBytes": 1200
            }),
            NativeQuicCongestion::Bbr {
                profile: NativeBbrProfile::Conservative,
                initial_cwnd_packets: NonZeroU32::new(16).expect("16"),
            },
            1200_u16,
        ),
        (
            "bbr-aggressive",
            json!({
                "congestion": {
                    "type": "bbr",
                    "bbrProfile": "aggressive",
                    "initialCwndPackets": 64
                },
                "initialPacketSizeBytes": 1452
            }),
            NativeQuicCongestion::Bbr {
                profile: NativeBbrProfile::Aggressive,
                initial_cwnd_packets: NonZeroU32::new(64).expect("64"),
            },
            1452_u16,
        ),
        (
            "cubic",
            json!({"congestion": {"type": "cubic"}}),
            NativeQuicCongestion::Cubic,
            1200_u16,
        ),
        (
            "reno",
            json!({"congestion": {"type": "reno"}}),
            NativeQuicCongestion::Reno,
            1200_u16,
        ),
        (
            "brutal-default-loss-comp",
            json!({"congestion": {"type": "brutal", "upMbps": 100}}),
            NativeQuicCongestion::Brutal {
                up_mbps: NonZeroU64::new(100).expect("100"),
                disable_loss_compensation: false,
            },
            1200_u16,
        ),
        (
            "brutal-disable-loss-comp",
            json!({"congestion": {"type": "brutal", "upMbps": 1, "disableLossCompensation": true}}),
            NativeQuicCongestion::Brutal {
                up_mbps: NonZeroU64::new(1).expect("1"),
                disable_loss_compensation: true,
            },
            1200_u16,
        ),
    ];

    for (idx, (label, settings, expected_cc, expected_mtu)) in cases.into_iter().enumerate() {
        let port = 19200 + u16::try_from(idx).expect("port");
        let doc = doc_with_inbounds_and_outbounds(
            &json!({"schema": {"major": 1, "minor": 0}}),
            &[inbound_entry("vless", "q-in", port, Some(settings.clone()))],
            &[outbound_entry("trojan", "q-out", port, Some(settings), None)],
        );
        let plan = parse_native_config_json(&doc.to_string())
            .unwrap_or_else(|e| panic!("case {label} failed: {e}"));
        let q_in = plan.inbounds()[0].stream().expect("stream").quic().expect("quic");
        let q_out = plan.outbounds()[0].stream().expect("stream").quic().expect("quic");
        assert_eq!(q_in.congestion(), expected_cc, "{label} inbound cc");
        assert_eq!(q_out.congestion(), expected_cc, "{label} outbound cc");
        assert_eq!(q_in.initial_packet_size_bytes(), expected_mtu, "{label} inbound mtu");
        assert_eq!(q_out.initial_packet_size_bytes(), expected_mtu, "{label} outbound mtu");
    }
}

#[test]
fn gso_monotone_tightening_inbound_and_outbound() {
    // 1. general.quic.gso = true (explicit) -> node omitted=true, node true=true, node false=false
    let doc_global_true = doc_with_inbounds_and_outbounds(
        &json!({"schema": {"major": 1, "minor": 0}, "quic": {"gso": true}}),
        &[
            inbound_entry("vless", "in-inherit", 19300, None),
            inbound_entry("vmess", "in-true", 19301, Some(json!({"gso": true}))),
            inbound_entry("trojan", "in-false", 19302, Some(json!({"gso": false}))),
        ],
        &[
            outbound_entry("vless", "out-inherit", 19300, None, None),
            outbound_entry("vmess", "out-true", 19301, Some(json!({"gso": true})), None),
            outbound_entry("shadowsocks", "out-false", 19302, Some(json!({"gso": false})), None),
        ],
    );
    let plan = parse_native_config_json(&doc_global_true.to_string()).expect("global gso true");
    assert!(plan.inbounds()[0].stream().expect("s").quic().expect("q").gso());
    assert!(plan.inbounds()[1].stream().expect("s").quic().expect("q").gso());
    assert!(!plan.inbounds()[2].stream().expect("s").quic().expect("q").gso());
    assert!(plan.outbounds()[0].stream().expect("s").quic().expect("q").gso());
    assert!(plan.outbounds()[1].stream().expect("s").quic().expect("q").gso());
    assert!(!plan.outbounds()[2].stream().expect("s").quic().expect("q").gso());

    // 2. general.quic.gso = false -> node omitted inherits false; node false ok
    let doc_global_false = doc_with_inbounds_and_outbounds(
        &json!({"schema": {"major": 1, "minor": 0}, "quic": {"gso": false}}),
        &[
            inbound_entry("vless", "in-inherit", 19310, None),
            inbound_entry("trojan", "in-false", 19311, Some(json!({"gso": false}))),
        ],
        &[
            outbound_entry("vless", "out-inherit", 19310, None, None),
            outbound_entry("shadowsocks", "out-false", 19311, Some(json!({"gso": false})), None),
        ],
    );
    let plan = parse_native_config_json(&doc_global_false.to_string()).expect("global gso false");
    assert!(!plan.inbounds()[0].stream().expect("s").quic().expect("q").gso());
    assert!(!plan.inbounds()[1].stream().expect("s").quic().expect("q").gso());
    assert!(!plan.outbounds()[0].stream().expect("s").quic().expect("q").gso());
    assert!(!plan.outbounds()[1].stream().expect("s").quic().expect("q").gso());

    // 3. general.quic.gso = false + explicit node gso: true MUST fail closed (inbound & outbound)
    let bad_in = doc_with_inbounds_and_outbounds(
        &json!({"schema": {"major": 1, "minor": 0}, "quic": {"gso": false}}),
        &[inbound_entry("vless", "in-bad-gso", 19312, Some(json!({"gso": true})))],
        &[direct_stub()],
    );
    let err_in = parse_native_config_json(&bad_in.to_string()).expect_err("inbound gso true must fail");
    assert!(
        err_in.to_string().contains("gso"),
        "expected gso error path/reason, got {err_in}"
    );

    let bad_out = doc_with_inbounds_and_outbounds(
        &json!({"schema": {"major": 1, "minor": 0}, "quic": {"gso": false}}),
        &[socks_stub(19313)],
        &[outbound_entry(
            "trojan",
            "out-bad-gso",
            19314,
            Some(json!({"gso": true})),
            None,
        )],
    );
    let err_out =
        parse_native_config_json(&bad_out.to_string()).expect_err("outbound gso true must fail");
    assert!(
        err_out.to_string().contains("gso"),
        "expected gso error path/reason, got {err_out}"
    );
}

#[test]
fn invalid_quic_congestion_mtu_and_directionality_fail_closed() {
    // Outbound disableStatelessReset fails closed across all 4 protocols for both false & true.
    for proto in ["vless", "vmess", "trojan", "shadowsocks"] {
        for flag in [false, true] {
            let bad = doc_with_inbounds_and_outbounds(
                &json!({"schema": {"major": 1, "minor": 0}}),
                &[socks_stub(19360)],
                &[outbound_entry(
                    proto,
                    "out-dsr",
                    19361,
                    Some(json!({"disableStatelessReset": flag})),
                    None,
                )],
            );
            let err = parse_native_config_json(&bad.to_string())
                .expect_err("outbound disableStatelessReset must fail closed");
            assert!(
                err.to_string().contains("disableStatelessReset"),
                "{proto}({flag}): expected disableStatelessReset in error, got {err}"
            );
        }
    }

    // Invalid congestion, initialPacketSizeBytes, and type errors fail closed on BOTH inbound and outbound.
    let bad_settings_cases = [
        ("mtu-too-small-1199", json!({"initialPacketSizeBytes": 1199})),
        ("mtu-too-large-1453", json!({"initialPacketSizeBytes": 1453})),
        ("mtu-zero", json!({"initialPacketSizeBytes": 0})),
        ("mtu-negative", json!({"initialPacketSizeBytes": -1})),
        ("mtu-string", json!({"initialPacketSizeBytes": "1200"})),
        ("cc-unknown-type", json!({"congestion": {"type": "bbr2"}})),
        ("cc-local-no-control", json!({"congestion": {"type": "localNoControl"}})),
        ("cc-non-object", json!({"congestion": "bbr"})),
        ("brutal-with-downMbps", json!({"congestion": {"type": "brutal", "upMbps": 100, "downMbps": 50}})),
        ("brutal-missing-upMbps", json!({"congestion": {"type": "brutal"}})),
        ("brutal-zero-upMbps", json!({"congestion": {"type": "brutal", "upMbps": 0}})),
        ("brutal-with-bbrProfile", json!({"congestion": {"type": "brutal", "upMbps": 100, "bbrProfile": "standard"}})),
        ("brutal-with-initialCwnd", json!({"congestion": {"type": "brutal", "upMbps": 100, "initialCwndPackets": 32}})),
        ("bbr-with-upMbps", json!({"congestion": {"type": "bbr", "upMbps": 50}})),
        ("bbr-with-disableLossComp", json!({"congestion": {"type": "bbr", "disableLossCompensation": true}})),
        ("bbr-bad-profile", json!({"congestion": {"type": "bbr", "bbrProfile": "turbo"}})),
        ("bbr-zero-cwnd", json!({"congestion": {"type": "bbr", "initialCwndPackets": 0}})),
        ("cubic-with-bbrProfile", json!({"congestion": {"type": "cubic", "bbrProfile": "standard"}})),
        ("cubic-with-initialCwnd", json!({"congestion": {"type": "cubic", "initialCwndPackets": 32}})),
        ("cubic-with-upMbps", json!({"congestion": {"type": "cubic", "upMbps": 50}})),
        ("reno-with-bbrProfile", json!({"congestion": {"type": "reno", "bbrProfile": "aggressive"}})),
        ("reno-with-disableLossComp", json!({"congestion": {"type": "reno", "disableLossCompensation": false}})),
        ("gso-non-bool", json!({"gso": "false"})),
    ];

    for (label, bad_settings) in bad_settings_cases {
        let bad_in = doc_with_inbounds_and_outbounds(
            &json!({"schema": {"major": 1, "minor": 0}}),
            &[inbound_entry("vless", "in-bad", 19370, Some(bad_settings.clone()))],
            &[direct_stub()],
        );
        assert!(
            parse_native_config_json(&bad_in.to_string()).is_err(),
            "inbound case {label} must fail closed"
        );

        let bad_out = doc_with_inbounds_and_outbounds(
            &json!({"schema": {"major": 1, "minor": 0}}),
            &[socks_stub(19371)],
            &[outbound_entry("vless", "out-bad", 19372, Some(bad_settings), None)],
        );
        assert!(
            parse_native_config_json(&bad_out.to_string()).is_err(),
            "outbound case {label} must fail closed"
        );
    }

    // Inbound non-bool disableStatelessReset fails closed.
    let bad_dsr_type = doc_with_inbounds_and_outbounds(
        &json!({"schema": {"major": 1, "minor": 0}}),
        &[inbound_entry(
            "vless",
            "in-bad-dsr",
            19375,
            Some(json!({"disableStatelessReset": "yes"})),
        )],
        &[direct_stub()],
    );
    assert!(parse_native_config_json(&bad_dsr_type.to_string()).is_err());
}

#[test]
fn chrome_parrot_warns_for_initial_packet_size_but_not_for_congestion_or_gso() {
    // 1. Outbound Chrome Parrot + initialPacketSizeBytes emits override warning.
    let doc_warn = doc_with_inbounds_and_outbounds(
        &json!({"schema": {"major": 1, "minor": 0}}),
        &[socks_stub(19380)],
        &[outbound_entry(
            "vless",
            "chrome-mtu",
            19381,
            Some(json!({
                "congestion": {"type": "brutal", "upMbps": 120},
                "initialPacketSizeBytes": 1350,
                "gso": false
            })),
            Some("chrome"),
        )],
    );
    let plan_warn = parse_native_config_json(&doc_warn.to_string()).expect("parse chrome mtu");
    assert!(
        plan_warn
            .warnings()
            .iter()
            .any(|w| w.to_string().contains("initialPacketSizeBytes")
                && w.to_string().contains("Chrome QUIC Parrot")),
        "expected Chrome QUIC Parrot warning mentioning initialPacketSizeBytes, got {:?}",
        plan_warn.warnings()
    );
    let q = plan_warn.outbounds()[0].stream().expect("s").quic().expect("q");
    assert_eq!(q.initial_packet_size_bytes(), 1350);
    assert!(!q.gso());
    assert_eq!(
        q.congestion(),
        NativeQuicCongestion::Brutal {
            up_mbps: NonZeroU64::new(120).expect("120"),
            disable_loss_compensation: false,
        }
    );

    // 2. Outbound Chrome Parrot + ONLY congestion & gso: false does NOT emit override warning.
    let doc_no_warn = doc_with_inbounds_and_outbounds(
        &json!({"schema": {"major": 1, "minor": 0}}),
        &[socks_stub(19382)],
        &[outbound_entry(
            "trojan",
            "chrome-cc-gso",
            19383,
            Some(json!({
                "congestion": {"type": "bbr", "bbrProfile": "conservative", "initialCwndPackets": 24},
                "gso": false
            })),
            Some("chrome"),
        )],
    );
    let plan_no_warn =
        parse_native_config_json(&doc_no_warn.to_string()).expect("parse chrome cc gso");
    assert!(
        !plan_no_warn
            .warnings()
            .iter()
            .any(|w| w.to_string().contains("Chrome QUIC Parrot")),
        "congestion & gso must not trigger Chrome QUIC Parrot override warning, got {:?}",
        plan_no_warn.warnings()
    );
}
