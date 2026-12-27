// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use serde_json::json;
use weneed_config_adapter::{
    MkcpMode, MkcpObfsPlan, QuicPacketSecurity, UdpFakeHeaderPlan, parse_native_config_json,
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
    reason = "end-to-end QUIC config validation matrix across inbound, outbound, headers, and error cases"
)]
fn native_quic_settings_headers_empty_key_and_directionality() {
    let (cert_pem, key_pem) = test_cert_and_key();

    // 1. Defaults + explicit empty key + fake headers + effective_max_incoming_streams
    let cfg = json!({
        "general": {
            "schema": {"major": 1, "minor": 0},
            "limits": {"maxStreamsPerConnection": 64}
        },
        "inbound": [
            {
                "tag": "quic-in-default",
                "protocol": "vless",
                "listen": {"address": "127.0.0.1", "port": 14440},
                "transport": {"type": "quic"},
                "security": {
                    "type": "tls",
                    "settings": {"certificates": [{"cert": cert_pem, "key": key_pem}]}
                },
                "settings": {"users": [{"uuid": TEST_UUID}]}
            },
            {
                "tag": "quic-in-tuned",
                "protocol": "trojan",
                "listen": {"address": "::1", "port": 14441},
                "transport": {
                    "type": "quic",
                    "settings": {
                        "keepAliveSecs": 0,
                        "maxIdleTimeoutSecs": 45,
                        "maxIncomingStreams": 120,
                        "disablePathMtuDiscovery": true,
                        "packetEncryption": "aes-128-gcm",
                        "key": "",
                        "header": {"type": "wechat-video"}
                    }
                },
                "security": {
                    "type": "tls",
                    "settings": {"certificates": [{"cert": cert_pem, "key": key_pem}]}
                },
                "settings": {"users": [{"password": "pw1"}]}
            }
        ],
        "outbound": [
            {
                "tag": "quic-out",
                "protocol": "vless",
                "server": {"address": "127.0.0.1", "port": 14441},
                "transport": {
                    "type": "quic",
                    "settings": {
                        "keepAliveSecs": 20,
                        "maxIdleTimeoutSecs": 60,
                        "disablePathMtuDiscovery": true,
                        "packetEncryption": "chacha20-poly1305",
                        "key": "secret-quic-key-do-not-log",
                        "header": {"type": "dtls"}
                    }
                },
                "security": {
                    "type": "tls",
                    "settings": {"serverName": "quic.test", "insecure": true}
                },
                "settings": {"uuid": TEST_UUID}
            }
        ],
        "route": {"final": "quic-out"}
    });
    let plan = parse_native_config_json(&cfg.to_string()).unwrap();

    let in0 = plan.inbounds()[0].stream().unwrap().quic().unwrap();
    assert_eq!(in0.keep_alive_secs(), 15);
    assert!(in0.automatic_keep_alive());
    assert_eq!(in0.max_idle_timeout_secs(), 30);
    assert_eq!(in0.max_incoming_streams(), 100);
    assert_eq!(in0.effective_max_incoming_streams(), 64);
    assert!(!in0.disable_path_mtu_discovery());
    assert_eq!(in0.security(), QuicPacketSecurity::None);
    assert_eq!(in0.header(), &UdpFakeHeaderPlan::None);

    let in1 = plan.inbounds()[1].stream().unwrap().quic().unwrap();
    assert_eq!(in1.keep_alive_secs(), 0);
    assert!(!in1.automatic_keep_alive());
    assert_eq!(in1.max_idle_timeout_secs(), 45);
    assert_eq!(in1.max_incoming_streams(), 120);
    assert_eq!(in1.effective_max_incoming_streams(), 64);
    assert!(in1.disable_path_mtu_discovery());
    assert_eq!(in1.security(), QuicPacketSecurity::Aes128Gcm);
    assert_eq!(in1.key(), Some(""));
    assert_eq!(in1.header(), &UdpFakeHeaderPlan::WechatVideo);
    assert!(
        plan.warnings()
            .iter()
            .any(|w| w.to_string().contains("empty QUIC packetEncryption key")),
        "expected weak-key warning for empty key, got {:?}",
        plan.warnings()
    );

    let out0 = plan.outbounds()[0].stream().unwrap().quic().unwrap();
    assert_eq!(out0.keep_alive_secs(), 20);
    assert!(!out0.automatic_keep_alive());
    assert_eq!(out0.max_idle_timeout_secs(), 60);
    assert!(out0.disable_path_mtu_discovery());
    assert_eq!(out0.security(), QuicPacketSecurity::ChaCha20Poly1305);
    assert_eq!(out0.key(), Some("secret-quic-key-do-not-log"));
    assert_eq!(out0.header(), &UdpFakeHeaderPlan::Dtls);
    assert_eq!(out0.max_streams_per_connection(), 64);
    assert!(!format!("{out0:?}").contains("secret-quic-key-do-not-log"));

    // All 5 allowed non-none header types on quic
    for header_ty in ["srtp", "utp", "wechat-video", "dtls", "wireguard"] {
        let ok = json!({
            "general": {"schema": {"major": 1, "minor": 0}},
            "inbound": [{
                "tag": "socks-in",
                "protocol": "socks",
                "listen": {"address": "127.0.0.1", "port": 14498},
                "settings": {"udpRelay": false}
            }],
            "outbound": [{
                "tag": "q",
                "protocol": "vless",
                "server": {"address": "127.0.0.1", "port": 443},
                "transport": {"type": "quic", "settings": {"header": {"type": header_ty}}},
                "security": {"type": "tls", "settings": {"serverName": "quic.test", "insecure": true}},
                "settings": {"uuid": TEST_UUID}
            }],
            "route": {"final": "q"}
        });
        assert!(parse_native_config_json(&ok.to_string()).is_ok(), "failed for {header_ty}");
    }

    // Invalid QUIC configurations
    for (desc, bad_settings) in [
        ("outbound maxIncomingStreams", json!({"maxIncomingStreams": 10})),
        ("negative keepAliveSecs", json!({"keepAliveSecs": -1})),
        ("zero maxIdleTimeoutSecs", json!({"maxIdleTimeoutSecs": 0})),
        ("omitted key with aes-128-gcm", json!({"packetEncryption": "aes-128-gcm"})),
        ("key with none", json!({"packetEncryption": "none", "key": "x"})),
        ("empty key with none", json!({"packetEncryption": "none", "key": ""})),
        ("dns header forbidden on quic", json!({"header": {"type": "dns"}})),
        ("domain on quic srtp header", json!({"header": {"type": "srtp", "domain": "a.com"}})),
    ] {
        let bad = json!({
            "general": {"schema": {"major": 1, "minor": 0}},
            "inbound": [{
                "tag": "socks-in",
                "protocol": "socks",
                "listen": {"address": "127.0.0.1", "port": 14499},
                "settings": {"udpRelay": false}
            }],
            "outbound": [{
                "tag": "q",
                "protocol": "vless",
                "server": {"address": "127.0.0.1", "port": 443},
                "transport": {"type": "quic", "settings": bad_settings},
                "security": {"type": "tls", "settings": {"serverName": "quic.test", "insecure": true}},
                "settings": {"uuid": TEST_UUID}
            }],
            "route": {"final": "q"}
        });
        assert!(parse_native_config_json(&bad.to_string()).is_err(), "{desc} must fail");
    }

    // Inbound maxIncomingStreams: 0 fails
    let bad_in = json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "inbound": [{
            "tag": "qi",
            "protocol": "vless",
            "listen": {"address": "127.0.0.1", "port": 14442},
            "transport": {"type": "quic", "settings": {"maxIncomingStreams": 0}},
            "security": {"type": "tls", "settings": {"certificates": [{"cert": cert_pem, "key": key_pem}]}},
            "settings": {"users": [{"uuid": TEST_UUID}]}
        }],
        "outbound": [{"tag": "d", "protocol": "direct"}],
        "route": {"final": "d"}
    });
    assert!(parse_native_config_json(&bad_in.to_string()).is_err());
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "end-to-end mKCP config validation matrix across headers, salamander obfs, and MTU headroom"
)]
fn native_mkcp_settings_dns_header_salamander_and_mtu_headroom() {
    let cfg = json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "inbound": [{
            "tag": "socks-in",
            "protocol": "socks",
            "listen": {"address": "127.0.0.1", "port": 15099},
            "settings": {"udpRelay": false}
        }],
        "outbound": [
            {
                "tag": "mkcp-default",
                "protocol": "vless",
                "server": {"address": "127.0.0.1", "port": 15000},
                "transport": {"type": "mkcp"},
                "security": {"type": "none"},
                "settings": {"uuid": TEST_UUID}
            },
            {
                "tag": "mkcp-full",
                "protocol": "vmess",
                "server": {"address": "::1", "port": 15001},
                "transport": {
                    "type": "mkcp",
                    "settings": {
                        "seed": "mkcp-secret-seed",
                        "header": {"type": "dns", "domain": "dns.example.org"},
                        "obfs": {"type": "salamander", "password": "salamander-secret-pw"},
                        "mtu": 1400,
                        "ttiMs": 750,
                        "uplinkCapacityMBps": 12,
                        "downlinkCapacityMBps": 40,
                        "congestion": true,
                        "readBufferBytes": 4_194_304,
                        "writeBufferBytes": 3_145_728,
                        "cwndMultiplier": 2,
                        "maxSendingWindowBytes": 1_048_576
                    }
                },
                "security": {"type": "none"},
                "settings": {"uuid": TEST_UUID}
            },
            {
                "tag": "mkcp-dns-default-domain",
                "protocol": "vless",
                "server": {"address": "127.0.0.1", "port": 15002},
                "transport": {
                    "type": "mkcp",
                    "settings": {
                        "packetEncryption": "none",
                        "header": {"type": "dns"}
                    }
                },
                "security": {"type": "none"},
                "settings": {"uuid": TEST_UUID}
            }
        ],
        "route": {"final": "mkcp-default"}
    });
    let plan = parse_native_config_json(&cfg.to_string()).unwrap();

    let m0 = plan.outbounds()[0].stream().unwrap().mkcp().unwrap();
    assert_eq!(m0.mode(), MkcpMode::Legacy);
    assert_eq!(m0.seed(), None);
    assert_eq!(m0.mtu(), 1350);
    assert_eq!(m0.tti(), 50);
    assert_eq!(m0.uplink_capacity_mbps(), 5);
    assert_eq!(m0.downlink_capacity_mbps(), 20);
    assert!(!m0.congestion());
    assert_eq!(m0.read_buffer_bytes(), 2_097_152);
    assert_eq!(m0.write_buffer_bytes(), 2_097_152);
    assert_eq!(m0.cwnd_multiplier(), 1);
    assert_eq!(m0.max_sending_window_bytes(), 2_097_152);

    let m1 = plan.outbounds()[1].stream().unwrap().mkcp().unwrap();
    assert_eq!(m1.mode(), MkcpMode::Legacy);
    assert_eq!(m1.seed(), Some("mkcp-secret-seed"));
    assert_eq!(m1.mtu(), 1400);
    assert_eq!(m1.tti(), 750);
    assert_eq!(m1.uplink_capacity_mbps(), 12);
    assert_eq!(m1.downlink_capacity_mbps(), 40);
    assert!(m1.congestion());
    assert_eq!(m1.read_buffer_bytes(), 4_194_304);
    assert_eq!(m1.write_buffer_bytes(), 3_145_728);
    assert_eq!(m1.cwnd_multiplier(), 2);
    assert_eq!(m1.max_sending_window_bytes(), 1_048_576);
    assert!(matches!(m1.obfs(), MkcpObfsPlan::Salamander { .. }));
    assert_eq!(m1.obfs().password(), Some("salamander-secret-pw"));
    let dbg = format!("{m1:?}");
    assert!(!dbg.contains("mkcp-secret-seed"));
    assert!(!dbg.contains("salamander-secret-pw"));

    let m2 = plan.outbounds()[2].stream().unwrap().mkcp().unwrap();
    assert_eq!(m2.mode(), MkcpMode::Bare);
    match m2.header() {
        UdpFakeHeaderPlan::Dns { domain, wire_header } => {
            assert_eq!(domain.as_ref(), "www.baidu.com");
            assert_eq!(wire_header.len(), 31);
        }
        other => panic!("expected DNS fake header, got {other:?}"),
    }

    // Invalid mKCP configurations
    for (desc, bad_settings) in [
        ("L05-08 omitted packetEncryption with empty seed", json!({"seed": ""})),
        ("aes-128-gcm with omitted seed", json!({"packetEncryption": "aes-128-gcm"})),
        ("aes-128-gcm with empty seed", json!({"packetEncryption": "aes-128-gcm", "seed": ""})),
        ("legacyXor with non-empty seed", json!({"packetEncryption": "legacyXor", "seed": "abc"})),
        ("none with non-empty seed", json!({"packetEncryption": "none", "seed": "abc"})),
        ("ttiMs above 1000", json!({"ttiMs": 1001})),
        ("ttiMs below 10", json!({"ttiMs": 9})),
        ("uplinkCapacityMBps zero", json!({"uplinkCapacityMBps": 0})),
        ("downlinkCapacityMBps zero", json!({"downlinkCapacityMBps": 0})),
        ("readBufferBytes below mtu", json!({"mtu": 1350, "readBufferBytes": 1349})),
        ("writeBufferBytes below mtu", json!({"mtu": 1350, "writeBufferBytes": 1349})),
        ("maxSendingWindowBytes below mtu", json!({"mtu": 1350, "maxSendingWindowBytes": 1349})),
        ("cwndMultiplier zero", json!({"cwndMultiplier": 0})),
        ("domain on srtp header", json!({"header": {"type": "srtp", "domain": "x.test"}})),
        ("empty dns domain", json!({"header": {"type": "dns", "domain": ""}})),
        ("short salamander password", json!({"obfs": {"type": "salamander", "password": "abc"}})),
        ("password on none obfs", json!({"obfs": {"type": "none", "password": "abcd"}})),
    ] {
        let bad = json!({
            "general": {"schema": {"major": 1, "minor": 0}},
            "inbound": [{
                "tag": "socks-in",
                "protocol": "socks",
                "listen": {"address": "127.0.0.1", "port": 15098},
                "settings": {"udpRelay": false}
            }],
            "outbound": [{
                "tag": "m",
                "protocol": "vless",
                "server": {"address": "127.0.0.1", "port": 15003},
                "transport": {"type": "mkcp", "settings": bad_settings},
                "security": {"type": "none"},
                "settings": {"uuid": TEST_UUID}
            }],
            "route": {"final": "m"}
        });
        assert!(parse_native_config_json(&bad.to_string()).is_err(), "{desc} must fail");
    }
}
