// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::*;

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "G-24 matrix validates client/server defaults, single-sided derivations, global clamps, fail-closed rejections, and Chrome Parrot warnings across all 4 window fields"
)]
#[cfg(feature = "transport-xhttp-h3")]
fn quic_window_resolution_and_validation_matrix() {
    use crate::{
        DEFAULT_HY2_CONN_RECEIVE_WINDOW, DEFAULT_HY2_STREAM_RECEIVE_WINDOW,
        DEFAULT_QUIC_CLIENT_INIT_CONN_RECEIVE_WINDOW,
        DEFAULT_QUIC_CLIENT_INIT_STREAM_RECEIVE_WINDOW,
        DEFAULT_QUIC_CLIENT_MAX_CONN_RECEIVE_WINDOW,
        DEFAULT_QUIC_CLIENT_MAX_STREAM_RECEIVE_WINDOW,
        DEFAULT_QUIC_SERVER_INIT_CONN_RECEIVE_WINDOW,
        DEFAULT_QUIC_SERVER_INIT_STREAM_RECEIVE_WINDOW,
        DEFAULT_QUIC_SERVER_MAX_CONN_RECEIVE_WINDOW,
        DEFAULT_QUIC_SERVER_MAX_STREAM_RECEIVE_WINDOW, DEFAULT_XHTTP_H3_CONN_RECEIVE_WINDOW,
        DEFAULT_XHTTP_H3_STREAM_RECEIVE_WINDOW, EffectiveQuicWindows, GeneralQuicLimits,
        InboundProtocolPlan, NativeQuicWindowPlan, OutboundProtocolPlan,
    };
    use serde_json::json;

    const M1: u64 = 1_048_576;
    const M2_5: u64 = 2_621_440;
    const M8: u64 = 8_388_608;
    const M20: u64 = 20_971_520;
    const SEND: u64 = 10_000_000;

    // 1. Unified golden constants
    assert_eq!(DEFAULT_QUIC_CLIENT_INIT_STREAM_RECEIVE_WINDOW, M8);
    assert_eq!(DEFAULT_QUIC_CLIENT_MAX_STREAM_RECEIVE_WINDOW, M8);
    assert_eq!(DEFAULT_QUIC_CLIENT_INIT_CONN_RECEIVE_WINDOW, M20);
    assert_eq!(DEFAULT_QUIC_CLIENT_MAX_CONN_RECEIVE_WINDOW, M20);
    assert_eq!(DEFAULT_QUIC_SERVER_INIT_STREAM_RECEIVE_WINDOW, M1);
    assert_eq!(DEFAULT_QUIC_SERVER_MAX_STREAM_RECEIVE_WINDOW, M8);
    assert_eq!(DEFAULT_QUIC_SERVER_INIT_CONN_RECEIVE_WINDOW, M2_5);
    assert_eq!(DEFAULT_QUIC_SERVER_MAX_CONN_RECEIVE_WINDOW, M20);
    assert_eq!(DEFAULT_HY2_STREAM_RECEIVE_WINDOW, M8);
    assert_eq!(DEFAULT_HY2_CONN_RECEIVE_WINDOW, M20);
    assert_eq!(DEFAULT_XHTTP_H3_STREAM_RECEIVE_WINDOW, M8);
    assert_eq!(DEFAULT_XHTTP_H3_CONN_RECEIVE_WINDOW, M20);

    let no_global = GeneralQuicLimits::default();
    let resolve_client = |plan: NativeQuicWindowPlan, global: GeneralQuicLimits| {
        plan.resolve_windows(
            DEFAULT_QUIC_CLIENT_INIT_STREAM_RECEIVE_WINDOW,
            DEFAULT_QUIC_CLIENT_MAX_STREAM_RECEIVE_WINDOW,
            DEFAULT_QUIC_CLIENT_INIT_CONN_RECEIVE_WINDOW,
            DEFAULT_QUIC_CLIENT_MAX_CONN_RECEIVE_WINDOW,
            SEND,
            global,
        )
    };
    let resolve_server = |plan: NativeQuicWindowPlan, global: GeneralQuicLimits| {
        plan.resolve_windows(
            DEFAULT_QUIC_SERVER_INIT_STREAM_RECEIVE_WINDOW,
            DEFAULT_QUIC_SERVER_MAX_STREAM_RECEIVE_WINDOW,
            DEFAULT_QUIC_SERVER_INIT_CONN_RECEIVE_WINDOW,
            DEFAULT_QUIC_SERVER_MAX_CONN_RECEIVE_WINDOW,
            SEND,
            global,
        )
    };

    // 2. Role defaults when node plan is all-zero
    assert_eq!(
        resolve_client(NativeQuicWindowPlan::default(), no_global),
        EffectiveQuicWindows {
            init_stream: M8,
            max_stream: M8,
            init_conn: M20,
            max_conn: M20,
            send: SEND,
        }
    );
    assert_eq!(
        resolve_server(NativeQuicWindowPlan::default(), no_global),
        EffectiveQuicWindows {
            init_stream: M1,
            max_stream: M8,
            init_conn: M2_5,
            max_conn: M20,
            send: SEND,
        }
    );

    // 3. Single-sided init-only derivation (including init > default_init_conn lift and init > default_max lift)
    assert_eq!(
        resolve_server(
            NativeQuicWindowPlan {
                init_stream_receive_window_bytes: 2 * M1,
                ..Default::default()
            },
            no_global
        ),
        EffectiveQuicWindows {
            init_stream: 2 * M1,
            max_stream: M8,
            init_conn: M2_5,
            max_conn: M20,
            send: SEND,
        }
    );
    assert_eq!(
        resolve_server(
            NativeQuicWindowPlan {
                init_stream_receive_window_bytes: 4 * M1,
                ..Default::default()
            },
            no_global
        ),
        EffectiveQuicWindows {
            init_stream: 4 * M1,
            max_stream: M8,
            init_conn: 4 * M1,
            max_conn: M20,
            send: SEND,
        }
    );
    assert_eq!(
        resolve_server(
            NativeQuicWindowPlan {
                init_stream_receive_window_bytes: 32 * M1,
                ..Default::default()
            },
            no_global
        ),
        EffectiveQuicWindows {
            init_stream: 32 * M1,
            max_stream: 32 * M1,
            init_conn: 32 * M1,
            max_conn: 32 * M1,
            send: SEND,
        }
    );
    assert_eq!(
        resolve_server(
            NativeQuicWindowPlan {
                init_stream_receive_window_bytes: 4 * M1,
                max_conn_receive_window_bytes: 12 * M1,
                ..Default::default()
            },
            no_global
        ),
        EffectiveQuicWindows {
            init_stream: 4 * M1,
            max_stream: M8,
            init_conn: 4 * M1,
            max_conn: 12 * M1,
            send: SEND,
        }
    );
    assert_eq!(
        resolve_server(
            NativeQuicWindowPlan {
                init_conn_receive_window_bytes: 4 * M1,
                ..Default::default()
            },
            no_global
        ),
        EffectiveQuicWindows {
            init_stream: M1,
            max_stream: M8,
            init_conn: 4 * M1,
            max_conn: M20,
            send: SEND,
        }
    );

    // 4. Single-sided max-only derivation (including max < default_init clamping)
    assert_eq!(
        resolve_server(
            NativeQuicWindowPlan {
                max_stream_receive_window_bytes: 512 * 1024,
                ..Default::default()
            },
            no_global
        ),
        EffectiveQuicWindows {
            init_stream: 512 * 1024,
            max_stream: 512 * 1024,
            init_conn: M2_5,
            max_conn: M20,
            send: SEND,
        }
    );
    assert_eq!(
        resolve_server(
            NativeQuicWindowPlan {
                max_conn_receive_window_bytes: 2 * M1,
                ..Default::default()
            },
            no_global
        ),
        EffectiveQuicWindows {
            init_stream: M1,
            max_stream: 2 * M1,
            init_conn: 2 * M1,
            max_conn: 2 * M1,
            send: SEND,
        }
    );
    assert_eq!(
        resolve_client(
            NativeQuicWindowPlan {
                max_conn_receive_window_bytes: 4 * M1,
                ..Default::default()
            },
            no_global
        ),
        EffectiveQuicWindows {
            init_stream: 4 * M1,
            max_stream: 4 * M1,
            init_conn: 4 * M1,
            max_conn: 4 * M1,
            send: SEND,
        }
    );

    // 5. Explicit init == max fixed window
    assert_eq!(
        resolve_server(
            NativeQuicWindowPlan {
                init_stream_receive_window_bytes: 2 * M1,
                max_stream_receive_window_bytes: 2 * M1,
                init_conn_receive_window_bytes: 4 * M1,
                max_conn_receive_window_bytes: 4 * M1,
            },
            no_global
        ),
        EffectiveQuicWindows {
            init_stream: 2 * M1,
            max_stream: 2 * M1,
            init_conn: 4 * M1,
            max_conn: 4 * M1,
            send: SEND,
        }
    );

    // 6. Global hard-cap clamping
    let tight_global = GeneralQuicLimits {
        max_memory_bytes: 0,
        stream_receive_window_bytes: 2 * M1,
        receive_window_bytes: 4 * M1,
        send_window_bytes: 3 * M1,
    };
    assert_eq!(
        resolve_server(NativeQuicWindowPlan::default(), tight_global),
        EffectiveQuicWindows {
            init_stream: M1,
            max_stream: 2 * M1,
            init_conn: M2_5,
            max_conn: 4 * M1,
            send: 3 * M1,
        }
    );
    assert_eq!(
        resolve_client(NativeQuicWindowPlan::default(), tight_global),
        EffectiveQuicWindows {
            init_stream: 2 * M1,
            max_stream: 2 * M1,
            init_conn: 4 * M1,
            max_conn: 4 * M1,
            send: 3 * M1,
        }
    );
    let very_tight_global = GeneralQuicLimits {
        max_memory_bytes: 0,
        stream_receive_window_bytes: 512 * 1024,
        receive_window_bytes: M1,
        send_window_bytes: 0,
    };
    assert_eq!(
        resolve_server(NativeQuicWindowPlan::default(), very_tight_global),
        EffectiveQuicWindows {
            init_stream: 512 * 1024,
            max_stream: 512 * 1024,
            init_conn: M1,
            max_conn: M1,
            send: SEND,
        }
    );
    assert_eq!(
        NativeQuicWindowPlan::default().effective_windows(M8, M20, SEND, tight_global),
        (2 * M1, 4 * M1, 3 * M1)
    );

    // 7. Config parser: single-sided explicit windows accepted, TUIC omitted quic stays all-zero,
    //    invalid relations & explicit > global rejected fail-closed, Chrome Parrot warns on all 4 fields.
    let cert_pem = "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n";
    let key_pem = "-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n";
    let uuid = "1b7e5c31-9811-40d4-94a3-702c27622222";

    let single_sided_ok = json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "inbound": [
            {
                "tag": "tuic-default-in",
                "protocol": "tuic",
                "listen": {"address": "127.0.0.1", "port": 24101},
                "security": {"type": "tls", "settings": {"certificates": [{"cert": cert_pem, "key": key_pem}]}},
                "settings": {"users": [{"uuid": uuid, "password": "pw"}]}
            },
            {
                "tag": "hy2-init-stream-only",
                "protocol": "hysteria2",
                "listen": {"address": "127.0.0.1", "port": 24102},
                "security": {"type": "tls", "settings": {"certificates": [{"cert": cert_pem, "key": key_pem}]}},
                "settings": {
                    "users": [{"name": "u1", "password": "pw1"}],
                    "quic": {"initStreamReceiveWindowBytes": 2 * M1}
                }
            },
            {
                "tag": "hy2-max-stream-gt-init-conn",
                "protocol": "hysteria2",
                "listen": {"address": "127.0.0.1", "port": 24103},
                "security": {"type": "tls", "settings": {"certificates": [{"cert": cert_pem, "key": key_pem}]}},
                "settings": {
                    "users": [{"name": "u2", "password": "pw2"}],
                    "quic": {"maxStreamReceiveWindowBytes": M8, "initConnReceiveWindowBytes": M2_5}
                }
            }
        ],
        "outbound": [
            {
                "tag": "tuic-default-out",
                "protocol": "tuic",
                "server": {"address": "127.0.0.1", "port": 24101},
                "security": {"type": "tls", "settings": {"insecure": true}},
                "settings": {"uuid": uuid, "password": "pw"}
            },
            {
                "tag": "h3-chrome-all4",
                "protocol": "vless",
                "server": {"address": "127.0.0.1", "port": 24104},
                "transport": {
                    "type": "xhttp",
                    "settings": {
                        "httpVersion": "h3",
                        "quic": {
                            "initStreamReceiveWindowBytes": M1,
                            "maxStreamReceiveWindowBytes": M8,
                            "initConnReceiveWindowBytes": M2_5,
                            "maxConnReceiveWindowBytes": M20
                        }
                    }
                },
                "security": {"type": "tls", "settings": {"serverName": "h3.test", "fingerprint": "chrome", "insecure": true}},
                "settings": {"uuid": uuid}
            },
            {
                "tag": "hy2-chrome-all4",
                "protocol": "hysteria2",
                "server": {"address": "127.0.0.1", "port": 24102},
                "security": {"type": "tls", "settings": {"fingerprint": "chrome", "insecure": true}},
                "settings": {
                    "password": "pw1",
                    "quic": {
                        "initStreamReceiveWindowBytes": M1,
                        "maxStreamReceiveWindowBytes": M8,
                        "initConnReceiveWindowBytes": M2_5,
                        "maxConnReceiveWindowBytes": M20
                    }
                }
            },
            {
                "tag": "tuic-chrome-all4",
                "protocol": "tuic",
                "server": {"address": "127.0.0.1", "port": 24101},
                "security": {"type": "tls", "settings": {"fingerprint": "chrome", "insecure": true}},
                "settings": {
                    "uuid": uuid,
                    "password": "pw",
                    "quic": {
                        "initStreamReceiveWindowBytes": M1,
                        "maxStreamReceiveWindowBytes": M8,
                        "initConnReceiveWindowBytes": M2_5,
                        "maxConnReceiveWindowBytes": M20
                    }
                }
            }
        ],
        "route": {"final": "tuic-default-out"}
    });
    let parsed_ok = parse_native_config_json(&single_sided_ok.to_string()).unwrap();
    let InboundProtocolPlan::Tuic(tuic_in) = parsed_ok.inbounds()[0].protocol() else {
        panic!("expected tuic inbound");
    };
    assert_eq!(
        tuic_in.quic().windows,
        NativeQuicWindowPlan::default(),
        "TUIC inbound without explicit quic must keep all-zero NativeQuicWindowPlan so server defaults apply"
    );
    let OutboundProtocolPlan::Tuic(tuic_out) = parsed_ok.outbounds()[0].protocol() else {
        panic!("expected tuic outbound");
    };
    assert_eq!(
        tuic_out.quic().windows,
        NativeQuicWindowPlan::default(),
        "TUIC outbound without explicit quic must keep all-zero NativeQuicWindowPlan so client defaults apply"
    );
    for idx in [1_usize, 2, 3] {
        let warn = parsed_ok
            .warnings()
            .iter()
            .find(|w| {
                w.path.contains(&format!("outbound[{idx}]"))
                    && w.message.contains("Chrome QUIC Parrot")
            })
            .unwrap_or_else(|| {
                panic!(
                    "missing Chrome QUIC Parrot warning on outbound[{idx}]: {:?}",
                    parsed_ok.warnings()
                )
            });
        for field in [
            "initStreamReceiveWindowBytes",
            "maxStreamReceiveWindowBytes",
            "initConnReceiveWindowBytes",
            "maxConnReceiveWindowBytes",
        ] {
            assert!(
                warn.message.contains(field),
                "outbound[{idx}] Chrome Parrot warning missing {field}: {}",
                warn.message
            );
        }
    }

    // Fail-closed rejections:
    let make_window_cfg = |global_quic: serde_json::Value, node_quic: serde_json::Value| {
        json!({
            "general": {
                "schema": {"major": 1, "minor": 0},
                "limits": {"quic": global_quic}
            },
            "inbound": [{
                "tag": "hy2-bad",
                "protocol": "hysteria2",
                "listen": {"address": "127.0.0.1", "port": 24109},
                "security": {"type": "tls", "settings": {"certificates": [{"cert": cert_pem, "key": key_pem}]}},
                "settings": {"users": [{"name": "u", "password": "pw"}], "quic": node_quic}
            }],
            "outbound": [{"tag": "d", "protocol": "direct"}],
            "route": {"final": "d"}
        })
    };
    for (global_q, node_q, expected_err) in [
        (
            json!({}),
            json!({"initStreamReceiveWindowBytes": 2 * M1, "maxStreamReceiveWindowBytes": M1}),
            "initStreamReceiveWindowBytes cannot exceed maxStreamReceiveWindowBytes",
        ),
        (
            json!({}),
            json!({"initConnReceiveWindowBytes": 4 * M1, "maxConnReceiveWindowBytes": 2 * M1}),
            "initConnReceiveWindowBytes cannot exceed maxConnReceiveWindowBytes",
        ),
        (
            json!({}),
            json!({"initStreamReceiveWindowBytes": 2 * M1, "initConnReceiveWindowBytes": M1}),
            "initStreamReceiveWindowBytes cannot exceed initConnReceiveWindowBytes",
        ),
        (
            json!({}),
            json!({"maxStreamReceiveWindowBytes": 4 * M1, "maxConnReceiveWindowBytes": 2 * M1}),
            "maxStreamReceiveWindowBytes cannot exceed maxConnReceiveWindowBytes",
        ),
        (
            json!({}),
            json!({"initStreamReceiveWindowBytes": 4 * M1, "maxConnReceiveWindowBytes": 2 * M1}),
            "initStreamReceiveWindowBytes cannot exceed maxConnReceiveWindowBytes",
        ),
        (
            json!({"streamReceiveWindowBytes": 2 * M1}),
            json!({"initStreamReceiveWindowBytes": 4 * M1}),
            "exceeds general.limits.quic.streamReceiveWindowBytes",
        ),
        (
            json!({"receiveWindowBytes": 4 * M1}),
            json!({"initConnReceiveWindowBytes": M8}),
            "exceeds general.limits.quic.receiveWindowBytes",
        ),
        (
            json!({"receiveWindowBytes": 4 * M1}),
            json!({"maxConnReceiveWindowBytes": M8}),
            "exceeds general.limits.quic.receiveWindowBytes",
        ),
    ] {
        let err = parse_native_config_json(&make_window_cfg(global_q, node_q).to_string())
            .expect_err("invalid QUIC window config must fail closed");
        assert!(
            err.to_string().contains(expected_err),
            "expected error containing {expected_err:?}, got: {err}"
        );
    }
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "G-24b matrix verifies new DNS/Chrome QUIC window constants, universal transport.type=quic flat window parsing across VLESS/VMess/Trojan/SS, fail-closed validation, and Chrome Parrot override warnings"
)]
fn quic_transport_window_parity_and_dns_constants() {
    use crate::{
        CHROME_PARROT_CONN_RECEIVE_WINDOW, CHROME_PARROT_STREAM_RECEIVE_WINDOW,
        DEFAULT_QUIC_DNS_CLIENT_STREAM_RECEIVE_WINDOW, DEFAULT_QUIC_DOH3_CLIENT_CONN_RECEIVE_WINDOW,
        DEFAULT_QUIC_DOH3_CLIENT_SEND_WINDOW, DEFAULT_QUIC_DOH3_SERVER_CONN_RECEIVE_WINDOW,
        DEFAULT_QUIC_DOH3_SERVER_SEND_WINDOW, DEFAULT_QUIC_DOH3_SERVER_STREAM_RECEIVE_WINDOW,
        DEFAULT_QUIC_DOQ_CLIENT_CONN_RECEIVE_WINDOW, DEFAULT_QUIC_DOQ_CLIENT_SEND_WINDOW,
        DEFAULT_QUIC_DOQ_SERVER_CONN_RECEIVE_WINDOW, DEFAULT_QUIC_DOQ_SERVER_SEND_WINDOW,
        DEFAULT_QUIC_DOQ_SERVER_STREAM_RECEIVE_WINDOW, NativeQuicWindowPlan, QuicPlan,
    };
    use serde_json::json;

    const M1: u64 = 1_048_576;
    const M2: u64 = 2_097_152;
    const M2_5: u64 = 2_621_440;
    const M4: u64 = 4_194_304;
    const M6: u64 = 6_291_456;
    const M8: u64 = 8_388_608;
    const M15: u64 = 15_728_640;
    const M20: u64 = 20_971_520;

    // 1. Exact golden constants for DoQ/DoH3 client & server and Chrome QUIC Parrot.
    assert_eq!(DEFAULT_QUIC_DNS_CLIENT_STREAM_RECEIVE_WINDOW, 262_144);
    assert_eq!(DEFAULT_QUIC_DOQ_CLIENT_CONN_RECEIVE_WINDOW, M1);
    assert_eq!(DEFAULT_QUIC_DOQ_CLIENT_SEND_WINDOW, M1);
    assert_eq!(DEFAULT_QUIC_DOH3_CLIENT_CONN_RECEIVE_WINDOW, M2);
    assert_eq!(DEFAULT_QUIC_DOH3_CLIENT_SEND_WINDOW, M2);
    assert_eq!(DEFAULT_QUIC_DOQ_SERVER_STREAM_RECEIVE_WINDOW, 65_537);
    assert_eq!(DEFAULT_QUIC_DOQ_SERVER_CONN_RECEIVE_WINDOW, M1);
    assert_eq!(DEFAULT_QUIC_DOQ_SERVER_SEND_WINDOW, M1);
    assert_eq!(DEFAULT_QUIC_DOH3_SERVER_STREAM_RECEIVE_WINDOW, 131_072);
    assert_eq!(DEFAULT_QUIC_DOH3_SERVER_CONN_RECEIVE_WINDOW, M2);
    assert_eq!(DEFAULT_QUIC_DOH3_SERVER_SEND_WINDOW, M2);
    assert_eq!(CHROME_PARROT_STREAM_RECEIVE_WINDOW, M6);
    assert_eq!(CHROME_PARROT_CONN_RECEIVE_WINDOW, M15);

    // 2. QuicPlan Default and Debug keep all-zero windows.
    let default_plan = QuicPlan::default();
    assert_eq!(default_plan.windows(), NativeQuicWindowPlan::default());
    assert!(format!("{default_plan:?}").contains("windows"));

    // 3. Universal transport.type: "quic" flat 4 window fields across VLESS, VMess, Trojan, Shadowsocks
    //    (inbound & outbound): defaults, init < max, init == max, single-sided, and Chrome warnings.
    let cert_pem = "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n";
    let key_pem = "-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n";
    let uuid = "1b7e5c31-9811-40d4-94a3-702c27622222";

    let valid_doc = json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "inbound": [
            {
                "tag": "vless-quic-default-in",
                "protocol": "vless",
                "listen": {"address": "127.0.0.1", "port": 24201},
                "transport": {"type": "quic"},
                "security": {"type": "tls", "settings": {"certificates": [{"cert": cert_pem, "key": key_pem}]}},
                "settings": {"users": [{"uuid": uuid}]}
            },
            {
                "tag": "vless-quic-autotune-in",
                "protocol": "vless",
                "listen": {"address": "127.0.0.1", "port": 24202},
                "transport": {
                    "type": "quic",
                    "settings": {
                        "initStreamReceiveWindowBytes": 262_144,
                        "maxStreamReceiveWindowBytes": M4,
                        "initConnReceiveWindowBytes": 524_288,
                        "maxConnReceiveWindowBytes": M8
                    }
                },
                "security": {"type": "tls", "settings": {"certificates": [{"cert": cert_pem, "key": key_pem}]}},
                "settings": {"users": [{"uuid": uuid}]}
            },
            {
                "tag": "trojan-quic-fixed-in",
                "protocol": "trojan",
                "listen": {"address": "127.0.0.1", "port": 24203},
                "transport": {
                    "type": "quic",
                    "settings": {
                        "initStreamReceiveWindowBytes": M2,
                        "maxStreamReceiveWindowBytes": M2,
                        "initConnReceiveWindowBytes": M4,
                        "maxConnReceiveWindowBytes": M4
                    }
                },
                "security": {"type": "tls", "settings": {"certificates": [{"cert": cert_pem, "key": key_pem}]}},
                "settings": {"users": [{"password": "pw-trojan"}]}
            },
            {
                "tag": "vmess-quic-single-in",
                "protocol": "vmess",
                "listen": {"address": "127.0.0.1", "port": 24204},
                "transport": {
                    "type": "quic",
                    "settings": {"initStreamReceiveWindowBytes": M2}
                },
                "security": {"type": "tls", "settings": {"certificates": [{"cert": cert_pem, "key": key_pem}]}},
                "settings": {"users": [{"uuid": uuid}]}
            },
            {
                "tag": "ss-quic-single-in",
                "protocol": "shadowsocks",
                "listen": {"address": "127.0.0.1", "port": 24205},
                "transport": {
                    "type": "quic",
                    "settings": {
                        "maxStreamReceiveWindowBytes": M8,
                        "initConnReceiveWindowBytes": M2_5
                    }
                },
                "security": {"type": "tls", "settings": {"certificates": [{"cert": cert_pem, "key": key_pem}]}},
                "settings": {"method": "aes-128-gcm", "password": "ss-quic-password"}
            }
        ],
        "outbound": [
            {
                "tag": "vless-quic-default-out",
                "protocol": "vless",
                "server": {"address": "127.0.0.1", "port": 24201},
                "transport": {"type": "quic"},
                "security": {"type": "tls", "settings": {"serverName": "quic.test", "fingerprint": "rustls", "insecure": true}},
                "settings": {"uuid": uuid}
            },
            {
                "tag": "vless-quic-custom-out",
                "protocol": "vless",
                "server": {"address": "127.0.0.1", "port": 24202},
                "transport": {
                    "type": "quic",
                    "settings": {
                        "initStreamReceiveWindowBytes": 262_144,
                        "maxStreamReceiveWindowBytes": M2,
                        "initConnReceiveWindowBytes": 524_288,
                        "maxConnReceiveWindowBytes": M4
                    }
                },
                "security": {"type": "tls", "settings": {"serverName": "quic.test", "fingerprint": "rustls", "insecure": true}},
                "settings": {"uuid": uuid}
            },
            {
                "tag": "trojan-quic-fixed-out",
                "protocol": "trojan",
                "server": {"address": "127.0.0.1", "port": 24203},
                "transport": {
                    "type": "quic",
                    "settings": {
                        "initStreamReceiveWindowBytes": M2,
                        "maxStreamReceiveWindowBytes": M2,
                        "initConnReceiveWindowBytes": M4,
                        "maxConnReceiveWindowBytes": M4
                    }
                },
                "security": {"type": "tls", "settings": {"serverName": "quic.test", "fingerprint": "rustls", "insecure": true}},
                "settings": {"password": "pw-trojan"}
            },
            {
                "tag": "vmess-quic-single-out",
                "protocol": "vmess",
                "server": {"address": "127.0.0.1", "port": 24204},
                "transport": {
                    "type": "quic",
                    "settings": {"maxConnReceiveWindowBytes": M4}
                },
                "security": {"type": "tls", "settings": {"serverName": "quic.test", "fingerprint": "rustls", "insecure": true}},
                "settings": {"uuid": uuid}
            },
            {
                "tag": "ss-quic-chrome-clean-out",
                "protocol": "shadowsocks",
                "server": {"address": "127.0.0.1", "port": 24205},
                "transport": {"type": "quic"},
                "security": {"type": "tls", "settings": {"serverName": "quic.test", "fingerprint": "chrome", "insecure": true}},
                "settings": {"method": "aes-128-gcm", "password": "ss-quic-password"}
            },
            {
                "tag": "vless-quic-chrome-warn-out",
                "protocol": "vless",
                "server": {"address": "127.0.0.1", "port": 24201},
                "transport": {
                    "type": "quic",
                    "settings": {
                        "maxIdleTimeoutSecs": 45,
                        "initStreamReceiveWindowBytes": M1,
                        "maxStreamReceiveWindowBytes": M8,
                        "initConnReceiveWindowBytes": M2_5,
                        "maxConnReceiveWindowBytes": M20
                    }
                },
                "security": {"type": "tls", "settings": {"serverName": "quic.test", "fingerprint": "chrome", "insecure": true}},
                "settings": {"uuid": uuid}
            },
            {
                "tag": "trojan-quic-chrome-warn-out",
                "protocol": "trojan",
                "server": {"address": "127.0.0.1", "port": 24203},
                "transport": {
                    "type": "quic",
                    "settings": {
                        "initStreamReceiveWindowBytes": M1,
                        "maxConnReceiveWindowBytes": M8
                    }
                },
                "security": {"type": "tls", "settings": {"serverName": "quic.test", "fingerprint": "chrome", "insecure": true}},
                "settings": {"password": "pw-trojan"}
            }
        ],
        "route": {"final": "vless-quic-default-out"}
    });

    let parsed = parse_native_config_json(&valid_doc.to_string()).unwrap();

    // Check inbound parsed windows across all 4 protocols:
    assert_eq!(
        parsed.inbounds()[0].stream().unwrap().quic().unwrap().windows(),
        NativeQuicWindowPlan::default()
    );
    assert_eq!(
        parsed.inbounds()[1].stream().unwrap().quic().unwrap().windows(),
        NativeQuicWindowPlan {
            init_stream_receive_window_bytes: 262_144,
            max_stream_receive_window_bytes: M4,
            init_conn_receive_window_bytes: 524_288,
            max_conn_receive_window_bytes: M8,
        }
    );
    assert_eq!(
        parsed.inbounds()[2].stream().unwrap().quic().unwrap().windows(),
        NativeQuicWindowPlan {
            init_stream_receive_window_bytes: M2,
            max_stream_receive_window_bytes: M2,
            init_conn_receive_window_bytes: M4,
            max_conn_receive_window_bytes: M4,
        }
    );
    assert_eq!(
        parsed.inbounds()[3].stream().unwrap().quic().unwrap().windows(),
        NativeQuicWindowPlan {
            init_stream_receive_window_bytes: M2,
            ..Default::default()
        }
    );
    assert_eq!(
        parsed.inbounds()[4].stream().unwrap().quic().unwrap().windows(),
        NativeQuicWindowPlan {
            max_stream_receive_window_bytes: M8,
            init_conn_receive_window_bytes: M2_5,
            ..Default::default()
        }
    );

    // Check outbound parsed windows across all 4 protocols:
    assert_eq!(
        parsed.outbounds()[0].stream().unwrap().quic().unwrap().windows(),
        NativeQuicWindowPlan::default()
    );
    assert_eq!(
        parsed.outbounds()[1].stream().unwrap().quic().unwrap().windows(),
        NativeQuicWindowPlan {
            init_stream_receive_window_bytes: 262_144,
            max_stream_receive_window_bytes: M2,
            init_conn_receive_window_bytes: 524_288,
            max_conn_receive_window_bytes: M4,
        }
    );
    assert_eq!(
        parsed.outbounds()[2].stream().unwrap().quic().unwrap().windows(),
        NativeQuicWindowPlan {
            init_stream_receive_window_bytes: M2,
            max_stream_receive_window_bytes: M2,
            init_conn_receive_window_bytes: M4,
            max_conn_receive_window_bytes: M4,
        }
    );
    assert_eq!(
        parsed.outbounds()[3].stream().unwrap().quic().unwrap().windows(),
        NativeQuicWindowPlan {
            max_conn_receive_window_bytes: M4,
            ..Default::default()
        }
    );
    assert_eq!(
        parsed.outbounds()[4].stream().unwrap().quic().unwrap().windows(),
        NativeQuicWindowPlan::default()
    );

    // Check Chrome QUIC Parrot warnings:
    let parrot_warnings: Vec<_> = parsed
        .warnings()
        .iter()
        .filter(|w| w.message.contains("Chrome QUIC Parrot"))
        .collect();
    assert_eq!(
        parrot_warnings.len(),
        2,
        "only outbound[5] and outbound[6] must emit Chrome QUIC Parrot warnings: {parrot_warnings:?}"
    );
    let w5 = parrot_warnings
        .iter()
        .find(|w| w.path == "$.outbound[5].transport.settings")
        .unwrap_or_else(|| panic!("expected warning at $.outbound[5].transport.settings: {parrot_warnings:?}"));
    assert!(
        w5.message.contains(
            "[maxIdleTimeoutSecs, initStreamReceiveWindowBytes, maxStreamReceiveWindowBytes, initConnReceiveWindowBytes, maxConnReceiveWindowBytes]"
        ),
        "outbound[5] warning bracket list mismatch: {}",
        w5.message
    );
    let w6 = parrot_warnings
        .iter()
        .find(|w| w.path == "$.outbound[6].transport.settings")
        .unwrap_or_else(|| panic!("expected warning at $.outbound[6].transport.settings: {parrot_warnings:?}"));
    assert!(
        w6.message
            .contains("[initStreamReceiveWindowBytes, maxConnReceiveWindowBytes]"),
        "outbound[6] warning bracket list mismatch: {}",
        w6.message
    );

    // 4. Fail-closed rejections on transport.type: "quic" (inbound & outbound).
    let make_quic_cfg = |is_inbound: bool, global_quic: serde_json::Value, settings: serde_json::Value| {
        if is_inbound {
            json!({
                "general": {
                    "schema": {"major": 1, "minor": 0},
                    "limits": {"quic": global_quic}
                },
                "inbound": [{
                    "tag": "quic-bad-in",
                    "protocol": "vless",
                    "listen": {"address": "127.0.0.1", "port": 24219},
                    "transport": {"type": "quic", "settings": settings},
                    "security": {"type": "tls", "settings": {"certificates": [{"cert": cert_pem, "key": key_pem}]}},
                    "settings": {"users": [{"uuid": uuid}]}
                }],
                "outbound": [{"tag": "d", "protocol": "direct"}],
                "route": {"final": "d"}
            })
        } else {
            json!({
                "general": {
                    "schema": {"major": 1, "minor": 0},
                    "limits": {"quic": global_quic}
                },
                "inbound": [{
                    "tag": "socks-in",
                    "protocol": "socks",
                    "listen": {"address": "127.0.0.1", "port": 24220}
                }],
                "outbound": [{
                    "tag": "quic-bad-out",
                    "protocol": "trojan",
                    "server": {"address": "127.0.0.1", "port": 24219},
                    "transport": {"type": "quic", "settings": settings},
                    "security": {"type": "tls", "settings": {"serverName": "quic.test", "insecure": true}},
                    "settings": {"password": "pw"}
                }],
                "route": {"final": "quic-bad-out"}
            })
        }
    };

    for is_inbound in [true, false] {
        for (global_q, quic_settings, expected_err) in [
            (
                json!({}),
                json!({"initStreamReceiveWindowBytes": 16_383}),
                "QUIC flow-control window must be 0 or in 16384..=",
            ),
            (
                json!({}),
                json!({"initStreamReceiveWindowBytes": M2, "maxStreamReceiveWindowBytes": M1}),
                "initStreamReceiveWindowBytes cannot exceed maxStreamReceiveWindowBytes",
            ),
            (
                json!({}),
                json!({"initConnReceiveWindowBytes": M4, "maxConnReceiveWindowBytes": M2}),
                "initConnReceiveWindowBytes cannot exceed maxConnReceiveWindowBytes",
            ),
            (
                json!({}),
                json!({"initStreamReceiveWindowBytes": M2, "initConnReceiveWindowBytes": M1}),
                "initStreamReceiveWindowBytes cannot exceed initConnReceiveWindowBytes",
            ),
            (
                json!({}),
                json!({"maxStreamReceiveWindowBytes": M4, "maxConnReceiveWindowBytes": M2}),
                "maxStreamReceiveWindowBytes cannot exceed maxConnReceiveWindowBytes",
            ),
            (
                json!({}),
                json!({"initStreamReceiveWindowBytes": M4, "maxConnReceiveWindowBytes": M2}),
                "initStreamReceiveWindowBytes cannot exceed maxConnReceiveWindowBytes",
            ),
            (
                json!({"streamReceiveWindowBytes": M2}),
                json!({"maxStreamReceiveWindowBytes": M4}),
                "exceeds general.limits.quic.streamReceiveWindowBytes",
            ),
            (
                json!({"receiveWindowBytes": M4}),
                json!({"maxConnReceiveWindowBytes": M8}),
                "exceeds general.limits.quic.receiveWindowBytes",
            ),
        ] {
            let err = parse_native_config_json(
                &make_quic_cfg(is_inbound, global_q, quic_settings).to_string(),
            )
            .expect_err("invalid transport.type=quic window config must fail closed");
            assert!(
                err.to_string().contains(expected_err),
                "is_inbound={is_inbound}: expected error containing {expected_err:?}, got: {err}"
            );
        }
    }
}
