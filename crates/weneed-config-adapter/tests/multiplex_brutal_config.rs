// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use serde_json::{Value, json};
use weneed_config_adapter::{
    ConfigErrorKind, InboundProtocolPlan, NativeMultiplexProtocol, OutboundProtocolPlan,
    TunHostPlatform, parse_native_config_json_for_platform,
};

const TEST_UUID: &str = "b831381d-6324-4d53-ad4f-8cda48b30811";
const CERT_PEM: &str = "-----BEGIN CERTIFICATE-----\nCERT\n-----END CERTIFICATE-----";
const KEY_PEM: &str = "-----BEGIN PRIVATE KEY-----\nKEY\n-----END PRIVATE KEY-----";

fn parse_platform(doc: &Value, platform: TunHostPlatform) -> Result<weneed_config_adapter::CoreConfigPlan, weneed_config_adapter::ConfigError> {
    parse_native_config_json_for_platform(&doc.to_string(), None, platform)
}

fn minimal_out_doc(limits: Value, outbounds: Value) -> Value {
    let mut general = serde_json::Map::new();
    general.insert("schema".to_owned(), json!({"major": 1, "minor": 0}));
    general.insert("limits".to_owned(), limits);
    let mut doc = serde_json::Map::new();
    doc.insert("general".to_owned(), Value::Object(general));
    doc.insert(
        "inbound".to_owned(),
        json!([{
            "tag": "socks-in",
            "protocol": "socks",
            "listen": {"address": "127.0.0.1", "port": 24100},
            "settings": {"udpRelay": false}
        }]),
    );
    doc.insert("outbound".to_owned(), outbounds);
    doc.insert("route".to_owned(), json!({"final": "out0"}));
    Value::Object(doc)
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "end-to-end sing-mux watermark matrix covering global limits and overrides in one test"
)]
fn sing_mux_watermarks_max_spc_zero_and_global_limits_work() {
    // 1. Default without global limit: (4, 4, 0), explicit maxConnections=0, explicit maxStreamsPerConnection=0
    let base_doc = minimal_out_doc(
        json!({}),
        json!([
            {"tag": "out0", "protocol": "vless", "server": {"address": "127.0.0.1", "port": 443}, "multiplex": {"enabled": true}, "settings": {"uuid": TEST_UUID}},
            {"tag": "out1", "protocol": "vless", "server": {"address": "127.0.0.1", "port": 443}, "multiplex": {"enabled": true, "maxConnections": 0, "maxStreamsPerConnection": 0}, "settings": {"uuid": TEST_UUID}},
            {"tag": "out2", "protocol": "vless", "server": {"address": "127.0.0.1", "port": 443}, "multiplex": {"enabled": true, "maxStreamsPerConnection": 6}, "settings": {"uuid": TEST_UUID}},
            {"tag": "out3", "protocol": "vless", "server": {"address": "127.0.0.1", "port": 443}, "multiplex": {"enabled": true, "scaleUpStreams": 2, "maxStreamsPerConnection": 6}, "settings": {"uuid": TEST_UUID}}
        ]),
    );
    let plan = parse_platform(&base_doc, TunHostPlatform::Linux).unwrap();
    let get_mpx = |idx: usize| match plan.outbounds()[idx].protocol() {
        OutboundProtocolPlan::Vless(v) => *v.multiplex().unwrap(),
        _ => unreachable!(),
    };
    assert_eq!(
        (get_mpx(0).max_connections, get_mpx(0).scale_up_streams, get_mpx(0).max_streams_per_connection),
        (4, 4, 0)
    );
    assert_eq!(
        (get_mpx(1).max_connections, get_mpx(1).scale_up_streams, get_mpx(1).max_streams_per_connection),
        (0, 4, 0)
    );
    assert_eq!(
        (get_mpx(2).max_connections, get_mpx(2).scale_up_streams, get_mpx(2).max_streams_per_connection),
        (4, 6, 6)
    );
    assert_eq!(
        (get_mpx(3).max_connections, get_mpx(3).scale_up_streams, get_mpx(3).max_streams_per_connection),
        (4, 2, 6)
    );

    // 2. Global general.limits.maxStreamsPerConnection = 16 applies to omitted, explicit 0, and caps larger local values.
    let global_16 = minimal_out_doc(
        json!({"maxStreamsPerConnection": 16}),
        json!([
            {"tag": "out0", "protocol": "vmess", "server": {"address": "127.0.0.1", "port": 443}, "multiplex": {"enabled": true}, "settings": {"uuid": TEST_UUID}},
            {"tag": "out1", "protocol": "trojan", "server": {"address": "127.0.0.1", "port": 443}, "security": {"type": "none"}, "multiplex": {"enabled": true, "maxStreamsPerConnection": 0}, "settings": {"password": "pw"}},
            {"tag": "out2", "protocol": "shadowsocks", "server": {"address": "127.0.0.1", "port": 443}, "multiplex": {"enabled": true, "protocol": "smux", "maxStreamsPerConnection": 32}, "settings": {"method": "aes-128-gcm", "password": "pw"}},
            {"tag": "out3", "protocol": "vless", "server": {"address": "127.0.0.1", "port": 443}, "multiplex": {"enabled": true, "protocol": "yamux", "maxStreamsPerConnection": 6}, "settings": {"uuid": TEST_UUID}},
            {"tag": "out4", "protocol": "vless", "server": {"address": "127.0.0.1", "port": 443}, "multiplex": {"enabled": true, "protocol": "muxCool"}, "settings": {"uuid": TEST_UUID}}
        ]),
    );
    let plan16 = parse_platform(&global_16, TunHostPlatform::Linux).unwrap();
    let m0 = match plan16.outbounds()[0].protocol() {
        OutboundProtocolPlan::Vmess(v) => *v.multiplex().expect("configured multiplex plan"),
        _ => unreachable!(),
    };
    let m1 = match plan16.outbounds()[1].protocol() {
        OutboundProtocolPlan::Trojan(t) => *t.multiplex().expect("configured multiplex plan"),
        _ => unreachable!(),
    };
    let m2 = match plan16.outbounds()[2].protocol() {
        OutboundProtocolPlan::Shadowsocks(s) => *s.multiplex().unwrap(),
        _ => unreachable!(),
    };
    let m3 = match plan16.outbounds()[3].protocol() {
        OutboundProtocolPlan::Vless(v) => *v.multiplex().unwrap(),
        _ => unreachable!(),
    };
    let m4 = match plan16.outbounds()[4].protocol() {
        OutboundProtocolPlan::Vless(v) => *v.multiplex().unwrap(),
        _ => unreachable!(),
    };
    assert_eq!((m0.max_connections, m0.scale_up_streams, m0.max_streams_per_connection), (4, 4, 16));
    assert_eq!((m1.max_connections, m1.scale_up_streams, m1.max_streams_per_connection), (4, 4, 16));
    assert_eq!((m2.max_connections, m2.scale_up_streams, m2.max_streams_per_connection), (4, 16, 16));
    assert_eq!((m3.max_connections, m3.scale_up_streams, m3.max_streams_per_connection), (4, 6, 6));
    assert_eq!(m4.protocol, NativeMultiplexProtocol::MuxCool);
    assert_eq!(m4.max_streams_per_connection, 8);

    // 3. Global limit 2 clamps default scaleUpStreams down cleanly, clamps muxCool, and rejects explicit scaleUpStreams > eff_spc.
    let global_2 = minimal_out_doc(
        json!({"maxStreamsPerConnection": 2}),
        json!([
            {"tag": "out0", "protocol": "vless", "server": {"address": "127.0.0.1", "port": 443}, "multiplex": {"enabled": true}, "settings": {"uuid": TEST_UUID}},
            {"tag": "out1", "protocol": "vmess", "server": {"address": "127.0.0.1", "port": 443}, "multiplex": {"enabled": true, "protocol": "muxCool"}, "settings": {"uuid": TEST_UUID}}
        ]),
    );
    let plan2 = parse_platform(&global_2, TunHostPlatform::Linux).unwrap();
    let v2 = match plan2.outbounds()[0].protocol() {
        OutboundProtocolPlan::Vless(v) => *v.multiplex().unwrap(),
        _ => unreachable!(),
    };
    let vm2 = match plan2.outbounds()[1].protocol() {
        OutboundProtocolPlan::Vmess(v) => *v.multiplex().expect("configured multiplex plan"),
        _ => unreachable!(),
    };
    assert_eq!((v2.max_connections, v2.scale_up_streams, v2.max_streams_per_connection), (4, 2, 2));
    assert_eq!(vm2.max_streams_per_connection, 2);

    // Reject scaleUpStreams > global maxStreamsPerConnection and muxCool with 0.
    for bad in [
        minimal_out_doc(
            json!({"maxStreamsPerConnection": 2}),
            json!([{"tag": "out0", "protocol": "vless", "server": {"address": "127.0.0.1", "port": 443}, "multiplex": {"enabled": true, "scaleUpStreams": 3}, "settings": {"uuid": TEST_UUID}}]),
        ),
        minimal_out_doc(
            json!({}),
            json!([{"tag": "out0", "protocol": "vless", "server": {"address": "127.0.0.1", "port": 443}, "multiplex": {"enabled": true, "protocol": "muxCool", "maxStreamsPerConnection": 0}, "settings": {"uuid": TEST_UUID}}]),
        ),
        minimal_out_doc(
            json!({}),
            json!([{"tag": "out0", "protocol": "vless", "server": {"address": "127.0.0.1", "port": 443}, "multiplex": {"enabled": true, "maxStreamsPerConnection": -1}, "settings": {"uuid": TEST_UUID}}]),
        ),
    ] {
        let err = parse_platform(&bad, TunHostPlatform::Linux).unwrap_err();
        assert!(
            matches!(err.kind(), ConfigErrorKind::InvalidValue { .. }),
            "expected InvalidValue, got {err}"
        );
    }
}

#[test]
fn brutal_platform_warning_respects_tun_platform_across_all_four_protocols() {
    let certs = json!([{"cert": CERT_PEM, "key": KEY_PEM}]);
    let brutal = json!({"enabled": true, "upMbps": 50, "downMbps": 100});
    let doc = json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "inbound": [
            {"tag": "vless-in", "protocol": "vless", "listen": {"address": "127.0.0.1", "port": 24101}, "security": {"type": "tls", "settings": {"certificates": certs}}, "multiplex": {"enabled": true, "brutal": brutal}, "settings": {"users": [{"uuid": TEST_UUID}]}},
            {"tag": "vmess-in", "protocol": "vmess", "listen": {"address": "127.0.0.1", "port": 24102}, "security": {"type": "tls", "settings": {"certificates": certs}}, "multiplex": {"enabled": true, "brutal": brutal}, "settings": {"users": [{"uuid": TEST_UUID}]}},
            {"tag": "trojan-in", "protocol": "trojan", "listen": {"address": "127.0.0.1", "port": 24103}, "security": {"type": "tls", "settings": {"certificates": certs}}, "multiplex": {"enabled": true, "brutal": brutal}, "settings": {"users": [{"password": "pw"}]}},
            {"tag": "ss-in", "protocol": "shadowsocks", "listen": {"address": "127.0.0.1", "port": 24104}, "multiplex": {"enabled": true, "brutal": brutal}, "settings": {"method": "aes-128-gcm", "password": "pw"}}
        ],
        "outbound": [
            {"tag": "vless-out", "protocol": "vless", "server": {"address": "127.0.0.1", "port": 24101}, "multiplex": {"enabled": true, "brutal": brutal}, "settings": {"uuid": TEST_UUID}},
            {"tag": "vmess-out", "protocol": "vmess", "server": {"address": "127.0.0.1", "port": 24102}, "multiplex": {"enabled": true, "brutal": brutal}, "settings": {"uuid": TEST_UUID}},
            {"tag": "trojan-out", "protocol": "trojan", "server": {"address": "127.0.0.1", "port": 24103}, "security": {"type": "none"}, "multiplex": {"enabled": true, "brutal": brutal}, "settings": {"password": "pw"}},
            {"tag": "ss-out", "protocol": "shadowsocks", "server": {"address": "127.0.0.1", "port": 24104}, "multiplex": {"enabled": true, "brutal": brutal}, "settings": {"method": "aes-128-gcm", "password": "pw"}}
        ],
        "route": {"final": "vless-out"}
    });

    let assert_all_brutal_state = |plan: &weneed_config_adapter::CoreConfigPlan, expect_some: bool| {
        for (i, inbound) in plan.inbounds().iter().enumerate() {
            let brutal = match inbound.protocol() {
                InboundProtocolPlan::Vless(v) => v.multiplex().unwrap().brutal,
                InboundProtocolPlan::Vmess(v) => v.multiplex().unwrap().brutal,
                InboundProtocolPlan::Trojan(t) => t.multiplex().unwrap().brutal,
                InboundProtocolPlan::Shadowsocks(s) => s.multiplex().unwrap().brutal,
                other => panic!("unexpected inbound[{i}]: {other:?}"),
            };
            assert_eq!(
                brutal.is_some(),
                expect_some,
                "inbound[{i}] brutal presence mismatch"
            );
        }
        for (i, outbound) in plan.outbounds().iter().enumerate() {
            let brutal = match outbound.protocol() {
                OutboundProtocolPlan::Vless(v) => v.multiplex().unwrap().brutal,
                OutboundProtocolPlan::Vmess(v) => v.multiplex().expect("configured multiplex plan").brutal,
                OutboundProtocolPlan::Trojan(t) => t.multiplex().expect("configured multiplex plan").brutal,
                OutboundProtocolPlan::Shadowsocks(s) => s.multiplex().unwrap().brutal,
                other => panic!("unexpected outbound[{i}]: {other:?}"),
            };
            assert_eq!(
                brutal.is_some(),
                expect_some,
                "outbound[{i}] brutal presence mismatch"
            );
        }
    };

    let linux_plan = parse_platform(&doc, TunHostPlatform::Linux).unwrap();
    assert!(
        !linux_plan
            .warnings()
            .iter()
            .any(|w| w.to_string().contains("Linux-only")),
        "Linux target platform must not emit non-Linux Brutal warning: {:?}",
        linux_plan.warnings()
    );
    assert_all_brutal_state(&linux_plan, true);

    for non_linux in [
        TunHostPlatform::Windows,
        TunHostPlatform::MacOs,
        TunHostPlatform::Android,
        TunHostPlatform::FreeBsd,
    ] {
        let plan = parse_platform(&doc, non_linux).unwrap();
        let brutal_warns: Vec<_> = plan
            .warnings()
            .iter()
            .filter(|w| w.to_string().contains("Linux-only"))
            .collect();
        assert_eq!(
            brutal_warns.len(),
            8,
            "expected 4 inbound + 4 outbound brutal platform warnings for {non_linux:?}, got {brutal_warns:?}"
        );
        assert_all_brutal_state(&plan, false);
    }
}
