// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::*;
use weneed_config_adapter::{CoreConfigPlan, StreamSecurityPlan, parse_native_config_json};

const ID: &str = "00112233-4455-6677-8899-aabbccddeeff";

pub(crate) fn h3_core(host: &str) -> Result<CoreConfigPlan, weneed_config_adapter::ConfigError> {
    let mut xhttp = serde_json::json!({
        "httpVersion": "h3",
        "mode": "packet-up",
        "path": "/api"
    });
    if !host.is_empty() {
        xhttp["host"] = serde_json::json!(host);
    }
    parse_native_config_json(
        &serde_json::json!({
            "general": {"schema": {"major": 1, "minor": 0}},
            "inbound": [{
                "tag": "local",
                "protocol": "socks",
                "listen": {"address": "127.0.0.1", "port": 10804},
                "settings": {"versions": ["5"], "udpRelay": false}
            }],
            "outbound": [{
                "tag": "h3-proxy",
                "protocol": "vless",
                "server": {"address": "edge.example", "port": 8443},
                "settings": {"uuid": ID},
                "security": {
                    "type": "tls",
                    "settings": {"serverName": "tls.example", "alpn": ["h3"]}
                },
                "transport": {"type": "xhttp", "settings": xhttp}
            }],
            "route": {"final": "h3-proxy"}
        })
        .to_string(),
    )
}

fn skeleton() -> H3OutboundSkeleton {
    let core = h3_core("").unwrap();
    let StreamSecurityPlan::Tls(tls) = core.outbounds()[0].stream().unwrap().security() else {
        panic!("expected TLS security");
    };
    tls.clone().into_h3_outbound().unwrap()
}

fn plan_from_outbound(host: &str) -> H3ClientEndpointPlan {
    let core = h3_core(host).unwrap();
    let outbound = &core.outbounds()[0];
    let weneed_config_adapter::OutboundProtocolPlan::Vless(vless) = outbound.protocol() else {
        panic!("fixture must be vless");
    };
    let stream = outbound.stream().expect("XHTTP stream");
    let (address, _) = vless.endpoint().network().expect("H3 network endpoint");
    H3ClientEndpointPlan::from_h3_outbound_address(
        &skeleton(),
        stream.xhttp().expect("XHTTP carrier"),
        address,
    )
    .expect("valid H3 endpoint")
}

#[test]
fn h3_endpoint_keeps_https_uri_scheme() {
    let plan = plan_from_outbound("front.example");
    assert_eq!(plan.endpoint().scheme(), PacketHttpScheme::H3);
    assert_eq!(plan.endpoint().scheme().as_str(), "https");
    assert_eq!(plan.endpoint().authority(), "front.example");
    assert_eq!(plan.authority(), "front.example");
    assert_eq!(plan.server_name(), "tls.example");
}

#[test]
fn h3_authority_falls_back_to_server_name() {
    let plan = plan_from_outbound("");
    assert_eq!(plan.authority(), "tls.example");
    assert_eq!(plan.endpoint().authority(), "tls.example");
}

#[test]
fn h3_endpoint_rejects_invalid_authority() {
    assert!(h3_core("bad/host").is_err());
}

#[test]
fn h3_authority_brackets_bare_ipv6_literals() {
    let core = weneed_config_adapter::parse_native_config_json(
        &serde_json::json!({
            "general": {"schema": {"major": 1, "minor": 0}},
            "inbound": [{
                "tag": "in-xhttp",
                "protocol": "vless",
                "listen": {"address": "127.0.0.1", "port": 10803},
                "settings": {"users": [{"uuid": "00112233-4455-6677-8899-aabbccddeeff"}]},
                "transport": {"type": "xhttp", "settings": {"path": "/xhttp/"}}
            }],
            "outbound": [{"tag": "direct", "protocol": "direct"}],
            "route": {"final": "direct"}
        })
        .to_string(),
    )
    .unwrap();
    let plan = core.inbounds()[0].stream().unwrap().xhttp().unwrap();
    let v6_dest =
        weneed_config_adapter::AddressPlan::Ip(std::net::IpAddr::V6(std::net::Ipv6Addr::LOCALHOST));
    assert_eq!(h3_authority(plan, "", &v6_dest), "[::1]");
    assert_eq!(h3_authority(plan, "::1", &v6_dest), "[::1]");
    assert_eq!(h3_authority(plan, "cdn.example", &v6_dest), "cdn.example");
}

#[cfg(feature = "transport-xhttp-h3")]
#[test]
fn native_h3_transport_config_fallback_writes_effective_quic_windows() {
    let core = parse_native_config_json(
        &serde_json::json!({
            "general": {"schema": {"major": 1, "minor": 0}},
            "inbound": [{
                "tag": "in-xhttp",
                "protocol": "vless",
                "listen": {"address": "127.0.0.1", "port": 10805},
                "settings": {"users": [{"uuid": ID}]},
                "transport": {"type": "xhttp", "settings": {"mode": "packet-up", "path": "/api"}}
            }],
            "outbound": [{"tag": "direct", "protocol": "direct"}],
            "route": {"final": "direct"}
        })
        .to_string(),
    )
    .unwrap();
    let xhttp = core.inbounds()[0].stream().unwrap().xhttp().unwrap();
    assert!(xhttp.native_quic().is_none());

    let limits = weneed_config_adapter::GeneralQuicLimits {
        max_memory_bytes: 64 * 1024 * 1024,
        receive_window_bytes: 1_024_000,
        send_window_bytes: 768_000,
        stream_receive_window_bytes: 512_000,
    };
    let (transport, cost) = native_h3_transport_config(
        xhttp,
        weneed_config_adapter::NativeQuicGeneralPlan::default(),
        limits,
    );
    assert_eq!(
        cost,
        weneed_quic_transport::QuicMemoryBudget::connection_cost(1_024_000, 768_000)
    );
    let debug = format!("{transport:?}");
    assert!(
        debug.contains("stream_receive_window: 512000"),
        "expected capped stream_receive_window in TransportConfig debug: {debug}"
    );
    assert!(
        debug.contains("max_stream_receive_window: Some(512000)"),
        "expected capped max_stream_receive_window in TransportConfig debug: {debug}"
    );
    assert!(
        debug.contains("receive_window: 1024000"),
        "expected capped receive_window in TransportConfig debug: {debug}"
    );
    assert!(
        debug.contains("max_receive_window: Some(1024000)"),
        "expected capped max_receive_window in TransportConfig debug: {debug}"
    );
    assert!(
        debug.contains("send_window: 768000"),
        "expected capped send_window in TransportConfig debug: {debug}"
    );

    // Without global caps, fallback H3 client uses unified 8 MiB / 20 MiB defaults.
    let (default_transport, default_cost) = native_h3_transport_config(
        xhttp,
        weneed_config_adapter::NativeQuicGeneralPlan::default(),
        weneed_config_adapter::GeneralQuicLimits::default(),
    );
    assert_eq!(
        default_cost,
        weneed_quic_transport::QuicMemoryBudget::connection_cost(20_971_520, 10_485_760)
    );
    let default_debug = format!("{default_transport:?}");
    assert!(default_debug.contains("send_window: 10485760"), "{default_debug}");
    assert!(default_debug.contains("datagram_receive_buffer_size: None"), "{default_debug}");
    assert!(default_debug.contains("datagram_send_buffer_size: 0"), "{default_debug}");
    assert!(default_debug.contains("stream_receive_window: 8388608"), "{default_debug}");
    assert!(
        default_debug.contains("max_stream_receive_window: Some(8388608)"),
        "{default_debug}"
    );
    assert!(default_debug.contains("receive_window: 20971520"), "{default_debug}");
    assert!(
        default_debug.contains("max_receive_window: Some(20971520)"),
        "{default_debug}"
    );
}
