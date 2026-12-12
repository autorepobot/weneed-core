// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use base64ct::{Base64, Encoding};
use serde_json::{Value, json};
use weneed_config_adapter::{
    ConfigErrorKind, NativeTunStack, TunHostPlatform, WireguardTcpCongestion,
    derive_x25519_public_key, parse_native_config_json, parse_native_config_json_for_platform,
};

fn test_keys() -> (String, String) {
    let mut local_secret = [0x11u8; 32];
    local_secret[0] = 0x20;
    let mut peer_secret = [0x22u8; 32];
    peer_secret[0] = 0x30;
    let peer_public = derive_x25519_public_key(&peer_secret);
    (
        Base64::encode_string(&local_secret),
        Base64::encode_string(&peer_public),
    )
}

fn build_wg_doc(
    stack: Option<&str>,
    tcp_congestion: Option<Value>,
    accept_inbound: bool,
    with_amnezia: bool,
) -> Value {
    let (sk_local, pk_peer) = test_keys();
    let mut peer = json!({
        "publicKey": pk_peer,
        "allowedIps": if accept_inbound { json!(["10.90.0.2/32"]) } else { json!(["0.0.0.0/0"]) }
    });
    if !accept_inbound {
        peer["endpoint"] = json!({ "address": "198.51.100.1", "port": 51820 });
    }
    let mut settings = json!({
        "privateKey": sk_local,
        "address": [if accept_inbound { "10.90.0.1/24" } else { "10.90.0.2/24" }],
        "peers": [peer]
    });
    if accept_inbound {
        settings["acceptInbound"] = json!(true);
        settings["listen"] = json!([{ "address": "127.0.0.1", "port": 51891 }]);
    }
    if let Some(stack_val) = stack {
        settings["stack"] = json!(stack_val);
    }
    if let Some(cc_val) = tcp_congestion {
        settings["tcpCongestion"] = cc_val;
    }
    if with_amnezia {
        settings["amnezia"] = json!({
            "junk": { "count": 3, "minBytes": 20, "maxBytes": 40 }
        });
    }
    json!({
        "general": { "schema": { "major": 1, "minor": 0 } },
        "endpoints": [{
            "tag": "wg-s19",
            "type": "wireguard",
            "settings": settings
        }],
        "outbound": [{ "tag": "direct", "protocol": "direct" }],
        "route": { "final": "direct" }
    })
}

#[test]
fn wireguard_tcp_congestion_defaults_and_valid_values() -> Result<(), Box<dyn std::error::Error>>
{
    assert_eq!(
        WireguardTcpCongestion::default(),
        WireguardTcpCongestion::Bbr
    );
    assert_eq!(WireguardTcpCongestion::Bbr.as_str(), "bbr");
    assert_eq!(WireguardTcpCongestion::Cubic.as_str(), "cubic");

    // Outbound client, inbound server, and AmneziaWG: omitted defaults to BBR on stack=weneed.
    for (accept_inbound, with_amnezia) in [(false, false), (true, false), (false, true)] {
        let plan = parse_native_config_json(
            &build_wg_doc(None, None, accept_inbound, with_amnezia).to_string(),
        )?;
        let ep = plan
            .wireguard_endpoints()
            .next()
            .ok_or("missing wireguard endpoint")?;
        assert_eq!(ep.stack(), NativeTunStack::Weneed);
        assert_eq!(ep.tcp_congestion(), WireguardTcpCongestion::Bbr);
        assert_eq!(ep.settings.tcp_congestion, WireguardTcpCongestion::Bbr);
    }

    // Explicit "bbr" and "cubic" with omitted or explicit "weneed" stack (both outbound & inbound).
    for stack in [None, Some("weneed")] {
        for (raw, expected) in [
            ("bbr", WireguardTcpCongestion::Bbr),
            ("cubic", WireguardTcpCongestion::Cubic),
        ] {
            for accept_inbound in [false, true] {
                let doc = build_wg_doc(stack, Some(json!(raw)), accept_inbound, false);
                let plan = parse_native_config_json(&doc.to_string())?;
                let ep = plan
                    .wireguard_endpoints()
                    .next()
                    .ok_or("missing wireguard endpoint")?;
                assert_eq!(ep.stack(), NativeTunStack::Weneed);
                assert_eq!(ep.tcp_congestion(), expected);
                assert_eq!(ep.settings.tcp_congestion, expected);
                assert_eq!(ep.tcp_congestion().as_str(), raw);
            }
        }
    }

    // stack: "smoltcp" with omitted tcpCongestion remains valid (tcpCongestion ignored by smoltcp).
    let smol_plan =
        parse_native_config_json(&build_wg_doc(Some("smoltcp"), None, false, false).to_string())?;
    let smol_ep = smol_plan
        .wireguard_endpoints()
        .next()
        .ok_or("missing smoltcp wireguard endpoint")?;
    assert_eq!(smol_ep.stack(), NativeTunStack::Smoltcp);
    assert_eq!(smol_ep.tcp_congestion(), WireguardTcpCongestion::Bbr);

    Ok(())
}

#[test]
fn wireguard_tcp_congestion_rejects_invalid_values_and_types() {
    for invalid_str in [
        "localNoControl",
        "local_no_control",
        "reno",
        "brutal",
        "",
        "BBR",
        "CUBIC",
        "bbr2",
        "auto",
    ] {
        let doc = build_wg_doc(Some("weneed"), Some(json!(invalid_str)), false, false);
        let res = parse_native_config_json(&doc.to_string());
        assert!(
            res.is_err(),
            "invalid tcpCongestion={invalid_str:?} must be rejected fail-closed"
        );
        if let Err(err) = res {
            assert_eq!(err.path(), "$.endpoints[0].settings.tcpCongestion");
            let msg = err.to_string();
            assert!(
                msg.contains("bbr") && msg.contains("cubic"),
                "error for {invalid_str:?} must mention \"bbr\" and \"cubic\", got: {msg}"
            );
        }
    }

    for non_string in [json!(null), json!(true), json!(1), json!({}), json!(["bbr"])] {
        let doc = build_wg_doc(Some("weneed"), Some(non_string.clone()), false, false);
        let res = parse_native_config_json(&doc.to_string());
        assert!(
            res.is_err(),
            "non-string tcpCongestion={non_string} must be rejected fail-closed"
        );
        if let Err(err) = res {
            assert_eq!(err.path(), "$.endpoints[0].settings.tcpCongestion");
            assert_eq!(err.kind(), &ConfigErrorKind::WrongType { expected: "string" });
        }
    }
}

#[test]
fn wireguard_tcp_congestion_rejects_smoltcp_coupling() {
    for explicit in ["bbr", "cubic"] {
        for accept_inbound in [false, true] {
            let doc = build_wg_doc(Some("smoltcp"), Some(json!(explicit)), accept_inbound, false);
            let res = parse_native_config_json(&doc.to_string());
            assert!(
                res.is_err(),
                "explicit tcpCongestion={explicit:?} with stack=smoltcp must fail closed"
            );
            if let Err(err) = res {
                assert_eq!(err.path(), "$.endpoints[0].settings.tcpCongestion");
                let msg = err.to_string();
                assert!(
                    msg.contains("weneed") && msg.contains("smoltcp"),
                    "coupling error must mention weneed and smoltcp, got: {msg}"
                );
            }
        }
    }
}

#[test]
fn tun_settings_rejects_tcp_congestion_and_congestion_fields_fail_closed() {
    let base_tun = |extra_key: &str, extra_val: Value| {
        let mut settings = json!({
            "address": ["172.19.0.1/30"],
            "route": { "autoRoute": false }
        });
        settings[extra_key] = extra_val;
        json!({
            "general": { "schema": { "major": 1, "minor": 0 } },
            "inbound": [{
                "tag": "tun-in",
                "protocol": "tun",
                "settings": settings
            }],
            "outbound": [{ "tag": "direct", "protocol": "direct" }],
            "route": { "final": "direct" }
        })
    };

    for (key, val) in [
        ("tcpCongestion", json!("bbr")),
        ("tcpCongestion", json!("cubic")),
        ("tcpCongestion", json!("localNoControl")),
        ("congestion", json!({ "type": "bbr" })),
    ] {
        let doc = base_tun(key, val);
        let res = parse_native_config_json_for_platform(
            &doc.to_string(),
            None,
            TunHostPlatform::Linux,
        );
        assert!(
            res.is_err(),
            "TUN inbound settings must reject unknown field {key:?} fail-closed"
        );
        if let Err(err) = res {
            assert_eq!(
                err.kind(),
                &ConfigErrorKind::UnsupportedField {
                    field: key.to_owned()
                }
            );
        }
    }
}
