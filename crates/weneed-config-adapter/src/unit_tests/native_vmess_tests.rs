// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::*;
use crate::{
    OutboundProtocolPlan, TunHostPlatform, parse_native_config_json,
    parse_native_config_json_for_platform,
};

const UUID1: &str = "11111111-2222-4333-8444-555555555555";
const UUID2: &str = "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee";

fn wrap_config(inbounds: &str, outbounds: &str, route: &str) -> String {
    format!(
        r#"{{
            "general": {{"schema": {{"major": 1, "minor": 0}}}},
            "inbound": {inbounds},
            "outbound": {outbounds},
            "route": {route}
        }}"#
    )
}

#[test]
fn vmess_inbound_defaults_and_validations() {
    let cfg = wrap_config(
        r#"[{"tag":"vm-in","protocol":"vmess","listen":{"address":"127.0.0.1","port":10086}}]"#,
        r#"[{"tag":"direct","protocol":"direct"}]"#,
        r#"{"final":"direct"}"#,
    );
    let plan = parse_native_config_json(&cfg).unwrap();
    let vm = plan.inbounds()[0].vmess().unwrap();
    assert_eq!(vm.cipher_policy(), VmessInboundCipherPolicy::Auto);
    assert!(vm.udp_relay());
    assert_eq!(vm.max_replays(), DEFAULT_VMESS_MAX_REPLAYS);
    assert!(matches!(vm.users(), []));
    assert!(plan.warnings().iter().any(|w| {
        w.path == "$.inbound[0].settings.users" && w.message.contains("no accounts")
    }));

    // Legacy alterId / fallbacks / settings.tls / invalid maxReplays / bad cipherPolicy rejected.
    for (bad_in, expected_substr) in [
        (
            r#"[{"tag":"vm-in","protocol":"vmess","listen":{"address":"127.0.0.1","port":10086},"fallbacks":[{"dest":"127.0.0.1:80"}]}]"#,
            "fallbacks",
        ),
        (
            r#"[{"tag":"vm-in","protocol":"vmess","listen":{"address":"127.0.0.1","port":10086},"settings":{"tls":{}}}]"#,
            "settings.tls",
        ),
        (
            r#"[{"tag":"vm-in","protocol":"vmess","listen":{"address":"127.0.0.1","port":10086},"settings":{"alterId":0}}]"#,
            "alterId",
        ),
        (
            r#"[{"tag":"vm-in","protocol":"vmess","listen":{"address":"127.0.0.1","port":10086},"settings":{"limits":{"maxReplays":0}}}]"#,
            "maxReplays",
        ),
        (
            r#"[{"tag":"vm-in","protocol":"vmess","listen":{"address":"127.0.0.1","port":10086},"settings":{"cipherPolicy":"aes-128-cfb"}}]"#,
            "cipherPolicy",
        ),
    ] {
        let err = parse_native_config_json(&wrap_config(
            bad_in,
            r#"[{"tag":"direct","protocol":"direct"}]"#,
            r#"{"final":"direct"}"#,
        ))
        .unwrap_err();
        assert!(
            err.to_string().contains(expected_substr),
            "err={err}, expected={expected_substr}"
        );
    }
}

#[test]
fn vmess_inbound_users_dedup_name_guard_and_account_id() {
    let dup = wrap_config(
        &format!(
            r#"[{{"tag":"vm-in","protocol":"vmess","listen":{{"address":"127.0.0.1","port":10086}},"settings":{{"users":[{{"uuid":"{UUID1}","name":"a"}},{{"uuid":"{}"}}]}}}}]"#,
            UUID1.replace('-', "").to_ascii_uppercase()
        ),
        r#"[{"tag":"direct","protocol":"direct"}]"#,
        r#"{"final":"direct"}"#,
    );
    assert!(parse_native_config_json(&dup).unwrap_err().to_string().contains("duplicate"));

    let name_collide = wrap_config(
        &format!(
            r#"[{{"tag":"vm-in","protocol":"vmess","listen":{{"address":"127.0.0.1","port":10086}},"settings":{{"users":[{{"uuid":"{UUID1}","name":"{UUID2}"}},{{"uuid":"{UUID2}"}}]}}}}]"#
        ),
        r#"[{"tag":"direct","protocol":"direct"}]"#,
        r#"{"final":"direct"}"#,
    );
    assert!(
        parse_native_config_json(&name_collide)
            .unwrap_err()
            .to_string()
            .contains("matches another account")
    );

    let valid = wrap_config(
        r#"[{"tag":"vm-in","protocol":"vmess","listen":{"address":"127.0.0.1","port":10086},"settings":{"cipherPolicy":"aeadOnly","udpRelay":false,"limits":{"maxReplays":128},"users":[{"uuid":"alice-token","name":"alice"}]}},{"tag":"dir-in","protocol":"direct","listen":{"address":"127.0.0.1","port":10085}}]"#,
        r#"[{"tag":"direct","protocol":"direct"}]"#,
        r#"{"rules":[{"when":{"all":[{"inboundProtocol":["vmess"]},{"inboundUser":["alice"]}]},"action":{"type":"route","outbound":"direct"}}],"final":"direct"}"#,
    );
    let plan = parse_native_config_json(&valid).unwrap();
    let vm = plan.inbounds()[0].vmess().unwrap();
    assert_eq!(vm.cipher_policy(), VmessInboundCipherPolicy::AeadOnly);
    assert!(!vm.udp_relay());
    assert_eq!(vm.max_replays(), 128);
    assert!(vm.users()[0].account_id().starts_with("vmess:"));
    assert_eq!(vm.users()[0].account_id().len(), 6 + 12);
    let user_debug = format!("{:?}", vm.users()[0]);
    assert!(user_debug.contains("vmess:"));
    assert!(!user_debug.contains("alice-token"));
    assert!(!format!("{vm:?}").contains("alice-token"));
    assert!(plan.warnings().iter().any(|w| w.message.contains("UUIDv5")));
}

#[test]
fn vmess_outbound_ciphers_padding_auth_len_and_udp_options() {
    let cfg = wrap_config(
        r#"[{"tag":"socks-in","protocol":"socks","listen":{"address":"127.0.0.1","port":1080},"settings":{"udpRelay":false}}]"#,
        &format!(
            r#"[
                {{"tag":"vm-default","protocol":"vmess","server":{{"address":"127.0.0.1","port":10086}},"settings":{{"uuid":"{UUID1}"}}}},
                {{"tag":"vm-legacy","protocol":"vmess","server":{{"address":"127.0.0.1","port":10087}},"settings":{{"uuid":"{UUID1}","cipher":"chacha20-poly1305","authenticatedLength":"legacy","udpEncoding":"xudp","xudpMux":{{"enabled":true,"maxSessionsPerConnection":4}}}}}},
                {{"tag":"vm-strict","protocol":"vmess","server":{{"address":"127.0.0.1","port":10088}},"settings":{{"uuid":"{UUID1}","authenticatedLength":"strict","udpEncoding":"packetAddr"}}}},
                {{"tag":"vm-zero","protocol":"vmess","server":{{"address":"127.0.0.1","port":10089}},"settings":{{"uuid":"{UUID1}","cipher":"zero","tcpRelay":true,"udpRelay":false}}}},
                {{"tag":"vm-muxcool","protocol":"vmess","server":{{"address":"127.0.0.1","port":10090}},"settings":{{"uuid":"{UUID1}"}},"multiplex":{{"enabled":true,"protocol":"muxCool","onlyTcp":true}}}}
            ]"#
        ),
        r#"{"final":"vm-default"}"#,
    );
    let plan = parse_native_config_json(&cfg).unwrap();
    let OutboundProtocolPlan::Vmess(o0) = plan.outbounds()[0].protocol() else { panic!() };
    assert_eq!(o0.cipher(), VmessOutboundCipher::Auto);
    assert!(o0.global_padding());
    assert_eq!(o0.authenticated_length(), VmessAuthLengthPlan::Off);
    assert_eq!(o0.udp_encoding(), crate::VlessUdpEncoding::Native);
    assert!(o0.tcp_relay() && o0.udp_relay());

    let OutboundProtocolPlan::Vmess(o1) = plan.outbounds()[1].protocol() else { panic!() };
    assert_eq!(o1.cipher(), VmessOutboundCipher::ChaCha20Poly1305);
    assert_eq!(o1.authenticated_length(), VmessAuthLengthPlan::Legacy);
    assert!(o1.xudp_mux().is_some_and(|m| m.enabled));
    assert!(plan.warnings().iter().any(|w| {
        w.path == "$.outbound[1].settings.authenticatedLength"
            && w.message.contains("Option = 0x10")
    }));

    let OutboundProtocolPlan::Vmess(o2) = plan.outbounds()[2].protocol() else { panic!() };
    assert_eq!(o2.authenticated_length(), VmessAuthLengthPlan::Strict);
    assert_eq!(o2.udp_encoding(), crate::VlessUdpEncoding::PacketAddr);

    let OutboundProtocolPlan::Vmess(o3) = plan.outbounds()[3].protocol() else { panic!() };
    assert_eq!(o3.cipher(), VmessOutboundCipher::Zero);
    assert!(!o3.global_padding());
    assert!(!o3.udp_relay());

    let OutboundProtocolPlan::Vmess(o4) = plan.outbounds()[4].protocol() else { panic!() };
    assert_eq!(
        o4.multiplex().expect("multiplex settings").protocol,
        crate::NativeMultiplexProtocol::MuxCool
    );

    // Error cases
    for (bad_out, needle) in [
        (
            format!(r#"[{{"tag":"v","protocol":"vmess","server":{{"address":"127.0.0.1","port":10086}},"settings":{{"uuid":"{UUID1}","cipher":"aes-128-cfb"}}}}]"#),
            "aes-128-cfb",
        ),
        (
            format!(r#"[{{"tag":"v","protocol":"vmess","server":{{"address":"127.0.0.1","port":10086}},"settings":{{"uuid":"{UUID1}","cipher":"zero","globalPadding":true}}}}]"#),
            "globalPadding",
        ),
        (
            format!(r#"[{{"tag":"v","protocol":"vmess","server":{{"address":"127.0.0.1","port":10086}},"settings":{{"uuid":"{UUID1}","authenticatedLength":true}}}}]"#),
            "authenticatedLength",
        ),
        (
            format!(r#"[{{"tag":"v","protocol":"vmess","server":{{"address":"127.0.0.1","port":10086}},"settings":{{"uuid":"{UUID1}","cipher":"none","authenticatedLength":"strict"}}}}]"#),
            "AEAD cipher",
        ),
        (
            format!(r#"[{{"tag":"v","protocol":"vmess","server":{{"address":"127.0.0.1","port":10086}},"settings":{{"uuid":"{UUID1}","tcpRelay":false,"udpRelay":false}}}}]"#),
            "both be false",
        ),
        (
            format!(r#"[{{"tag":"v","protocol":"vmess","server":{{"address":"127.0.0.1","port":10086}},"settings":{{"uuid":"{UUID1}","udpRelay":false,"udpEncoding":"xudp"}}}}]"#),
            "udpRelay enabled",
        ),
        (
            format!(r#"[{{"tag":"v","protocol":"vmess","server":{{"address":"127.0.0.1","port":10086}},"settings":{{"uuid":"{UUID1}","udpEncoding":"native","xudpMux":{{"enabled":true}}}}}}]"#),
            "udpEncoding: \"xudp\"",
        ),
    ] {
        let err = parse_native_config_json(&wrap_config(
            r#"[{"tag":"socks-in","protocol":"socks","listen":{"address":"127.0.0.1","port":1080},"settings":{"udpRelay":false}}]"#,
            &bad_out,
            r#"{"final":"v"}"#,
        ))
        .unwrap_err();
        assert!(err.to_string().contains(needle), "err={err}, needle={needle}");
    }
}

#[test]
fn vmess_public_exposure_warnings_unix_and_live_user() {
    let exposed_cfg = wrap_config(
        &format!(
            r#"[
                {{"tag":"vm-any","protocol":"vmess","listen":{{"address":"0.0.0.0","port":10086}},"settings":{{"cipherPolicy":"any","users":[{{"uuid":"{UUID1}"}}]}}}},
                {{"tag":"vm-aead","protocol":"vmess","listen":{{"address":"0.0.0.0","port":10087}},"settings":{{"cipherPolicy":"aeadOnly","users":[{{"uuid":"{UUID1}"}}]}}}}
            ]"#
        ),
        &format!(
            r#"[
                {{"tag":"out-none","protocol":"vmess","server":{{"address":"8.8.8.8","port":10086}},"settings":{{"uuid":"{UUID1}","cipher":"none"}}}},
                {{"tag":"out-aead","protocol":"vmess","server":{{"address":"example.com","port":10087}},"settings":{{"uuid":"{UUID1}"}}}}
            ]"#
        ),
        r#"{"final":"out-aead"}"#,
    );
    let plan = parse_native_config_json(&exposed_cfg).unwrap();
    assert!(plan.warnings().iter().any(|w| {
        w.path == "$.inbound[0].listen" && w.message.contains("high severity")
    }));
    assert!(plan.warnings().iter().any(|w| {
        w.path == "$.inbound[1].listen" && w.message.contains("forward secrecy")
    }));
    assert!(plan.warnings().iter().any(|w| {
        w.path == "$.outbound[0].server.address" && w.message.contains("high severity")
    }));
    assert!(plan.warnings().iter().any(|w| {
        w.path == "$.outbound[1].server.address" && w.message.contains("forward secrecy")
    }));

    // Unix sockets supported on Linux, rejected on Windows.
    let unix_cfg = wrap_config(
        &format!(
            r#"[{{"tag":"vm-u","protocol":"vmess","listen":{{"unixPath":"/tmp/vmess.sock"}},"settings":{{"users":[{{"uuid":"{UUID1}"}}]}}}}]"#
        ),
        &format!(
            r#"[{{"tag":"out-u","protocol":"vmess","server":{{"unixPath":"/tmp/vmess.sock"}},"transport":{{"type":"http"}},"settings":{{"uuid":"{UUID1}"}}}}]"#
        ),
        r#"{"final":"out-u"}"#,
    );
    let linux =
        parse_native_config_json_for_platform(&unix_cfg, None, TunHostPlatform::Linux).unwrap();
    let inbound = &linux.inbounds()[0];
    assert!(inbound.vmess().is_some());
    assert_eq!(inbound.unix_listeners().len(), 1);
    let socket = inbound.unix_listeners().first().expect("Unix listener");
    assert_eq!((socket.path(), socket.mode()), ("/tmp/vmess.sock", None));
    let OutboundProtocolPlan::Vmess(vm_out) = linux.outbounds()[0].protocol() else { panic!() };
    assert_eq!(vm_out.endpoint().unix_path(), Some("/tmp/vmess.sock"));
    assert!(
        parse_native_config_json_for_platform(&unix_cfg, None, TunHostPlatform::Windows)
            .is_err()
    );

    // sniRouter targeting VMess without TLS/REALITY fails; with TLS passes.
    let bad_sni = wrap_config(
        &format!(
            r#"[
                {{"tag":"sni","protocol":"sniRouter","listen":{{"address":"127.0.0.1","port":10443}},"settings":{{"rules":[{{"sni":["vm.example"],"inbound":"vm-target"}}]}}}},
                {{"tag":"vm-target","protocol":"vmess","settings":{{"users":[{{"uuid":"{UUID1}"}}]}}}}
            ]"#
        ),
        r#"[{"tag":"direct","protocol":"direct"}]"#,
        r#"{"final":"direct"}"#,
    );
    assert!(parse_native_config_json(&bad_sni).is_err());

    // Live user validation
    let validated = validate_vmess_live_user(
        &VmessLiveUserInput {
            raw_uuid: UUID1,
            name: "bob",
            flow: None,
            enabled: true,
            not_before_unix_ms: None,
            expires_at_unix_ms: None,
            policy: None,
        },
        &[],
        &NativeConnectionPolicyPlan::default(),
    )
    .unwrap();
    assert!(validated.account_id.starts_with("vmess:"));
    assert!(validate_vmess_live_user(
        &VmessLiveUserInput {
            raw_uuid: UUID2,
            name: "bad-flow",
            flow: Some("vision"),
            enabled: true,
            not_before_unix_ms: None,
            expires_at_unix_ms: None,
            policy: None,
        },
        &[validated.id],
        &NativeConnectionPolicyPlan::default(),
    )
    .is_err());
}
