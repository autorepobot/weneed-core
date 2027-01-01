// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Compare advertised choices to ordinary native parsing. No sockets or DNS are used.
use super::{Carrier, Constraint, INBOUNDS, OUTBOUNDS, Requirement};
use crate::{TunHostPlatform, parse_native_config_json};
use serde_json::{Value, json};

fn carrier(name: &str) -> &'static Carrier {
    let vless = OUTBOUNDS
        .iter()
        .find(|entry| entry.name == "vless")
        .expect("VLESS");
    vless
        .carriers
        .iter()
        .find(|item| item.name == name)
        .expect("transport")
}

fn config(network: &str, settings: &Value, security: &str) -> Value {
    json!({
        "general":{"schema":{"major":1, "minor":0}},
        "inbound":[{"tag":"entry","protocol":"socks",
            "listen":{"address":"127.0.0.1","port":10808},
            "settings":{"versions":["5"],"udpRelay":false}}],
        "outbound":[{"tag":"leaf","protocol":"vless",
            "server":{"address":"127.0.0.1","port":443},
            "transport":{"type":network,"settings":settings},
            "security":security_object(security),
            "settings":{"uuid":"11111111-2222-3333-4444-555555555555"}}],
        "route":{"final":"leaf"}
    })
}

fn security_object(name: &str) -> Value {
    match name {
        "none" => json!({"type":"none"}),
        "tls" => json!({"type":"tls","settings":{"serverName":"unit.example"}}),
        "reality" => json!({"type":"reality","settings":{
            "serverName":"unit.example","publicKey":"A".repeat(43),"shortId":"0102030405060708"
        }}),
        _ => panic!("unexpected security kind {name}"),
    }
}

fn expect_result(document: &Value, expected: bool) {
    let parsed = parse_native_config_json(&document.to_string());
    assert_eq!(
        parsed.is_ok(),
        expected,
        "unexpected plan: {document}; error: {:?}",
        parsed.err()
    );
}

#[test]
fn xhttp_version_constraints_match_both_legs_of_the_parser() {
    let options = carrier("xhttp").conditions(false);
    let mut checked = 0;
    for (selector, field, split) in [
        ("transport.settings.httpVersion", "security.type", false),
        (
            "transport.settings.download.httpVersion",
            "transport.settings.download.security.type",
            true,
        ),
    ] {
        for version in ["auto", "h1", "h2", "h3"] {
            let entry = options
                .iter()
                .find(|item| {
                    item.when_field == selector && item.when_value == version && item.field == field
                })
                .expect("each XHTTP version has a declaration");
            let enabled = version != "h3" || cfg!(feature = "experimental-h3");
            assert_eq!(entry.requirement == Requirement::XhttpH3, version == "h3");
            let allowed = entry.constraint.values();
            if version == "h3" {
                assert_eq!(allowed, ["tls"]);
            }
            for kind in ["none", "tls", "reality"] {
                let settings = if split {
                    json!({"path":"/","mode":"stream-up","httpVersion":"h2",
                        "download":{"httpVersion":version,"security":security_object(kind)}})
                } else {
                    json!({"path":"/","mode":"packet-up","httpVersion":version})
                };
                let data = config("xhttp", &settings, if split { "tls" } else { kind });
                expect_result(&data, enabled && allowed.contains(&kind));
                checked += 1;
            }
        }
    }
    assert_eq!(checked, 24);
}

#[test]
fn upload_modes_packet_settings_and_download_dependencies_match() {
    let conditions = carrier("xhttp").conditions(false);
    for (key, selector) in [
        ("download", "transport.settings.download"),
        ("packetUp", "transport.settings.packetUp"),
    ] {
        let modes = conditions
            .iter()
            .find(|entry| entry.field == "transport.settings.mode" && entry.when_field == selector)
            .expect("mode restriction")
            .constraint
            .values();
        for mode in ["packet-up", "stream-up", "stream-one"] {
            let mut settings = json!({"httpVersion":"h2","path":"/","mode":mode});
            settings[key] = json!({});
            expect_result(&config("xhttp", &settings, "tls"), modes.contains(&mode));
        }
    }
    let inbound = carrier("xhttp").conditions(true);
    assert!(
        inbound
            .iter()
            .any(|r| r.field == "transport.settings.download"
                && r.constraint == Constraint::Forbidden)
    );
    assert!(
        !inbound
            .iter()
            .any(|r| r.when_field == "transport.settings.httpVersion")
    );
    assert!(inbound.iter().any(|r| r.when_value == "h3"
        && r.field == "security.type"
        && r.constraint.values() == ["tls"]));
}

#[test]
fn platform_allow_lists_are_shared_with_transparent_listener_checks() {
    use TunHostPlatform::{Android, FreeBsd, Ios, Linux, MacOs, Other, Windows};
    for (name, valid) in [
        ("tproxy", &[Linux, Android][..]),
        ("redirect", &[Linux, Android, MacOs, FreeBsd][..]),
    ] {
        let choice = INBOUNDS
            .iter()
            .find(|v| v.name == name)
            .expect("transparent input");
        assert_eq!(choice.requirement.platforms(), valid);
        for os in [Linux, Android, FreeBsd, Ios, MacOs, Other, Windows] {
            assert_eq!(choice.requirement.allowed_on(os), valid.contains(&os));
        }
    }
}

#[test]
fn independent_and_main_quic_options_need_the_same_http_version() {
    let conditions = carrier("xhttp").conditions(false);
    for (field, split) in [
        ("transport.settings.quic", false),
        ("transport.settings.download.quic", true),
    ] {
        let rule = conditions
            .iter()
            .find(|rule| rule.when_field == field)
            .expect("QUIC choice");
        assert_eq!(rule.requirement, Requirement::XhttpH3);
        assert_eq!(rule.constraint.values(), ["h3"]);
        for version in ["h1", "h2", "h3"] {
            let mut settings = json!({"path":"/","mode":"stream-up","httpVersion":"h2"});
            let options = json!({"httpVersion":version,"quic":{}});
            if split {
                settings["download"] = options;
            } else {
                settings["httpVersion"] = json!(version);
                settings["quic"] = json!({});
            }
            let expected =
                cfg!(feature = "experimental-h3") && rule.constraint.values().contains(&version);
            expect_result(&config("xhttp", &settings, "tls"), expected);
        }
    }
}

#[test]
fn explicit_mkcp_encryption_and_header_options_match_their_constraints() {
    let conditions = carrier("mkcp").conditions(false);
    let schemes = conditions
        .iter()
        .find(|entry| entry.field == "transport.settings.packetEncryption")
        .expect("cipher choices")
        .constraint
        .values();
    for scheme in schemes {
        let required = conditions.iter().any(|item| {
            item.field == "transport.settings.seed"
                && item.constraint == Constraint::Required
                && item.when_value == *scheme
        });
        for include in [false, true] {
            let mut settings = json!({"packetEncryption":scheme});
            if include {
                settings["seed"] = json!("synthetic-value");
            }
            expect_result(&config("mkcp", &settings, "none"), required == include);
        }
    }
    let rules = carrier("tcp").conditions(false);
    let header = rules
        .iter()
        .find(|rule| rule.when_value == "http")
        .expect("HTTP header");
    for security in ["none", "tls", "reality"] {
        let settings = json!({"header":{"type":"http"}});
        expect_result(
            &config("tcp", &settings, security),
            header.constraint.values().contains(&security),
        );
    }
}

#[test]
fn key_requirements_and_builtin_transport_choices_are_not_interchangeable() {
    let rules = carrier("quic").conditions(false);
    for cipher in ["none", "aes-128-gcm", "chacha20-poly1305"] {
        let entry = rules
            .iter()
            .find(|r| r.field == "transport.settings.key" && r.when_value == cipher)
            .expect("key constraint");
        for key in [false, true] {
            let mut settings = json!({"packetEncryption":cipher});
            if key {
                settings["key"] = json!("local-test-data");
            }
            expect_result(
                &config("quic", &settings, "tls"),
                key == (entry.constraint == Constraint::Required),
            );
        }
    }
    let tuic = OUTBOUNDS
        .iter()
        .find(|v| v.name == "tuic")
        .expect("built-in QUIC");
    assert!(tuic.built_in);
    assert_eq!(tuic.carriers.len(), 1);
    assert_eq!(tuic.carriers[0].security, ["tls"]);
    assert_eq!(carrier("ws").security, ["none", "tls", "reality"]);
    assert_eq!(carrier("mkcp").security, ["none", "tls"]);
}
