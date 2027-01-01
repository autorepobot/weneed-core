// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::{FIELD, IcmpEchoLimit};
use crate::{
    CoreConfigPlan, TunHostPlatform, parse_native_config_json,
    parse_native_config_json_for_platform,
};
use base64ct::{Base64, Encoding};
use serde_json::{Value, json};

fn config() -> Value {
    json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "outbound": [{"tag": "d", "protocol": "direct"}],
        "endpoints": [{
            "tag": "edge",
            "type": "wireguard",
            "settings": {
                "privateKey": Base64::encode_string(&[11; 32]),
                "address": ["10.77.0.1/24"],
                "acceptInbound": true,
                "peers": [{
                    "publicKey": Base64::encode_string(&crate::derive_x25519_public_key(&[23; 32])),
                    "allowedIps": ["10.77.0.2/32"],
                    "endpoint": {"address": "127.0.0.1", "port": 10001}
                }]
            }
        }],
        "route": {"final": "d"}
    })
}

fn limits(plan: &CoreConfigPlan) -> (u32, u32, Option<u32>) {
    let ep = plan.endpoints()[0].wireguard();
    let peer = &ep.settings.peers[0];
    (
        plan.limits().max_icmp_echo_tasks.get(),
        ep.settings.max_icmp_echo_tasks.get(),
        plan.connection_policy()
            .inbound_values(ep.policy.as_deref(), peer.control.policy.as_deref())
            .max_icmp_echo_tasks
            .map(IcmpEchoLimit::get),
    )
}

#[test]
fn omitted_zero_and_explicit_values_have_identical_meaning_on_every_parser_target() {
    for platform in [
        TunHostPlatform::Windows,
        TunHostPlatform::Linux,
        TunHostPlatform::MacOs,
        TunHostPlatform::FreeBsd,
        TunHostPlatform::Android,
        TunHostPlatform::Ios,
    ] {
        let mut value = config();
        let parse = |input: &Value| {
            parse_native_config_json_for_platform(&input.to_string(), None, platform)
                .expect("native echo limits")
        };
        assert_eq!(limits(&parse(&value)), (256, 128, None));
        value["general"]["limits"] = json!({"maxUdpSessions": 2});
        assert_eq!(limits(&parse(&value)), (256, 128, None));
        for (cap, expected) in [
            (0, (256, 128, None)),
            (1, (1, 1, Some(1))),
            (1024, (1024, 1024, Some(1024))),
        ] {
            value["general"]["limits"][FIELD] = json!(cap);
            value["endpoints"][0]["settings"][FIELD] = json!(cap);
            value["general"]["connectionPolicy"][FIELD] = json!(cap);
            let plan = parse(&value);
            assert_eq!(limits(&plan), expected);
            assert_eq!(plan.limits().max_udp_sessions, 2);
        }
    }
}

#[test]
fn account_profile_precedes_endpoint_policy_and_zero_removes_only_the_peer_limit() {
    let mut value = config();
    value["general"]["limits"][FIELD] = json!(20);
    value["endpoints"][0]["settings"][FIELD] = json!(24);
    value["general"]["connectionPolicy"] = json!({
        "maxIcmpEchoTasks": 9,
        "profiles": {
            "site": {"maxIcmpEchoTasks": 7},
            "restricted": {"maxIcmpEchoTasks": 2},
            "inherit": {},
            "unrestricted": {"maxIcmpEchoTasks": 0}
        }
    });
    value["endpoints"][0]["policy"] = json!("site");
    let parse =
        |input: &Value| parse_native_config_json(&input.to_string()).expect("policy profiles");
    assert_eq!(limits(&parse(&value)), (20, 24, Some(7)));
    for (name, expected) in [
        ("restricted", Some(2)),
        ("inherit", Some(9)),
        ("unrestricted", None),
    ] {
        value["endpoints"][0]["settings"]["peers"][0]["policy"] = json!(name);
        assert_eq!(limits(&parse(&value)), (20, 24, expected));
    }
}

#[test]
fn invalid_types_and_excess_values_are_rejected_at_their_exact_scope() {
    for bad in [
        Value::Null,
        json!(false),
        json!("7"),
        json!([]),
        json!({}),
        json!(0.5),
        json!(-1),
        json!(1025),
        json!(u64::MAX),
    ] {
        for (scope, path) in [
            (0, "$.general.limits.maxIcmpEchoTasks"),
            (1, "$.endpoints[0].settings.maxIcmpEchoTasks"),
            (2, "$.general.connectionPolicy.maxIcmpEchoTasks"),
            (
                3,
                "$.general.connectionPolicy.profiles.vip.maxIcmpEchoTasks",
            ),
        ] {
            let mut value = config();
            let field = match scope {
                0 => &mut value["general"]["limits"][FIELD],
                1 => &mut value["endpoints"][0]["settings"][FIELD],
                2 => &mut value["general"]["connectionPolicy"][FIELD],
                _ => &mut value["general"]["connectionPolicy"]["profiles"]["vip"][FIELD],
            };
            *field = bad.clone();
            let error = parse_native_config_json(&value.to_string()).expect_err("invalid capacity");
            assert_eq!(error.path(), path, "{bad}");
        }
    }
    assert!(IcmpEchoLimit::new(0).is_none());
    assert!(IcmpEchoLimit::new(IcmpEchoLimit::MAX + 1).is_none());
}

#[test]
fn the_setting_is_validated_when_routing_is_disabled_and_forbidden_on_a_peer_record() {
    let mut value = config();
    value["endpoints"][0]["settings"]["icmpRelay"] = json!(false);
    value["endpoints"][0]["settings"][FIELD] = json!(3);
    let plan = parse_native_config_json(&value.to_string()).expect("unused echo limit");
    assert!(
        plan.warnings()
            .iter()
            .any(|warning| warning.path == "$.endpoints[0].settings.maxIcmpEchoTasks")
    );
    value["endpoints"][0]["settings"]["peers"][0][FIELD] = json!(2);
    let error = parse_native_config_json(&value.to_string()).expect_err("use an account policy");
    assert_eq!(
        error.path(),
        "$.endpoints[0].settings.peers[0].maxIcmpEchoTasks"
    );
}
