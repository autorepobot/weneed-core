// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use crate::{
    NativeTunLinuxRules, NativeTunPlan, TunHostPlatform, parse_native_config_json_for_platform,
};
use serde_json::json;

fn linux_tun(redirect: bool, strict: bool, exclude: bool) -> NativeTunPlan {
    let mut settings = json!({
        "address":["192.0.2.1/30"], "route":{"autoRoute":true, "strictRoute":strict},
        "autoRedirect":{"enabled":redirect}, "dns":{"mode":"disabled"}
    });
    if exclude {
        settings["filter"] = json!({"excludeDstPorts":[443]});
    }
    let cfg = json!({
        "general":{"schema":{"major":1,"minor":0}},
        "inbound":[{"tag":"dev","protocol":"tun","settings":settings}],
        "outbound":[{"tag":"exit","protocol":"direct"}],
        "route":{"final":"exit"}
    });
    parse_native_config_json_for_platform(&cfg.to_string(), None, TunHostPlatform::Linux)
        .expect("single owner with default Linux policy")
        .tun()
        .expect("existing device")
        .clone()
}

#[test]
fn ordinary_rules_keep_single_device_defaults_and_saturated_priorities() {
    let tun = linux_tun(false, false, true);
    assert_eq!(tun.route().table_index(), 0);
    assert_eq!(tun.route().rule_index(), 0);
    assert_eq!(tun.linux_rules(9000, false), None);
    for (capture, suppress, bypass) in [
        (1, None, 1),
        (2, Some(1), 1),
        (9000, Some(8999), 8998),
        (u32::MAX, Some(u32::MAX - 1), u32::MAX - 2),
    ] {
        assert_eq!(
            tun.linux_rules(capture, true),
            Some(NativeTunLinuxRules {
                capture,
                suppress,
                bypass: Some(bypass)
            })
        );
    }
    let unfiltered = linux_tun(false, true, false);
    assert_eq!(
        unfiltered.linux_rules(9000, false),
        Some(NativeTunLinuxRules {
            capture: 9000,
            suppress: None,
            bypass: None
        })
    );
}

#[test]
fn strict_rejection_uses_ip_bypass_while_marked_capture_uses_nftables() {
    let masked = linux_tun(true, true, true);
    assert_eq!(
        masked.linux_rules(10, true),
        Some(NativeTunLinuxRules {
            capture: 10,
            suppress: None,
            bypass: None
        })
    );
    assert_eq!(
        masked.linux_rules(10, false),
        Some(NativeTunLinuxRules {
            capture: 10,
            suppress: None,
            bypass: Some(8)
        })
    );
    assert_eq!(linux_tun(true, false, true).linux_rules(10, false), None);
}

#[test]
fn strict_missing_family_conflicts_with_another_devices_active_family() {
    let mut cfg = json!({
        "general":{"schema":{"major":1,"minor":0}},
        "inbound":[
            {"tag":"v4","protocol":"tun","settings":{
                "address":["192.0.2.1/30"], "dns":{"mode":"disabled"},
                "route":{"autoRoute":true,"tableIndex":501,"ruleIndex":102,"strictRoute":false},
                "autoRedirect":{"enabled":true},"filter":{"excludeDstPorts":[443]}
            }},
            {"tag":"v6","protocol":"tun","settings":{
                "address":["2001:db8::1/64"], "dns":{"mode":"disabled"},
                "route":{"autoRoute":true,"tableIndex":502,"ruleIndex":100}
            }}
        ],
        "outbound":[{"tag":"exit","protocol":"direct"}], "route":{"final":"exit"}
    });
    let compile = |cfg: &serde_json::Value| {
        parse_native_config_json_for_platform(&cfg.to_string(), None, TunHostPlatform::Linux)
    };
    compile(&cfg).expect("different active families");
    cfg["inbound"][0]["settings"]["route"]["strictRoute"] = json!(true);
    let error = compile(&cfg).expect_err("IPv6 bypass overlaps IPv6 capture");
    assert_eq!(error.path(), "$.inbound");
    assert!(error.to_string().contains("ruleIndex"), "{error}");
}
