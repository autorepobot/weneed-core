// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use crate::{ConfigError, CoreConfigPlan, TunHostPlatform, parse_native_config_json_for_platform};
use TunHostPlatform::{Android, FreeBsd, Ios, Linux, MacOs, Windows};
use serde_json::{Value, json};

fn device(index: u8, managed: bool) -> Value {
    json!({
        "tag":format!("device-{index}"), "protocol":"tun",
        "settings":{
            "interfaceName":format!("tun{index}"),
            "address":[format!("192.0.{index}.1/30")],
            "route":{"autoRoute":managed, "autoDetectInterface":false},
            "dns":{"mode":"disabled"}
        }
    })
}

fn system_fd(index: u8) -> Value {
    let mut tun = device(index, false);
    tun["settings"]["fileDescriptor"] = json!(u32::from(index) + 100);
    tun
}

fn policy(index: u8, table: u32, rule: u32) -> Value {
    let mut tun = device(index, true);
    tun["settings"]["route"]["tableIndex"] = json!(table);
    tun["settings"]["route"]["ruleIndex"] = json!(rule);
    tun
}

fn document(devices: &[Value]) -> Value {
    json!({
        "general":{"schema":{"major":1,"minor":0}},
        "inbound":devices,
        "outbound":[{"tag":"local","protocol":"direct"}],
        "route":{"final":"local"}
    })
}

fn compile(platform: TunHostPlatform, doc: &Value) -> Result<CoreConfigPlan, ConfigError> {
    parse_native_config_json_for_platform(&doc.to_string(), None, platform)
}

fn denied(platform: TunHostPlatform, doc: &Value, reason: &str) {
    let err = compile(platform, doc).expect_err("conflicting group accepted");
    assert_eq!(err.path(), "$.inbound", "{platform:?} {err}");
    assert!(
        err.to_string().contains(reason),
        "{platform:?} expected {reason:?}, got {err}"
    );
}

fn both_orders(platform: TunHostPlatform, left: Value, right: Value, reason: &str) {
    denied(platform, &document(&[left.clone(), right.clone()]), reason);
    denied(platform, &document(&[right, left]), reason);
}

fn desktop_conflict(platform: TunHostPlatform) {
    let mut left = device(1, true);
    let mut right = device(2, true);
    if platform == MacOs {
        left["settings"]["interfaceName"] = json!("utun3");
        right["settings"]["interfaceName"] = json!("utun4");
        left["settings"]["route"]["strictRoute"] = json!(true);
        right["settings"]["route"]["strictRoute"] = json!(true);
    }
    left["settings"]["route"]["includeAddresses"] = json!(["192.0.2.0/24"]);
    right["settings"]["route"]["includeAddresses"] = json!(["198.51.100.0/24"]);
    both_orders(platform, left, right, "autoRoute");
}

#[test]
fn windows_rejects_two_route_owners_even_with_disjoint_prefixes() {
    desktop_conflict(Windows);
}

#[test]
fn macos_rejects_two_strict_route_owners_even_with_distinct_units() {
    desktop_conflict(MacOs);
}

#[test]
fn freebsd_capture_fib_is_independent_of_egress_fib() {
    desktop_conflict(FreeBsd);
    let mut right = device(2, true);
    right["settings"]["platform"] = json!({"freebsd":{"escapeRoutingTable":2}});
    both_orders(FreeBsd, device(1, true), right, "autoRoute");
}

#[test]
fn manual_devices_can_precede_or_follow_an_automatic_owner() {
    for platform in [Windows, MacOs, FreeBsd, Linux] {
        for owner in 0..=3 {
            let mut devices: Vec<_> = (1..=3).map(|i| device(i, i == owner)).collect();
            if platform == MacOs {
                for (index, tun) in devices.iter_mut().enumerate() {
                    tun["settings"]["interfaceName"] = json!(format!("utun{index}"));
                }
            }
            let plan = compile(platform, &document(&devices)).expect("independent manual devices");
            assert_eq!(plan.tuns().len(), 3);
            assert_eq!(
                plan.tuns()
                    .iter()
                    .filter(|t| t.route().auto_route())
                    .count(),
                usize::from(owner != 0)
            );
        }
    }
}

#[test]
fn windows_interface_aliases_remain_case_insensitive() {
    let mut right = device(2, false);
    right["settings"]["interfaceName"] = json!("TUN1");
    both_orders(Windows, device(1, true), right, "interfaceName");
}

#[cfg(windows)]
#[test]
fn windows_interface_aliases_follow_the_native_ordinal_table() {
    for (first, second) in [
        ("Wn-\u{00c4}", "wn-\u{00e4}"),
        ("Wn-\u{03a9}", "Wn-\u{03c9}"),
        ("Wn-\u{0416}", "Wn-\u{0436}"),
    ] {
        let mut left = device(1, false);
        let mut right = device(2, false);
        left["settings"]["interfaceName"] = json!(first);
        right["settings"]["interfaceName"] = json!(second);
        both_orders(Windows, left.clone(), right.clone(), "interfaceName");
        compile(Linux, &document(&[left, right])).expect("Linux interface names remain distinct");
    }
}

#[test]
fn windows_preserves_unicode_names_without_expansion_or_normalization() {
    for (first, second) in [
        ("Wn-\u{00df}", "Wn-SS"),
        ("Wn-\u{00e9}", "Wn-e\u{0301}"),
        ("Wn-\u{4e00}", "Wn-\u{4e8c}"),
        ("Wn-\u{1f6f0}0", "Wn-\u{1f6f0}1"),
    ] {
        let mut left = device(1, true);
        let mut right = device(2, false);
        left["settings"]["interfaceName"] = json!(first);
        right["settings"]["interfaceName"] = json!(second);
        let plan = compile(Windows, &document(&[left, right])).expect("distinct ordinal names");
        assert_eq!(plan.tuns()[0].interface_name(), Some(first));
        assert_eq!(plan.tuns()[1].interface_name(), Some(second));
    }
}

#[test]
fn android_vpn_service_owns_one_device_including_mixed_descriptors() {
    compile(Android, &document(&[system_fd(1)])).expect("single VPN descriptor");
    both_orders(Android, system_fd(1), system_fd(2), "Android");
    both_orders(Android, system_fd(1), device(2, false), "Android");
}

#[test]
fn ios_packet_flow_and_descriptors_share_a_single_system_vpn() {
    let flow = device(1, false);
    let plan = compile(Ios, &document(std::slice::from_ref(&flow))).expect("single packet flow");
    assert!(plan.tuns()[0].is_ios_embedded_packet_flow());
    both_orders(Ios, flow.clone(), device(2, false), "iOS");
    both_orders(Ios, flow, system_fd(2), "iOS");
    both_orders(Ios, system_fd(1), system_fd(2), "iOS");
}

#[test]
fn mobile_admission_preserves_non_tun_configurations_and_fd_diagnostics() {
    let socket = json!({
        "tag":"echo", "protocol":"socks", "listen":{"address":"127.0.0.1","port":1080},
        "settings":{"udpRelay":false}
    });
    for platform in [Android, Ios] {
        let plan =
            compile(platform, &document(std::slice::from_ref(&socket))).expect("ordinary inbound");
        assert!(matches!(plan.tuns(), []));
        let mut duplicate = system_fd(2);
        duplicate["settings"]["fileDescriptor"] = json!(101);
        denied(
            platform,
            &document(&[system_fd(1), duplicate]),
            "fileDescriptor",
        );
    }
}

#[test]
fn linux_requires_explicit_policy_within_one_namespace() {
    for (left, right) in [
        (device(1, true), device(2, true)),
        (policy(1, 401, 100), policy(2, 0, 110)),
        (policy(1, 401, 100), policy(2, 402, 0)),
        (device(1, true), policy(2, 402, 110)),
    ] {
        both_orders(Linux, left, right, "tableIndex and ruleIndex");
    }
}

#[test]
fn linux_enforces_each_policy_key_including_redirect_rules() {
    let first = policy(1, 400, 100);
    both_orders(Linux, first.clone(), policy(2, 400, 110), "tableIndex");
    both_orders(Linux, first.clone(), policy(2, 401, 100), "ruleIndex");
    let mut redirected = policy(2, 401, 100);
    redirected["settings"]["autoRedirect"] = json!({"enabled":true});
    both_orders(Linux, first, redirected, "ruleIndex");
}

#[test]
fn linux_rejects_overlapping_installed_policy_priorities() {
    let first = policy(1, 400, 100);
    both_orders(Linux, first.clone(), policy(2, 401, 101), "ruleIndex");
    let mut bypass = policy(2, 401, 102);
    bypass["settings"]["filter"] = json!({"excludeUids":["1001-1002"]});
    both_orders(Linux, first.clone(), bypass, "ruleIndex");
    let mut redirect = policy(2, 401, 99);
    redirect["settings"]["autoRedirect"] = json!({"enabled":true});
    both_orders(Linux, first, redirect, "ruleIndex");
}

#[test]
fn linux_only_reserves_priorities_for_rules_actually_installed() {
    let first = policy(1, 400, 100);
    let mut redirected = policy(2, 401, 101);
    redirected["settings"]["autoRedirect"] = json!({"enabled":true});
    let mut v6 = policy(2, 401, 101);
    v6["settings"]["address"] = json!(["2001:db8:2::1/64"]);
    for second in [policy(2, 401, 102), redirected, v6] {
        compile(Linux, &document(&[first.clone(), second])).expect("no overlapping priorities");
    }
    let devices: Vec<_> = (1..=16)
        .map(|index| {
            let mut tun = policy(index, 400 + u32::from(index), 100 + u32::from(index) * 10);
            tun["settings"]["interfaceName"] = json!("user%d");
            tun
        })
        .collect();
    let plan = compile(Linux, &document(&devices)).expect("explicit policy for every device");
    assert_eq!(plan.tuns().len(), 16);
}

#[test]
fn linux_namespace_identity_accounts_for_tags_paths_and_short_names() {
    let mut left = device(1, true);
    let mut right = device(2, true);
    left["settings"]["netns"] = json!("office");
    right["settings"]["netns"] = json!("/run/netns/office");
    denied(
        Linux,
        &document(&[left.clone(), right.clone()]),
        "tableIndex and ruleIndex",
    );
    right["settings"]["netns"] = json!("second");
    let mut doc = document(&[left, right]);
    doc["general"]["networkNamespaces"] = json!([
        {"tag":"office","type":"existing","settings":{"path":"/run/netns/primary"}},
        {"tag":"second","type":"existing","settings":{"path":"primary"}}
    ]);
    denied(Linux, &doc, "tableIndex and ruleIndex");
    doc["general"]["networkNamespaces"][1] = json!({"tag":"second","type":"unshare"});
    compile(Linux, &doc).expect("new namespace has no shared table");
}

#[test]
fn linux_independent_namespaces_can_reuse_devices_indexes_and_dns() {
    for explicit in [true, false] {
        let mut first = if explicit {
            policy(1, 400, 100)
        } else {
            device(1, true)
        };
        first["settings"]["dns"] = json!({"mode":"systemAndHijack"});
        let mut second = first.clone();
        second["tag"] = json!("separate");
        second["settings"]["netns"] = json!("isolated");
        compile(Linux, &document(&[first.clone(), second.clone()])).expect("namespace isolation");
        second["settings"]["interfaceName"] = json!("tun2");
        second["settings"]["address"] = json!(["198.51.100.1/30"]);
        second["settings"]["netns"] = json!("/run/netns/local");
        first["settings"]["netns"] = json!("local");
        denied(Linux, &document(&[first, second]), "publishing system DNS");
    }
}

#[test]
fn linux_manual_devices_still_count_towards_the_limit() {
    let mut devices: Vec<_> = (1..=16).map(|index| device(index, false)).collect();
    compile(Linux, &document(&devices)).expect("sixteen manual devices");
    devices.push(device(17, true));
    denied(Linux, &document(&devices), "16");
}
