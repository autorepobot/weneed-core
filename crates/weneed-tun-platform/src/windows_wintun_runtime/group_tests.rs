// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::{PlatformNetwork, WindowsSystemTunOptions, prepare_windows_tun_core_parts};
use crate::tun_hooks::{SystemTunPrepareError, mock_host::MockSystemTunHost};
use serde_json::{Value, json};
use std::sync::Arc;
use weneed_config_adapter::{TunHostPlatform, parse_native_config_json_for_platform};

fn document(managed: bool) -> Value {
    json!({
        "general":{"schema":{"major":1,"minor":0}},
        "inbound":[
            {"tag":"first","protocol":"tun","settings":{
                "address":["192.0.2.1/30"], "mtu":1400, "dns":{"mode":"disabled"},
                "route":{"autoRoute":managed, "autoDetectInterface":false}
            }},
            {"tag":"second","protocol":"tun","settings":{
                "address":["198.51.100.1/30"], "mtu":1400,
                "route":{"autoRoute":true,"autoDetectInterface":false},
                "dns":{"mode":"systemAndHijack"}
            }}
        ],
        "outbound":[{"tag":"direct","protocol":"direct"}],
        "route":{"final":"direct"}
    })
}

#[test]
fn multi_tun_route_preflight_uses_the_destination_platform_before_driver_setup() {
    let mut config = document(true);
    for (index, table, rule) in [(0, 400, 100), (1, 401, 110)] {
        let route = &mut config["inbound"][index]["settings"]["route"];
        route["tableIndex"] = json!(table);
        route["ruleIndex"] = json!(rule);
    }
    let plan =
        parse_native_config_json_for_platform(&config.to_string(), None, TunHostPlatform::Linux)
            .expect("separate Linux routing policies");
    let missing = std::env::current_exe()
        .expect("test executable")
        .join("missing.dll");
    let failure = prepare_windows_tun_core_parts(
        plan,
        PlatformNetwork::default(),
        &WindowsSystemTunOptions::new().with_wintun_dll_path(missing),
        Arc::new(MockSystemTunHost),
    )
    .err()
    .expect("multiple capture owners must not reach driver preparation");
    assert!(
        matches!(failure, SystemTunPrepareError::Platform(reason) if reason.contains("autoRoute")),
        "{failure}"
    );
}

#[test]
fn multi_tun_route_preflight_rechecks_unicode_names_on_windows() {
    for (first, second) in [
        ("tun-\u{00c4}", "tun-\u{00e4}"),
        ("tun-\u{0416}", "tun-\u{0436}"),
    ] {
        for (left, right) in [(first, second), (second, first)] {
            let mut config = document(false);
            config["inbound"][0]["settings"]["interfaceName"] = json!(left);
            config["inbound"][1]["settings"]["interfaceName"] = json!(right);
            let plan = parse_native_config_json_for_platform(
                &config.to_string(),
                None,
                TunHostPlatform::Linux,
            )
            .expect("distinct names under Linux semantics");
            let missing = std::env::current_exe()
                .expect("test executable")
                .join("missing.dll");
            let failure = prepare_windows_tun_core_parts(
                plan,
                PlatformNetwork::default(),
                &WindowsSystemTunOptions::new().with_wintun_dll_path(missing),
                Arc::new(MockSystemTunHost),
            )
            .err()
            .expect("aliases cannot reach driver setup");
            assert!(
                matches!(
                    failure, SystemTunPrepareError::Platform(reason) if reason.contains("interfaceName")
                ),
                "{failure}"
            );
        }
    }
}

#[test]
fn multi_tun_route_preflight_preserves_manual_and_automatic_devices_in_both_orders() {
    for reverse in [false, true] {
        let mut config = document(false);
        if reverse {
            config["inbound"].as_array_mut().expect("devices").reverse();
        }
        let plan = parse_native_config_json_for_platform(
            &config.to_string(),
            None,
            TunHostPlatform::Windows,
        )
        .expect("manual device and one route owner");
        // This is a dry run. Only the file's existence is checked.
        let file = std::env::current_exe().expect("test executable");
        let output = prepare_windows_tun_core_parts(
            plan,
            PlatformNetwork::default(),
            &WindowsSystemTunOptions::new().with_wintun_dll_path(file),
            Arc::new(MockSystemTunHost),
        )
        .expect("dry-run preflight");
        let devices = output.prepared.devices;
        assert_eq!(devices.len(), 2);
        let published = usize::from(!reverse);
        assert!(devices[published].tun.route().auto_route());
        assert_eq!(devices[published].dns_servers, ["198.51.100.2"]);
        assert_eq!(devices[1 - published].dns_servers, Vec::<String>::new());
    }
}
