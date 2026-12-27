// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::*;
use weneed_config_adapter::{TunHostPlatform, parse_native_config_json_for_platform};

fn detour_config() -> CoreConfigPlan {
    let json = serde_json::json!({
        "general":{"schema":{"major":1,"minor":0}},
        "inbound":[{"tag":"tun-in","protocol":"tun","settings":{
            "address":["192.0.2.1/24"],"mtu":1500,"stack":"weneed",
            "dns":{"mode":"disabled"},"route":{"autoRoute":false}
        }}],
        "outbound":[{"tag":"direct","protocol":"direct"}],
        "ruleSets":[{"tag":"remote","type":"remote","settings":{
            "url":"http://127.0.0.1/rules","format":"textIp","detour":"direct","updateIntervalSecs":0
        }}],
        "route":{"final":"direct"}
    });
    parse_native_config_json_for_platform(&json.to_string(), None, TunHostPlatform::Linux)
        .expect("plan for a direct rules detour")
}

fn direct(map: &HashMap<usize, Arc<PreparedDetour>>) -> &PlatformNetwork {
    let PreparedDetour::Direct { platform, .. } = map[&0].as_ref() else {
        panic!("direct detour required")
    };
    platform
}

fn assert_match(platform: &PlatformNetwork, changed: bool) {
    for (addr, blocked) in [("192.0.2.9", !changed), ("198.51.100.9", changed)] {
        assert_eq!(
            platform
                .check_tun_self_loop(addr.parse().expect("test IP"))
                .is_err(),
            blocked,
            "detour to {addr}, updated={changed}"
        );
    }
}

#[test]
fn rule_and_dns_detours_follow_device_updates_with_and_without_the_full_plan() {
    let config = detour_config();
    let base = crate::core_host::prepare_generation_platform(&config, PlatformNetwork::default());
    let rules = PreparedRuleSets::from_config(&config, &base, None, None)
        .expect("prepare rules")
        .expect("remote rules");
    let dns = prepare_dns_detours_from_outbounds(config.outbounds(), [0], &base, None)
        .expect("DNS detour");
    let full = prepare_detours_map(
        &config,
        [0],
        &base,
        None,
        None,
        &mut DetourGroups::default(),
    )
    .expect("full config detour");
    let all = [
        &base,
        &rules.platform,
        direct(&rules.detours),
        direct(&dns),
        direct(&full),
    ];
    for path in all {
        assert_match(path, false);
    }
    base.tun_subnets_for(&config).set_runtime(
        "tun-in",
        None,
        &[("198.51.100.1".parse().expect("device IP"), 24)],
        &[],
    );
    for path in all {
        assert_match(path, true);
    }

    let next = crate::core_host::prepare_generation_platform(&config, base.clone());
    let fresh = prepare_dns_detours_from_outbounds(config.outbounds(), [0], &next, None)
        .expect("next DNS detour");
    assert_match(direct(&fresh), false);
    assert_match(direct(&dns), true);
}

#[test]
fn standalone_rule_preparation_seeds_one_registry_for_parent_and_leaf() {
    let config = detour_config();
    let rules = PreparedRuleSets::from_config(&config, &PlatformNetwork::default(), None, None)
        .expect("standalone rules")
        .expect("remote rules");
    assert_match(direct(&rules.detours), false);
    rules.platform.tun_subnets_for(&config).set_runtime(
        "tun-in",
        None,
        &[("198.51.100.1".parse().expect("device IP"), 24)],
        &[],
    );
    assert_match(direct(&rules.detours), true);
}
