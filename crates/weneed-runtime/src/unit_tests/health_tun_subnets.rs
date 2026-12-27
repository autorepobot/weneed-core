// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::*;
use weneed_config_adapter::{TunHostPlatform, parse_native_config_json_for_platform};

fn health_config() -> CoreConfigPlan {
    let json = serde_json::json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "inbound": [{"tag":"tun-in","protocol":"tun","settings":{
            "address":["192.0.2.1/24"],"mtu":1500,"stack":"weneed",
            "dns":{"mode":"disabled"},"route":{"autoRoute":false}
        }}],
        "outbound":[{"tag":"direct","protocol":"direct"},{"tag":"alternate","protocol":"direct"},
            {"tag":"auto", "group":"urlTest", "settings":{"members":["direct","alternate"],
                "healthCheck":{"maxFailedTimes":1}}}],
        "route":{"final":"auto"}
    });
    parse_native_config_json_for_platform(&json.to_string(), None, TunHostPlatform::Linux)
        .expect("plan for a pair of direct health checks")
}

fn assert_addresses(probes: &PreparedHealthCheck, changed: bool) {
    for (target, blocked) in [("192.0.2.9:443", !changed), ("198.51.100.9:443", changed)] {
        let addr: SocketAddr = target.parse().expect("probe endpoint");
        let check = direct_probe_addr_blocked(probes, None, None, addr, &mut Duration::default());
        assert_eq!(check, blocked, "probe precheck {target}");
        assert!(
            !probes
                .active_tun_subnets
                .is_self_loop(Some("other"), addr.ip())
        );
        for (index, leaf) in probes.leaves[..2].iter().enumerate() {
            let HealthCheckLeaf::Direct(direct) = leaf else {
                panic!("direct leaf {index}")
            };
            assert!(direct.prepare_error.is_none());
            assert_eq!(
                direct.platform.check_tun_self_loop(addr.ip()).is_err(),
                blocked,
                "physical dial {index} to {target}"
            );
        }
    }
}

fn prepared(config: &CoreConfigPlan, platform: &PlatformNetwork) -> PreparedHealthCheck {
    PreparedHealthCheck::from_config(
        config,
        HealthCheckConfigInputs {
            registry: Arc::new(OutboundGroupRegistry::from_config(config)),
            platform,
            live_reload: None,
            raw_endpoints: &BTreeMap::new(),
            resolution_backend: None,
            fallback_resolver: None,
            dns_slot: None,
        },
    )
}

fn update(registry: &ActiveTunSubnets) {
    registry.set_runtime(
        "tun-in",
        None,
        &[("198.51.100.1".parse().expect("runtime IP"), 24)],
        &[],
    );
}

#[test]
fn health_probes_share_prefixes_with_their_leaves_and_fork_on_reload() {
    let config = health_config();
    let previous =
        crate::core_host::prepare_generation_platform(&config, PlatformNetwork::default());
    let probes = prepared(&config, &previous);
    assert_addresses(&probes, false);
    update(&previous.tun_subnets_for(&config));
    assert_addresses(&probes, true);

    let current = crate::core_host::prepare_generation_platform(&config, previous.clone());
    let next = prepared(&config, &current);
    assert_addresses(&next, false);
    assert_addresses(&probes, true);
    update(&current.tun_subnets_for(&config));
    assert_addresses(&next, true);

    let standalone = prepared(&config, &PlatformNetwork::default());
    assert_addresses(&standalone, false);
    update(&standalone.active_tun_subnets);
    assert_addresses(&standalone, true);
}

#[cfg(all(feature = "tun-tcp", feature = "udp-relay"))]
#[test]
fn packet_dispatch_and_health_probes_follow_the_same_runtime_update() {
    struct NoDns;
    impl Resolver for NoDns {
        fn lookup(
            &self,
            _: &DomainName,
            _: ResolveQuery,
        ) -> Result<Vec<IpAddr>, weneed_routing_core::ResolveError> {
            Err(weneed_routing_core::ResolveError::failed(
                "no external DNS in this test",
            ))
        }
    }
    let config = health_config();
    let platform = PlatformNetwork::new(
        Arc::new(crate::AllowAllSocketPolicy),
        crate::PlatformNetworkCoverage::all(),
    );
    let bundle = crate::tcp_outbound::raw::prepare_packet_frontend(
        &config,
        NoDns,
        weneed_routing_core::FirstAddress,
        platform,
        crate::loopback::core_policy(),
        None,
        None,
    )
    .expect("prepare packet dispatcher");
    let health = bundle
        .health_check
        .as_ref()
        .expect("urlTest activates probes");
    assert_addresses(health, false);
    update(&bundle.active_tun_subnets);
    assert_addresses(health, true);
    assert!(
        bundle
            .platform
            .check_tun_self_loop("198.51.100.9".parse().expect("updated IP"))
            .is_err()
    );
    assert!(
        bundle
            .platform
            .check_tun_self_loop("192.0.2.9".parse().expect("old IP"))
            .is_ok()
    );
}
