// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Late OS setup must finish the transaction reserved by the same reload.
use super::{
    AllowAllSocketPolicy, Arc, Duration, FirstAddress, NoDns, PlatformNetwork,
    PlatformNetworkCoverage, parse_native_config_json, test_host_policy,
};
use crate::tun_runtime_bridge::RuntimeSystemTunHost;
use weneed_config_adapter::CoreConfigPlan;
use weneed_protocols::reverse::{
    ActiveReversePools, ReverseReloadHandoffHandle, current_reverse_handoff,
    enter_reverse_reload_handoff,
};
use weneed_tun_platform::tun_hooks::SystemTunCoreHost;

fn fixture() -> Arc<CoreConfigPlan> {
    let port = crate::test_ports::free_v4_tcp_port();
    let doc = serde_json::json!({
        "general":{"schema":{"major":1,"minor":0}},
        "inbound":[
            {"tag":"packet","protocol":"tun","settings":{"address":["198.18.0.1/30"],
             "route":{"autoRoute":false},"dns":{"mode":"disabled"}}},
            {"tag":"local","protocol":"socks","listen":{"address":"127.0.0.1","port":port},
             "settings":{"versions":["5"],"udpRelay":false}}
        ],
        "outbound":[{"tag":"exit","protocol":"direct"}],
        "route":{"final":"exit"}
    });
    // Only build plans. No listener or system device is opened by this test.
    Arc::new(parse_native_config_json(&doc.to_string()).expect("packet plus socket"))
}

#[test]
fn cohosted_preparation_survives_the_reserved_cutover() {
    let doc = fixture();
    let previous = ReverseReloadHandoffHandle::default();
    let mut claim = enter_reverse_reload_handoff(Some(&previous));
    let owner = RuntimeSystemTunHost::new(NoDns, FirstAddress, test_host_policy(), None);
    let platform = || {
        PlatformNetwork::new(
            Arc::new(AllowAllSocketPolicy),
            PlatformNetworkCoverage::all(),
        )
    };
    let candidate = owner
        .prepare_dry_run(&doc, platform())
        .expect("candidate preflight")
        .planned_meta();
    let recovery = owner
        .prepare_dry_run(&doc, platform())
        .expect("recovery preflight")
        .planned_meta();
    claim.configure_candidate(0);
    assert!(previous.pools.retire(0, Duration::from_secs(2)).clean());
    assert!(previous.pools.is_retired());

    // Both materializations happen after stopping the device. The first may
    // be discarded if a later service cannot acquire its own resources.
    for reserved in [candidate, recovery] {
        let ready = owner
            .prepare_live(
                &doc,
                platform(),
                None,
                &reserved.event_bus,
                &reserved.resource_budgets,
                &reserved.host_meta,
            )
            .expect("late materialization for the reserved transition");
        drop(ready);
    }
    claim.mark_adopted();
}

fn check_sources(config: &CoreConfigPlan, source: &ActiveReversePools, expect: bool) {
    let accepted = crate::vless_reverse::PortalRegistry::from_config(config, Some(source));
    #[cfg(feature = "transport-nowhere")]
    let other = weneed_protocols::nowhere::PortalEgressRegistry::from_config(config, Some(source));
    assert_eq!(accepted.is_ok(), expect, "VLESS handoff");
    if let Err(e) = accepted {
        assert_eq!(e.kind(), std::io::ErrorKind::Interrupted);
    }
    #[cfg(feature = "transport-nowhere")]
    {
        assert_eq!(other.is_ok(), expect, "Nowhere handoff");
        if let Err(e) = other {
            assert_eq!(e.kind(), std::io::ErrorKind::Interrupted);
        }
    }
}

#[test]
fn stale_controls_cannot_start_or_reuse_a_finished_transfer() {
    let config = fixture();
    for commit in [true, false] {
        let original = ReverseReloadHandoffHandle::default();
        check_sources(&config, &original.pools, true);
        let mut handoff = enter_reverse_reload_handoff(Some(&original));
        let scoped = current_reverse_handoff().expect("active handoff");
        assert!(original.pools.retire(0, Duration::from_secs(3)).clean());
        check_sources(&config, &original.pools, false);
        check_sources(&config, &scoped, true);
        if commit {
            handoff.mark_adopted();
        }
        drop(handoff);
        check_sources(&config, &scoped, false);
        let _attempt = enter_reverse_reload_handoff(Some(&original));
        check_sources(
            &config,
            &current_reverse_handoff().expect("closed scope"),
            false,
        );
        check_sources(&config, &scoped, false);
    }
}
