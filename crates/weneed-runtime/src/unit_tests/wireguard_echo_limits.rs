// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Exercise the actual preparation, rollback and publication boundaries.
use super::{FirstAddress, PlatformNetwork, key_pair, test_policy};
use crate::connection_budget::icmp::{Exhausted, IcmpBudget, PeerScope};
use crate::{
    ConfiguredCoreInstanceBuilder, CoreControl, CoreInstanceBuilder, CorePrepareError,
    CoreReloadError, CoreReloadHost, CoreReloadOptions, PreparedCorePlan,
};
use serde_json::json;
use std::net::IpAddr;
use std::sync::Arc;
use weneed_config_adapter::{IcmpEchoLimit, NativeLifecyclePlan, parse_native_config_json};
use weneed_routing_core::{DomainName, ResolveError, ResolveQuery, Resolver};

const TAG: &str = "echo-budget";

struct NoDns;

impl Resolver for NoDns {
    fn lookup(&self, _: &DomainName, _: ResolveQuery) -> Result<Vec<IpAddr>, ResolveError> {
        Err(ResolveError::EmptyResponse)
    }
}

fn prepare(
    limits: [u32; 3],
    configured: bool,
    unavailable_port: Option<u16>,
) -> Result<(PreparedCorePlan, NativeLifecyclePlan), CorePrepareError> {
    let [instance, endpoint, account] = limits;
    let (local, _, _) = key_pair(95);
    let mut value = json!({
        "general": {
            "schema": {"major": 1, "minor": 0},
            "limits": {"maxIcmpEchoTasks": instance},
            "connectionPolicy": {"profiles": {"guest": {"maxIcmpEchoTasks": account}}}
        },
        "outbound": [{"tag": "d", "protocol": "direct"}],
        "endpoints": [{
            "tag": TAG, "type": "wireguard",
            "settings": {
                "privateKey": local, "acceptInbound": true, "address": ["10.93.0.1/24"],
                "maxIcmpEchoTasks": endpoint, "peers": []
            }
        }],
        "route": {"final": "d"}
    });
    if let Some(port) = unavailable_port {
        value["inbound"] = json!([{
            "tag": "blocked", "protocol": "socks",
            "listen": {"address": "127.0.0.1", "port": port},
            "settings": {}
        }]);
    }
    if configured {
        value["dns"] = json!({
            "resolvers": [{"tag": "local", "type": "hosts", "settings": {
                "entries": {"echo.invalid": "127.0.0.1"}
            }}],
            "final": "local"
        });
    }
    let plan = parse_native_config_json(&value.to_string()).expect("bounded endpoint settings");
    let lifecycle = plan.lifecycle();
    let platform = PlatformNetwork::default();
    let prepared = if configured {
        ConfiguredCoreInstanceBuilder::new(plan, FirstAddress, platform, test_policy()).prepare()?
    } else {
        CoreInstanceBuilder::new(plan, NoDns, FirstAddress, platform, test_policy()).prepare()?
    };
    Ok((prepared, lifecycle))
}

fn scope() -> PeerScope<'static> {
    // Preserve the originating generation's wider bounds across a cutover.
    PeerScope {
        endpoint: TAG,
        account: "stable-test-account",
        policy: Some("guest"),
        endpoint_limit: IcmpEchoLimit::ENDPOINT,
        peer_limit: None,
    }
}

fn assert_usage(control: &CoreControl, instance: u32, endpoint: u32, active: u32) {
    let shared = control.icmp_echo_snapshot();
    let local = control
        .icmp_echo_endpoint_snapshot(TAG)
        .expect("published tag");
    assert_eq!((shared.limit, local.limit), (instance, endpoint));
    assert_eq!((shared.occupancy.active, local.active), (active, active));
    assert!(control.icmp_echo_endpoint_snapshot("unknown").is_none());
}

fn check_rollback(host: &mut CoreReloadHost, previous: &CoreControl, budget: &Arc<IcmpBudget>) {
    let failure = host.reload_with(CoreReloadOptions::default(), || {
        let (candidate, _) = prepare([1, 1, 1], true, None)?;
        assert!(Arc::ptr_eq(
            candidate.control().resource_budgets().icmp_budget(),
            budget
        ));
        assert_usage(previous, 6, 4, 3);
        drop(candidate);
        Err(CorePrepareError::NoInbounds)
    });
    assert!(matches!(failure, Err(CoreReloadError::Prepare(_))));
    let blocker = crate::test_ports::reserve_v4_tcp().expect("hold conflicting listener");
    let port = blocker.local_addr().expect("bound address").port();
    let conflict = host.reload_with(CoreReloadOptions::default(), || {
        prepare([1, 1, 1], true, Some(port))
    });
    assert!(
        matches!(conflict, Err(CoreReloadError::Start(_))),
        "{conflict:?}"
    );
    assert_eq!(host.current_config_gen(), 1);
    assert_usage(previous, 6, 4, 3);
    assert_eq!(budget.reserve(Some(scope())).err(), Some(Exhausted::Peer));
}

#[test]
fn committed_echo_limits_follow_the_host_across_failed_and_successful_reload() {
    let (first, lifecycle) = prepare([6, 4, 3], false, None).expect("first plan");
    let mut host = CoreReloadHost::new(first.start().expect("start first plan"), lifecycle);
    let old = host.active_control().expect("first control");
    let budget = Arc::clone(old.resource_budgets().icmp_budget());
    let first = budget.reserve(Some(scope())).expect("first lease");
    let second = budget.reserve(Some(scope())).expect("second lease");
    let third = budget.reserve(Some(scope())).expect("third lease");
    check_rollback(&mut host, &old, &budget);

    host.reload_with(CoreReloadOptions::default(), || {
        prepare([1, 1, 1], true, None)
    })
    .expect("lower the three limits");
    let current = host.active_control().expect("replacement");
    assert!(Arc::ptr_eq(
        &budget,
        current.resource_budgets().icmp_budget()
    ));
    assert_usage(&current, 1, 1, 3);
    assert_usage(&old, 1, 1, 3);
    assert_eq!(budget.reserve(None).err(), Some(Exhausted::Instance));

    host.reload_with(CoreReloadOptions::default(), || {
        prepare([4, 2, 1], false, None)
    })
    .expect("restore global headroom");
    drop(first);
    assert_usage(&current, 4, 2, 2);
    assert_eq!(
        budget.reserve(Some(scope())).err(),
        Some(Exhausted::Endpoint)
    );
    drop(second);
    assert_eq!(budget.reserve(Some(scope())).err(), Some(Exhausted::Peer));
    drop(third);
    let reused = budget.reserve(Some(scope())).expect("one reusable lease");
    let last = host.active_control().expect("final generation");
    assert_usage(&last, 4, 2, 1);
    drop(reused);
    assert_usage(&last, 4, 2, 0);
    let counts = last.icmp_echo_snapshot().occupancy;
    assert_eq!(
        (
            counts.instance_denied,
            counts.endpoint_denied,
            counts.peer_denied
        ),
        (1, 1, 2)
    );
    let (_, result) = host.shutdown_and_take_control();
    assert!(
        result
            .expect("join")
            .expect("running generation")
            .is_clean()
    );
}
