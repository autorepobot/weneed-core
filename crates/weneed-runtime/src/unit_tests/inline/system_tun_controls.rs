// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Exercise the system TUN handoff without changing the host network.

#[cfg(any(
    windows,
    target_os = "linux",
    target_os = "macos",
    target_os = "freebsd",
    target_os = "android",
    target_os = "ios"
))]
#[path = "tun_route_reload.rs"]
mod tun_route_reload;

#[path = "cohosted_sessions.rs"]
mod cohosted_sessions;
#[cfg(any(target_os = "linux", target_os = "freebsd"))]
#[path = "tun_device_ownership.rs"]
mod tun_device_ownership;

use std::sync::Arc;
use std::time::Duration;

use weneed_routing_core::FirstAddress;
use weneed_tun_platform::tun_hooks::SystemTunCoreHost;

use super::{CoreOwned, CoreShared, EmptyCoreDispatcherReportSource, PreparedCorePlan};
use crate::core_host::plan_prepare::NativeNoDnsResolver;
use crate::tun_runtime_bridge::RuntimeSystemTunHost;
use crate::{
    AllowAllSocketPolicy, CoreHostPolicy, PlatformNetwork, PlatformNetworkCoverage,
    SocksHandshakePolicy, SocksListenerPolicy, SocksSessionPolicy,
};

fn policy() -> CoreHostPolicy {
    let bound = Duration::from_secs(30);
    let poll = Duration::from_millis(10);
    let handshake = SocksHandshakePolicy::new(bound, poll).expect("handshake policy");
    let session = SocksSessionPolicy::new(handshake, bound, poll).expect("session policy");
    let listener = SocksListenerPolicy::new(8, 8, poll, bound, session).expect("listener policy");
    CoreHostPolicy::new(2, listener, poll, poll, bound).expect("host policy")
}

fn platform() -> PlatformNetwork {
    PlatformNetwork::new(
        Arc::new(AllowAllSocketPolicy),
        PlatformNetworkCoverage::all(),
    )
}

#[test]
fn system_tun_controls_follow_the_live_dispatcher() {
    let reserved = crate::test_ports::reserve_v4_tcp().expect("co-hosted inbound address");
    let port = reserved.local_addr().expect("listener port").port();
    let config = serde_json::json!({
        "general":{"schema":{"major":1,"minor":0},"ntp":{"enabled":true,"server":"127.0.0.1"}},
        "inbound":[{"tag":"tun","protocol":"tun","settings":{
            "address":["198.18.0.1/16"],"mtu":1500,"stack":"weneed",
            "route":{"autoRoute":false},"dns":{"mode":"disabled"},"icmp":{"forwarding":false}
        }},{"tag":"local","protocol":"socks","listen":{"address":"127.0.0.1","port":port},
             "settings":{"versions":["5"],"udpRelay":false}}],
        "dns":{"resolvers":[
            {"tag":"fake","type":"fakeIp","settings":{"ipv4Range":"198.19.0.0/24","ttlSecs":60}},
            {"tag":"real","type":"hosts","settings":{"entries":{"real.test":["127.0.0.1"]}}}
        ],"rules":[{"when":{"domainSuffix":["fake"]},"action":{"type":"route","resolver":"fake"}}],
        "final":"real"},
        "outbound":[
            {"tag":"a","protocol":"direct"},{"tag":"b","protocol":"direct"},
            {"tag":"choice","group":"selector","settings":{"members":["a","b"],"default":"a"}}
        ],
        "route":{"final":"choice"}
    });
    let config = Arc::new(
        weneed_config_adapter::parse_native_config_json(&config.to_string()).expect("TUN config"),
    );
    let policy = policy();
    let host = RuntimeSystemTunHost::new(NativeNoDnsResolver, FirstAddress, policy, None);
    let dry = host
        .prepare_dry_run(&config, platform())
        .expect("preflight")
        .planned_meta();
    let shared = Arc::new(CoreShared::new().with_stats(Arc::clone(&dry.host_meta.stats)));
    shared.set_live_reload(Arc::clone(&dry.live_reload));
    shared.install_ntp_clock(Some(dry.live_reload.ntp_clock()));
    let plan = PreparedCorePlan::new_empty(platform(), policy, Arc::clone(&shared));
    let control = plan.control();
    dry.live_reload
        .ntp_clock()
        .apply_sample(4_321, 1_700_000_000_000, 10);
    #[cfg(target_os = "linux")]
    let netns = crate::netns_runtime::LinuxNetnsMap::from_config(&config).expect("namespace map");
    #[cfg(target_os = "linux")]
    let scope = crate::netns_runtime::enter_linux_netns_map_scope(&netns);
    let running = host
        .prepare_live(
            &config,
            platform(),
            None,
            &dry.event_bus,
            &dry.resource_budgets,
            &dry.host_meta,
        )
        .expect("live dispatch preparation");
    #[cfg(target_os = "linux")]
    drop(scope);
    let live = running.planned_meta();
    let live_stats = Arc::clone(&live.host_meta.stats);
    let api = live
        .host_meta
        .api_bridge
        .outbound_groups()
        .expect("API selector");
    let mut owned = CoreOwned::new(
        Arc::new(EmptyCoreDispatcherReportSource),
        platform(),
        policy.shutdown_timeout(),
        policy.listener().accept_poll_interval(),
    );
    plan.adopt_tun_services(&mut owned, live.host_meta, Arc::clone(&live.log_runtime));
    #[cfg(target_os = "linux")]
    assert!(Arc::ptr_eq(
        &netns.handoff_handle().registry,
        &control
            .linux_netns_handoff_handle()
            .expect("active namespace map")
            .registry,
    ));
    let switched = control.select_outbound_group("choice", "b");
    let stats = Arc::ptr_eq(control.stats_collector(), &live_stats);
    let resources = Arc::ptr_eq(
        &shared.live_reload().expect("live registry"),
        &live.live_reload,
    );
    let clock = Arc::ptr_eq(
        &control.ntp_clock().expect("control clock"),
        &live.live_reload.ntp_clock(),
    );
    let offset = live.live_reload.ntp_clock().offset_ms();
    assert!(
        switched == Ok(true) && stats && resources && clock && offset == 4_321,
        "handoff: switch={switched:?}, stats={stats}, resources={resources}, clock={clock}, offset={offset}"
    );
    assert_eq!(api.snapshots()[0].selected, "b");
    assert_eq!(api.select_member("choice", "a"), Ok(true));
    assert_eq!(control.outbound_group_snapshots()[0].selected, "a");
    let log = control
        .log_runtime()
        .is_some_and(|log| Arc::ptr_eq(&log, &live.log_runtime));
    let reverse = control.reverse_handoff_handle().is_some();
    let fake = control.fake_ip_registry();
    assert!(
        log && reverse && fake.is_some(),
        "log={log}, reverse={reverse}, fake={}",
        fake.is_some()
    );
    verify_fake_ip_lease(&config, fake.expect("active fake IP pool"));
}

fn verify_fake_ip_lease(
    config: &weneed_config_adapter::CoreConfigPlan,
    current: Arc<crate::config_driven_dns::fake_ip::FakeIpRegistry>,
) {
    use crate::config_driven_dns::fake_ip::{FakeIpRegistry, FakeIpReverseLookup, enter_handoff};
    use weneed_routing_core::{DomainName, ResolveQuery};

    let name = DomainName::new("handoff.fake").expect("lease name");
    let now = std::time::Instant::now();
    let (addresses, _) = current
        .allocate(0, &name, ResolveQuery::IPV4, 60, now)
        .expect("lease");
    let next = FakeIpRegistry::from_plan(
        config
            .dns()
            .and_then(weneed_config_adapter::DnsPlan::native)
            .expect("native DNS"),
    )
    .expect("successor pool");
    let _guard = enter_handoff(Some(current));
    next.inherit_from_handoff();
    assert!(matches!(
        next.lookup_ip(addresses[0], std::time::Instant::now()),
        FakeIpReverseLookup::Mapped(domain) if domain == name
    ));
}

impl PreparedCorePlan {
    // Pair the in-memory system device's actual registry with the ordinary
    // host owner. No privileged device or host route is installed.
    pub(crate) fn stage_packet_issuer(
        registry: Arc<crate::live_reload::LiveReloadRegistry>,
    ) -> crate::core_host::StagedCore {
        let shared = Arc::new(CoreShared::new());
        shared.set_live_reload(registry);
        Self::new_empty(platform(), policy(), shared)
            .start_for_reload()
            .expect("stage the packet issuer host")
    }
}
