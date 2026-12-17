// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::{
    AllowAllSocketPolicy, Arc, ConfiguredCoreInstanceBuilder, CoreConfigPlan, FirstAddress,
    LoopbackHttpServer, PlatformNetwork, PlatformNetworkCoverage, ScriptedHttpResponse,
    TempDirGuard, Value, core_policy, json, parse_native_config_json, socks_inbound,
};

struct Downloads {
    directory: TempDirGuard,
    default_proxy: LoopbackHttpServer,
    origin: LoopbackHttpServer,
}

impl Downloads {
    fn new() -> Self {
        Self {
            directory: TempDirGuard::new("initial-selection"),
            default_proxy: LoopbackHttpServer::spawn(None, |_| ScriptedHttpResponse {
                status: 403,
                reason: "Unexpected default proxy",
                headers: Vec::new(),
                body: Vec::new(),
            }),
            origin: LoopbackHttpServer::spawn(None, |_| {
                ScriptedHttpResponse::ok(b"198.51.100.0/24\n", None, None)
            }),
        }
    }

    fn plan(&self, inbound: &Value) -> CoreConfigPlan {
        let config = json!({
            "general": {
                "schema": {"major":1,"minor":0},
                "state": {"enabled":true,"dir":self.directory.path(),"storeSelected":true},
                "lifecycle": {"startupTimeoutSecs":30,"shutdownDrainSecs":1}
            },
            "inbound": [inbound],
            "outbound": [
                {"tag":"default-proxy","protocol":"http",
                    "server":{"address":"127.0.0.1","port":self.default_proxy.addr.port()}},
                {"tag":"saved","protocol":"direct"},
                {"tag":"download","group":"selector",
                    "settings":{"default":"default-proxy","members":["default-proxy","saved"]}}
            ],
            "ruleSets":[{"tag":"live","type":"remote","settings":{
                "url": self.origin.url("http", "/initial.txt"), "format":"textIp",
                "detour":"download","updateIntervalSecs":0
            }}],
            "route":{"final":"saved","rules":[{
                "when":{"ruleSet":["live"]},"action":{"type":"route","outbound":"saved"}
            }]}
        });
        let plan = parse_native_config_json(&config.to_string()).expect("cold start detour plan");
        let groups = crate::OutboundGroupRegistry::for_plan(&plan).expect("one selector");
        let store =
            crate::config_driven_dns::state_store::open_or_reuse(plan.state().expect("profile"))
                .expect("open empty profile");
        groups.attach_state_store(store);
        assert_eq!(groups.select_member("download", "saved"), Ok(true));
        plan
    }

    fn assert_route(&self) {
        let unexpected = self.default_proxy.requests();
        assert!(
            unexpected.is_empty(),
            "default route received {unexpected:?}"
        );
        let requests = self.origin.requests();
        assert_eq!(requests.len(), 1, "origin requests: {requests:?}");
        assert_eq!(requests[0].path, "/initial.txt");
    }
}

fn platform() -> PlatformNetwork {
    PlatformNetwork::new(
        Arc::new(AllowAllSocketPolicy),
        PlatformNetworkCoverage::all(),
    )
}

#[test]
fn cold_start_uses_saved_selector_before_first_rule_download() {
    let servers = Downloads::new();
    let listener = crate::test_ports::reserve_v4_tcp().expect("reserve inbound port");
    let port = listener.local_addr().expect("inbound address").port();
    let plan = servers.plan(&socks_inbound("socks", port, None));
    let prepared =
        ConfiguredCoreInstanceBuilder::new(plan, FirstAddress, platform(), core_policy())
            .prepare()
            .expect("prepare cold start");
    drop(listener);
    let started = prepared.start();
    servers.assert_route();
    let instance = started.expect("start with persisted selector");
    let snapshot = instance.control().outbound_group_snapshots();
    let report = instance.shutdown().expect("join host");
    assert!(report.is_clean(), "{report:?}");
    assert_eq!(snapshot[0].selected, "saved");
}

#[cfg(feature = "tun-tcp")]
#[tokio::test]
async fn tun_cold_start_uses_saved_selector_before_first_rule_download() {
    use crate::tun_core::PreparedTunCore;
    use weneed_routing_core::{DomainName, ResolveError, ResolveQuery, Resolver};
    use weneed_tun_tcp::{MemoryPacketIo, TunTcpConfig};

    struct NoDns;
    impl Resolver for NoDns {
        fn lookup(
            &self,
            _: &DomainName,
            _: ResolveQuery,
        ) -> Result<Vec<std::net::IpAddr>, ResolveError> {
            Err(ResolveError::EmptyResponse)
        }
    }

    let servers = Downloads::new();
    let plan = servers.plan(&json!({"tag":"tun","protocol":"tun","settings":{
        "address":["198.18.0.1/16"],"mtu":1500,"stack":"weneed","route":{"autoRoute":false},
        "dns":{"mode":"disabled"},"icmp":{"forwarding":false}
    }}));
    let prepared =
        PreparedTunCore::prepare(&plan, NoDns, FirstAddress, platform(), core_policy(), None)
            .expect("prepare packet host");
    let (device, _peer) = MemoryPacketIo::pair(1500, 64).expect("memory device pair");
    let started = prepared.start(device, TunTcpConfig::default()).await;
    servers.assert_route();
    let core = started.expect("start packet host with persisted selector");
    let report = core.stop().await.expect("stop packet host");
    assert!(report.cleanup_clean, "{report:?}");
}
