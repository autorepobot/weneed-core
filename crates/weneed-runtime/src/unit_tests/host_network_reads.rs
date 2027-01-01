// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Count resolver-independent host observations on the real route entry points.
use super::*;
use serde_json::{Value, json};
use std::net::Ipv4Addr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;
use weneed_config_adapter::parse_native_config_json;
use weneed_routing_core::{
    FirstAddress, HostNetworkEnvProvider, HostNetworkRead, HostNetworkSnapshot,
};

#[derive(Debug, Default)]
struct Observations(AtomicUsize, AtomicUsize);

impl HostNetworkEnvProvider for Observations {
    fn begin_read(&self) -> HostNetworkRead {
        self.1.fetch_add(1, Ordering::AcqRel);
        let view = self.shared_snapshot();
        HostNetworkRead::Pending(Box::pin(async move {
            tokio::task::yield_now().await;
            view
        }))
    }

    fn snapshot(&self) -> HostNetworkSnapshot {
        self.0.fetch_add(1, Ordering::AcqRel);
        HostNetworkSnapshot {
            network_is_expensive: Some(true),
            network_is_constrained: Some(false),
            ..Default::default()
        }
    }
}

struct LiteralOnly;

impl Resolver for LiteralOnly {
    fn lookup(&self, _: &DomainName, _: ResolveQuery) -> Result<Vec<IpAddr>, ResolveError> {
        panic!("literal route resolved a name");
    }
}

fn plan(
    route: Value,
    dns_uses_host: bool,
) -> (weneed_config_adapter::CoreConfigPlan, Arc<Observations>) {
    let mut document = json!({
        "general":{"schema":{"major":1,"minor":0}},
        "inbound":[{"tag":"local","protocol":"socks","listen":{"address":"127.0.0.1","port":1080},
            "settings":{"udpRelay":false}}],
        "outbound":[{"tag":"miss","protocol":"direct"},{"tag":"hit","protocol":"direct"}]
    });
    document["route"] = route;
    if dns_uses_host {
        document["dns"] = json!({
            "resolvers":[{"tag":"local","type":"hosts",
                "settings":{"entries":{"local.test":"127.0.0.1"}}}],
            "rules":[{"when":{"networkIsExpensive":true},"action":{"type":"route","resolver":"local"}}],
            "final":"local"
        });
    }
    let config =
        parse_native_config_json(&document.to_string()).expect("native network routing plan");
    let rules = config
        .routing()
        .and_then(weneed_config_adapter::RoutingPlan::native_rules)
        .expect("compiled rules");
    let env = NativeRouteRule::find_shared_route_env(rules).expect("route environment");
    let reads = Arc::new(Observations::default());
    env.install_host_env_provider(reads.clone());
    (config, reads)
}

fn routes(host: bool) -> Value {
    let condition = if host {
        json!({"all":[{"networkIsExpensive":true},{"not":{"networkIsConstrained":true}}]})
    } else {
        json!({"network":["tcp","udp"]})
    };
    json!({"rules":[{"action":{"type":"subRule","target":"branch"}}],
        "subRules":{"branch":[{"when":condition,"action":{"type":"route","outbound":"hit"}}]},
        "final":"miss"})
}

fn target() -> Destination {
    Destination::new(Network::Tcp, Host::Ip(Ipv4Addr::LOCALHOST.into()), 80)
}

#[test]
fn synchronous_routing_skips_unneeded_host_reads_even_if_dns_needs_them() {
    for (need, dns) in [(true, false), (false, true), (false, false)] {
        let (config, reads) = plan(routes(need), dns);
        let router = config.routing().expect("routing").build_router(LiteralOnly);
        let picked = router
            .pick_route_with_ingress(&target(), &LiteralOnly, IngressContext::default())
            .expect("sync route")
            .expect("matched route");
        assert_eq!(picked.outbound_tag(), "hit");
        assert_eq!(reads.0.load(Ordering::Acquire), usize::from(need));
    }
}

#[test]
fn installing_edited_rust_rules_promotes_shared_host_demand() {
    use weneed_routing_core::Condition;

    let (config, reads) = plan(
        json!({"rules":[{"when":{"network":["tcp"]},"action":{"type":"route","outbound":"hit"}}],
               "final":"miss"}),
        false,
    );
    let plan = config.routing().expect("compiled routing");
    let mut rules = plan.native_rules().expect("native rules").to_vec();
    let mut changed = plan.build_router(LiteralOnly);
    let pick = |router: &weneed_routing_core::Router<LiteralOnly>,
                value: Option<&HostNetworkSnapshot>| {
        let ingress = IngressContext {
            host_env: value,
            ..Default::default()
        };
        router
            .pick_route_with_ingress(&target(), &LiteralOnly, ingress)
            .expect("native route")
            .expect("route selected")
            .outbound_tag()
            .to_owned()
    };
    assert_eq!(pick(&changed, None), "hit");
    assert_eq!(reads.0.load(Ordering::Acquire), 0);
    rules.last_mut().expect("route action").when = Some(Condition::NetworkIsExpensive(true));
    changed = changed.with_native_rules(rules);
    let provided = HostNetworkSnapshot {
        network_is_expensive: Some(false),
        ..Default::default()
    };
    assert_eq!(pick(&changed, Some(&provided)), "miss");
    assert_eq!(reads.0.load(Ordering::Acquire), 0);
    assert_eq!(pick(&changed, None), "hit");
    assert_eq!(reads.0.load(Ordering::Acquire), 1);
    // Reinstalling the unchanged plan cannot revoke a shared consumer's requirement.
    let _original = plan.build_router(LiteralOnly);
    assert_eq!(pick(&changed, None), "hit");
    assert_eq!(reads.0.load(Ordering::Acquire), 2);
}

#[test]
fn static_precheck_preserves_explicit_attributes_and_skips_unneeded_observations() {
    for need in [true, false] {
        let (config, reads) = plan(routes(need), false);
        let (dispatcher, _) = crate::TcpDispatcher::from_native_plans(
            config.outbounds(),
            config.routing(),
            LiteralOnly,
            FirstAddress,
            &crate::PlatformNetwork::default(),
        )
        .expect("native dispatcher");
        let provided = HostNetworkSnapshot {
            network_is_expensive: Some(false),
            ..Default::default()
        };
        let ingress = IngressContext {
            host_env: Some(&provided),
            ..Default::default()
        };
        let explicit = dispatcher
            .precheck_static_route_index(&target(), &ingress)
            .expect("override");
        assert_eq!(explicit, Some(usize::from(!need)));
        assert_eq!(reads.0.load(Ordering::Acquire), 0);
        let native = dispatcher
            .precheck_static_route_index(&target(), &IngressContext::default())
            .expect("static routing");
        assert_eq!(native, Some(1));
        assert_eq!(reads.0.load(Ordering::Acquire), usize::from(need));
    }
}

#[cfg(feature = "udp-relay")]
#[tokio::test]
async fn unaddressed_datagram_precheck_observes_only_its_own_network_predicates() {
    use weneed_protocols::udp_hooks::UnaddressedMultiTargetUdpRequest;
    use weneed_routing_core::InboundProtocol;
    for need in [true, false] {
        let (config, reads) = plan(routes(need), !need);
        let (dispatcher, _) = crate::TcpDispatcher::from_native_plans(
            config.outbounds(),
            config.routing(),
            LiteralOnly,
            FirstAddress,
            &crate::PlatformNetwork::default(),
        )
        .expect("UDP dispatcher");
        let req = UnaddressedMultiTargetUdpRequest {
            inbound: Arc::new(InboundIdentity::new("local", InboundProtocol::Socks)),
            inbound_tag: "local",
            principal: weneed_routing_core::InboundPrincipal::default(),
            udp_nat: weneed_config_adapter::NativeTunUdpNatPlan::default(),
            source: None,
            local_addr: None,
            source_rewritten: false,
            capture_domain: None,
            deadline: Instant::now() + Duration::from_secs(30),
            scope: None,
        };
        let result = dispatcher
            .try_plan_unaddressed_udp(&req, &CancellationToken::new(), |_| true)
            .await
            .expect("prepare datagram route")
            .expect("unambiguous group");
        assert_eq!(result.outbound_index, 1);
        assert_eq!(reads.0.load(Ordering::Acquire), usize::from(need));
        assert_eq!(reads.1.load(Ordering::Acquire), usize::from(need));
    }
}

#[tokio::test]
async fn asynchronous_routing_keeps_one_observation_for_all_subrule_predicates() {
    for need in [true, false] {
        let (config, reads) = plan(routes(need), !need);
        let rules = config
            .routing()
            .and_then(weneed_config_adapter::RoutingPlan::native_rules)
            .expect("rules");
        let cancel = CancellationToken::new();
        let context = RouteStepDriveCtx {
            backend: None,
            deadline: Instant::now() + Duration::from_secs(30),
            cancellation: &cancel,
            scope: None,
            has_high_trust_domain: false,
            ntp_clock: None,
        };
        let (outcome, _) = drive_native_route_steps_borrowed(
            rules,
            Some("miss"),
            target(),
            None,
            &[],
            &IngressContext::default(),
            &context,
        )
        .await
        .expect("async step");
        assert!(
            matches!(outcome, NativeStepOutcome::Outbound {ref tag, ..} if tag.as_ref() == "hit"),
            "{outcome:?}"
        );
        assert_eq!(reads.0.load(Ordering::Acquire), usize::from(need));
        assert_eq!(reads.1.load(Ordering::Acquire), usize::from(need));
    }
}

#[tokio::test]
async fn a_live_rule_installed_while_waiting_uses_the_original_observation() {
    use weneed_protocols::native_socks_transport::{NativeFuture, TcpSniffSource};
    use weneed_routing_core::{Condition, LiveRuleSet, SniffResult};

    struct CommitRule {
        reads: Arc<Observations>,
        live: Arc<LiveRuleSet>,
    }

    impl TcpSniffSource for CommitRule {
        fn sniff_initial_bytes<'a>(
            &'a mut self,
            _: u16,
            _: &'a SniffRulePlan,
            _: bool,
            _: bool,
            _: &'a CancellationToken,
        ) -> NativeFuture<'a, Result<Option<SniffResult>, TcpDispatchError>> {
            Box::pin(async move {
                assert_eq!(self.reads.0.load(Ordering::Acquire), 1);
                let version = self
                    .live
                    .commit(Arc::new(Condition::NetworkIsExpensive(true)));
                assert_eq!(version, 1);
                Ok(None)
            })
        }
    }

    let (config, reads) = plan(
        json!({
            "rules":[
                {"action":{"type":"sniff","protocols":["http"]}},
                {"when":{"network":["tcp"]},"action":{"type":"route","outbound":"hit"}}
            ],
            "final":"miss"
        }),
        false,
    );
    let mut rules = config
        .routing()
        .and_then(weneed_config_adapter::RoutingPlan::native_rules)
        .expect("native routing rules")
        .to_vec();
    let live = Arc::new(LiveRuleSet::new_unloaded("local"));
    rules.last_mut().expect("selected action").when = Some(Condition::Live(Arc::clone(&live)));
    NativeRouteRule::find_shared_route_env(&rules)
        .expect("environment")
        .register_route_host_inputs(&rules);
    let mut source = CommitRule {
        reads: Arc::clone(&reads),
        live: Arc::clone(&live),
    };
    let stop = CancellationToken::new();
    let context = RouteStepDriveCtx {
        backend: None,
        deadline: Instant::now() + Duration::from_secs(30),
        cancellation: &stop,
        scope: None,
        has_high_trust_domain: false,
        ntp_clock: None,
    };
    let (result, _) = drive_native_route_steps_borrowed(
        &rules,
        Some("miss"),
        target(),
        Some(&mut source),
        &[],
        &IngressContext::default(),
        &context,
    )
    .await
    .expect("delayed rule publication");
    assert!(
        matches!(result, NativeStepOutcome::Outbound {ref tag, ..} if tag.as_ref()=="hit"),
        "{result:?}"
    );
    assert_eq!(reads.0.load(Ordering::Acquire), 1);
    assert_eq!(live.version(), 1);
}
