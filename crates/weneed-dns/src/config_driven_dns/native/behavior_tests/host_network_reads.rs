// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! A route predicate and a DNS predicate have independent input requirements.
use super::{local_owner, lookup};
use crate::config_driven_dns::prepare_dns_plan_with_remote_and_quic;
use serde_json::json;
use std::net::IpAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};
use weneed_config_adapter::parse_native_config_json;
use weneed_routing_core::{HostNetworkEnvProvider, HostNetworkRead, HostNetworkSnapshot};

#[derive(Debug, Default)]
struct Host(AtomicUsize);

impl HostNetworkEnvProvider for Host {
    fn snapshot(&self) -> HostNetworkSnapshot {
        panic!("the DNS owner must request a nonblocking host observation")
    }

    fn begin_read(&self) -> HostNetworkRead {
        self.0.fetch_add(1, Ordering::Relaxed);
        HostNetworkRead::Pending(Box::pin(async {
            tokio::task::yield_now().await;
            Arc::new(HostNetworkSnapshot {
                network_is_expensive: Some(true),
                ..Default::default()
            })
        }))
    }
}

fn local_fixture(need: bool) -> (super::OwnerState, Arc<Host>) {
    let predicate = if need {
        json!({"networkIsExpensive":true})
    } else {
        json!({"domain":["local.test"]})
    };
    let document = json!({
        "general":{"schema":{"major":1,"minor":0}},
        "inbound":[{"tag":"local","protocol":"socks","listen":{"address":"127.0.0.1","port":1080},
            "settings":{"udpRelay":false}}],
        "outbound":[{"tag":"direct","protocol":"direct"}],
        "route":{"rules":[{"when":{"networkIsExpensive":true},"action":{"type":"reject"}}],"final":"direct"},
        "dns":{
            "resolvers":[
                {"tag":"first","type":"hosts","settings":{"entries":{"local.test":"192.0.2.1"}}},
                {"tag":"last","type":"hosts","settings":{"entries":{"local.test":"192.0.2.2"}}}
            ],
            "rules":[{"when":predicate,"action":{"type":"route","resolver":"first"}}],
            "final":"last"
        }
    });
    let plan = parse_native_config_json(&document.to_string()).expect("local DNS plan");
    let reads = Arc::new(Host::default());
    plan.dns()
        .expect("DNS")
        .native()
        .expect("native DNS")
        .shared_route_env()
        .install_host_env_provider(reads.clone());
    let owner = local_owner(
        prepare_dns_plan_with_remote_and_quic(plan.dns(), plan.quic()).expect("endpoints"),
    );
    (owner, reads)
}

#[tokio::test]
async fn dns_only_collects_its_own_inputs_before_selecting_a_resolver() {
    for need in [true, false] {
        let (owner, reads) = local_fixture(need);
        let lookup = lookup(
            &owner,
            "local.test",
            Instant::now() + Duration::from_secs(30),
            false,
        )
        .await;
        assert_eq!(lookup.result, Ok(vec![IpAddr::from([192, 0, 2, 1])]));
        assert_eq!(reads.0.load(Ordering::Acquire), usize::from(need));
    }
}

#[tokio::test]
async fn cancellation_interrupts_an_inflight_host_read_without_restarting_it() {
    use super::{LookupFailure, LookupRoute, NativeLookupCall, ResolveQuery, watch};
    // The resolver binds its environment once at prepare time.
    let (owner, reads) = local_fixture(true);
    let prepared = owner.plan.native.as_deref().expect("native resolver");
    let (stop, cancellation) = watch::channel(false);
    let mut call = owner.lookup_native(
        prepared,
        NativeLookupCall {
            domain: "local.test",
            query: ResolveQuery::IPV4,
            route: LookupRoute::default(),
            deadline: Instant::now() + Duration::from_secs(30),
            resolver_scope: None,
            cancellation,
        },
    );
    std::future::poll_fn(|cx| {
        assert!(call.as_mut().poll(cx).is_pending());
        std::task::Poll::Ready(())
    })
    .await;
    assert_eq!(reads.0.load(Ordering::Acquire), 1);
    stop.send(true).expect("in-flight subscriber");
    assert_eq!(call.await.result, Err(LookupFailure::Cancelled));
    assert_eq!(reads.0.load(Ordering::Acquire), 1);
}
