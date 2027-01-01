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
use weneed_routing_core::{HostNetworkEnvProvider, HostNetworkSnapshot};

#[derive(Debug, Default)]
struct Host(AtomicUsize);

impl HostNetworkEnvProvider for Host {
    fn snapshot(&self) -> HostNetworkSnapshot {
        self.0.fetch_add(1, Ordering::Relaxed);
        HostNetworkSnapshot {
            network_is_expensive: Some(true),
            ..Default::default()
        }
    }
}

#[tokio::test]
async fn dns_only_collects_its_own_inputs_before_selecting_a_resolver() {
    for need in [true, false] {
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
