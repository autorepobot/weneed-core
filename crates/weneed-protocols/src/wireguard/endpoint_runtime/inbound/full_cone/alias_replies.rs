// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Keep delayed replies in the same in-memory FIFO as the live barrier.
use super::*;
use crate::udp_hooks::UdpTargetLease;
use weneed_dns::config_driven_dns::fake_ip::FakeIpRegistry;
use weneed_routing_core::{DomainName, ResolveQuery};

fn registry() -> Arc<FakeIpRegistry> {
    let plan = weneed_config_adapter::parse_native_config_json(r#"{
        "general":{"schema":{"major":1,"minor":0}},
        "inbound":[{"tag":"local","protocol":"socks",
            "listen":{"address":"127.0.0.1","port":10902},"settings":{"udpRelay":false}}],
        "outbound":[{"tag":"direct","protocol":"direct"}],"route":{"final":"direct"},
        "dns":{"resolvers":[
            {"tag":"fake","type":"fakeIp","settings":{"ipv4Range":"198.18.66.0/29","ttlSecs":600}},
            {"tag":"real","type":"hosts","settings":{"entries":{"real.test":["127.0.0.10"]}}}],
            "rules":[{"when":{"domain":["alias.test"]},"action":{"type":"route","resolver":"fake"}}],
            "final":"real"}
    }"#).expect("synthetic name registry");
    let dns = plan
        .dns()
        .and_then(weneed_config_adapter::DnsPlan::native)
        .expect("DNS plan");
    FakeIpRegistry::from_plan(dns).expect("virtual pool")
}

async fn verify_alias(opening: bool) {
    let book = registry();
    let name = DomainName::new("alias.test").expect("fixture name");
    let (addresses, _) = book
        .allocate(0, &name, ResolveQuery::IPV4, 600, Instant::now())
        .expect("one address");
    let [std::net::IpAddr::V4(ip)] = addresses.as_slice() else {
        panic!("expected one IPv4 lease")
    };
    let canonical = SocketAddr::new((*ip).into(), 8091);
    let mapped = SocketAddr::new(ip.to_ipv6_mapped().into(), 8091);
    let mut relay = Relay::start(true, Error::Wire);
    if !opening {
        relay.exchange(1, &[1]).await;
    }
    let plan = Plan {
        disposal: Disposal::NotOffered,
        opens: Arc::default(),
        closes: Arc::default(),
    };
    let mut route = plan
        .prepare_udp_route(&request(mapped), &relay.stop)
        .await
        .expect("prepare alias")
        .expect("routed alias");
    let lease = UdpTargetLease::observe(&book, canonical.ip())
        .expect("observe")
        .expect("active lease");
    route.alias = Some(Arc::clone(&lease));
    relay
        .send
        .try_send(Upload {
            admission: crate::udp_hooks::destinations::Admission::default(),
            claim: crate::wireguard::endpoint_runtime::inbound::claims::Claim::default(),
            destination: mapped,
            payload: vec![2],
            route: Some(Arc::new(route)),
            epoch: 1,
        })
        .expect("enqueue a mapped alias");
    let first = relay.replies.recv().await.expect("live alias");
    assert_eq!((first.source, first.payload), (canonical, vec![2]));
    drop(book);
    assert!(!lease.is_current());
    for source in [mapped, canonical] {
        relay
            .incoming
            .send(Ok(UdpFullConePacket {
                source,
                payload: vec![3],
            }))
            .expect("stale reply");
    }
    relay.exchange(2, &[4]).await;
    relay.stop.cancel();
    let total = if opening { 2 } else { 3 };
    relay.finish((total, total, false)).await;
}

#[tokio::test]
async fn both_forms_of_an_expired_lease_are_filtered_before_the_next_live_reply() {
    for opening in [true, false] {
        tokio::time::timeout(LIMIT, verify_alias(opening))
            .await
            .expect("alias reply barrier");
    }
}
