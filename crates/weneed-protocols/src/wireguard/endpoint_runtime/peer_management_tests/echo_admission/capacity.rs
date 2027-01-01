// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Real acceptors on several isolated packet engines share the same instance limits.
use super::super::NoDns;
use super::{
    Arc, BOUND, EchoService, Fixture, IcmpLimits, NativeTunStack, release_all, wait_active,
};
use base64ct::{Base64, Encoding};
use serde_json::{Value, json};
use std::time::Duration;
use tokio::time::timeout;
use weneed_config_adapter::{CoreConfigPlan, derive_x25519_public_key, parse_native_config_json};
use weneed_platform_net::connection_budget::CoreResourceBudgets;

pub(super) const TAGS: [&str; 3] = ["wg-local", "wg-other", "wg-third"];

fn settings(instance: Option<u32>, endpoint: Option<u32>, peer: u32) -> Value {
    let mut endpoints = Vec::new();
    for (source, tag) in [2_u8, 3, 4].into_iter().zip(TAGS) {
        let mut entry = json!({
            "tag": tag, "type": "wireguard",
            "settings": {
                "privateKey": Base64::encode_string(&[source + 30; 32]),
                "address": ["10.99.0.1/24"], "acceptInbound": true,
                "peers": [{
                    "publicKey": Base64::encode_string(&derive_x25519_public_key(&[source + 10; 32])),
                    "name": tag,
                    "endpoint": {"address": "127.0.0.1", "port": 21000 + u16::from(source)},
                    "allowedIps": [format!("10.99.0.{source}/32")]
                }]
            }
        });
        if let Some(value) = endpoint {
            entry["settings"]["maxIcmpEchoTasks"] = json!(value);
        }
        endpoints.push(entry);
    }
    let mut config = json!({
        "general": {
            "schema": {"major": 1, "minor": 0},
            "limits": {"maxUdpSessions": 2},
            "connectionPolicy": {"profiles": {"small": {"maxIcmpEchoTasks": peer}}}
        },
        "endpoints": endpoints,
        "outbound": [{"tag": "d", "protocol": "direct"}],
        "route": {"final": "d"}
    });
    if let Some(value) = instance {
        config["general"]["limits"]["maxIcmpEchoTasks"] = json!(value);
    }
    config
}

pub(super) fn configured(
    instance: Option<u32>,
    endpoint: Option<u32>,
    peer: u32,
) -> CoreConfigPlan {
    parse_native_config_json(&settings(instance, endpoint, peer).to_string()).expect("echo plan")
}

pub(super) fn shared(plan: &CoreConfigPlan) -> Arc<CoreResourceBudgets> {
    let budgets = CoreResourceBudgets::from_limits(plan.limits());
    budgets
        .icmp_budget()
        .replace_limits(IcmpLimits::from_config(plan));
    budgets
}

pub(super) async fn attach(
    backend: NativeTunStack,
    plan: &CoreConfigPlan,
    index: usize,
    budgets: &Arc<CoreResourceBudgets>,
) -> EchoService {
    let fixture = Fixture::from_config(
        plan,
        TAGS[index],
        true,
        1,
        Arc::new(NoDns),
        Arc::clone(budgets),
    );
    EchoService::attach(backend, fixture, [2, 3, 4][index]).await
}

async fn check_defaults(backend: NativeTunStack) {
    let plan = configured(None, None, 1);
    let budgets = shared(&plan);
    let budget = budgets.icmp_budget();
    let mut first = attach(backend, &plan, 0, &budgets).await;
    let mut second = attach(backend, &plan, 1, &budgets).await;
    let mut third = attach(backend, &plan, 2, &budgets).await;
    let mut held = Vec::new();
    for index in 0..128 {
        held.push(first.offer(index).await.expect("single endpoint capacity"));
    }
    assert!(first.offer(128).await.is_none());
    assert_eq!(budget.occupancy().active, 128);
    assert_eq!(budget.occupancy().endpoint_denied, 1);
    for index in 0..128 {
        held.push(second.offer(index).await.expect("remaining capacity"));
    }
    assert!(third.offer(0).await.is_none());
    let at_limit = budget.snapshot();
    assert_eq!((at_limit.limit, at_limit.occupancy.active), (256, 256));
    assert_eq!(at_limit.occupancy.instance_denied, 1);
    assert_eq!(at_limit.occupancy.peer_denied, 0);
    for (tag, count) in TAGS.into_iter().zip([128, 128, 0]) {
        let observed = budget.endpoint_snapshot(tag).expect("configured tag");
        assert_eq!((observed.limit, observed.active), (128, count));
    }
    assert!(budget.endpoint_snapshot("unknown").is_none());
    assert_eq!(second.kick().await, 128);
    assert_eq!(second.fixture.registrations(), 0);
    assert!(third.offer(1).await.is_none());
    assert_eq!(budget.occupancy().active, 256);
    release_all(vec![held.pop().expect("one retiring request")]).await;
    wait_active(budget, 255).await;
    held.push(third.offer(2).await.expect("one usable slot"));
    assert_eq!(budget.occupancy().active, 256);
    assert_eq!(budget.occupancy().instance_denied, 2);
    for service in [&first, &second, &third] {
        service.verify_independent_budgets();
    }
    release_all(held).await;
    wait_active(budget, 0).await;
    assert_eq!(budget.occupancy().peak, 256);
    tokio::join!(first.shutdown(), second.shutdown(), third.shutdown());
    assert_eq!(budget.occupancy().active, 0);
}

#[tokio::test]
async fn one_endpoint_stops_at_128_and_two_share_the_instance_256() {
    for backend in [NativeTunStack::Weneed, NativeTunStack::Smoltcp] {
        timeout(Duration::from_secs(120), Box::pin(check_defaults(backend)))
            .await
            .expect("bounded multi-endpoint admission");
    }
}

#[tokio::test]
async fn two_accounts_using_the_same_profile_have_independent_echo_limits() {
    timeout(BOUND, async {
        let mut value = settings(Some(12), Some(8), 1);
        value["endpoints"][0]["settings"]["peers"][0]["policy"] = json!("small");
        value["endpoints"][1]["settings"]["peers"][0]["policy"] = json!("small");
        let plan = parse_native_config_json(&value.to_string()).expect("one profile");
        let budgets = shared(&plan);
        let mut service = attach(NativeTunStack::Weneed, &plan, 0, &budgets).await;
        let second = plan.endpoints()[1].wireguard().settings.peers[0].clone();
        let id = second.account_id.clone();
        let add = Fixture::submit(
            service
                .fixture
                .endpoint
                .reserve_edit()
                .expect("live edit")
                .add(second)
                .expect("second account"),
        );
        service.fixture.device.execute().await;
        assert_eq!(add.wait(BOUND).await, Ok(0));
        let peer = service
            .fixture
            .device
            .installed()
            .await
            .into_iter()
            .find(|row| row.account_id == id)
            .expect("confirmed second account");
        let first = service.offer(0).await.expect("first account");
        assert!(service.offer(1).await.is_none());
        let other = service
            .offer_from(2, peer.peer_id, 3)
            .await
            .expect("other account");
        assert!(service.offer_from(3, peer.peer_id, 3).await.is_none());
        assert_eq!(budgets.icmp_budget().occupancy().peer_denied, 2);
        assert_eq!(service.kick().await, 1);
        assert!(first.cancel.is_cancelled());
        assert!(!other.cancel.is_cancelled());
        release_all(vec![first, other]).await;
        wait_active(budgets.icmp_budget(), 0).await;
        service.shutdown().await;
    })
    .await
    .expect("independent live peers");
}
