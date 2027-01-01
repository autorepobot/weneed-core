// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! A server-side client session forwarding to a real local proxy.
use super::*;
use weneed_config_adapter::NativeTunUdpNatPlan;
use weneed_protocols::adaptive_udp_nat_pool::{
    AdaptiveUdpNatConfig, AdaptiveUdpNatPool, reserve_inbound_udp_nat_session,
};
use weneed_routing_core::{
    Destination, Host, InboundIdentity, InboundPrincipal, InboundProtocol, Network,
};

fn target(raw: SocketAddr) -> Destination {
    Destination::new(Network::Udp, Host::Ip(raw.ip()), raw.port())
}

pub(super) fn pool_for(
    prepared: &PreparedTunCore,
    limit: usize,
) -> (
    Arc<AdaptiveUdpNatPool>,
    tokio::sync::mpsc::Receiver<weneed_protocols::adaptive_udp_nat_pool::AdaptiveUdpReply>,
) {
    let bundle = &prepared.bundle;
    let policy = NativeTunUdpNatPlan {
        max_sessions: Some(limit),
        ..Default::default()
    };
    let admission =
        reserve_inbound_udp_nat_session(Some(&bundle.resource_budgets), "server", policy)
            .expect("first session");
    let config = AdaptiveUdpNatConfig::new(
        bundle.udp.clone().expect("UDP dispatcher"),
        Some(Arc::clone(&bundle.resource_budgets)),
        Some(Arc::new(InboundIdentity::new(
            "server",
            InboundProtocol::Socks,
        ))),
        Some(SocketAddr::from(([127, 0, 0, 1], 41801))),
        None,
        InboundPrincipal::default(),
        policy,
        CancellationToken::new(),
    )
    .with_session_permit(admission);
    AdaptiveUdpNatPool::new(config)
}

async fn exchange(kind: Translation, reversed: bool, refuse: bool) {
    let mut peer = Receiver::new().await;
    let (raw, expected) = kind.endpoints();
    let limit = if expected[0] == expected[1] && !refuse {
        2usize
    } else {
        1
    };
    let prepared = prepare(&configuration(&peer, kind, limit));
    let bundle = &prepared.bundle;
    let (pool, mut replies) = pool_for(&prepared, limit);
    let order = if reversed { [1, 0] } else { [0, 1] };
    let mut origins = [None, None];
    for pass in 0..2u8 {
        let mut sent = Vec::new();
        for (position, &i) in order.iter().enumerate() {
            let byte = pass * 2 + u8::try_from(i).expect("ordinal");
            let submit = pool.send_confirmed(target(raw[i]), vec![byte]);
            if refuse && position == 1 {
                let outcome = submit.await.expect("per-packet refusal");
                assert!(outcome.blocked && outcome.dropped, "{outcome:?}");
                continue;
            }
            let (outcome, (wire, origin)) = tokio::join!(submit, peer.packet());
            let outcome = outcome.expect("accepted datagram");
            assert!(!outcome.blocked && !outcome.dropped);
            assert_eq!(wire[10], byte);
            let actual = SocketAddr::from((
                [wire[4], wire[5], wire[6], wire[7]],
                u16::from_be_bytes([wire[8], wire[9]]),
            ));
            assert_eq!(actual, expected[i]);
            assert_eq!(*origins[i].get_or_insert(origin), origin);
            sent.push((wire, origin, i));
        }
        for (wire, origin, i) in sent.into_iter().rev() {
            assert_eq!(
                peer.replies.send_to(&wire, origin).await.expect("echo"),
                wire.len()
            );
            let reply = replies.recv().await.expect("client reply");
            assert_eq!(reply.source, target(raw[i]), "{kind:?} reverse={reversed}");
            assert_eq!(reply.payload, vec![wire[10]]);
        }
        assert_eq!(peer.holders.len(), limit);
        assert_eq!(pool.active_proxy_tasks(), limit);
        assert_eq!(
            bundle.resource_budgets.udp_sessions.occupied(),
            u32::try_from(limit).expect("bounded")
        );
    }
    if !refuse {
        assert_eq!(origins[0] == origins[1], limit == 1);
    }
    assert_eq!(
        pool.stats_snapshot().filtered_drops,
        if refuse { 2 } else { 0 }
    );
    pool.close().await;
    assert_eq!(pool.active_proxy_tasks(), 0);
    assert_eq!(bundle.resource_budgets.udp_sessions.occupied(), 0);
}

async fn both(kind: Translation, refuse: bool) {
    for reverse in [false, true] {
        tokio::time::timeout(Duration::from_secs(45), exchange(kind, reverse, refuse))
            .await
            .unwrap_or_else(|_| panic!("unfinished {kind:?} reverse={reverse} refusal={refuse}"));
    }
}

#[tokio::test]
async fn chained_proxy_preserves_nonconflicting_source_ports() {
    for kind in [
        Translation::Original,
        Translation::Port,
        Translation::Address,
        Translation::Mixed,
    ] {
        both(kind, false).await;
    }
}

#[tokio::test]
async fn chained_proxy_restores_both_owners_after_reverse_delivery() {
    for kind in [Translation::Alias, Translation::Colliding] {
        both(kind, false).await;
    }
}

#[tokio::test]
async fn a_full_chained_proxy_session_rejects_only_the_new_mapping() {
    both(Translation::Alias, true).await;
}

#[tokio::test]
async fn an_unopened_association_cannot_consume_the_last_destination_slot() {
    tokio::time::timeout(Duration::from_secs(45), async {
        let mut peer = Receiver::new().await;
        let (raw, _) = Translation::Original.endpoints();
        let mut cfg = configuration(&peer, Translation::Original, 1);
        cfg["general"]["limits"] = serde_json::json!({"maxUdpDestinationsPerSession":2});
        cfg["route"]["rules"][1]["action"]["udpConnect"] = true.into();
        let prepared = prepare(&cfg);
        let (pool, mut replies) = pool_for(&prepared, 1);
        let (first, (wire, from)) =
            tokio::join!(pool.send_confirmed(target(raw[0]), vec![1]), peer.packet());
        assert!(!first.expect("initial association").blocked);
        let refused = pool
            .send_confirmed(target(raw[1]), vec![2])
            .await
            .expect("other association");
        assert!(refused.blocked && refused.dropped);
        let third = SocketAddr::from(([192, 0, 2, 90], 32001));
        let permitted = pool
            .send_confirmed(target(third), vec![3])
            .await
            .expect("existing association");
        assert!(!permitted.blocked && !permitted.dropped, "{permitted:?}");
        let (third_packet, third_origin) = peer.packet().await;
        assert_eq!((ip_header(&third_packet), third_origin), (third, from));
        for (packet, destination) in [(third_packet, third), (wire, raw[0])] {
            assert_eq!(
                peer.replies.send_to(&packet, from).await.expect("echo"),
                packet.len()
            );
            let reply = replies.recv().await.expect("admitted reply");
            assert_eq!(
                (reply.source, reply.payload),
                (target(destination), vec![packet[10]])
            );
        }
        assert_eq!(pool.stats_snapshot().filtered_drops, 1);
        pool.close().await;
        assert_eq!(prepared.bundle.resource_budgets.udp_sessions.occupied(), 0);
    })
    .await
    .expect("combined limits");
}

#[tokio::test]
async fn a_denied_route_does_not_publish_an_idle_override_or_retain_a_permit() {
    tokio::time::timeout(Duration::from_secs(60), async {
        let mut peer = Receiver::new().await;
        let (raw, expected) = Translation::Alias.endpoints();
        let mut cfg = configuration(&peer, Translation::Alias, 2);
        cfg["route"]["rules"][0]["action"]["udpTimeoutSecs"] = 60.into();
        cfg["route"]["rules"][1]["action"]["udpTimeoutSecs"] = 0.into();
        let prepared = prepare(&cfg);
        let budget = &prepared.bundle.resource_budgets.udp_sessions;
        let (pool, mut replies) = pool_for(&prepared, 2);
        let (first, (wire, from)) =
            tokio::join!(pool.send_confirmed(target(raw[0]), vec![1]), peer.packet());
        assert!(!first.expect("initial mapping").blocked);
        assert_eq!(ip_header(&wire), expected[0]);
        assert_eq!(pool.effective_session_idle(), Some(Duration::from_secs(60)));
        budget.set_limit(1);
        let rejected = pool
            .send_confirmed(target(raw[1]), vec![2])
            .await
            .expect("quota decision");
        assert!(rejected.blocked && rejected.dropped);
        assert_eq!(pool.effective_session_idle(), Some(Duration::from_secs(60)));
        assert_eq!(pool.stats_snapshot().filtered_drops, 1);
        assert_eq!(budget.occupied(), 1);
        assert_eq!(
            peer.replies
                .send_to(&wire, from)
                .await
                .expect("late response"),
            wire.len()
        );
        let reply = replies.recv().await.expect("existing owner");
        assert_eq!((reply.source, reply.payload), (target(raw[0]), vec![1]));
        pool.evict_idle(Duration::ZERO).await;
        assert_eq!(pool.active_proxy_tasks(), 0);
        let (retry, (next, origin)) =
            tokio::join!(pool.send_confirmed(target(raw[1]), vec![3]), peer.packet());
        assert!(!retry.expect("released slot").blocked);
        assert_eq!(ip_header(&next), expected[1]);
        assert_eq!(next[10], 3);
        assert_eq!(
            peer.replies
                .send_to(&next, origin)
                .await
                .expect("fresh response"),
            next.len()
        );
        let reply = replies.recv().await.expect("new owner");
        assert_eq!((reply.source, reply.payload), (target(raw[1]), vec![3]));
        assert_eq!(pool.effective_session_idle(), None);
        pool.close().await;
        assert_eq!(budget.occupied(), 0);
    })
    .await
    .expect("bounded session replacement");
}
