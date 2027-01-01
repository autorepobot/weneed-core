// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Account for logical ownership before binding a direct UDP socket.
use super::*;

fn limited(
    dispatcher: &Arc<LocalAdaptiveTestDispatcher>,
    max_sessions: usize,
) -> (Arc<AdaptiveUdpNatPool>, mpsc::Receiver<AdaptiveUdpReply>) {
    let budgets = CoreResourceBudgets::from_limits(weneed_config_adapter::GeneralLimits {
        max_udp_destinations_per_session: 2,
        ..Default::default()
    });
    AdaptiveUdpNatPool::new(AdaptiveUdpNatConfig::new(
        dispatcher.clone(),
        Some(budgets),
        None,
        None,
        None,
        InboundPrincipal::default(),
        NativeTunUdpNatPlan {
            mapping: NativeTunUdpNatPolicy::EndpointIndependent,
            max_sessions: Some(max_sessions),
            ..Default::default()
        },
        CancellationToken::new(),
    ))
}

async fn endpoint() -> (UdpSocket, Destination) {
    let peer = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("test peer");
    let address = peer.local_addr().expect("peer address");
    (peer, ip_dest(address.ip(), address.port()))
}

async fn receive(peer: &UdpSocket, id: u8) -> SocketAddr {
    let mut data = [0; 8];
    let (n, from) = peer.recv_from(&mut data).await.expect("accepted datagram");
    assert_eq!(&data[..n], &[id]);
    from
}

async fn refusal(separate_route: bool) {
    let dispatcher = LocalAdaptiveTestDispatcher::new();
    let (a, original) = endpoint().await;
    let (_b, rejected) = endpoint().await;
    let (c, retry) = endpoint().await;
    let name = "pending.test";
    let next = domain_dest(name, 33110);
    let (pool, mut replies) = limited(&dispatcher, 1);
    dispatcher.set_override(
        name,
        RouteOverrideRule {
            outbound_index: usize::from(separate_route),
            override_dest: Some(if separate_route {
                rejected
            } else {
                original.clone()
            }),
            ..Default::default()
        },
    );
    assert!(
        !pool
            .send_confirmed(original.clone(), vec![1])
            .await
            .expect("admitted")
            .blocked
    );
    let from = receive(&a, 1).await;
    let last = pool.last_active_ns.load(Ordering::Acquire);
    let idle = pool.effective_session_idle();
    let decision = pool
        .send_confirmed(next.clone(), vec![2])
        .await
        .expect("refusal");
    assert!(decision.blocked && decision.dropped, "{decision:?}");
    assert_eq!(pool.last_active_ns.load(Ordering::Acquire), last);
    assert_eq!(pool.effective_session_idle(), idle);
    assert_eq!(pool.stats_snapshot().filtered_drops, 1);
    assert_eq!(pool.active_direct_sockets(), 1);

    // A refused target has no pinned route. Replanning the next packet can
    // choose another destination without consuming the last destination slot.
    dispatcher.set_override(
        name,
        RouteOverrideRule {
            override_dest: Some(retry),
            ..Default::default()
        },
    );
    let allowed = pool
        .send_confirmed(next.clone(), vec![3])
        .await
        .expect("fresh decision");
    assert!(!allowed.blocked && !allowed.dropped, "{allowed:?}");
    assert_eq!(receive(&c, 3).await, from);
    for (peer, owner, id) in [(c, next, 3), (a, original, 1)] {
        assert_eq!(peer.send_to(&[id], from).await.expect("response"), 1);
        let reply = replies.recv().await.expect("reverse mapping");
        assert_eq!((reply.source, reply.payload), (owner, vec![id]));
    }
    pool.close().await;
    assert_eq!(pool.active_direct_sockets(), 0);
}

#[tokio::test]
async fn a_direct_collision_cannot_pin_a_refused_route() {
    tokio::time::timeout(Duration::from_secs(45), refusal(false))
        .await
        .expect("collision");
}

#[tokio::test]
async fn a_rejected_direct_bucket_does_not_consume_a_route_or_destination() {
    tokio::time::timeout(Duration::from_secs(45), refusal(true))
        .await
        .expect("separate route");
}

#[tokio::test]
async fn a_delayed_idle_retirement_cannot_clear_the_replacement_clock() {
    tokio::time::timeout(Duration::from_secs(45), async {
        let dispatcher = LocalAdaptiveTestDispatcher::new();
        let (pool, mut replies) = limited(&dispatcher, 1);
        let (peer, destination) = endpoint().await;
        assert!(
            !pool
                .send_confirmed(destination.clone(), vec![1])
                .await
                .expect("first")
                .blocked
        );
        receive(&peer, 1).await;
        let (key, old) = {
            let buckets = pool.direct_buckets.lock().await;
            let (key, bucket) = buckets.iter().next().expect("first bucket");
            (*key, bucket.bucket_last_active_handle())
        };
        pool.evict_idle(Duration::ZERO).await;
        assert!(
            !pool
                .send_confirmed(destination.clone(), vec![2])
                .await
                .expect("replacement")
                .blocked
        );
        let from = receive(&peer, 2).await;
        let current = pool
            .direct_buckets
            .lock()
            .await
            .get(&key)
            .expect("same key")
            .bucket_last_active_handle();
        assert!(!Arc::ptr_eq(&current, &old));
        {
            let mut state = pool.session_idle.lock().expect("session timers");
            state.retire(key, &old);
            assert!(Arc::ptr_eq(
                &state
                    .bucket_idles
                    .get(&key)
                    .expect("replacement timer")
                    .clock,
                &current
            ));
        }
        assert_eq!(
            peer.send_to(&[2], from).await.expect("replacement reply"),
            1
        );
        let reply = replies.recv().await.expect("replacement delivery");
        assert_eq!((reply.source, reply.payload), (destination, vec![2]));
        pool.close().await;
        assert_eq!(pool.active_direct_sockets(), 0);
    })
    .await
    .expect("old timer release");
}
