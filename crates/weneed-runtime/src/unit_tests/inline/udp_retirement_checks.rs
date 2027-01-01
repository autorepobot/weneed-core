// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Independent checks at the boundaries between slot retirement, permits and pending sends.
use super::*;
use weneed_platform_net::connection_budget::ConnectionBudget;

async fn wait_leases(network: &NetworkAuthority, count: usize) {
    tokio::time::timeout(Duration::from_secs(20), async {
        while network.snapshot().active_leases != count {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap_or_else(|_| {
        panic!(
            "wanted {count} leases, got {}",
            network.snapshot().active_leases
        )
    });
}

fn bounded_dispatcher(
    network: &NetworkAuthority,
    port: u16,
    limit: u32,
) -> (Arc<Dispatcher<NoDns, FirstAddress>>, Arc<ConnectionBudget>) {
    let mut dispatcher = direct(network, port);
    let budget = ConnectionBudget::new(limit);
    let platform = PlatformNetwork::new(Arc::new(RequirePath), PlatformNetworkCoverage::all())
        .with_network_authority(network.clone())
        .with_outbound_socket_budget(Arc::clone(&budget));
    Arc::get_mut(&mut dispatcher)
        .expect("own dispatcher")
        .outbound_platforms = Arc::from([platform]);
    (dispatcher, budget)
}

async fn permit_turnover() {
    let network = NetworkAuthority::from_snapshot(snapshot(Some(1), 1)).expect("initial path");
    let first = receiver().await;
    let rejected = receiver().await;
    let fresh = receiver().await;
    let (dispatcher, budget) = bounded_dispatcher(&network, address(&first).port(), 2);
    let mut writer = Writer::open_from(false, dispatcher, address(&first)).await;
    let original = writer.observe(&first, b"active").await;
    assert_eq!(budget.occupied(), 1);
    change(&network, 2, 2, 2);
    let error = writer
        .send(address(&rejected), &vec![1; 65_535])
        .await
        .expect_err("rejected first write");
    assert!(matches!(error, UdpDispatchError::Io(_)));
    assert_eq!(budget.occupied(), 2);
    change(&network, 3, 2, 3);
    let next = writer.send(address(&fresh), b"first request").await;
    let held = budget.occupied();
    let peer = if next.is_ok() {
        let (data, source) = read_from(&fresh).await;
        assert_eq!(data, b"first request");
        source
    } else {
        assert_eq!(
            next,
            Err(UdpDispatchError::Platform(
                crate::PlatformNetworkError::OutboundSocketLimit
            ))
        );
        wait_leases(&network, 1).await;
        assert_eq!(budget.occupied(), 1);
        writer
            .observe(&fresh, b"separate request after release")
            .await
    };
    assert_eq!(peer.ip(), IpAddr::V4(SECOND));
    assert_eq!(writer.observe(&first, b"retained").await, original);
    writer.close().await;
    wait_leases(&network, 0).await;
    assert_eq!(budget.occupied(), 0);
    println!(
        "turnover attempted={next:?} held_at_return={held} original={original} final={peer} permits=0"
    );
    assert!(
        next.is_ok(),
        "a discarded unpublished idle slot still owns the required permit"
    );
}

#[tokio::test]
async fn an_unused_secondary_returns_its_permit_before_the_replacement_bind() {
    tokio::time::timeout(Duration::from_secs(60), permit_turnover())
        .await
        .expect("permit turnover");
}

async fn logical_withdrawal() {
    let network = NetworkAuthority::from_snapshot(snapshot(Some(1), 1)).expect("first path");
    let a = receiver().await;
    let b = receiver().await;
    let c = receiver().await;
    let mut writer = Writer::open(false, &network, address(&a)).await;
    let peer_a = writer.observe(&a, b"a").await;
    change(&network, 2, 2, 2);
    let peer_b = writer.observe(&b, b"b").await;
    assert_ne!(peer_a, peer_b);
    let mut withdraw = snapshot(Some(1), 3);
    withdraw.paths.truncate(1);
    network.apply_snapshot(withdraw).expect("withdraw b");
    wait_leases(&network, 1).await;
    let stale = writer.send(address(&b), b"must not migrate").await;
    assert_eq!(stale, Err(UdpDispatchError::MappingWithdrawn));
    change(&network, 3, 3, 4);
    let peer_c = writer.observe(&c, b"unrelated").await;
    let after = writer
        .send(address(&b), b"after unrelated allocation")
        .await;
    if after.is_ok() {
        let (bytes, source) = read_from(&b).await;
        assert_eq!(bytes, b"after unrelated allocation");
        assert_eq!(source, peer_c, "unexpected physical owner");
    }
    assert_eq!(writer.observe(&a, b"a again").await, peer_a);
    writer.close().await;
    wait_leases(&network, 0).await;
    println!("withdrawn before={stale:?} after={after:?} old={peer_b} different={peer_c}");
    assert_eq!(
        stale, after,
        "an unrelated allocation changed the retired destination's status"
    );
}

#[tokio::test]
async fn unrelated_allocation_cannot_migrate_a_withdrawn_target() {
    tokio::time::timeout(Duration::from_secs(60), logical_withdrawal())
        .await
        .expect("withdrawn target");
}

async fn active_close() {
    let network = NetworkAuthority::from_snapshot(snapshot(Some(1), 1)).expect("first path");
    let a = receiver().await;
    let b = receiver().await;
    let (dispatcher, budget) = bounded_dispatcher(&network, address(&a).port(), 2);
    let Writer::Full(open) = Writer::open_from(false, dispatcher, address(&a)).await else {
        panic!("expected direct association")
    };
    let mut state = open.writer.direct_writer_handle().expect("active writer");
    drop(open);
    Arc::get_mut(&mut state).expect("only writer").udp_noise = Some(tokio::sync::Mutex::new(
        weneed_platform_net::anti_dpi::UdpNoiseSender::new(Arc::new(
            weneed_routing_core::UdpNoisePlan::disabled(),
        )),
    ));
    state
        .send_to(b"old", address(&a))
        .await
        .expect("initial packet");
    assert_eq!(read_from(&a).await.0, b"old");
    change(&network, 2, 2, 2);
    let gate = state.udp_noise.as_ref().expect("write gate").lock().await;
    let mut active = Box::pin(state.send_to(b"pending", address(&b)));
    wait_until_selected(active.as_mut(), &state, 2).await;
    assert_eq!(budget.occupied(), 2);
    state.close().await.expect("close while writer is parked");
    let during = budget.occupied();
    assert_eq!(
        during, 1,
        "only the pending writer can retain a physical permit"
    );
    assert_eq!(state.table.lock().expect("table").registered_sockets(), 0);
    assert_eq!(
        active.await,
        Err(UdpDispatchError::Platform(
            crate::PlatformNetworkError::Cancelled
        ))
    );
    drop(gate);
    wait_leases(&network, 0).await;
    assert_eq!(budget.occupied(), 0);
    state.close().await.expect("idempotent close");
    println!("close pending={during} registered=0 released=0");
}

#[tokio::test]
async fn close_can_join_readers_while_a_live_writer_still_has_its_permit() {
    tokio::time::timeout(Duration::from_secs(60), active_close())
        .await
        .expect("active close");
}
