// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::*;
use crate::sing_mux::SingMuxProtocol;
use tokio::time::{advance, timeout};

fn deadline() -> Instant {
    (tokio::time::Instant::now() + BOUND).into_std()
}

async fn publish(pool: &OutboundMuxPool, entry: CarrierEntry) -> AcquiredCarrier {
    pool.register_dial(
        pool.dials.reserve(),
        Ok(entry),
        deadline(),
        &CancellationToken::new(),
    )
    .await
    .expect("register live carrier with its first opening reserved")
}

#[tokio::test(start_paused = true)]
async fn empty_pool_reclaims_writers_but_never_a_reservation_or_a_single_held_half() {
    for idle in [0, 3] {
        let (_listener, mut pool) = silent_carrier().await;
        pool.plan.protocol = NativeMultiplexProtocol::MuxCool;
        pool.plan.idle_timeout_secs = idle;
        let (session, token, _peer) = connected_mux_cool();
        let entry = Arc::into_inner(cool_entry(&session, 0)).expect("exclusive carrier");
        let held = publish(&pool, entry).await;
        advance(Duration::from_secs(7)).await;
        assert!(!token.is_cancelled());
        let (reader, writer) = session.open_tcp(&destination()).await.expect("open TCP");
        drop(held);
        drop(reader);
        advance(Duration::from_secs(7)).await;
        assert!(!token.is_cancelled());
        assert_eq!(session.active_streams(), 1);
        drop(writer);
        assert_eq!(session.active_streams(), 0);
        if idle == 0 {
            advance(Duration::from_secs(70)).await;
            assert!(!token.is_cancelled());
            assert_eq!(pool.state.lock().await.carriers.len(), 1);
        } else {
            timeout(BOUND, token.cancelled())
                .await
                .expect("idle carrier retires without a new request");
            assert!(pool.state.lock().await.carriers.is_empty());
        }
        assert!(pool.shutdown_bounded(deadline()).await);
    }
}

#[tokio::test(start_paused = true)]
async fn even_an_abandoned_open_at_the_deadline_invalidates_the_previous_idle_period() {
    let (_listener, mut pool) = silent_carrier().await;
    pool.plan.protocol = NativeMultiplexProtocol::MuxCool;
    pool.plan.idle_timeout_secs = 0;
    let (session, token, _peer) = connected_mux_cool();
    let entry = cool_entry(&session, 0);
    pool.state.lock().await.carriers.push(Arc::clone(&entry));
    let mut watch = Box::pin(entry.watch_idle(
        Arc::downgrade(&pool.state),
        &pool.dials,
        Duration::from_secs(10),
        &pool.idle_drain,
    ));
    assert_pending(&mut watch).await;
    let gate = pool.state.lock().await;
    advance(Duration::from_secs(11)).await;
    assert_pending(&mut watch).await;
    let held = pool
        .try_reserve_carrier(&gate.carriers, 1)
        .expect("new use");
    drop(held);
    drop(gate);
    assert_pending(&mut watch).await;
    advance(Duration::from_secs(8)).await;
    assert_pending(&mut watch).await;
    assert!(!token.is_cancelled());
    assert_eq!(pool.state.lock().await.carriers.len(), 1);
    timeout(BOUND, watch).await.expect("new interval elapses");
    assert!(pool.state.lock().await.carriers.is_empty());
    timeout(BOUND, token.cancelled())
        .await
        .expect("writer drained");
    assert!(pool.shutdown_bounded(deadline()).await);
}

#[tokio::test(start_paused = true)]
async fn framed_carriers_without_children_retire_independently_of_control_traffic() {
    for protocol in [
        SingMuxProtocol::Smux,
        SingMuxProtocol::Yamux,
        SingMuxProtocol::H2Mux,
    ] {
        let (_listener, mut pool) = silent_carrier().await;
        pool.plan.idle_timeout_secs = 3;
        let (entry, _server) = sing_mux::connected(protocol).await;
        let token = entry.cancel.clone();
        let held = publish(&pool, entry).await;
        advance(Duration::from_secs(7)).await;
        assert!(!token.is_cancelled());
        drop(held);
        timeout(BOUND, token.cancelled())
            .await
            .expect("framed carrier retirement");
        assert!(pool.state.lock().await.carriers.is_empty());
        assert!(pool.shutdown_bounded(deadline()).await);
    }
}
