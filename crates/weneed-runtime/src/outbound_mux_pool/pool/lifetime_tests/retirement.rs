// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::*;
use crate::native_socks_transport::NativeSocksWrite;
use crate::outbound_mux_pool::read_forward_mux_frame;
use crate::vless_reverse::MuxStatus;

#[test]
fn reclaim_moves_back_to_the_pool_if_its_caller_runtime_is_destroyed() {
    let runtime = || {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("runtime")
    };
    let owner = runtime();
    let caller = runtime();
    let (_listener, mut pool) = owner.block_on(silent_carrier());
    pool.plan.protocol = NativeMultiplexProtocol::MuxCool;
    let (session, token, _peer) = owner.block_on(async { connected_mux_cool() });
    let flow = owner
        .block_on(session.open_tcp(&destination()))
        .expect("open earlier stream");
    caller.block_on(async {
        let mut state = pool.state.lock().await;
        state
            .carriers
            .push(cool_entry(&session, MUX_COOL_HARD_SESSION_CAP));
        pool.move_retired(&mut state);
        assert!(state.carriers.is_empty());
    });
    drop(caller);
    assert!(!token.is_cancelled());
    drop(flow);
    owner.block_on(async {
        wait_reclaimed(&pool).await;
        assert!(token.is_cancelled());
        assert!(session.tasks.lock().await.is_empty());
        assert!(pool.shutdown_bounded(Instant::now() + BOUND).await);
    });
}

#[tokio::test(flavor = "multi_thread", worker_threads = 3)]
async fn concurrent_queued_opens_respect_both_stream_and_lifetime_capacity() {
    for (prior, allowed) in [(0, 2), (MUX_COOL_HARD_SESSION_CAP - 1, 1)] {
        let (_listener, mut pool) = silent_carrier().await;
        pool.plan.protocol = NativeMultiplexProtocol::MuxCool;
        pool.plan.max_streams_per_connection = 2;
        let pool = Arc::new(pool);
        let (session, _token, _peer) = connected_mux_cool();
        let entry = cool_entry(&session, prior);
        pool.state.lock().await.carriers.push(Arc::clone(&entry));
        let capacity = session
            .writer_tx
            .try_reserve_many(session.writer_tx.max_capacity())
            .expect("hold writer");
        let cancel = CancellationToken::new();
        let mut attempts = tokio::task::JoinSet::new();
        for _ in 0..8 {
            let caller = cancel.clone();
            let target = Arc::clone(&pool);
            attempts.spawn(async move {
                target
                    .open_tcp(
                        &destination(),
                        Instant::now() + BOUND + BOUND,
                        &caller,
                        None,
                    )
                    .await
                    .err()
                    .map(|error| error.kind)
            });
        }
        tokio::time::timeout(BOUND, async {
            loop {
                let active = entry.reserved_opening.load(Ordering::Acquire);
                let waiting = pool.connecting_waiters.load(Ordering::Acquire);
                assert!(active <= allowed, "reserved={active}, cap={allowed}");
                if active + waiting == 8 {
                    assert_eq!(active, allowed);
                    break;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("all concurrent callers reached the admission or writer gate");
        cancel.cancel();
        tokio::time::timeout(BOUND, async {
            while let Some(result) = attempts.join_next().await {
                assert_eq!(result.expect("caller"), Some(Kind::Cancelled));
            }
        })
        .await
        .expect("cancel all held callers");
        assert_eq!(entry.reserved_opening.load(Ordering::Acquire), 0);
        assert_eq!(entry.opened_total.load(Ordering::Acquire), prior);
        assert_eq!(pool.connecting_waiters.load(Ordering::Acquire), 0);
        assert_eq!(session.active_streams(), 0);
        assert!(session.substreams.lock().await.is_empty());
        drop(capacity);
        assert!(pool.shutdown_bounded(Instant::now() + BOUND).await);
    }
}

async fn wait_reclaimed(pool: &OutboundMuxPool) {
    tokio::time::timeout(BOUND, async {
        loop {
            let changed = pool.dials.changed.notified();
            tokio::pin!(changed);
            changed.as_mut().enable();
            if pool.dials.retiring.occupied(&pool.dials.changed) == 0 {
                break;
            }
            changed.await;
        }
    })
    .await
    .expect("draining carriers must become reclaimable after their last stream");
}

async fn stale_with_active_stream(fallback: bool) {
    let (_listener, mut pool) = silent_carrier().await;
    pool.plan.protocol = NativeMultiplexProtocol::MuxCool;
    let (session, token, mut peer) = connected_mux_cool();
    let (reader, mut writer) = session
        .open_tcp(&destination())
        .await
        .expect("existing stream");
    let entry = cool_entry(&session, MUX_COOL_HARD_SESSION_CAP);
    pool.state.lock().await.carriers.push(Arc::clone(&entry));
    let caller = CancellationToken::new();
    let deadline = Instant::now() + BOUND;
    if fallback {
        let failure = VlessRawFailure::new(Phase::Connect, Kind::Internal);
        assert!(
            pool.register_dial(pool.dials.reserve(), Err(failure), deadline, &caller)
                .await
                .is_err()
        );
    } else {
        assert_pending(pool.acquire_carrier(deadline, &caller, None)).await;
    }
    assert!(pool.state.lock().await.carriers.is_empty());
    assert_eq!(pool.dials.count(), 0);
    assert_eq!(pool.dials.retiring.occupied(&pool.dials.changed), 1);
    assert!(!token.is_cancelled());
    assert_pending(pool.acquire_carrier(deadline, &caller, None)).await;
    assert_eq!(pool.dials.count(), 0);
    drop(reader);
    assert_eq!(session.active_streams(), 1);
    assert_eq!(
        writer
            .write(b"retained")
            .await
            .expect("old upload still works"),
        8
    );
    writer.close_session().await.expect("close old flow");
    drop(writer);
    let read = async {
        for status in [MuxStatus::New, MuxStatus::Keep, MuxStatus::End] {
            let frame = read_forward_mux_frame(&mut peer)
                .await
                .expect("old carrier frame")
                .0;
            assert_eq!(frame.status, status);
            if status == MuxStatus::Keep {
                assert_eq!(frame.payload.as_deref(), Some(b"retained".as_slice()));
            }
        }
    };
    tokio::time::timeout(BOUND, read)
        .await
        .expect("trailing data and END before retirement");
    wait_reclaimed(&pool).await;
    assert!(token.is_cancelled());
    assert!(session.tasks.lock().await.is_empty());
    assert!(pool.shutdown_bounded(Instant::now() + BOUND).await);
}

#[tokio::test]
async fn exhausted_carrier_drains_without_accepting_new_opens_on_both_paths() {
    stale_with_active_stream(true).await;
    stale_with_active_stream(false).await;
}

#[tokio::test]
async fn shutdown_joins_a_retired_carrier_even_while_stream_halves_are_held() {
    let (_listener, mut pool) = silent_carrier().await;
    pool.plan.protocol = NativeMultiplexProtocol::MuxCool;
    let (session, token, _peer) = connected_mux_cool();
    let stream = session
        .open_tcp(&destination())
        .await
        .expect("active stream");
    pool.state
        .lock()
        .await
        .carriers
        .push(cool_entry(&session, MUX_COOL_HARD_SESSION_CAP));
    assert_pending(pool.acquire_carrier(Instant::now() + BOUND, &CancellationToken::new(), None))
        .await;
    assert!(!token.is_cancelled());
    let mut first = Box::pin(pool.shutdown_bounded(Instant::now() + BOUND));
    assert_pending(first.as_mut()).await;
    drop(first);
    assert!(pool.shutdown_bounded(Instant::now() + BOUND).await);
    assert!(token.is_cancelled());
    assert!(session.tasks.lock().await.is_empty());
    drop(stream);
}

#[tokio::test]
async fn a_retired_connection_can_still_have_a_reserved_open() {
    let (_listener, mut pool) = silent_carrier().await;
    pool.plan.protocol = NativeMultiplexProtocol::MuxCool;
    let (session, token, _peer) = connected_mux_cool();
    let entry = cool_entry(&session, 0);
    pool.state.lock().await.carriers.push(Arc::clone(&entry));
    let caller = CancellationToken::new();
    let held = pool
        .acquire_carrier(Instant::now() + BOUND, &caller, None)
        .await
        .expect("reserve");
    let retiring = pool
        .state
        .lock()
        .await
        .carriers
        .pop()
        .expect("published connection");
    pool.dials.retiring.push(retiring, &pool.dials.changed);
    let pair = session
        .open_tcp(&destination())
        .await
        .expect("finish already admitted stream");
    held.committed_mux_cool();
    drop(held);
    assert!(!token.is_cancelled());
    drop(pair);
    wait_reclaimed(&pool).await;
    assert!(session.tasks.lock().await.is_empty());
    assert!(pool.shutdown_bounded(Instant::now() + BOUND).await);
}

#[tokio::test]
async fn effective_stream_cap_counts_reservations_before_fallback() {
    let (_listener, mut pool) = silent_carrier().await;
    pool.plan.protocol = NativeMultiplexProtocol::MuxCool;
    for cap in [0, 1025, u32::MAX] {
        pool.plan.max_streams_per_connection = cap;
        assert_eq!(pool.effective_hard_cap(), 1024);
    }
    pool.plan.max_streams_per_connection = 1;
    let (session, _token, _peer) = connected_mux_cool();
    let entry = cool_entry(&session, 0);
    pool.state.lock().await.carriers.push(Arc::clone(&entry));
    let caller = CancellationToken::new();
    let deadline = Instant::now() + BOUND;
    let held = pool
        .acquire_carrier(deadline, &caller, None)
        .await
        .expect("one open allowed");
    let failed = Err(VlessRawFailure::new(Phase::Connect, Kind::Internal));
    assert!(
        pool.register_dial(pool.dials.reserve(), failed, deadline, &caller)
            .await
            .is_err()
    );
    assert_eq!(entry.reserved_opening.load(Ordering::Acquire), 1);
    drop(held);
    assert_eq!(entry.reserved_opening.load(Ordering::Acquire), 0);
    assert!(pool.shutdown_bounded(deadline).await);
}
