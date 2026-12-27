// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::*;

#[tokio::test]
async fn unpublished_carriers_remain_owned_before_poll_at_the_gate_and_during_join() {
    for (poll, rejected) in [(false, false), (true, false), (true, true)] {
        let (_listener, mut pool) = silent_carrier().await;
        pool.plan.protocol = NativeMultiplexProtocol::MuxCool;
        let (session, token, _peer) = connected_mux_cool();
        let observers = session
            .tasks
            .lock()
            .await
            .iter()
            .map(tokio::task::JoinHandle::abort_handle)
            .collect::<Vec<_>>();
        let caller = CancellationToken::new();
        let gate = if rejected {
            caller.cancel();
            None
        } else {
            Some(pool.state.lock().await)
        };
        let entry = Arc::into_inner(cool_entry(&session, 0)).expect("only carrier reference");
        let mut registration = Box::pin(pool.register_dial(
            pool.dials.reserve(),
            Ok(entry),
            Instant::now() + BOUND,
            &caller,
        ));
        if poll {
            assert_pending(registration.as_mut()).await;
        }
        drop(registration);
        drop(gate);
        assert_eq!(pool.dials.count(), 0);
        assert!(token.is_cancelled());
        assert!(pool.shutdown_bounded(Instant::now() + BOUND).await);
        assert!(session.tasks.lock().await.is_empty());
        assert!(
            observers.iter().all(tokio::task::AbortHandle::is_finished),
            "poll={poll}, rejected={rejected}"
        );
    }
}

#[tokio::test]
async fn an_expired_pool_shutdown_fences_admission_while_the_gate_is_held() {
    let (_listener, pool) = silent_carrier().await;
    let gate = pool.state.lock().await;
    let result = tokio::time::timeout(BOUND, pool.shutdown_bounded(Instant::now()))
        .await
        .expect("bounded gate");
    assert!(!result);
    let err = pool
        .acquire_carrier(Instant::now() + BOUND, &CancellationToken::new(), None)
        .await
        .err()
        .expect("gate closed");
    assert_eq!(err.kind, Kind::Cancelled);
    drop(gate);
    assert!(pool.shutdown_bounded(Instant::now() + BOUND).await);
}

#[test]
fn timed_out_join_and_a_drop_off_runtime_are_collectable_after_the_owner_resumes() {
    let runtime = || {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("runtime")
    };
    let owner = runtime();
    let stopper = runtime();
    let (_listener, mut pool) = owner.block_on(silent_carrier());
    pool.plan.protocol = NativeMultiplexProtocol::MuxCool;
    let (session, _token, _peer) = owner.block_on(async { connected_mux_cool() });
    let entry = Arc::into_inner(cool_entry(&session, 0)).expect("owned carrier");
    let caller = CancellationToken::new();
    drop(pool.register_dial(
        pool.dials.reserve(),
        Ok(entry),
        Instant::now() + BOUND,
        &caller,
    ));
    stopper.block_on(async {
        for _ in 0..2 {
            assert!(
                !tokio::time::timeout(BOUND, pool.shutdown_bounded(Instant::now()))
                    .await
                    .expect("bounded stop")
            );
            assert!(!session.tasks.lock().await.is_empty());
        }
    });
    owner.block_on(async {
        assert!(pool.shutdown_bounded(Instant::now() + BOUND).await);
        assert!(session.tasks.lock().await.is_empty());
    });
}

#[tokio::test]
async fn dropped_open_releases_the_connection_reservation_without_burning_a_lifetime_id() {
    let (_listener, mut pool) = silent_carrier().await;
    pool.plan.protocol = NativeMultiplexProtocol::MuxCool;
    pool.plan.only_tcp = false;
    let (session, _token, _peer) = connected_mux_cool();
    let prior = MUX_COOL_HARD_SESSION_CAP - 1;
    let entry = cool_entry(&session, prior);
    pool.state.lock().await.carriers.push(Arc::clone(&entry));
    let caller = CancellationToken::new();
    let dest = destination();
    let deadline = Instant::now() + BOUND;
    let permits = session
        .writer_tx
        .try_reserve_many(session.writer_tx.max_capacity())
        .expect("fill writer");
    let mut open = Box::pin(pool.open_tcp(&dest, deadline, &caller, None));
    assert_pending(open.as_mut()).await;
    assert_eq!(entry.reserved_opening.load(Ordering::Acquire), 1);
    let mut competing = Box::pin(pool.acquire_carrier(deadline, &caller, None));
    assert_pending(competing.as_mut()).await;
    assert_eq!(entry.reserved_opening.load(Ordering::Acquire), 1);
    drop(open);
    drop(
        tokio::time::timeout(BOUND, competing)
            .await
            .expect("wake on release")
            .expect("last slot available"),
    );
    #[cfg(feature = "udp-relay")]
    assert_pending(pool.open_udp_with_mode(&dest, true, deadline, &caller, None)).await;
    assert_eq!(entry.reserved_opening.load(Ordering::Acquire), 0);
    assert_eq!(entry.opened_total.load(Ordering::Acquire), prior);
    assert_eq!(session.active_streams(), 0);
    assert!(session.substreams.lock().await.is_empty());
    drop(permits);
    let opened = pool
        .open_tcp(&dest, deadline, &caller, None)
        .await
        .expect("last committed stream");
    assert_eq!(
        entry.opened_total.load(Ordering::Acquire),
        MUX_COOL_HARD_SESSION_CAP
    );
    drop(opened);
    assert!(pool.shutdown_bounded(deadline).await);
}
