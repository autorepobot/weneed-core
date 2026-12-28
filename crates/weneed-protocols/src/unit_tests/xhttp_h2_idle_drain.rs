// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::*;

#[tokio::test]
async fn host_drain_waits_for_the_first_reservation_and_the_last_packet_writer() {
    tokio::time::timeout(Duration::from_secs(30), async {
        let (io, _peer) = tokio::io::duplex(4096);
        let (sender, _connection) = h2::client::handshake(io).await.expect("client preface");
        let parent = Arc::new(Parent {
            sender: SyncMutex::new(Some(sender)),
            path: None,
            tls_guard: None,
            max_send_data_frame: None,
            server: SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
            scope: None,
            max_streams: 4,
            active: watch::Sender::new(Active::default()),
            alive: AtomicBool::new(true),
            draining: AtomicBool::new(false),
            limits: SyncMutex::new(Limits {
                uses: None,
                requests: None,
                reusable_until: None,
            }),
        });
        let tasks = DriverRegistry::new();
        let first = ParentSelection::First(Arc::clone(&parent));
        tasks.begin_idle_drain();
        let mut drain = tasks.watch_idle_drain();
        let mut idle = Box::pin(parent.wait_idle(&mut drain));
        let mut cx = Context::from_waker(std::task::Waker::noop());
        assert!(idle.as_mut().poll(&mut cx).is_pending());
        drop(ParentSelection::Reused(Arc::clone(&parent)));
        tokio::time::pause();
        tokio::time::advance(IDLE_GRACE + Duration::from_secs(1)).await;
        tokio::time::resume();
        assert!(idle.as_mut().poll(&mut cx).is_pending());
        let [mut slot] = first
            .parent()
            .reserve([SlotKind::Packet])
            .expect("first claim");
        drop(first);
        let writer = slot.split_packet_writer();
        drop(slot);
        assert_eq!(parent.active.borrow().requests, 0);
        assert!(idle.as_mut().poll(&mut cx).is_pending());
        let mut next = writer.packet_request();
        assert!(next.reserve_next_packet().await.expect("next POST"));
        drop(writer);
        assert!(idle.as_mut().poll(&mut cx).is_pending());
        drop(next);
        assert!(idle.as_mut().poll(&mut cx).is_ready());
        assert!(!parent.can_submit());
        assert!(tasks.idle_drain_pending(), "driver still owns final close");
        drop(idle);
        drop(drain);
        assert!(!tasks.idle_drain_pending());
    })
    .await
    .expect("bounded idle-state transitions");
}

#[tokio::test]
async fn host_drain_drives_a_real_h2_parent_to_peer_close_without_stopping_the_registry() {
    tokio::time::timeout(Duration::from_secs(30), async {
        let (listener, mut peers) = Listener::bind().await;
        let tasks = DriverRegistry::new();
        let plan = plan(1, 4);
        let cancel = CancellationToken::new();
        let slot = reserve(&plan, &tasks, &listener, &cancel)
            .await
            .expect("owner");
        let peer = peers.recv().await.expect("physical peer");
        tasks.begin_idle_drain();
        assert!(tasks.idle_drain_pending());
        assert!(slot.parent().can_submit());
        drop(slot);
        peer.task.await.expect("peer observed parent retirement");
        tasks.h2_drained_for_test().await;
        assert!(!tasks.idle_drain_pending());
        assert!(!tasks.stop().is_cancelled());
        assert!(tasks.shutdown(WAIT).await);
        let report = tasks.snapshot();
        assert_eq!(report.started, report.joined);
        assert_eq!(report.h2_driver_failures, 0);
    })
    .await
    .expect("H2 driver never finished idle retirement");
}

// Inspect the same idle decision as the live driver. The one second is virtual,
// and covers only the eligibility decision. Let peer IO finish on real time.
async fn probe_abandoned(tasks: &DriverRegistry, parent: &Parent) {
    assert_eq!(parent.active.borrow().flows, 0);
    assert_eq!(parent.active.borrow().requests, 0);
    let mut drain = tasks.watch_idle_drain();
    tokio::time::pause();
    tasks.begin_idle_drain();
    let result = tokio::time::timeout(Duration::from_secs(1), parent.wait_idle(&mut drain)).await;
    tokio::time::resume();
    drop(drain);
    assert!(
        result.is_ok() && !parent.can_submit(),
        "unused parent missed host drain: result={result:?}, alive={}, sender={}, pending={}, tasks={:?}",
        parent.alive.load(Ordering::Acquire),
        parent.sender_lock().is_some(),
        tasks.idle_drain_pending(),
        tasks.snapshot(),
    );
}

async fn clean_drivers(tasks: &DriverRegistry, peers: impl IntoIterator<Item = Peer>) {
    for peer in peers {
        peer.task.await.expect("peer observed driver close");
    }
    tasks.h2_drained_for_test().await;
    assert!(!tasks.idle_drain_pending());
    assert!(tasks.shutdown(WAIT).await);
    let snapshot = tasks.snapshot();
    assert_eq!(snapshot.started, snapshot.joined);
    assert_eq!(snapshot.h2_driver_failures, 0);
}

#[tokio::test]
async fn zero_initial_stream_limit_releases_the_unclaimed_parent_on_host_drain() {
    tokio::time::timeout(Duration::from_secs(30), async {
        let (mut listener, mut peers) = Listener::bind().await;
        listener.advertised_streams = 0;
        let tasks = DriverRegistry::new();
        let plan = plan(1, 4);
        let cancel = CancellationToken::new();
        let error = reserve(&plan, &tasks, &listener, &cancel)
            .await
            .err()
            .expect("zero stream credit must reject the reservation");
        assert_eq!(error.kind, Kind::Io(io::ErrorKind::WouldBlock));
        let peer = peers.recv().await.expect("zero-limit peer");
        let unused = plan
            .pool
            .parents()
            .live
            .first()
            .and_then(Weak::upgrade)
            .expect("driver owns the new parent");
        assert_eq!(
            unused.sender().expect("sender").current_max_send_streams(),
            0
        );
        probe_abandoned(&tasks, &unused).await;
        clean_drivers(&tasks, [peer]).await;
    })
    .await
    .expect("zero-limit parent retirement");
}

#[tokio::test]
async fn paired_fallback_retires_only_the_unused_parent_during_host_drain() {
    tokio::time::timeout(Duration::from_secs(30), async {
        let (mut listener, mut peers) = Listener::bind().await;
        let tasks = DriverRegistry::new();
        let mut plan = plan(2, 4);
        plan.pool.scale_up = 1;
        let cancel = CancellationToken::new();
        let held = reserve(&plan, &tasks, &listener, &cancel)
            .await
            .expect("shared parent");
        let shared = peers.recv().await.expect("first peer");
        listener.advertised_streams = 1;
        let (upload, download) = plan
            .pool
            .reserve_pair(&tasks, &listener.dial(&cancel), SlotKind::Fixed, || {
                Box::pin(listener.connect())
            })
            .await
            .expect("pair on shared parent");
        let extra = peers.recv().await.expect("unused peer");
        assert!(Arc::ptr_eq(&held.flow.parent, &upload.flow.parent));
        assert!(Arc::ptr_eq(&held.flow.parent, &download.flow.parent));
        let unused = plan
            .pool
            .parents()
            .live
            .iter()
            .filter_map(Weak::upgrade)
            .find(|p| !Arc::ptr_eq(p, &held.flow.parent))
            .expect("unused parent");
        probe_abandoned(&tasks, &unused).await;
        extra.task.await.expect("unused peer retired");
        assert!(held.parent().can_submit());
        assert!(tasks.idle_drain_pending());
        drop((held, upload, download));
        clean_drivers(&tasks, [shared]).await;
    })
    .await
    .expect("paired fallback retirement");
}
