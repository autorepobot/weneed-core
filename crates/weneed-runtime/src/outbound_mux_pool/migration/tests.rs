// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::super::mux_end_msg;
use super::*;
use tokio::sync::oneshot;

const BUDGET: Duration = Duration::from_secs(30);

fn key() -> Key {
    ("inbound".into(), [0x10; 16], [0x20; 8])
}

#[tokio::test(start_paused = true)]
async fn a_new_binding_takes_over_the_idle_lease_without_pin_by_the_old_sender() {
    use weneed_stream_transport::mux_activity::MuxActivity;
    let mut owner = MigrationOwner::default();
    let a = MuxActivity::default();
    let b = MuxActivity::default();
    let (tx, _rx) = mpsc::channel(2);
    let first = (1, tx.clone(), EndQueue::tracking(&a));
    let table = owner.handle();
    let (session, stale) = attach(&table, key(), first, None, |reply| {
        let (up, mut rx) = mpsc::channel(1);
        let cancel = CancellationToken::new();
        Some((Session::new(up, reply, cancel.clone(), None), async move {
            cancel.cancelled().await;
            rx.close();
        }))
    })
    .expect("original route");
    let next = (2, tx, EndQueue::tracking(&b));
    let (moved, current) =
        attach::<std::future::Ready<()>>(&table, key(), next, None, |_| None).expect("reuse NAT");
    assert!(Arc::ptr_eq(&session, &moved));
    assert!(!stale.active());
    assert!(current.active());
    let interval = Duration::from_secs(3);
    // Observe both gates at the same instant. The external shutdown budget
    // uses the host clock, so do not spend it advancing a virtual timeout.
    tokio::time::advance(interval * 2).await;
    tokio::select! {
        biased;
        () = a.retire_when_idle(Some(interval)) => {}
        () = std::future::ready(()) => panic!("old carrier still has a lease"),
    }
    assert!(a.acquire().is_none());
    tokio::select! {
        biased;
        () = b.retire_when_idle(Some(interval)) => panic!("new carrier retired during use"),
        () = std::future::ready(()) => {}
    }
    drop(session);
    drop(moved);
    assert!(owner.shutdown(BUDGET).await);
    tokio::time::timeout(BUDGET, b.retire_when_idle(Some(interval)))
        .await
        .expect("final lease released");
}

fn register(
    handle: &Arc<dyn XudpMigrationTableHandle>,
    channel: &mpsc::Sender<MuxWireMsg>,
    id: u16,
) -> Option<(Arc<Session>, Binding)> {
    attach(
        handle,
        key(),
        (id, channel.clone(), EndQueue::default()),
        None,
        |reply| {
            let cancel = CancellationToken::new();
            let (tx, mut rx) = mpsc::channel(2);
            let session = Session::new(tx, reply, cancel.clone(), None);
            let finishing = session.finishing.clone();
            Some((session, async move {
                tokio::select! {
                    () = finishing.cancelled() => {}
                    () = cancel.cancelled() => {}
                }
                rx.close();
            }))
        },
    )
}

#[tokio::test]
async fn generations_do_not_share_fallback_or_shutdown() {
    let mut left = MigrationOwner::default();
    let mut right = MigrationOwner::default();
    let (tx, _rx) = mpsc::channel(4);
    let a = left.handle();
    let b = right.handle();
    let missing: Arc<dyn XudpMigrationTableHandle> =
        Arc::new(weneed_protocols::hooks::NoopXudpMigrationTable);
    assert!(register(&missing, &tx, 1).is_none());
    let (old, _) = register(&a, &tx, 1).expect("first generation");
    let (current, _) = register(&b, &tx, 1).expect("second generation");
    assert!(!Arc::ptr_eq(&old, &current));
    assert!(left.shutdown(BUDGET).await);
    assert!(old.cancel.is_cancelled() && old.uplink.is_closed());
    assert!(register(&a, &tx, 2).is_none());
    assert!(!current.cancel.is_cancelled());
    assert!(right.shutdown(BUDGET).await);
    assert!(current.cancel.is_cancelled());
}

#[tokio::test]
async fn stale_end_cannot_cancel_the_new_writer_and_blocked_reply_moves() {
    let mut owner = MigrationOwner::default();
    let a = owner.handle();
    let b = owner.handle();
    let (stale, mut before) = mpsc::channel(1);
    let (current, mut after) = mpsc::channel(1);
    stale.try_send(mux_end_msg(1)).expect("fill old queue");
    let (session, retired) = register(&a, &stale, 7).expect("old carrier");
    let pending = session.deliver(mux_end_msg);
    tokio::pin!(pending);
    tokio::select! {
        biased;
        ()=&mut pending=>panic!("old queue should be blocked"),
        ()=std::future::ready(())=>{}
    }
    let (rebound, live) = register(&b, &current, 8).expect("handoff");
    assert!(Arc::ptr_eq(&session, &rebound));
    let destination = Destination::new(
        weneed_routing_core::Network::Udp,
        weneed_routing_core::Host::Ip(std::net::Ipv4Addr::LOCALHOST.into()),
        53,
    );
    disconnect(
        &a,
        &key(),
        7,
        &stale,
        &retired,
        Some((destination, Vec::new())),
    );
    disconnect(&b, &key(), 7, &current, &live, None);
    assert!(!rebound.finishing.is_cancelled());
    assert!(rebound.take_terminal().is_none());
    assert!(!rebound.cancel.is_cancelled());
    tokio::time::timeout(BUDGET, &mut pending)
        .await
        .expect("reply stayed on stale writer");
    assert_eq!(after.try_recv().expect("current reply").frame.session_id, 8);
    assert_eq!(
        before.try_recv().expect("previous packet").frame.session_id,
        1
    );
    assert!(before.try_recv().is_err());
    disconnect(&b, &key(), 8, &current, &live, None);
    assert!(rebound.finishing.is_cancelled());
    assert!(
        !rebound.cancel.is_cancelled(),
        "allow previously accepted packets to drain"
    );
    assert!(owner.shutdown(BUDGET).await);
    assert!(rebound.cancel.is_cancelled());
}

#[tokio::test]
async fn closing_seals_admission_and_joins_even_after_an_end_removed_the_key() {
    let mut owner = MigrationOwner::default();
    let table = owner.handle();
    let (tx, _rx) = mpsc::channel(1);
    let (release, done) = oneshot::channel();
    let (started, observed) = oneshot::channel();
    let (exposed, binding) = attach(
        &table,
        key(),
        (4, tx.clone(), EndQueue::default()),
        None,
        |reply| {
            let (send, receiver) = mpsc::channel(1);
            Some((
                Session::new(send, reply, CancellationToken::new(), None),
                async move {
                    started.send(()).expect("signal ready");
                    done.await.expect("wait for explicit completion");
                    drop(receiver);
                },
            ))
        },
    )
    .expect("register");
    observed.await.expect("worker was polled");
    disconnect(&table, &key(), 4, &tx, &binding, None);
    let closing = owner.shutdown(BUDGET);
    tokio::pin!(closing);
    tokio::select! {
        biased;
        _=&mut closing=>panic!("shutdown returned before a detached task completed"),
        ()=std::future::ready(())=>{}
    }
    assert!(register(&table, &tx, 5).is_none());
    release.send(()).expect("worker still owned");
    assert!(closing.await);
    assert!(exposed.uplink.is_closed());
}

#[tokio::test]
async fn an_expired_shutdown_aborts_then_allows_a_later_join() {
    let mut owner = MigrationOwner::default();
    let table = owner.handle();
    let (tx, _rx) = mpsc::channel(1);
    let (started, observed) = oneshot::channel();
    let (exposed, _) = attach(&table, key(), (5, tx, EndQueue::default()), None, |reply| {
        let (send, receiver) = mpsc::channel(1);
        Some((
            Session::new(send, reply, CancellationToken::new(), None),
            async move {
                started.send(()).expect("signal ready");
                std::future::pending::<()>().await;
                drop(receiver);
            },
        ))
    })
    .expect("register");
    observed.await.expect("worker was polled");
    assert!(!owner.shutdown(Duration::ZERO).await);
    assert!(exposed.cancel.is_cancelled());
    assert!(owner.shutdown(BUDGET).await);
    assert!(exposed.uplink.is_closed());
}

#[tokio::test]
async fn startup_unwind_does_not_leave_an_owner_in_the_task_graph() {
    let owner = MigrationOwner::default();
    let table = owner.handle();
    let (tx, _rx) = mpsc::channel(1);
    let (session, _) = register(&table, &tx, 6).expect("registration");
    drop(owner);
    assert!(registry(&table).is_none());
    assert!(session.cancel.is_cancelled());
    tokio::time::timeout(BUDGET, session.uplink.closed())
        .await
        .expect("worker released on rollback");
}

#[test]
fn paused_migration_runtime_cannot_extend_the_shutdown_deadline() {
    let runtime = || {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("separate runtime")
    };
    let owner_runtime = runtime();
    let observer = runtime();
    let mut owner = MigrationOwner::default();
    let handle = owner.handle();
    let (tx, _rx) = mpsc::channel(1);
    let (flow, _) =
        owner_runtime.block_on(async { register(&handle, &tx, 17).expect("register on owner") });
    let early = observer.block_on(async {
        tokio::time::timeout(Duration::from_secs(4), owner.shutdown(Duration::ZERO)).await
    });
    let complete = owner_runtime
        .block_on(async { tokio::time::timeout(BUDGET, owner.shutdown(BUDGET)).await });
    assert!(
        matches!(early, Ok(false)),
        "unbounded migration shutdown: {early:?}"
    );
    assert!(
        matches!(complete, Ok(true)),
        "uncollected migration: {complete:?}"
    );
    assert!(flow.cancel.is_cancelled());
    assert!(flow.uplink.is_closed());
}

#[tokio::test]
async fn dropping_migration_shutdown_preserves_its_join_ownership() {
    let mut owner = MigrationOwner::default();
    let handle = owner.handle();
    let (tx, _rx) = mpsc::channel(1);
    let (release, gate) = oneshot::channel::<()>();
    let (session, _) = attach(
        &handle,
        key(),
        (11, tx, EndQueue::default()),
        None,
        |reply| {
            let (send, receive) = mpsc::channel(1);
            Some((
                Session::new(send, reply, CancellationToken::new(), None),
                async move {
                    gate.await.expect("release pending worker");
                    drop(receive);
                },
            ))
        },
    )
    .expect("register test worker");
    let mut pending = Box::pin(owner.shutdown(BUDGET));
    tokio::select! {
        biased;
        result = &mut pending => panic!("still pending: {result}"),
        () = std::future::ready(()) => {}
    }
    drop(pending);
    let mut collect = Box::pin(owner.shutdown(BUDGET));
    tokio::select! {
        biased;
        result = &mut collect => panic!("dropped join was lost: {result}"),
        () = std::future::ready(()) => {}
    }
    release.send(()).expect("worker still owned");
    assert!(collect.await);
    assert!(session.uplink.is_closed());
}
