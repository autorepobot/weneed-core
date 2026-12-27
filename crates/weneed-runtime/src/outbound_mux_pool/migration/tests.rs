// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::super::mux_end_msg;
use super::*;
use tokio::sync::oneshot;

const BUDGET: Duration = Duration::from_secs(30);

fn target(id: u16, writer: mpsc::Sender<MuxWireMsg>) -> Reply {
    let activity = weneed_stream_transport::mux_activity::MuxActivity::default();
    Reply { target: (id, writer), _lease: activity.acquire().expect("open gate") }
}

fn key() -> Key {
    ("inbound".into(), [0x10; 16], [0x20; 8])
}

#[tokio::test(start_paused = true)]
async fn handoff_preserves_only_the_new_carriers_idle_lease() {
    use weneed_stream_transport::mux_activity::MuxActivity;
    let mut owner = MigrationOwner::default();
    let a = MuxActivity::default();
    let b = MuxActivity::default();
    let (tx, _rx) = mpsc::channel(2);
    let first = Reply {target: (1, tx.clone()), _lease: a.acquire().expect("initial lease")};
    let table = owner.handle();
    let session = attach(&table, key(), first, |reply| {
        let (up, mut rx) = mpsc::channel(1);
        let cancel = CancellationToken::new();
        Some((Session::new(up, reply, cancel.clone(), None), async move {
            cancel.cancelled().await;
            rx.close();
        }))
    }).expect("original route");
    let next = Reply {target: (2, tx), _lease: b.acquire().expect("replacement lease")};
    let moved = attach::<std::future::Ready<()>>(&table, key(), next, |_| None).expect("reuse NAT");
    assert!(Arc::ptr_eq(&session, &moved));
    let interval = Some(Duration::from_secs(3));
    tokio::time::timeout(BUDGET, a.retire_when_idle(interval)).await.expect("released old lease");
    assert!(a.acquire().is_none());
    assert!(tokio::time::timeout(BUDGET, b.retire_when_idle(interval)).await.is_err());
    drop(session);
    drop(moved);
    assert!(owner.shutdown(BUDGET).await);
    tokio::time::timeout(BUDGET, b.retire_when_idle(interval)).await.expect("final lease released");
}

fn register(
    handle: &Arc<dyn XudpMigrationTableHandle>,
    channel: &mpsc::Sender<MuxWireMsg>,
    id: u16,
) -> Option<Arc<Session>> {
    attach(handle, key(), target(id, channel.clone()), |reply| {
        let cancel = CancellationToken::new();
        let (tx, mut rx) = mpsc::channel(2);
        let session = Session::new(tx, reply, cancel.clone(), None);
        Some((session, async move {
            cancel.cancelled().await;
            rx.close();
        }))
    })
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
    let old = register(&a, &tx, 1).expect("first generation");
    let current = register(&b, &tx, 1).expect("second generation");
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
    let session = register(&a, &stale, 7).expect("old carrier");
    let pending = session.deliver(mux_end_msg);
    tokio::pin!(pending);
    tokio::select! {
        biased;
        ()=&mut pending=>panic!("old queue should be blocked"),
        ()=std::future::ready(())=>{}
    }
    let rebound = register(&b, &current, 8).expect("handoff");
    assert!(Arc::ptr_eq(&session, &rebound));
    disconnect(&a, &key(), 7, &stale);
    disconnect(&b, &key(), 7, &current);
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
    disconnect(&b, &key(), 8, &current);
    assert!(rebound.cancel.is_cancelled());
    assert!(owner.shutdown(BUDGET).await);
}

#[tokio::test]
async fn closing_seals_admission_and_joins_even_after_an_end_removed_the_key() {
    let mut owner = MigrationOwner::default();
    let table = owner.handle();
    let (tx, _rx) = mpsc::channel(1);
    let (release, done) = oneshot::channel();
    let (started, observed) = oneshot::channel();
    let exposed = attach(&table, key(), target(4, tx.clone()), |reply| {
        let (send, receiver) = mpsc::channel(1);
        Some((
            Session::new(send, reply, CancellationToken::new(), None),
            async move {
                started.send(()).expect("signal ready");
                done.await.expect("wait for explicit completion");
                drop(receiver);
            },
        ))
    })
    .expect("register");
    observed.await.expect("worker was polled");
    disconnect(&table, &key(), 4, &tx);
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
async fn deadline_aborts_and_joins_but_does_not_report_clean() {
    let mut owner = MigrationOwner::default();
    let table = owner.handle();
    let (tx, _rx) = mpsc::channel(1);
    let (started, observed) = oneshot::channel();
    let exposed = attach(&table, key(), target(5, tx), |reply| {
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
    assert!(exposed.uplink.is_closed());
}

#[tokio::test]
async fn startup_unwind_does_not_leave_an_owner_in_the_task_graph() {
    let owner = MigrationOwner::default();
    let table = owner.handle();
    let (tx, _rx) = mpsc::channel(1);
    let session = register(&table, &tx, 6).expect("registration");
    drop(owner);
    assert!(registry(&table).is_none());
    assert!(session.cancel.is_cancelled());
    tokio::time::timeout(BUDGET, session.uplink.closed())
        .await
        .expect("worker released on rollback");
}
