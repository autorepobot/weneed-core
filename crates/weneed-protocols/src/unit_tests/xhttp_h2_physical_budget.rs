// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Compare the pool's physical permission with the actual outgoing socket
//! permission at the instant a waiting dial is notified.
use super::*;
use std::sync::OnceLock;
use std::task::{Wake, Waker};

struct Release {
    sockets: Arc<ConnectionBudget>,
    observed: OnceLock<u32>,
}

impl Wake for Release {
    fn wake(self: Arc<Self>) {
        self.observed.get_or_init(|| self.sockets.occupied());
    }
}

fn subscribe(waiter: Pin<&mut impl Future<Output = ConnectionPermit>>, watch: &Arc<Release>) {
    let wake = Waker::from(Arc::clone(watch));
    let mut cx = Context::from_waker(&wake);
    assert!(waiter.poll(&mut cx).is_pending());
}

fn counted(io: RawIo, watch: &Release, authority: &crate::NetworkAuthority) -> RawIo {
    let lease = authority
        .commit_candidate(authority.begin_candidate().expect("network candidate"))
        .expect("socket path");
    RawIo::with_tcp_socket(
        io,
        lease,
        Some(watch.sockets.reserve().expect("socket capacity")),
    )
}

async fn release_order(abandon: bool) {
    let (listener, mut peers) = Listener::bind().await;
    let plan = plan(1, 2);
    let budget = plan.pool.budget.as_ref().expect("one physical slot");
    let tasks = DriverRegistry::new();
    let authority = crate::NetworkAuthority::default();
    let cancel = CancellationToken::new();
    let watch = Arc::new(Release {
        sockets: ConnectionBudget::new(1),
        observed: OnceLock::new(),
    });
    let mut next = Box::pin(budget.wait_reserve());
    let dial = listener.dial(&cancel);
    let slot = plan
        .pool
        .reserve(&tasks, &dial, SlotKind::Fixed, async {
            assert_eq!(budget.occupied(), 1, "charge before dial");
            subscribe(next.as_mut(), &watch);
            Ok(counted(listener.connect().await?, &watch, &authority))
        })
        .await
        .expect("first stream");
    assert_eq!(tasks.snapshot().started, 1);
    assert_eq!(watch.sockets.occupied(), 1);
    let peer = peers.try_recv().expect("peer installed before SETTINGS");
    if abandon {
        // The owner disappears before the spawned driver gets its first turn.
        // There is deliberately no yield after reserve on this current-thread runtime.
        drop(tasks);
        drop(slot);
    } else {
        let sibling = reserve(&plan, &tasks, &listener, &cancel)
            .await
            .expect("reuse socket");
        let denied = reserve(&plan, &tasks, &listener, &cancel).await;
        assert!(matches!(denied, Err(e) if e.kind == Kind::Io(io::ErrorKind::WouldBlock)));
        assert!(peers.try_recv().is_err());
        assert_eq!(budget.occupied(), 1);
        tasks.begin_idle_drain();
        drop(slot);
        assert_eq!(budget.occupied(), 1, "sibling still active");
        assert!(watch.observed.get().is_none());
        drop(sibling);
        tasks.h2_drained_for_test().await;
        assert!(tasks.shutdown(WAIT).await);
        let snapshot = tasks.snapshot();
        assert_eq!(
            (
                snapshot.started,
                snapshot.joined,
                snapshot.h2_driver_failures
            ),
            (1, 1, 0)
        );
    }
    peer.task.await.expect("peer exited");
    let permit = next.await;
    assert_eq!(watch.sockets.occupied(), 0);
    assert_eq!(
        watch.observed.get(),
        Some(&0),
        "pool reported room while socket was still owned"
    );
    assert_eq!(budget.occupied(), 1);
    drop(permit);
    assert_eq!(budget.occupied(), 0);
}

#[tokio::test(flavor = "current_thread")]
async fn shared_streams_retire_one_socket_before_waking_the_next_dial() {
    tokio::time::timeout(Duration::from_secs(30), release_order(false))
        .await
        .expect("shared H2 retirement");
}

#[tokio::test(flavor = "current_thread")]
async fn unpolled_driver_releases_the_socket_before_waking_the_next_dial() {
    tokio::time::timeout(Duration::from_secs(30), release_order(true))
        .await
        .expect("unpolled H2 retirement");
}

#[tokio::test]
async fn cancelling_before_peer_settings_releases_both_charges_in_order() {
    tokio::time::timeout(Duration::from_secs(30), async {
        let (listener, _peers) = Listener::bind().await;
        let plan = plan(1, 2);
        let budget = plan.pool.budget.as_ref().expect("one physical slot");
        let authority = crate::NetworkAuthority::default();
        let tasks = DriverRegistry::new();
        let cancel = CancellationToken::new();
        let dial = listener.dial(&cancel);
        let watch = Arc::new(Release {
            sockets: ConnectionBudget::new(1),
            observed: OnceLock::new(),
        });
        let mut next = Box::pin(budget.wait_reserve());
        let connect = plan.pool.reserve(&tasks, &dial, SlotKind::Fixed, async {
            subscribe(next.as_mut(), &watch);
            let io = TcpStream::connect(dial.server).await.expect("connect");
            Ok(counted(RawIo::Plain(io), &watch, &authority))
        });
        let peer = async {
            let (mut peer, _) = listener.tcp.accept().await.expect("accept");
            let mut preface = [0; 24];
            peer.read_exact(&mut preface).await.expect("client preface");
            assert_eq!(&preface, b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n");
            assert_eq!((budget.occupied(), watch.sockets.occupied()), (1, 1));
            assert_eq!(tasks.snapshot().started, 0);
            cancel.cancel();
            peer.read_to_end(&mut Vec::new()).await.expect("socket EOF");
        };
        let (result, ()) = tokio::join!(connect, peer);
        assert!(matches!(result, Err(e) if e.kind == Kind::Cancelled));
        assert_eq!(watch.observed.get(), Some(&0));
        assert_eq!((budget.occupied(), watch.sockets.occupied()), (0, 0));
        assert!(tasks.shutdown(WAIT).await);
    })
    .await
    .expect("cancel while waiting for SETTINGS");
}

#[tokio::test]
async fn split_requests_account_for_each_distinct_physical_connection() {
    tokio::time::timeout(Duration::from_secs(30), async {
        let (listener, mut peers) = Listener::bind().await;
        let plan = configured_plan("stream-up", 2, 1);
        let budget = plan.pool.budget.as_ref().expect("two physical slots");
        let tasks = DriverRegistry::new();
        let cancel = CancellationToken::new();
        let dial = listener.dial(&cancel);
        let (up, down) = plan
            .pool
            .reserve_pair(&tasks, &dial, SlotKind::Fixed, || {
                Box::pin(listener.connect())
            })
            .await
            .expect("two connections for the pair");
        assert!(!std::ptr::eq(up.parent(), down.parent()));
        assert_eq!(budget.limit(), 2);
        assert_eq!(budget.occupied(), 2);
        let a = peers.try_recv().expect("first socket");
        let b = peers.try_recv().expect("second socket");
        let denied = reserve(&plan, &tasks, &listener, &cancel).await;
        assert!(matches!(denied, Err(e) if e.kind == Kind::Io(io::ErrorKind::WouldBlock)));
        assert!(peers.try_recv().is_err());
        assert_eq!(tasks.snapshot().started, 2);
        tasks.begin_idle_drain();
        drop(up);
        a.task.await.expect("first peer closed");
        let released = budget.wait_reserve().await;
        assert_eq!(budget.occupied(), 2);
        drop(released);
        assert_eq!(budget.occupied(), 1);
        assert!(down.parent().can_submit());
        drop(down);
        b.task.await.expect("second peer closed");
        tasks.h2_drained_for_test().await;
        assert_eq!(budget.occupied(), 0);
        assert!(tasks.shutdown(WAIT).await);
        let snapshot = tasks.snapshot();
        assert_eq!(snapshot.started, snapshot.joined);
        assert!(!snapshot.failed);
    })
    .await
    .expect("two-connection pair lifecycle");
}
