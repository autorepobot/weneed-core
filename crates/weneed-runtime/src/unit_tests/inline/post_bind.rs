// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Check the interval between a real OS bind and the first accepted application datagram.
use super::*;
use serde_json::json;

#[derive(Clone, Copy, Debug)]
enum Attempt {
    BeforeBinding,
    SameBucket,
    AnotherBucket,
    WithSibling,
}

async fn check_budget(attempt: Attempt) {
    let blocked_peer = peer().await;
    let next_peer = peer().await;
    let live_peer = peer().await;
    let failed = destination(blocked_peer.local_addr().expect("failed peer"));
    let next = destination(next_peer.local_addr().expect("new peer"));
    let live = destination(live_peer.local_addr().expect("existing peer"));
    let sibling = matches!(attempt, Attempt::WithSibling);
    let per_session = if sibling { 2 } else { 1 };
    let next_policy = if matches!(attempt, Attempt::SameBucket) {
        75
    } else {
        120
    };
    let rules = json!([
        {"when":{"dstPort":[live.port()]},"action":{"type":"route","outbound":"direct","udpTimeoutSecs":0}},
        {"when":{"dstPort":[failed.port()]},"action":{"type":"route","outbound":"direct","udpTimeoutSecs":75}},
        {"when":{"dstPort":[next.port()]},"action":{"type":"route","outbound":"direct","udpTimeoutSecs":next_policy}}
    ]);
    let (mut session, _core) = Session::open(
        &rules,
        NativeTunUdpNatPolicy::EndpointIndependent,
        per_session,
        usize::try_from(per_session).expect("bounded test limit"),
        per_session,
    );
    let previous = if sibling {
        Some(session.upload(&live, 1, &live_peer).await)
    } else {
        None
    };
    let remaining = session.pool.next_bucket_idle_deadline();
    assert!(remaining.is_none());
    let old = session.pool.effective_session_idle();
    let before = session.budgets.outbound_sockets.occupied();
    assert_eq!(before, u32::from(sibling));
    // 65,508 is one byte above the largest legal IPv4 UDP payload. It is
    // below the pool's input ceiling and reaches the OS on a bound socket.
    let oversized = if matches!(attempt, Attempt::BeforeBinding) {
        65_536
    } else {
        65_508
    };
    let result = session
        .pool
        .send_confirmed(failed, vec![0; oversized])
        .await;
    if matches!(attempt, Attempt::BeforeBinding) {
        assert_eq!(result, Err(UdpDispatchError::Wire));
    } else {
        assert!(
            matches!(result, Err(UdpDispatchError::Io(_))),
            "actual failure: {result:?}"
        );
    }
    session.occupancy(1);
    let held = session.budgets.outbound_sockets.occupied();
    let readers = session.pool.active_reader_tasks();
    let exposed = session.pool.next_bucket_idle_deadline().is_some();
    let after = session.pool.effective_session_idle();
    let response = session.pool.send_confirmed(next.clone(), vec![4]).await;
    let delivered = match &response {
        Ok(outcome) => {
            assert!(!outcome.blocked && !outcome.dropped);
            let mut data = [0; 8];
            let (size, from) = next_peer.recv_from(&mut data).await.expect("fresh peer");
            assert_eq!(&data[..size], &[4]);
            session.reply(&next_peer, from, &next, 4).await;
            true
        }
        Err(UdpDispatchError::Platform(crate::PlatformNetworkError::OutboundSocketLimit)) => false,
        Err(other) => panic!("unexpected next result: {other:?}"),
    };
    if let Some(from) = previous {
        assert_eq!(session.upload(&live, 5, &live_peer).await, from);
        session.reply(&live_peer, from, &live, 5).await;
        session.reply(&live_peer, from, &live, 1).await;
    }
    let limits = Arc::clone(&session.budgets);
    session.close().await;
    println!(
        "OBS bound_io scenario={attempt:?} first={result:?} before={before} held={held} readers={readers} timer={exposed} old={old:?} after={after:?} new={response:?} delivered={delivered} old_replies={sibling} closed={}",
        limits.outbound_sockets.occupied()
    );
    assert!(
        delivered,
        "a never-submitted first datagram prevented an unrelated route from binding"
    );
    assert_eq!(old, after);
    assert_eq!(
        held, before,
        "an unpublished bind still held physical capacity"
    );
    assert!(!exposed);
}

macro_rules! check {
    ($name:ident, $variant:ident) => {
        #[tokio::test]
        async fn $name() {
            tokio::time::timeout(Duration::from_secs(60), check_budget(Attempt::$variant))
                .await
                .expect("bounded local first-write scenario");
        }
    };
}
check!(rejection_before_bind_is_a_control, BeforeBinding);
check!(another_target_in_same_bucket_can_reuse_capacity, SameBucket);
check!(another_bucket_can_use_the_only_socket, AnotherBucket);
check!(
    an_existing_unlimited_route_does_not_hide_an_unused_socket,
    WithSibling
);
