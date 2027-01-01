// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! One logical flow shares its first cancellation across every observer.
use super::{Arc, CancellationToken, Fixture};
use std::future::Future;
use std::pin::Pin;
use std::task::{Context, Waker};
use weneed_config_adapter::parse_api_user_patch_request;

fn poll_queued<T>(mut command: Pin<&mut impl Future<Output = T>>) {
    assert!(
        command
            .as_mut()
            .poll(&mut Context::from_waker(Waker::noop()))
            .is_pending()
    );
}

#[tokio::test]
async fn overlapping_kicks_count_only_eighty_first_transitions_before_exit() {
    let mut fixture = Fixture::new(true, 128);
    let mut flows = Vec::new();
    let mut sessions = Vec::new();
    for _ in 0..100 {
        let flow = CancellationToken::new();
        sessions.push(fixture.admit(flow.clone()).expect("account budget"));
        flows.push(flow);
    }
    // Some flows have multiple statistics views, others have none.
    let destinations: Vec<_> = flows
        .iter()
        .take(50)
        .flat_map(|flow| [flow.clone(), flow.clone()])
        .collect();
    for stat in destinations.iter().take(20) {
        stat.cancel();
    }
    for policy in &sessions[10..20] {
        policy.policy.eviction_cancel().cancel();
    }
    assert_eq!(flows.iter().filter(|flow| flow.is_cancelled()).count(), 20);
    assert_eq!(
        sessions
            .iter()
            .filter(|s| s.policy.eviction_cancel().is_cancelled())
            .count(),
        20
    );
    let one = fixture
        .manager
        .prepare_endpoint_kick("wg-local", &fixture.peer.account_id)
        .expect("first request");
    let two = fixture
        .manager
        .prepare_endpoint_kick("wg-local", &fixture.peer.account_id)
        .expect("second request");
    let mut first = Box::pin(one.execute(|| Some(|| (1, false))));
    let mut second = Box::pin(two.execute(|| Some(|| (1, false))));
    poll_queued(first.as_mut());
    poll_queued(second.as_mut());
    assert_eq!(fixture.device.queued(), 2);
    fixture.device.execute().await;
    let (_, _, (_, _, count)) = first.await.expect("confirmed kick");
    assert_eq!(count, 80);
    assert!(flows.iter().all(CancellationToken::is_cancelled));
    assert!(destinations.iter().all(CancellationToken::is_cancelled));
    assert!(
        sessions
            .iter()
            .all(|s| s.policy.eviction_cancel().is_cancelled())
    );
    sessions.truncate(25);
    fixture.device.execute().await;
    let (_, _, (_, _, repeated)) = second.await.expect("confirmed second kick");
    assert_eq!(repeated, 0);
    assert_eq!(fixture.device.queued(), 0);
    drop(sessions);
    fixture.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn concurrent_external_cancellation_and_device_kick_have_one_winner() {
    let mut fixture = Fixture::new(true, 4);
    for _ in 0..16 {
        let flow = CancellationToken::new();
        let policy = fixture.admit(flow.clone()).expect("admit");
        let external = policy.policy.eviction_cancel().clone();
        let barrier = Arc::new(tokio::sync::Barrier::new(2));
        let counterpart = Arc::clone(&barrier);
        let edit = fixture
            .manager
            .prepare_endpoint_kick("wg-local", &fixture.peer.account_id)
            .expect("kick");
        let mut kick = Box::pin(edit.execute(|| Some(|| (1, false))));
        poll_queued(kick.as_mut());
        let worker = tokio::spawn(async move {
            counterpart.wait().await;
            usize::from(external.cancel_with_before_notify(|first| first))
        });
        barrier.wait().await;
        fixture.device.execute().await;
        let (_, _, (_, _, count)) = kick.await.expect("kick completed");
        assert_eq!(worker.await.expect("contender") + count, 1);
        assert!(flow.is_cancelled());
        drop(policy);
    }
    fixture.shutdown().await;
}

#[tokio::test]
async fn patch_and_delete_count_only_their_own_revocations() {
    let mut fixture = Fixture::new(true, 4);
    let live = CancellationToken::new();
    let prior = CancellationToken::new();
    let held = fixture.admit(live.clone()).expect("live flow");
    let cancelled = fixture.admit(prior.clone()).expect("other flow");
    prior.cancel();
    let metadata = parse_api_user_patch_request(br#"{"name":"renamed"}"#).expect("display change");
    let patch = fixture
        .manager
        .prepare_endpoint_patch("wg-local", &fixture.peer.account_id, &metadata)
        .expect("patch");
    let mut pending = Box::pin(patch.execute(|| Some(|| (2, true))));
    poll_queued(pending.as_mut());
    fixture.device.execute().await;
    assert_eq!(pending.await.expect("metadata update").2.kicked_sessions, 0);
    assert!(!live.is_cancelled());
    let disable = parse_api_user_patch_request(br#"{"enabled":false}"#).expect("disable");
    let patch = fixture
        .manager
        .prepare_endpoint_patch("wg-local", &fixture.peer.account_id, &disable)
        .expect("patch");
    let mut pending = Box::pin(patch.execute(|| Some(|| (3, true))));
    poll_queued(pending.as_mut());
    fixture.device.execute().await;
    assert_eq!(pending.await.expect("disable").2.kicked_sessions, 1);
    assert!(live.is_cancelled());
    let delete = fixture
        .manager
        .prepare_endpoint_delete("wg-local", &fixture.peer.account_id)
        .expect("delete");
    let mut pending = Box::pin(delete.execute(|| Some(|| (4, true))));
    poll_queued(pending.as_mut());
    fixture.device.execute().await;
    assert_eq!(pending.await.expect("delete").2.kicked_sessions, 0);
    assert_eq!(fixture.device.queued(), 0);
    drop((held, cancelled));
    fixture.shutdown().await;
}
