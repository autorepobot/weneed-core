// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::*;
use std::sync::Barrier;

#[test]
fn a_release_fence_orders_late_claims_without_pausing_the_successor() {
    let original = PoolActivity::default();
    let current = original.successor();
    original.transfer();
    let working = original.claim().expect("earlier work");
    assert!(ClaimFence::acquire([&current].into_iter(), false).is_none());
    drop(working);
    let owner = current.claim().expect("new local work");
    assert!(ClaimFence::acquire([&current].into_iter(), true).is_none());
    let fence = ClaimFence::acquire([&current].into_iter(), false).expect("forced cutover");
    assert!(original.claim().is_none());
    assert!(current.claim().is_some());
    assert!(current.successor().claim().is_some());
    drop((owner, fence));
    assert!(
        original.claim().is_some(),
        "aborted cutover released the fence"
    );
    let idle = ClaimFence::acquire([&current].into_iter(), true).expect("idle cutover");
    assert!(current.claim().is_none());
    assert!(original.claim().is_none());
    assert!(current.successor().claim().is_some());
    drop(idle);
    assert!(current.claim().is_some());
}

#[test]
fn a_failed_multi_pool_reservation_does_not_fence_the_other_pool() {
    let left = PoolActivity::default();
    let right = PoolActivity::default();
    let a = left.successor();
    let b = right.successor();
    left.transfer();
    right.transfer();
    let lease = right.claim().expect("inherited request");
    assert!(ClaimFence::acquire([&a, &b].into_iter(), true).is_none());
    assert!(left.claim().is_some() && a.claim().is_some());
    drop(lease);
    assert!(ClaimFence::acquire([&b, &a].into_iter(), true).is_some());
}

#[test]
fn inherited_leases_survive_later_grants_and_release_only_at_the_last_half() {
    let first = PoolActivity::default();
    let upload = Arc::new(first.claim().expect("initial claim"));
    let download = Arc::clone(&upload);
    let middle = first.successor();
    let local = middle.claim().expect("independent current request");
    let idle = PoolActivity::default();
    for interrupt in [false, true] {
        assert!(!PoolActivity::try_seal(
            [&idle, &middle].into_iter(),
            &[],
            interrupt
        ));
        assert!(
            idle.claim().is_some(),
            "a failed group decision must not seal siblings"
        );
    }
    drop((local, upload));
    assert!(middle.inherited());
    let latest = middle.successor();
    assert!(PoolActivity::try_seal(
        std::iter::empty(),
        std::slice::from_ref(&middle),
        false
    ));
    assert!(middle.claim().is_none());
    assert!(latest.claim().is_some());
    assert!(!PoolActivity::try_seal([&latest].into_iter(), &[], true));
    drop(download);
    assert!(!latest.busy());
    assert!(PoolActivity::try_seal([&latest].into_iter(), &[], false));
    assert!(latest.claim().is_none() && first.claim().is_none());
}

#[test]
fn interruption_applies_only_to_the_owner_that_is_being_retired() {
    let original = PoolActivity::default();
    let current = original.successor();
    let own = current.claim().expect("local request");
    assert!(!PoolActivity::try_seal([&current].into_iter(), &[], false));
    let late = original.claim().expect("a delayed earlier request");
    assert!(!PoolActivity::try_seal([&current].into_iter(), &[], true));
    drop(late);
    assert!(PoolActivity::try_seal([&current].into_iter(), &[], true));
    assert!(!current.inherited());
    assert!(current.busy());
    drop(own);
    assert!(!current.busy());
}

#[test]
fn claim_and_retirement_have_one_winner_even_across_views() {
    for _ in 0..16 {
        let previous = PoolActivity::default();
        let current = previous.successor();
        let start = Barrier::new(2);
        std::thread::scope(|scope| {
            let worker = scope.spawn(|| {
                start.wait();
                previous.claim()
            });
            start.wait();
            let retired = PoolActivity::try_seal([&current].into_iter(), &[], true);
            let lease = worker.join().expect("claim worker");
            assert_eq!(retired, lease.is_none());
            if lease.is_some() {
                assert!(current.inherited());
            }
            drop(lease);
        });
        assert!(PoolActivity::try_seal([&current].into_iter(), &[], false));
    }
}

#[tokio::test]
async fn cancelled_unpolled_flow_drops_the_reservation() {
    let initial = PoolActivity::default();
    let later = initial.successor();
    let claim = initial.claim().expect("reserve before task launch");
    let task = tokio::spawn(async move {
        let _lease = claim;
        std::future::pending::<()>().await;
    });
    assert!(!PoolActivity::try_seal([&later].into_iter(), &[], true));
    task.abort();
    assert!(task.await.expect_err("cancelled").is_cancelled());
    assert!(PoolActivity::try_seal([&later].into_iter(), &[], false));
}
