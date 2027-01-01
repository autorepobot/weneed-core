// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Verify atomic multi-scope admission and release without a scheduler or clock.
use super::*;
use std::sync::Barrier;

fn cap(value: u32) -> IcmpEchoLimit {
    IcmpEchoLimit::new(value).expect("bounded test capacity")
}

fn plan(instance: u32, endpoint: u32, peer: u32) -> IcmpLimits {
    IcmpLimits {
        instance: cap(instance),
        endpoints: ["west", "east", "confidential-endpoint"]
            .into_iter()
            .map(|tag| {
                let bound = if tag == "east" { 2 } else { endpoint };
                (
                    tag.into(),
                    limits::EndpointLimits {
                        endpoint: cap(bound),
                        peer: None,
                    },
                )
            })
            .collect(),
        profiles: HashMap::from([("limited".into(), Some(cap(peer)))]),
    }
}

fn scoped<'a>(endpoint: &'a str, account: &'a str) -> PeerScope<'a> {
    PeerScope {
        endpoint,
        account,
        policy: Some("limited"),
        endpoint_limit: IcmpEchoLimit::ENDPOINT,
        peer_limit: None,
    }
}

fn empty(budget: &IcmpBudget) {
    let state = lock_recover(&budget.state);
    assert!(state.endpoints.is_empty());
    assert_eq!(state.occupancy.active, 0);
}

#[test]
fn scope_refusals_leave_no_capacity_or_identity_behind() {
    let budget = Arc::new(IcmpBudget::default());
    budget.replace_limits(plan(4, 3, 1));
    let a = scoped("east", "a");
    let b = scoped("east", "b");
    let first = budget.reserve(Some(a)).expect("first peer");
    assert_eq!(budget.reserve(Some(a)).err(), Some(Exhausted::Peer));
    let second = budget.reserve(Some(b)).expect("second peer");
    assert_eq!(
        budget.reserve(Some(scoped("east", "c"))).err(),
        Some(Exhausted::Endpoint)
    );
    let third = budget
        .reserve(Some(scoped("west", "a")))
        .expect("separate endpoint");
    let global = budget.reserve(None).expect("another protocol");
    assert_eq!(budget.reserve(None).err(), Some(Exhausted::Instance));
    assert_eq!(
        budget.occupancy(),
        Occupancy {
            active: 4,
            peak: 4,
            instance_denied: 1,
            endpoint_denied: 1,
            peer_denied: 1
        }
    );
    drop((first, second, third, global));
    empty(&budget);
}

#[test]
fn lowering_limits_counts_legacy_work_and_preserves_existing_owners() {
    let budget = Arc::new(IcmpBudget::default());
    let mut scope = scoped("west", "a");
    scope.policy = None;
    let first = budget.reserve(Some(scope)).expect("before configuration");
    let second = Arc::new(budget.reserve(Some(scope)).expect("previously unlimited"));
    let observer = Arc::clone(&second);
    let separate = Arc::new(IcmpBudget::default());
    separate.replace_limits(plan(1, 1, 1));
    budget.replace_limits(plan(1, 1, 1));
    assert_eq!(budget.occupancy().active, 2);
    drop(separate.reserve(Some(scope)).expect("different core"));
    assert_eq!(budget.reserve(None).err(), Some(Exhausted::Instance));
    drop(first);
    assert_eq!(budget.reserve(None).err(), Some(Exhausted::Instance));
    budget.replace_limits(plan(2, 1, 1));
    assert_eq!(budget.reserve(Some(scope)).err(), Some(Exhausted::Endpoint));
    budget.replace_limits(plan(3, 2, 1));
    scope.policy = Some("limited");
    assert_eq!(budget.reserve(Some(scope)).err(), Some(Exhausted::Peer));
    drop(second);
    assert_eq!(budget.reserve(Some(scope)).err(), Some(Exhausted::Peer));
    drop(observer);
    let last = budget.reserve(Some(scope)).expect("fresh association");
    drop(last);
    empty(&budget);
    empty(&separate);
}

#[test]
fn explicit_policy_clear_does_not_restore_a_stale_limit_or_bypass_the_endpoint() {
    let budget = Arc::new(IcmpBudget::default());
    let mut scope = scoped("west", "a");
    scope.peer_limit = Some(cap(1));
    let old = budget.reserve(Some(scope)).expect("standalone plan");
    assert_eq!(budget.reserve(Some(scope)).err(), Some(Exhausted::Peer));

    let mut configured = plan(4, 2, 1);
    configured.endpoints.get_mut("west").expect("tag").peer = Some(cap(1));
    configured.profiles.insert("clear".into(), None);
    budget.replace_limits(configured);
    for policy in [None, Some("removed")] {
        scope.policy = policy;
        assert_eq!(budget.reserve(Some(scope)).err(), Some(Exhausted::Peer));
    }
    scope.policy = Some("clear");
    let extra = budget
        .reserve(Some(scope))
        .expect("profile cleared only the peer cap");
    assert_eq!(budget.reserve(Some(scope)).err(), Some(Exhausted::Endpoint));
    drop((old, extra));
    empty(&budget);
}

#[test]
fn concurrent_last_slot_has_one_winner_and_one_return() {
    const THREADS: usize = 12;
    let budget = Arc::new(IcmpBudget::default());
    budget.replace_limits(plan(THREADS.try_into().expect("thread count"), 8, 1));
    let ready = Barrier::new(THREADS);
    std::thread::scope(|threads| {
        let workers: Vec<_> = (0..THREADS)
            .map(|_| {
                threads.spawn(|| {
                    ready.wait();
                    // Return the lease to the parent. A worker cannot free a
                    // winning slot before all other attempts have completed.
                    budget.reserve(Some(scoped("west", "same")))
                })
            })
            .collect();
        let decisions: Vec<_> = workers
            .into_iter()
            .map(|worker| worker.join().expect("reservation attempt"))
            .collect();
        assert_eq!(decisions.iter().filter(|item| item.is_ok()).count(), 1);
        assert_eq!(
            decisions
                .into_iter()
                .filter_map(Result::err)
                .collect::<Vec<_>>(),
            vec![Exhausted::Peer; THREADS - 1]
        );
    });
    assert_eq!(budget.occupancy().peak, 1);
    empty(&budget);
}

#[test]
fn a_rejected_subject_does_not_grow_the_owner_table_or_leak_peer_names() {
    let budget = Arc::new(IcmpBudget::default());
    budget.replace_limits(plan(3, 1, 1));
    let item = budget
        .reserve(Some(scoped("confidential-endpoint", "confidential-peer")))
        .expect("valid reservation");
    for n in 0..4096 {
        assert_eq!(
            budget
                .reserve(Some(scoped("confidential-endpoint", &n.to_string())))
                .err(),
            Some(Exhausted::Endpoint)
        );
    }
    assert_eq!(
        lock_recover(&budget.state).endpoints["confidential-endpoint"]
            .peers
            .len(),
        1
    );
    assert!(!format!("{budget:?}").contains("confidential"));
    drop(item);
    empty(&budget);
}
