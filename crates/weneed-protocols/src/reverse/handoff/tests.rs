// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! A host may stage both a failed successor and a recovery in one transfer.
use super::{
    ActiveReversePools, CloseBudget, ReversePoolDigest, ReversePoolHandle,
    ReverseReloadHandoffHandle, ReverseShutdown, ReverseTransaction, current_reverse_handoff,
    enter_reverse_reload_handoff,
};
use std::any::Any;
use std::io::ErrorKind;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

#[derive(Clone, Default)]
struct TestPool(Arc<AtomicUsize>);

impl ReversePoolHandle for TestPool {
    fn kind_label(&self) -> &'static str {
        "test pool"
    }
    fn digest(&self) -> ReversePoolDigest {
        [8; 32]
    }
    fn begin_shutdown(&self) {
        assert_eq!(self.0.fetch_add(1, Ordering::AcqRel), 0);
    }
    fn finish_shutdown(&self, _: CloseBudget) -> ReverseShutdown {
        assert_eq!(self.0.fetch_add(1, Ordering::AcqRel), 1);
        ReverseShutdown {
            pools: 1,
            ..ReverseShutdown::default()
        }
    }
    fn as_any(&self) -> &(dyn Any + Send + Sync) {
        self
    }
}

fn owner() -> (ReverseReloadHandoffHandle, TestPool) {
    let handle = ReverseReloadHandoffHandle::default();
    let pool = TestPool::default();
    let mut tx = ReverseTransaction::default();
    tx.stage_fresh_pool(pool.clone());
    handle
        .pools
        .commit_transaction(tx, None)
        .expect("install initial pool");
    (handle, pool)
}

fn replacement(source: &ActiveReversePools, pool: &TestPool) -> ActiveReversePools {
    let retained = source
        .get::<TestPool>(&pool.digest())
        .expect("reserved pool");
    assert!(Arc::ptr_eq(&retained.0, &pool.0));
    let mut tx = ReverseTransaction::default();
    tx.stage_reused_pool(retained);
    let candidate = ActiveReversePools::default();
    candidate
        .commit_transaction(tx, Some(source))
        .expect("borrow before commit");
    candidate
}

#[test]
fn live_reservation_survives_source_retirement_and_candidate_rollback() {
    let (host, pool) = owner();
    let mut handoff = enter_reverse_reload_handoff(Some(&host));
    let source = current_reverse_handoff().expect("transfer");
    assert!(host.pools.retire(0, Duration::from_secs(5)).deferred);
    assert_eq!(
        host.pools
            .check_source()
            .expect_err("retired control")
            .kind(),
        ErrorKind::Interrupted
    );
    assert!(host.pools.get::<TestPool>(&pool.digest()).is_none());
    let failed = replacement(&source, &pool);
    assert!(failed.retire(0, Duration::from_secs(5)).clean());
    assert_eq!(pool.0.load(Ordering::Acquire), 0);
    let recovery = replacement(&source, &pool);
    handoff.mark_adopted();
    assert_eq!(
        source.check_source().expect_err("consumed").kind(),
        ErrorKind::Interrupted
    );
    assert_eq!(pool.0.load(Ordering::Acquire), 0);
    assert!(recovery.get::<TestPool>(&pool.digest()).is_some());
    drop(handoff);
    assert_eq!(recovery.retire(0, Duration::from_secs(5)).pools, 1);
    assert_eq!(pool.0.load(Ordering::Acquire), 2);
}

#[test]
fn overlapping_scope_cannot_replace_the_owner_or_authorize_a_delayed_worker() {
    let (host, pool) = owner();
    let first = enter_reverse_reload_handoff(Some(&host));
    let grant = current_reverse_handoff().expect("first reservation");
    {
        let mut duplicate = enter_reverse_reload_handoff(Some(&host));
        let denied = current_reverse_handoff().expect("refused scope masks outer");
        assert_eq!(
            denied.check_source().expect_err("overlap").kind(),
            ErrorKind::Interrupted
        );
        duplicate.configure_candidate(3);
        duplicate.mark_adopted();
    }
    assert!(grant.check_source().is_ok());
    drop(first);
    let newer = enter_reverse_reload_handoff(Some(&host));
    let selected = current_reverse_handoff().expect("next reservation");
    let delayed = std::thread::spawn(move || {
        let candidate = ActiveReversePools::default();
        candidate.commit_transaction(ReverseTransaction::default(), Some(&grant))
    });
    let expired = delayed.join().expect("delayed activation task");
    assert_eq!(
        expired.expect_err("previous reservation expired").kind(),
        ErrorKind::Interrupted
    );
    assert!(selected.check_source().is_ok());
    assert!(host.pools.retire(0, Duration::from_secs(5)).deferred);
    drop(newer);
    assert_eq!(pool.0.load(Ordering::Acquire), 2);
    let _after = enter_reverse_reload_handoff(Some(&host));
    let expired = current_reverse_handoff().expect("refused retired scope");
    assert_eq!(
        expired
            .check_source()
            .expect_err("late registration")
            .kind(),
        ErrorKind::Interrupted
    );
}

#[test]
fn releasing_the_outer_scope_does_not_pop_an_independent_host() {
    let a = ReverseReloadHandoffHandle::default();
    let b = ReverseReloadHandoffHandle::default();
    let first = enter_reverse_reload_handoff(Some(&a));
    let second = enter_reverse_reload_handoff(Some(&b));
    drop(first);
    let current = current_reverse_handoff().expect("inner host still active");
    assert!(current.ptr_eq(&b.pools));
    assert!(current.check_source().is_ok());
    drop(second);
    assert!(current_reverse_handoff().is_none());
}

#[test]
fn an_unreserved_worker_cannot_attach_to_an_open_transfer() {
    let (host, pool) = owner();
    let mut handoff = enter_reverse_reload_handoff(Some(&host));
    let current = current_reverse_handoff().expect("active transfer");
    let plain = host.pools.clone();
    let result = std::thread::spawn(move || {
        ActiveReversePools::default()
            .commit_transaction(ReverseTransaction::default(), Some(&plain))
    })
    .join()
    .expect("unscoped worker joined");
    assert_eq!(
        result
            .expect_err("ordinary handle cannot register a successor")
            .kind(),
        ErrorKind::Interrupted,
    );
    let registered = replacement(&current, &pool);
    handoff.mark_adopted();
    assert!(host.pools.retire(0, Duration::from_secs(5)).clean());
    assert_eq!(pool.0.load(Ordering::Acquire), 0);
    assert_eq!(registered.retire(0, Duration::from_secs(5)).pools, 1);
}

#[test]
fn a_live_candidate_cannot_be_displaced_during_preparation() {
    let (host, pool) = owner();
    let mut handoff = enter_reverse_reload_handoff(Some(&host));
    let source = current_reverse_handoff().expect("active reservation");
    let registered = replacement(&source, &pool);
    let second = ActiveReversePools::default();
    let attempted = second.commit_transaction(ReverseTransaction::default(), Some(&source));
    handoff.mark_adopted();
    assert!(
        attempted.is_err(),
        "second worker must not redirect the pending adoption"
    );
    assert!(host.pools.retire(0, Duration::from_secs(5)).clean());
    assert_eq!(pool.0.load(Ordering::Acquire), 0);
    assert!(registered.get::<TestPool>(&pool.digest()).is_some());
    assert_eq!(registered.retire(0, Duration::from_secs(5)).pools, 1);
}

#[test]
fn independent_transfer_sources_cannot_register_as_each_others_targets() {
    let first = ReverseReloadHandoffHandle::default();
    let second = ReverseReloadHandoffHandle::default();
    let _one = enter_reverse_reload_handoff(Some(&first));
    let a = current_reverse_handoff().expect("first transfer");
    let _two = enter_reverse_reload_handoff(Some(&second));
    let b = current_reverse_handoff().expect("second transfer");
    for (host, source) in [(&first, &b), (&second, &a)] {
        let err = host
            .pools
            .commit_transaction(ReverseTransaction::default(), Some(source))
            .expect_err("source used as a destination");
        assert_eq!(err.kind(), ErrorKind::Interrupted);
    }
    assert!(a.check_source().is_ok() && b.check_source().is_ok());
}
