// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::super::configure_datagram_budget;
use super::*;
use weneed_config_adapter::GeneralQuicLimits;

#[derive(Debug, Eq, PartialEq)]
enum DialError {
    Protocol,
    Transport(SessionError),
}

impl From<SessionError> for DialError {
    fn from(error: SessionError) -> Self {
        Self::Transport(error)
    }
}

#[test]
fn datagram_budget_counts_both_queues_and_enforces_the_exact_limit() {
    use weneed_config_adapter::{NativeQuicWindowPlan, QuicDatagrams};
    let windows =
        NativeQuicWindowPlan::default().proxy_windows(false, GeneralQuicLimits::default());
    let mut transport = quinn::TransportConfig::default();
    for (queue, extra) in [
        (QuicDatagrams::Disabled, 0),
        (QuicDatagrams::Heartbeat, 131_072),
        (QuicDatagrams::Relay, 2_097_152),
    ] {
        let cost = configure_datagram_budget(&mut transport, windows, queue);
        assert_eq!(cost, 31_457_280 + extra);
        let budget = QuicMemoryBudget::new(cost - 1);
        assert!(budget.try_reserve(cost).is_none());
        budget.set_limit_bytes(cost);
        let guard = budget.try_reserve(cost).expect("exact budget");
        assert!(budget.try_reserve(1).is_none());
        budget.set_limit_bytes(0);
        let second = budget.try_reserve(cost).expect("unlimited");
        assert_eq!(budget.used_bytes(), cost * 2);
        drop((guard, second));
        assert_eq!(budget.used_bytes(), 0);
    }
    assert_eq!(QuicDatagrams::Relay.with_windows(u64::MAX), u64::MAX);
    transport.chrome_parrot(true);
    for (queue, bytes) in [
        (QuicDatagrams::Heartbeat, 26_345_472),
        (QuicDatagrams::Relay, 28_311_552),
    ] {
        assert_eq!(
            configure_datagram_budget(&mut transport, windows, queue),
            bytes
        );
    }
}

#[test]
fn parked_release_keeps_borrowed_and_unclaimed_grants_alive() {
    let mut owner = super::super::SessionOwners::default();
    let pool = SessionPool::<usize>::new();
    owner.register(&pool).expect("registered owner");
    let sweep = owner.idle_sweep();
    let parent = Arc::new(7);
    let observer = Arc::downgrade(&parent);
    pool.lock().push(Arc::clone(&parent));
    let queued = Arc::clone(&parent);
    let stream = pool.retain_stream(parent);
    let socket = pool.supervisors.socket_tracker().guard();
    assert!(!sweep.begin().pending());
    assert_eq!(pool.lock().len(), 1);
    drop(stream);
    assert!(!sweep.begin().pending());
    assert_eq!(pool.lock().len(), 1);
    drop(queued);
    let retirement = sweep.begin();
    assert!(observer.upgrade().is_none());
    assert!(retirement.pending());
    assert!(pool.lock().is_empty());
    assert!(!pool.stop_signal().is_cancelled());
    drop(socket);
    assert!(!retirement.pending());
    assert!(!sweep.begin().pending());
    let watcher = Arc::downgrade(&pool);
    drop((owner, pool));
    assert!(watcher.upgrade().is_none());
    assert!(!sweep.begin().pending());
}

#[tokio::test]
async fn parked_release_does_not_follow_later_sessions_or_close_dial_admission() {
    let mut owner = super::super::SessionOwners::default();
    let pool = SessionPool::<usize>::new();
    owner.register(&pool).expect("registered owner");
    let sweep = owner.idle_sweep();
    let mut earlier = Vec::new();
    for id in 0..2 {
        pool.lock().push(Arc::new(id));
        earlier.push(pool.supervisors.socket_tracker().guard());
    }
    let retirement = sweep.begin();
    assert!(retirement.pending());
    assert!(pool.lock().is_empty());
    drop(earlier.pop());
    assert!(retirement.pending());
    let later = pool.supervisors.socket_tracker().guard();
    pool.lock().push(Arc::new(3));
    assert!(!retirement.pending());
    let selected = pool.acquire(
        Instant::now() + Duration::from_secs(30),
        &CancellationToken::new(),
        |sessions| sessions.first().cloned(),
        |_, _| std::future::ready(Err(DialError::Protocol)),
    ).await.expect("another admitted request can still borrow");
    assert_eq!(*selected, 3);
    let unrelated = SessionPool::<usize>::new();
    unrelated.lock().push(Arc::new(4));
    drop((later, earlier));
    pool.request_stop(Instant::now());
    assert!(!sweep.begin().pending());
    assert!(pool.stop_signal().is_cancelled());
    assert!(!unrelated.stop_signal().is_cancelled());
    assert_eq!(unrelated.lock().len(), 1);
}

#[test]
fn parked_release_runs_parent_drop_outside_the_admission_lock() {
    struct CheckDrop(Weak<SessionPool<Self>>);
    impl Drop for CheckDrop {
        fn drop(&mut self) {
            if let Some(pool) = self.0.upgrade() {
                assert!(pool.sessions.try_lock().is_ok());
            }
        }
    }
    let pool = SessionPool::new();
    pool.lock().push(Arc::new(CheckDrop(Arc::downgrade(&pool))));
    assert!(pool.release_parked().is_some());
    assert!(pool.lock().is_empty());
}

#[tokio::test]
async fn a_reused_session_and_its_grant_have_one_return_path() {
    use std::sync::atomic::AtomicUsize;
    struct Permit(Arc<AtomicUsize>);
    impl Drop for Permit {
        fn drop(&mut self) {
            assert_eq!(self.0.fetch_sub(1, Relaxed), 1);
        }
    }
    let pool = SessionPool::<AtomicUsize>::new();
    let slots = Arc::new(AtomicUsize::new(0));
    pool.lock().push(Arc::clone(&slots));
    let borrow = async || {
        pool.acquire_reserved(
            Instant::now() + Duration::from_secs(30),
            &CancellationToken::new(),
            |sessions| {
                let session = sessions.first()?;
                session.compare_exchange(0, 1, Relaxed, Relaxed).ok()?;
                Some((Arc::clone(session), Permit(Arc::clone(session))))
            },
            |_, _| std::future::ready(Err(DialError::Protocol)),
        ).await
    };
    let (_, first) = borrow().await.expect("reserve available session");
    assert_eq!(slots.load(Relaxed), 1);
    assert!(matches!(borrow().await, Err(DialError::Protocol)));
    drop(first);
    assert_eq!(slots.load(Relaxed), 0);
    drop(borrow().await.expect("reclaimed admission"));
    assert_eq!(slots.load(Relaxed), 0);
    pool.shutdown(Instant::now() + STOP_BUDGET).await;
    assert!(pool.snapshot().clean());
}

#[tokio::test]
async fn auxiliary_children_finish_before_driver_and_failure_reply() {
    struct Completion(Arc<AtomicUsize>, usize);
    impl Drop for Completion {
        fn drop(&mut self) {
            if self.1 == 2 {
                assert_eq!(self.0.load(Relaxed), 2, "driver exited before children");
            }
            self.0.fetch_add(1, Relaxed);
        }
    }
    use std::sync::atomic::AtomicUsize;
    let pool = SessionPool::<()>::new();
    let completed = Arc::new(AtomicUsize::new(0));
    let markers = Arc::clone(&completed);
    let error = pool
        .acquire(
            Instant::now() + Duration::from_secs(10),
            &CancellationToken::new(),
            |_| None,
            move |drivers, resources| async move {
                let marker = Completion(Arc::clone(&markers), 2);
                drivers.spawn(async move {
                    let _marker = marker;
                    std::future::pending::<()>().await;
                });
                let (launched, ready) = oneshot::channel();
                let children = Arc::downgrade(&resources.aux);
                resources.aux.spawn(async move {
                    let _marker = Completion(Arc::clone(&markers), 0);
                    children.upgrade().expect("live group").spawn(async move {
                        let _marker = Completion(markers, 1);
                        launched.send(()).expect("signal child readiness");
                        std::future::pending::<()>().await;
                    });
                    std::future::pending::<()>().await;
                });
                ready.await.expect("children launched");
                Err(DialError::Protocol)
            },
        )
        .await
        .expect_err("protocol rejected the attempt");
    assert_eq!(error, DialError::Protocol);
    assert_eq!(completed.load(Relaxed), 3);
    pool.shutdown(Instant::now() + STOP_BUDGET).await;
    let stats = pool.snapshot();
    assert_eq!(stats.tasks_started, 4);
    assert!(stats.clean(), "{stats:?}");
}

#[tokio::test]
async fn turnover_session_window_remains_observable_until_its_last_owner_exits() {
    let counters = Arc::new(Counters::default());
    let windows = Arc::default();
    let resources = SessionResources::new(&counters, &windows);
    let budget = QuicMemoryBudget::new(16);
    resources
        .reserve_window(&budget, 8, "test", "pool")
        .await
        .expect("reserve window");
    let guard = resources.window.get().expect("installed reservation");
    let observer = Arc::clone(&resources);
    assert!(std::ptr::eq(
        guard,
        observer.window.get().expect("same reservation")
    ));
    let duplicate = resources
        .reserve_window(&budget, 8, "test", "pool")
        .await
        .expect_err("duplicate window");
    assert_eq!(duplicate, SessionError::InvalidState);
    assert_eq!(budget.snapshot().rejected_total, 0);
    let denied = resources
        .reserve_window(&budget, 9, "test", "pool")
        .await
        .expect_err("limit");
    assert_eq!(denied, SessionError::MemoryLimit);
    assert_eq!(budget.snapshot().rejected_total, 1);
    assert_eq!(budget.used_bytes(), 8);
    assert!(Arc::into_inner(resources).is_none());
    assert_eq!(budget.used_bytes(), 8);
    drop(observer);
    assert_eq!(budget.used_bytes(), 0);
}

#[tokio::test]
async fn auxiliary_shutdown_rejects_late_children_and_counts_panic_once() {
    let resources = SessionResources::new(&Arc::new(Counters::default()), &Arc::default());
    let (tx, rx) = oneshot::channel();
    resources.aux.spawn(async move {
        tx.send(()).expect("notify test");
        panic!("controlled auxiliary panic");
    });
    rx.await.expect("controlled panic started");
    resources.aux.stop_auxiliary().await;
    resources
        .aux
        .spawn(async { panic!("late auxiliary task admitted") });
    resources.aux.stop_auxiliary().await;
    let stats = resources.aux.counters().snapshot();
    assert_eq!(stats.tasks_started, 1);
    assert_eq!(stats.tasks_joined, 1);
    assert_eq!(stats.task_failures, 1);
    assert!(!stats.clean());
}
