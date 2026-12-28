// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Admission generation changes must not restart a clock or spin on stale state.
use super::*;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::task::{Context, Wake, Waker};
use std::time::Duration;
use tokio::sync::watch;
use tokio::time::{advance, timeout};

struct Source {
    admission: ClientCertificateAdmission,
    generation: Arc<AtomicU64>,
    sender: watch::Sender<u64>,
}

impl Source {
    fn new(still_verified: bool) -> Self {
        let generation = Arc::new(AtomicU64::new(1));
        let sender = watch::Sender::new(1);
        let admission = ClientCertificateAdmission::from_watch_for_test(
            1,
            Arc::clone(&generation),
            sender.clone(),
            still_verified,
            None,
            None,
            None,
        );
        Self {
            admission,
            generation,
            sender,
        }
    }

    fn publish(&self, value: u64) {
        self.generation.store(value, Ordering::Release);
        self.sender.send_replace(value);
    }
}

#[derive(Default)]
struct Wakes(AtomicUsize);

impl Wake for Wakes {
    fn wake(self: Arc<Self>) {
        self.0.fetch_add(1, Ordering::Relaxed);
    }
}

#[tokio::test(start_paused = true)]
async fn soft_updates_cannot_rearm_or_continuously_wake_the_drain() {
    let source = Source::new(true);
    let mut auth = ConnectionWatch::new(Some(&source.admission));
    source.publish(2);
    assert_eq!(auth.next().await, Update::Drain);
    let started = Instant::now();
    auth.begin_drain(Some(&source.admission));
    let count = Arc::new(Wakes::default());
    let waker = Waker::from(Arc::clone(&count));
    for value in 3..=31 {
        advance(Duration::from_secs(1)).await;
        let prior = count.0.load(Ordering::Relaxed);
        source.publish(value);
        let before = count.0.load(Ordering::Relaxed);
        if value != 3 {
            assert!(
                before > prior,
                "the observer did not subscribe to generation updates"
            );
        }
        let mut cx = Context::from_waker(&waker);
        assert!(
            std::pin::pin!(auth.next())
                .as_mut()
                .poll(&mut cx)
                .is_pending()
        );
        assert_eq!(
            count.0.load(Ordering::Relaxed),
            before,
            "soft update self-woke the waiter"
        );
        // A racing header must not renew this connection's drain.
        auth.begin_drain(Some(&source.admission));
    }
    assert_eq!(
        timeout(Duration::from_secs(2), auth.next())
            .await
            .expect("original deadline"),
        Update::Deadline
    );
    assert_eq!(Instant::now() - started, Duration::from_secs(30));
    assert!(!auth.watching());
}

#[tokio::test(start_paused = true)]
async fn withdrawal_before_the_drain_waiters_first_poll_is_not_lost() {
    let source = Source::new(false);
    let mut auth = ConnectionWatch::new(Some(&source.admission));
    auth.begin_drain(Some(&source.admission));
    source.publish(2);
    let now = Instant::now();
    assert_eq!(auth.next().await, Update::Revoked);
    assert_eq!(Instant::now(), now);
    assert!(!auth.watching());
}

#[tokio::test(start_paused = true)]
async fn ordinary_expiry_does_not_wake_a_revocation_only_waiter() {
    let sender = watch::Sender::new(1);
    let admission = ClientCertificateAdmission::from_watch_for_test(
        1,
        Arc::new(AtomicU64::new(1)),
        sender,
        true,
        Some(0),
        None,
        None,
    );
    let mut auth = ConnectionWatch::new(Some(&admission));
    assert_eq!(auth.next().await, Update::Drain);
    auth.begin_drain(Some(&admission));
    let count = Arc::new(Wakes::default());
    let waker = Waker::from(Arc::clone(&count));
    assert!(
        std::pin::pin!(auth.next())
            .as_mut()
            .poll(&mut Context::from_waker(&waker))
            .is_pending()
    );
    advance(Duration::from_secs(4)).await;
    tokio::task::yield_now().await;
    assert_eq!(count.0.load(Ordering::Relaxed), 0);
    assert_eq!(auth.next().await, Update::Deadline);
}
