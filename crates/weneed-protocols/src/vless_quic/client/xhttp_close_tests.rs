// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::*;
use std::future::{Future, poll_fn};
use std::sync::atomic::AtomicUsize;
use std::task::Poll;

#[tokio::test]
async fn unused_registry_stays_empty_across_repeated_shutdown() {
    let registry = ClientRegistry::new(4, 2);
    let initial = registry.snapshot();
    assert!(initial.clean());
    registry.shutdown(Duration::from_secs(1)).await;
    registry.shutdown(Duration::from_secs(1)).await;
    assert_eq!(registry.snapshot(), initial);
    assert_eq!(
        registry.spawn_h3_post(async {}).unwrap_err().kind(),
        io::ErrorKind::Interrupted
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn h3_registry_reaps_each_owner_once_and_retains_a_driver_panic() {
    let registry = ClientRegistry::new(4, 2);
    let visits = Arc::new((0..100).map(|_| AtomicUsize::new(0)).collect::<Vec<_>>());
    let threads = Arc::new(SyncMutex::new(std::collections::HashSet::new()));
    for id in 0..100 {
        let visits = Arc::clone(&visits);
        let threads = Arc::clone(&threads);
        registry.tasks.spawn(async move {
            assert_eq!(visits[id].fetch_add(1, Relaxed), 0);
            threads.lock().unwrap().insert(std::thread::current().id());
            assert_ne!(id, 37, "controlled H3 owner panic");
        });
    }
    registry.shutdown(Duration::from_secs(2)).await;
    let observed = registry.snapshot();
    assert!(visits.iter().all(|count| count.load(Relaxed) == 1));
    assert!((1..=2).contains(&threads.lock().unwrap().len()));
    assert_eq!(observed.tasks_started, 100);
    assert_eq!(observed.tasks_joined, 100);
    assert_eq!(observed.task_failures, 1);
    assert!(!observed.clean());
    registry.shutdown(Duration::from_secs(1)).await;
    assert_eq!(registry.snapshot(), observed);
}

#[tokio::test]
async fn repeated_shutdown_joins_the_original_owner_after_a_waiter_is_dropped() {
    let registry = ClientRegistry::new(4, 2);
    let (release, wait) = oneshot::channel::<()>();
    registry.tasks.spawn(async move {
        wait.await.unwrap();
    });
    let mut first = Box::pin(registry.shutdown(Duration::from_secs(2)));
    poll_fn(|cx| {
        assert!(first.as_mut().poll(cx).is_pending());
        Poll::Ready(())
    })
    .await;
    let mut second = Box::pin(registry.shutdown(Duration::from_secs(8)));
    poll_fn(|cx| {
        assert!(
            second.as_mut().poll(cx).is_pending(),
            "second stop returned before physical cleanup"
        );
        Poll::Ready(())
    })
    .await;
    drop(first);
    release.send(()).unwrap();
    second.await;
    assert!(registry.snapshot().clean(), "{:?}", registry.snapshot());
    assert_eq!(registry.snapshot().tasks_joined, 1);
}
