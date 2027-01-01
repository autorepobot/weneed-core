// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Exercise admission, worker retirement and interrupted supervisors with explicit barriers.
use super::*;
use std::time::Duration;
use tokio::sync::oneshot;
use tokio::time::timeout;
use weneed_config_adapter::IcmpEchoLimit;
use weneed_platform_net::connection_budget::icmp::{Exhausted, IcmpBudget};

const BOUND: Duration = Duration::from_secs(40);

fn single() -> Arc<IcmpBudget> {
    Arc::new(IcmpBudget::new(IcmpEchoLimit::new(1).expect("one task")))
}

#[tokio::test]
async fn worker_cleanup_precedes_capacity_reuse_for_both_stop_sources() {
    for parent_first in [true, false] {
        timeout(BOUND, async {
            let budget = single();
            let observer = Arc::clone(&budget);
            let (input, incoming) = mpsc::channel(1);
            let (start, started) = oneshot::channel();
            let (release, wait) = oneshot::channel();
            let stop = CancellationToken::new();
            let parent = CancellationToken::new();
            let server = tokio::spawn(serve_echoes(
                incoming,
                stop.clone(),
                parent.clone(),
                #[cfg(feature = "udp-relay")]
                Arc::clone(&budget),
                move |(start, wait): (
                    oneshot::Sender<CancellationToken>,
                    oneshot::Receiver<()>,
                ),
                      token| {
                    let slot = budget.reserve(None).expect("owner before spawn");
                    Some((slot, move |worker_token: CancellationToken| async move {
                        assert!(worker_token.same_authority(&token));
                        start.send(token.clone()).expect("announce work");
                        token.cancelled().await;
                        wait.await.expect("cleanup release");
                    }))
                },
            ));
            input.send((start, wait)).await.expect("dispatch");
            let token = started.await.expect("running");
            if parent_first {
                parent.cancel();
            } else {
                stop.cancel();
            }
            token.cancelled().await;
            assert_eq!(observer.reserve(None).err(), Some(Exhausted::Instance));
            assert!(!server.is_finished());
            release.send(()).expect("finish");
            assert!(server.await.expect("joined supervisor"));
            assert_eq!(observer.occupancy().active, 0);
            drop(observer.reserve(None).expect("after join"));
        })
        .await
        .expect("bounded graceful retirement");
    }
}

#[tokio::test]
async fn a_failed_worker_is_joined_and_the_next_admission_can_run() {
    timeout(BOUND, async {
        let budget = single();
        let source = Arc::clone(&budget);
        let (input, incoming) = mpsc::channel(2);
        let (started, mut observed) = mpsc::channel(2);
        let server = tokio::spawn(serve_echoes(
            incoming,
            CancellationToken::new(),
            CancellationToken::new(),
            #[cfg(feature = "udp-relay")]
            Arc::clone(&budget),
            move |fail: bool, _token| {
                let permit = source.reserve(None).expect("capacity available");
                let announce = started.clone();
                Some((permit, move |_| async move {
                    announce.send(fail).await.expect("route entry");
                    assert!(!fail, "intentional routed echo failure");
                }))
            },
        ));
        input.send(true).await.expect("fault request");
        assert_eq!(observed.recv().await, Some(true));
        while budget.occupancy().active != 0 {
            tokio::task::yield_now().await;
        }
        input.send(false).await.expect("recovery request");
        assert_eq!(observed.recv().await, Some(false));
        drop(input);
        assert!(!server.await.expect("join failure reported"));
        assert_eq!(budget.occupancy().active, 0);
    })
    .await
    .expect("fault cleanup");
}

#[tokio::test]
async fn no_worker_starts_when_stop_wins_during_admission() {
    timeout(BOUND, async {
        let budget = single();
        let (input, incoming) = mpsc::channel(1);
        let stop = CancellationToken::new();
        input.try_send(()).expect("one request");
        let result = serve_echoes(
            incoming,
            stop.clone(),
            CancellationToken::new(),
            #[cfg(feature = "udp-relay")]
            Arc::clone(&budget),
            |(), _| {
                let owner = budget.reserve(None).expect("reserved");
                stop.cancel();
                Some((owner, |_| async { panic!("worker started after stop") }))
            },
        )
        .await;
        assert!(result);
        assert_eq!(budget.occupancy().active, 0);
    })
    .await
    .expect("admission rollback");
}

struct TaskExit {
    budget: Arc<IcmpBudget>,
    observed: oneshot::Sender<u32>,
}
struct Witness(Option<TaskExit>);
impl Drop for Witness {
    fn drop(&mut self) {
        if let Some(exit) = self.0.take() {
            exit.observed
                .send(exit.budget.occupancy().active)
                .expect("drop observation");
        }
    }
}

#[test]
fn an_unpolled_worker_drops_its_route_before_releasing_the_last_guard() {
    let budget = single();
    let (observed, mut observation) = oneshot::channel();
    let exit = Witness(Some(TaskExit {
        budget: Arc::clone(&budget),
        observed,
    }));
    let token = CancellationToken::new();
    let worker = Worker {
        start: move |_| async move { drop(exit) },
        registration: Registration(token.clone()),
        guard: Arc::new(budget.reserve(None).expect("admitted")),
    };
    drop(worker.run(CancellationToken::new()));
    assert_eq!(observation.try_recv().expect("route dropped"), 1);
    assert!(token.is_cancelled());
    assert_eq!(budget.occupancy().active, 0);
}

#[tokio::test]
async fn aborting_the_acceptor_still_protects_the_worker_destructor() {
    timeout(BOUND, async {
        let budget = single();
        let source = Arc::clone(&budget);
        let (input, incoming) = mpsc::channel(1);
        let (ready, started) = oneshot::channel();
        let (seen, observation) = oneshot::channel();
        let server = tokio::spawn(serve_echoes(
            incoming,
            CancellationToken::new(),
            CancellationToken::new(),
            #[cfg(feature = "udp-relay")]
            Arc::clone(&budget),
            move |(ready, seen): (oneshot::Sender<()>, oneshot::Sender<u32>), _| {
                let slot = source.reserve(None).expect("first");
                let exit = Witness(Some(TaskExit {
                    budget: Arc::clone(&source),
                    observed: seen,
                }));
                Some((slot, move |_| async move {
                    let _exit = exit;
                    ready.send(()).expect("running");
                    std::future::pending::<()>().await;
                }))
            },
        ));
        input.send((ready, seen)).await.expect("request");
        started.await.expect("active worker");
        server.abort();
        assert!(server.await.expect_err("aborted").is_cancelled());
        assert_eq!(observation.await.expect("worker destructor"), 1);
        while budget.occupancy().active != 0 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("aborted acceptor retirement");
}
