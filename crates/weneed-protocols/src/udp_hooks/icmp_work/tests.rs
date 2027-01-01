// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Synchronous barriers stand in for the OS. No host socket is opened.
use super::*;
use std::future::poll_fn;
use std::sync::atomic::AtomicUsize;
use std::task::Poll;
use tokio::sync::mpsc;
use weneed_config_adapter::IcmpEchoLimit;
use weneed_platform_net::connection_budget::icmp::{Exhausted, IcmpBudget};

const BOUND: Duration = Duration::from_secs(60);
const REQUEST: Duration = Duration::from_secs(10);

fn check(task: impl Future<Output = ()>) {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .max_blocking_threads(1)
        .enable_all()
        .build()
        .expect("single blocking thread");
    runtime.block_on(async {
        tokio::time::timeout(Duration::from_secs(180), task)
            .await
            .expect("bounded echo retirement");
    });
    runtime.shutdown_timeout(BOUND);
}

#[derive(Clone, Copy, Debug)]
enum Exit {
    Flow,
    Endpoint,
    Parent,
    Retiring,
    Aborted,
    Expired,
}

const EXITS: [Exit; 6] = [
    Exit::Flow,
    Exit::Endpoint,
    Exit::Parent,
    Exit::Retiring,
    Exit::Aborted,
    Exit::Expired,
];

struct Owner {
    budget: Arc<IcmpBudget>,
    flow: CancellationToken,
    supervisor: Arc<Supervisor>,
}

impl Owner {
    fn new() -> Self {
        let limit = IcmpEchoLimit::new(1).expect("one echo");
        let budget = Arc::new(IcmpBudget::new(limit));
        Self {
            budget: Arc::clone(&budget),
            flow: CancellationToken::new(),
            supervisor: Supervisor::new(
                &CancellationToken::new(),
                &CancellationToken::new(),
                &CancellationToken::new(),
                budget,
            ),
        }
    }

    fn submit(
        &self,
        send: impl Fn(Option<&SendWindow>) -> Reply + Send + Sync + 'static,
    ) -> JoinHandle<Reply> {
        let token = self.flow.clone();
        let permit = Arc::new(self.budget.reserve(None).expect("admitted"));
        let deadline = Instant::now() + REQUEST;
        tokio::spawn(self.supervisor.scope(token.clone(), permit, async move {
            blocking_echo(&token, deadline, send).await
        }))
    }

    async fn end(&self, reason: Exit, worker: JoinHandle<Reply>) {
        match reason {
            Exit::Flow => self.flow.cancel(),
            Exit::Endpoint => self.supervisor.endpoint.cancel(),
            Exit::Parent => self.supervisor.parent.cancel(),
            Exit::Retiring => self.supervisor.retiring.cancel(),
            Exit::Aborted => {
                worker.abort();
                assert!(worker.await.expect_err("abort").is_cancelled());
                return;
            }
            Exit::Expired => {
                tokio::time::pause();
                tokio::time::advance(REQUEST + Duration::from_secs(2)).await;
            }
        }
        let reply = worker.await.expect("async caller finished");
        if matches!(reason, Exit::Expired) {
            tokio::time::resume();
            assert_eq!(reply.expect("deadline drop"), None);
        } else {
            assert_eq!(
                reply.expect_err("interrupted").kind(),
                io::ErrorKind::Interrupted
            );
        }
    }
}

#[test]
fn a_running_native_call_keeps_the_last_slot_beyond_every_async_exit() {
    for reason in EXITS {
        check(async {
            let owner = Owner::new();
            let (entered, mut started) = mpsc::unbounded_channel();
            let worker = owner.submit(move |window| {
                assert!(window.expect("routed").remaining()?.is_some());
                let (release, wait) = std::sync::mpsc::channel();
                entered.send(release).expect("entered OS boundary");
                wait.recv_timeout(BOUND).expect("release native send");
                Ok(Some(vec![7]))
            });
            let release = started.recv().await.expect("live native request");
            owner.end(reason, worker).await;
            let observed = owner.budget.occupancy();
            let denied = owner.budget.reserve(None).err();
            release.send(()).expect("finish native operation");
            // With exactly one blocking worker, a subsequent completed job
            // proves that the preceding native call has left its stack.
            tokio::task::spawn_blocking(|| ())
                .await
                .expect("exit barrier");
            assert_eq!(observed.active, 1, "{reason:?}");
            assert_eq!(denied, Some(Exhausted::Instance), "{reason:?}");
            assert_eq!(owner.budget.occupancy().active, 0);
            drop(owner.budget.reserve(None).expect("readmit after exit"));
        });
    }
}

async fn queued(reason: Exit) {
    let owner = Owner::new();
    let (occupied, ready) = tokio::sync::oneshot::channel();
    let (release, wait) = std::sync::mpsc::channel();
    let busy = tokio::task::spawn_blocking(move || {
        occupied.send(()).expect("occupied pool");
        wait.recv_timeout(BOUND).expect("unblock pool");
    });
    ready.await.expect("pool occupied");
    let attempts = Arc::new(AtomicUsize::new(0));
    let count = Arc::clone(&attempts);
    let permit = Arc::new(owner.budget.reserve(None).expect("admitted"));
    let token = owner.flow.clone();
    let (queued, submitted) = tokio::sync::oneshot::channel();
    let worker = tokio::spawn(owner.supervisor.scope(token.clone(), permit, async move {
        let future = blocking_echo(&token, Instant::now() + REQUEST, move |_| {
            count.fetch_add(1, Ordering::AcqRel);
            Ok(Some(vec![1]))
        });
        tokio::pin!(future);
        poll_fn(|cx| {
            assert!(future.as_mut().poll(cx).is_pending());
            Poll::Ready(())
        })
        .await;
        queued.send(()).expect("queue barrier");
        future.await
    }));
    submitted.await.expect("queued native send");
    owner.end(reason, worker).await;
    let before_release = owner.budget.occupancy().active;
    let payload_owners = Arc::strong_count(&attempts);
    release.send(()).expect("available blocking thread");
    busy.await.expect("blocking pool restored");
    tokio::task::spawn_blocking(|| ())
        .await
        .expect("queue barrier");
    assert_eq!(before_release, 0, "{reason:?}");
    assert_eq!(payload_owners, 1, "queued payload retained: {reason:?}");
    assert_eq!(attempts.load(Ordering::Acquire), 0, "{reason:?}");
}

#[test]
fn queued_sends_lose_their_payload_and_cannot_run_after_retirement() {
    for reason in EXITS {
        check(queued(reason));
    }
}

#[test]
fn an_independent_probe_does_not_inherit_a_routed_owners_deadline_or_slot() {
    check(async {
        let owner = Owner::new();
        let permit = Arc::new(owner.budget.reserve(None).expect("route"));
        let token = CancellationToken::new();
        owner.flow.cancel();
        let reply = owner
            .supervisor
            .scope(owner.flow, permit, async {
                blocking_echo(&token, Instant::now(), |scope| {
                    assert!(scope.is_none());
                    Ok(Some(vec![42]))
                })
                .await
            })
            .await;
        assert_eq!(reply.expect("separate probe"), Some(vec![42]));
        assert_eq!(owner.budget.occupancy().active, 0);
    });
}

#[test]
fn a_success_failure_or_earlier_deadline_does_not_strand_an_admission() {
    check(async {
        let owner = Owner::new();
        let sent = owner.submit(|window| {
            let remaining = window.expect("routed").remaining()?.expect("live window");
            assert!(remaining <= REQUEST);
            Ok(Some(vec![8]))
        });
        assert_eq!(
            sent.await.expect("completed").expect("reply"),
            Some(vec![8])
        );
        assert_eq!(owner.budget.occupancy().active, 0);
        let failed = owner.submit(|_| Err(io::ErrorKind::PermissionDenied.into()));
        assert_eq!(
            failed
                .await
                .expect("completed")
                .expect_err("refusal")
                .kind(),
            io::ErrorKind::PermissionDenied
        );
        assert_eq!(owner.budget.occupancy().active, 0);
        let permit = Arc::new(owner.budget.reserve(None).expect("expired admission"));
        let result = owner
            .supervisor
            .scope(
                owner.flow.clone(),
                permit,
                blocking_echo(&owner.flow, Instant::now(), |_| {
                    panic!("expired work started")
                }),
            )
            .await;
        assert_eq!(result.expect("deadline"), None);
        assert_eq!(owner.budget.occupancy().active, 0);
    });
}

#[test]
fn a_bounded_runtime_shutdown_does_not_release_a_running_call_early() {
    struct LastOwner {
        slot: Option<weneed_platform_net::connection_budget::icmp::IcmpPermit>,
        done: std::sync::mpsc::Sender<()>,
    }
    impl Drop for LastOwner {
        fn drop(&mut self) {
            drop(self.slot.take());
            self.done.send(()).expect("last owner returned");
        }
    }
    let runtime = tokio::runtime::Builder::new_current_thread()
        .max_blocking_threads(1)
        .enable_all()
        .build()
        .expect("runtime");
    let owner = Owner::new();
    let (done, released) = std::sync::mpsc::channel();
    let lease = Arc::new(LastOwner {
        slot: Some(owner.budget.reserve(None).expect("last permit")),
        done,
    });
    let (entered, mut observed) = mpsc::unbounded_channel();
    let token = owner.flow.clone();
    let release = runtime.block_on(async {
        let work = owner
            .supervisor
            .scope(owner.flow.clone(), lease, async move {
                blocking_echo(&token, Instant::now() + REQUEST, move |_| {
                    let (release, wait) = std::sync::mpsc::channel();
                    entered.send(release).expect("entered native job");
                    wait.recv_timeout(BOUND).expect("release after shutdown");
                    Ok(None)
                })
                .await
            });
        let handle = tokio::spawn(work);
        let release = tokio::time::timeout(BOUND, observed.recv())
            .await
            .expect("entry bound")
            .expect("entry");
        owner.end(Exit::Parent, handle).await;
        release
    });
    runtime.shutdown_timeout(Duration::ZERO);
    assert_eq!(owner.budget.occupancy().active, 1);
    release.send(()).expect("release native job");
    released
        .recv_timeout(BOUND)
        .expect("returned without an executor");
    assert_eq!(owner.budget.occupancy().active, 0);
}

#[test]
fn canceled_submissions_cannot_fill_the_blocking_pool_without_bound() {
    check(async {
        let owner = Owner::new();
        let mut held = Vec::new();
        for _ in 1..IcmpEchoLimit::MAX {
            held.push(
                owner
                    .budget
                    .reserve_submission()
                    .await
                    .expect("reserve all but one"),
            );
        }
        let (started, admitted) = tokio::sync::oneshot::channel();
        let (release, stopped) = std::sync::mpsc::channel();
        let worker = tokio::task::spawn_blocking(move || {
            started.send(()).expect("worker ready");
            stopped.recv_timeout(BOUND).expect("worker released");
        });
        admitted.await.expect("the only blocking thread is busy");

        let attempts = Arc::new(AtomicUsize::new(0));
        let begin = |flow: CancellationToken| {
            let permit = Arc::new(owner.budget.reserve(None).expect("one active task"));
            let count = Arc::clone(&attempts);
            Box::pin(owner.supervisor.scope(flow.clone(), permit, async move {
                blocking_echo(&flow, Instant::now() + REQUEST, move |_| {
                    count.fetch_add(1, Ordering::AcqRel);
                    Ok(None)
                })
                .await
            }))
        };
        // Cancel one queued submission, then repeatedly drop work waiting
        // for its one queue ticket. No caller keeps a canceled payload alive.
        for _ in 0..32 {
            let flow = CancellationToken::new();
            let mut submitted = begin(flow.clone());
            poll_fn(|cx| {
                assert!(submitted.as_mut().poll(cx).is_pending());
                Poll::Ready(())
            })
            .await;
            flow.cancel();
            assert_eq!(
                submitted.await.expect_err("cancel before execution").kind(),
                io::ErrorKind::Interrupted
            );
            assert_eq!(owner.budget.occupancy().active, 0);
            assert_eq!(Arc::strong_count(&attempts), 1);
        }
        let mut last = Box::pin(owner.budget.reserve_submission());
        poll_fn(|cx| {
            assert!(
                last.as_mut().poll(cx).is_pending(),
                "the last ticket must stay with the parked job"
            );
            Poll::Ready(())
        })
        .await;
        release.send(()).expect("allow dequeue");
        worker.await.expect("blocking worker");
        drop(last.await.expect("abandoned job reclaimed its ticket"));
        drop(held);
        assert_eq!(attempts.load(Ordering::Acquire), 0);
        let success = owner
            .submit(|_| Ok(Some(vec![7])))
            .await
            .expect("worker")
            .expect("recovered");
        assert_eq!(success, Some(vec![7]));
    });
}
