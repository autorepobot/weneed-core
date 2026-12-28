// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::*;
use std::time::Duration;
use tokio::sync::oneshot;
use tokio::time::timeout;

const LIMIT: Duration = Duration::from_secs(30);

#[tokio::test]
async fn completed_or_cancelled_flows_release_their_peer_registration() {
    for abort in [false, true] {
        let parent = CancellationToken::new();
        let (report, token) = oneshot::channel();
        let worker = tokio::spawn(run_flow(parent.clone(), move |child| async move {
            report.send(child).expect("report flow token");
            if abort {
                std::future::pending::<()>().await;
            }
        }));
        let token = timeout(LIMIT, token)
            .await
            .expect("worker admitted")
            .expect("token");
        if abort {
            worker.abort();
            assert!(worker.await.expect_err("cancel task").is_cancelled());
        } else {
            worker.await.expect("flow returned");
        }
        assert!(token.is_cancelled(), "registration survived abort={abort}");
        assert!(!parent.is_cancelled(), "child must not stop the endpoint");
    }
}

#[tokio::test]
async fn admission_shutdown_waits_for_cleanup_of_each_inbound_flow() {
    timeout(LIMIT, async {
        for cancel_parent in [false, true] {
            let stop = CancellationToken::new();
            let parent = CancellationToken::new();
            let (tx, rx) = mpsc::channel(1);
            let supervisor = serve(rx, stop.clone(), parent.clone(), |worker, cancel| async move {
                let (started, stopping, released): (
                    oneshot::Sender<()>, oneshot::Sender<()>, oneshot::Receiver<()>
                ) = worker;
                started.send(()).expect("started");
                cancel.cancelled().await;
                stopping.send(()).expect("stopping");
                released.await.expect("release cleanup");
            });
            tokio::pin!(supervisor);
            let (started, ready) = oneshot::channel();
            let (stopping, received) = oneshot::channel();
            let (release, released) = oneshot::channel();
            tx.try_send((started, stopping, released)).expect("submit");
            tokio::select! {
                result = &mut supervisor => panic!("supervisor returned before admission: {result}"),
                result = ready => result.expect("flow started"),
            }
            if cancel_parent {
                parent.cancel();
            } else {
                stop.cancel();
            }
            tokio::select! {
                biased;
                result = &mut supervisor => panic!("supervisor returned before cleanup: {result}"),
                result = received => result.expect("flow was notified"),
            }
            release.send(()).expect("worker still owns the cleanup");
            assert!(supervisor.await);
            assert!(tx.is_closed());
        }
    }).await.expect("cancellation and cleanup must converge");
}

#[tokio::test]
async fn a_failed_flow_releases_registration_and_marks_the_drain_unclean() {
    timeout(LIMIT, async {
        let stop = CancellationToken::new();
        let (tx, rx) = mpsc::channel(1);
        let (report, observed) = oneshot::channel();
        tx.try_send(report).expect("submit");
        let runner = tokio::spawn(serve(
            rx,
            stop.clone(),
            CancellationToken::new(),
            |sender: oneshot::Sender<CancellationToken>, token| async move {
                sender.send(token).expect("admission observer");
                panic!("intentional inbound worker failure");
            },
        ));
        let token = observed.await.expect("flow admitted");
        token.cancelled().await;
        stop.cancel();
        assert!(!runner.await.expect("supervisor retained the join result"));
    })
    .await
    .expect("failed flow cleanup");
}
