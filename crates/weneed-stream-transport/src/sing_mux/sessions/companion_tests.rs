// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::*;
use std::time::{Duration, Instant};

const LIMIT: Duration = Duration::from_secs(10);

#[test]
fn expired_shutdown_retains_every_worker_until_its_owner_resumes() {
    let runtime = || {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("single-thread runtime")
    };
    let owner = runtime();
    let stopper = runtime();
    for protocol in [
        SingMuxProtocol::Smux,
        SingMuxProtocol::Yamux,
        SingMuxProtocol::H2Mux,
    ] {
        let (transport, _peer) = tokio::io::duplex(8192);
        let session = owner.block_on(async {
            SingMuxClientSession::connect_with_driver(
                transport,
                protocol,
                false,
                CancellationToken::new(),
                std::future::pending(),
            )
            .await
            .expect("connected carrier")
        });
        stopper.block_on(async {
            let before = session.tasks.lock().await.count();
            assert!(
                before
                    >= if protocol == SingMuxProtocol::Smux {
                        2
                    } else {
                        3
                    }
            );
            for _ in 0..2 {
                let joined = tokio::time::timeout(LIMIT, session.shutdown_bounded(Instant::now()))
                    .await
                    .expect("expired shutdown must not wait for a paused runtime");
                assert!(!joined, "{protocol:?} was never polled by its owner");
                assert_eq!(session.tasks.lock().await.count(), before);
            }
        });
        owner.block_on(async {
            assert!(session.shutdown_bounded(Instant::now() + LIMIT).await);
            assert_eq!(session.tasks.lock().await.count(), 0);
        });
    }
}

#[tokio::test]
async fn worker_failure_is_not_erased_by_a_second_shutdown() {
    let task = tokio::spawn(std::future::pending());
    task.abort();
    let session = super::bounded_shutdown_tests::test_session(task, CancellationToken::new());
    for _ in 0..2 {
        assert!(!session.shutdown_bounded(Instant::now() + LIMIT).await);
    }
}

#[tokio::test]
async fn transport_companion_exits_when_the_mux_driver_retires_without_pool_shutdown() {
    for protocol in [
        SingMuxProtocol::Smux,
        SingMuxProtocol::Yamux,
        SingMuxProtocol::H2Mux,
    ] {
        let (endpoint, peer) = tokio::io::duplex(8192);
        let (held, released) = tokio::sync::oneshot::channel::<()>();
        let waiting = async move {
            std::future::pending::<()>().await;
            drop(held);
            Ok(())
        };
        let session = tokio::time::timeout(
            LIMIT,
            SingMuxClientSession::connect_with_driver(
                endpoint,
                protocol,
                false,
                CancellationToken::new(),
                waiting,
            ),
        )
        .await
        .expect("bounded setup")
        .expect("mux client");
        drop(peer);
        let retired = tokio::time::timeout(LIMIT, released).await;
        let closed = session.is_closed();
        let joined = session.shutdown_bounded(Instant::now() + LIMIT).await;
        assert!(
            matches!(retired, Ok(Err(_))) && closed && joined,
            "{protocol:?}: retired={retired:?} closed={closed} joined={joined}"
        );
    }
}

#[tokio::test]
async fn cancelled_join_retains_the_pending_task_for_the_next_shutdown() {
    let (release, gate) = tokio::sync::oneshot::channel::<()>();
    let (owned, mut dropped) = tokio::sync::oneshot::channel::<()>();
    let wait = tokio::spawn(async move {
        gate.await.expect("release blocked worker");
        drop(owned);
    });
    let session = super::bounded_shutdown_tests::test_session(wait, CancellationToken::new());
    let mut first = Box::pin(session.shutdown_bounded(Instant::now() + LIMIT));
    tokio::select! {
        biased;
        status = &mut first => panic!("worker still owns its resource, shutdown returned {status}"),
        () = std::future::ready(()) => {}
    }
    drop(first);
    let mut retry = Box::pin(session.shutdown_bounded(Instant::now() + LIMIT));
    tokio::select! {
        biased;
        status = &mut retry => panic!("cancelled join detached the worker: {status}"),
        () = std::future::ready(()) => {}
    }
    release.send(()).expect("worker still being joined");
    assert!(retry.await);
    assert_eq!(
        dropped.try_recv(),
        Err(tokio::sync::oneshot::error::TryRecvError::Closed)
    );
}
