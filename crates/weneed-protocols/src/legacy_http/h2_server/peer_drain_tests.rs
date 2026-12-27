// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::{CancellationToken, JoinSet, PeerDrain, drain_peer_uploads};
use std::future::{pending, poll_fn};
use std::task::Poll;
use tokio::sync::oneshot;

async fn idle_connection() -> (
    h2::server::Connection<tokio::io::DuplexStream, bytes::Bytes>,
    tokio::io::DuplexStream,
) {
    use tokio::io::AsyncWriteExt;
    let (mut peer, io) = tokio::io::duplex(4096);
    peer.write_all(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n")
        .await
        .expect("preface");
    peer.write_all(&[0, 0, 0, 4, 0, 0, 0, 0, 0])
        .await
        .expect("SETTINGS");
    let connection = h2::server::handshake(io).await.expect("server handshake");
    (connection, peer)
}

#[tokio::test(start_paused = true)]
async fn legacy_h2_shutdown_with_stuck_child_retains_cancellation() {
    let (connection, _peer) = idle_connection().await;
    let observer = super::RawServerAsyncObserver::new(2, 2);
    let mut tasks = JoinSet::new();
    let children = CancellationToken::new();
    let stop = CancellationToken::new();
    tasks.spawn(pending::<()>());
    stop.cancel();
    let result = super::finish(
        connection,
        &mut tasks,
        &children,
        &stop,
        super::Exit::Peer,
        Some(&observer),
    )
    .await;
    assert!(children.is_cancelled());
    assert!(tasks.is_empty());
    let snapshot = observer.snapshot();
    assert!(snapshot.frontend_drain_timed_out);
    assert_eq!(snapshot.relay_failures, 0);
    assert!(
        matches!(result, Ok(super::Termination::Cancelled)),
        "{result:?}"
    );
}

#[tokio::test(start_paused = true)]
async fn forced_reap_is_independent_of_the_selected_exit() {
    for peer in [true, false] {
        for shutdown in [true, false] {
            for stuck in [true, false] {
                let (connection, _peer) = idle_connection().await;
                let observer = super::RawServerAsyncObserver::new(2, 2);
                let children = CancellationToken::new();
                let stop = CancellationToken::new();
                let mut tasks = JoinSet::new();
                if stuck {
                    tasks.spawn(pending::<()>());
                } else {
                    let child = children.clone();
                    tasks.spawn(async move { child.cancelled().await });
                }
                let exit = if peer {
                    super::Exit::Peer
                } else {
                    super::Exit::Local
                };
                let report = {
                    let retire = super::retire(connection, &mut tasks, &children, &stop, exit);
                    tokio::pin!(retire);
                    poll_fn(|cx| {
                        assert!(retire.as_mut().poll(cx).is_pending());
                        Poll::Ready(())
                    })
                    .await;
                    if shutdown {
                        stop.cancel();
                    }
                    retire.await
                };
                report.record(&observer);
                let state = observer.snapshot();
                assert_eq!(report.forced_reap, stuck);
                assert_eq!(state.frontend_drain_timed_out, stuck || (peer && !shutdown));
                assert_eq!(state.relay_failures, 0);
                if shutdown {
                    assert_eq!(report.result(), Ok(super::Termination::Cancelled));
                } else if peer || stuck {
                    assert_eq!(
                        report.result(),
                        Err(crate::SocksSessionError::RelayAborted.into())
                    );
                } else {
                    assert_eq!(report.result(), Ok(super::Termination::DirectionsClosed));
                }
                assert!(children.is_cancelled());
                assert!(tasks.is_empty());
            }
        }
    }
}

#[tokio::test(start_paused = true)]
async fn actual_faults_survive_shutdown_and_forced_sibling_reap() {
    for exit in [
        super::Exit::Peer,
        super::Exit::Local,
        super::Exit::TimedOut,
        super::Exit::Connection(h2::Reason::PROTOCOL_ERROR.into()),
    ] {
        let (connection, _peer) = idle_connection().await;
        let raw = super::RawServerAsyncObserver::new(2, 2);
        let children = CancellationToken::new();
        let stop = CancellationToken::new();
        let mut tasks = JoinSet::new();
        let child_failure = matches!(exit, super::Exit::Peer | super::Exit::Local);
        if child_failure {
            // A task lost before this owner starts aborting is a real join error.
            tasks.spawn(pending::<()>()).abort();
        }
        tasks.spawn(pending::<()>());
        stop.cancel();
        let timeout = matches!(exit, super::Exit::TimedOut);
        let result =
            super::finish(connection, &mut tasks, &children, &stop, exit, Some(&raw)).await;
        assert_eq!(result, Err(crate::SocksSessionError::RelayAborted.into()));
        assert!(tasks.is_empty());
        let state = raw.snapshot();
        assert!(state.frontend_drain_timed_out);
        assert_eq!(state.relay_failures, usize::from(!timeout));
        if child_failure {
            assert!(
                state
                    .first_relay_failure
                    .as_deref()
                    .is_some_and(|s| s.contains("stream task failed"))
            );
        }
    }
}

#[tokio::test(start_paused = true)]
async fn peer_goaway_without_transport_eof_has_a_bounded_server_wait() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    for close in [true, false] {
        let (mut peer, io) = tokio::io::duplex(4096);
        let client = async {
            peer.write_all(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n")
                .await
                .expect("preface");
            peer.write_all(&[0, 0, 0, 4, 0, 0, 0, 0, 0])
                .await
                .expect("SETTINGS");
            peer.write_all(&[0, 0, 8, 7, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0])
                .await
                .expect("GOAWAY");
            let mut response = Vec::new();
            peer.read_to_end(&mut response).await.expect("server FIN");
            if close {
                peer.shutdown().await.expect("client FIN");
            }
            peer
        };
        let server = async {
            let mut connection = h2::server::handshake(io).await.expect("server handshake");
            connection.enable_peer_close_wait();
            let accepted = super::accept(&mut connection).await;
            if close {
                assert!(matches!(accepted, Err(super::Exit::Peer)));
            } else {
                assert!(matches!(accepted, Err(super::Exit::TimedOut)));
            }
        };
        let (_peer, ()) = tokio::time::timeout(std::time::Duration::from_secs(60), async {
            tokio::join!(client, server)
        })
        .await
        .expect("server close bound");
    }
}

#[tokio::test(start_paused = true)]
async fn owned_upload_completes_before_child_cancellation() {
    let mut tasks = JoinSet::new();
    let children = CancellationToken::new();
    let stop = CancellationToken::new();
    let child = children.clone();
    let (release, blocked) = oneshot::channel();
    let (delivered, receipt) = oneshot::channel();
    tasks.spawn(async move {
        tokio::select! {
            biased;
            () = child.cancelled() => {}
            result = blocked => delivered.send(result.expect("release upload")).expect("receipt"),
        }
    });
    let drain = drain_peer_uploads(&mut tasks, &children, &stop);
    tokio::pin!(drain);
    poll_fn(|cx| {
        assert!(drain.as_mut().poll(cx).is_pending());
        Poll::Ready(())
    })
    .await;
    release.send(b"tail").expect("upload remains live");
    let report = drain.await;
    assert_eq!(report.end, PeerDrain::Complete);
    assert_eq!(report.result(), Ok(super::Termination::DirectionsClosed));
    assert_eq!(receipt.await.expect("delivered tail"), b"tail");
}

#[tokio::test(start_paused = true)]
async fn shutdown_preempts_grace_and_uncooperative_children_are_joined() {
    for shutdown in [false, true] {
        let mut tasks = JoinSet::new();
        let children = CancellationToken::new();
        let stop = CancellationToken::new();
        if shutdown {
            let child = children.clone();
            tasks.spawn(async move { child.cancelled().await });
        } else {
            tasks.spawn(pending::<()>());
        }
        let result = {
            let drain = drain_peer_uploads(&mut tasks, &children, &stop);
            tokio::pin!(drain);
            poll_fn(|cx| {
                assert!(drain.as_mut().poll(cx).is_pending());
                Poll::Ready(())
            })
            .await;
            if shutdown {
                stop.cancel();
            }
            drain.await
        };
        assert_eq!(
            result.end,
            if shutdown {
                PeerDrain::Cancelled
            } else {
                PeerDrain::TimedOut
            }
        );
        assert!(children.is_cancelled());
        assert!(tasks.is_empty());
        assert_eq!(result.forced_reap, !shutdown);
    }
}
