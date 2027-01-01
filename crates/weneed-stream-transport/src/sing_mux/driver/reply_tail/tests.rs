// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::*;
use crate::sing_mux::CancellationToken;
use std::sync::atomic::AtomicBool;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const LIMIT: Duration = Duration::from_secs(30);

#[tokio::test]
async fn an_early_response_eof_preserves_the_last_queued_request() {
    for framing in [Framing::SmuxV1, Framing::Yamux] {
        tokio::time::timeout(LIMIT, async {
            let session = FramedSession::new(framing, None);
            let mut stream = session.open().await?;
            stream.write_all(b"last").await?;
            drop(stream);
            // The queue owns the entire request. EOF is already readable
            // before either worker starts, and the pipe cannot hold a frame.
            let (io, mut peer) = tokio::io::duplex(1);
            peer.shutdown().await?;
            let closed = Arc::new(AtomicBool::new(false));
            let tasks =
                session.spawn_client(Box::new(io), Arc::clone(&closed), CancellationToken::new());
            let mut wire = Vec::new();
            peer.read_to_end(&mut wire).await?;
            for task in tasks {
                task.await.expect("join after peer EOF");
            }
            assert!(closed.load(Ordering::Acquire));
            let mut expected = framing.open(1).to_vec();
            expected.extend_from_slice(&framing.data(1, b"last"));
            expected.extend_from_slice(&framing.finish(1));
            assert_eq!(wire, expected, "{framing:?}");
            Ok::<(), io::Error>(())
        })
        .await
        .expect("bounded queue drain")
        .expect("accepted request");
    }
}

#[tokio::test]
async fn a_late_flush_cannot_enqueue_behind_shutdown() {
    let session = FramedSession::new(Framing::SmuxV1, None);
    let ReplyState::Draining(tail) = session.seal(Initiator::Pool).expect("fence idle writer")
    else {
        panic!("a fresh carrier was already closed");
    };
    let (io, mut peer) = tokio::io::duplex(1);
    let writer = session.output.run(io);
    tokio::pin!(writer);
    tokio::select! {
        biased;
        result = &mut writer => panic!("writer left during retirement: {result:?}"),
        result = tokio::time::timeout(LIMIT, tail.write.wait()) => {
            result.expect("bounded barrier").expect("upload closed");
        }
    }
    assert_eq!(peer.read(&mut [0]).await.expect("peer EOF"), 0);
    // A flush which raced publication of the shutdown receipt must
    // observe it inside the queue, even if its caller saw no fence.
    tokio::select! {
        biased;
        result = session.output.flush_pending() => result.expect("join the same receipt"),
        () = std::future::ready(()) => panic!("flush was queued after shutdown"),
    }
    assert_eq!(
        session
            .output
            .reply(0, crate::sing_mux::frames::pong(5))
            .expect_err("sealed writer")
            .kind(),
        io::ErrorKind::BrokenPipe,
    );
}

#[tokio::test]
async fn live_yamux_window_fin_still_credits_the_open_sending_half() {
    use crate::sing_mux::wire::YAMUX_INITIAL_WINDOW;

    tokio::time::timeout(LIMIT, async {
        let window = usize::try_from(YAMUX_INITIAL_WINDOW).expect("test window fits");
        let session = FramedSession::new(Framing::Yamux, None);
        let (io, mut peer) = tokio::io::duplex(2 * window);
        let stop = CancellationToken::new();
        let tasks = session.spawn_client(Box::new(io), Arc::new(AtomicBool::new(false)), stop.clone());
        let mut stream = session.open().await?;
        stream.write_all(&vec![1u8; window]).await?;
        stream.flush().await?;
        tokio::select! {
            biased;
            result = stream.write(b"x") => return Err(io::Error::other(format!("write exceeded window: {result:?}"))),
            () = std::future::ready(()) => {}
        }
        // WINDOW_UPDATE | ACK | FIN acknowledges the stream, closes only
        // the peer's sending half, and returns one byte of consumed credit.
        peer.write_all(&[0, 1, 0, 6, 0, 0, 0, 1, 0, 0, 0, 1]).await?;
        assert_eq!(stream.read(&mut [0]).await?, 0);
        stream.write_all(b"x").await?;
        stream.flush().await?;
        tokio::select! {
            biased;
            result = stream.write(b"y") => return Err(io::Error::other(format!("extra credit: {result:?}"))),
            () = std::future::ready(()) => {}
        }
        drop(stream);
        stop.cancel();
        for task in tasks {
            task.await.expect("join live stream driver");
        }
        Ok(())
    }).await.expect("bounded live half-close").expect("apply active credit once");
}

async fn split_tail(framing: Framing, truncated: bool) -> io::Result<()> {
    let session = FramedSession::new(framing, None);
    let (io, mut peer) = tokio::io::duplex(1);
    let stop = CancellationToken::new();
    let tasks = session.spawn_client(Box::new(io), Arc::new(AtomicBool::new(false)), stop.clone());
    let first = session.open().await?;
    let second = session.open().await?;
    drop(second);
    let live = session.finish_replies().await.expect_err("live sibling");
    assert_eq!(live.kind(), io::ErrorKind::WouldBlock);
    drop(first);

    let request = [
        framing.open(1),
        framing.open(3),
        framing.finish(3),
        framing.finish(1),
    ]
    .concat();
    let mut wire = vec![0; request.len()];
    peer.read_exact(&mut wire).await?;
    assert_eq!(wire, request);

    // A one-byte pipe proves the original decoder has consumed a prefix.
    let fin = framing.finish(3);
    peer.write_all(&fin[..3]).await?;
    {
        let mut drain = std::pin::pin!(session.finish_replies());
        let mut extra = Vec::new();
        tokio::select! {
            result = &mut drain => return Err(io::Error::other(format!("premature receipt: {result:?}"))),
            result = peer.read_to_end(&mut extra) => {
                assert_eq!(result?, 0, "no frame after the last FIN");
            }
        }
    }
    // A replacement retirement owner resumes both existing receipts.
    assert!(matches!(session.open().await, Err(e) if e.kind() == io::ErrorKind::BrokenPipe));
    let respond = async {
        if !truncated {
            peer.write_all(&fin[3..]).await?;
        }
        peer.shutdown().await
    };
    let resume = async {
        session.output.flush_pending().await?;
        session.finish_replies().await
    };
    let (result, sent) = tokio::join!(resume, respond);
    sent?;
    stop.cancel();
    for task in tasks {
        task.await.expect("join framed driver");
    }
    result
}

#[tokio::test]
async fn partial_fin_survives_a_change_of_retirement_owner() {
    for framing in [Framing::SmuxV1, Framing::Yamux] {
        for truncated in [false, true] {
            let result = tokio::time::timeout(LIMIT, split_tail(framing, truncated))
                .await
                .expect("bounded split-frame completion");
            if truncated {
                assert_eq!(
                    result.expect_err("missing suffix").kind(),
                    io::ErrorKind::UnexpectedEof
                );
            } else {
                result.expect("one delayed FIN on a previously opened stream");
            }
        }
    }
}

#[tokio::test]
async fn cancellation_releases_a_pending_response_waiter() {
    for framing in [Framing::SmuxV1, Framing::Yamux] {
        tokio::time::timeout(LIMIT, async {
            let session = FramedSession::new(framing, None);
            let (io, mut peer) = tokio::io::duplex(8);
            let stop = CancellationToken::new();
            let tasks =
                session.spawn_client(Box::new(io), Arc::new(AtomicBool::new(false)), stop.clone());
            let cancel = async {
                let mut extra = Vec::new();
                assert_eq!(peer.read_to_end(&mut extra).await.expect("request EOF"), 0);
                stop.cancel();
            };
            let (result, ()) = tokio::join!(session.finish_replies(), cancel);
            assert_eq!(
                result.expect_err("revoked reader").kind(),
                io::ErrorKind::ConnectionAborted
            );
            for task in tasks {
                task.await.expect("join cancelled driver");
            }
        })
        .await
        .expect("bounded cancellation");
    }
}

#[tokio::test]
async fn cancellation_wakes_an_end_barrier_behind_a_blocked_upload() {
    for framing in [Framing::SmuxV1, Framing::Yamux] {
        tokio::time::timeout(LIMIT, async {
            let session = FramedSession::new(framing, None);
            let (io, _held_peer) = tokio::io::duplex(1);
            let stop = CancellationToken::new();
            let tasks = session.spawn_client(Box::new(io), Arc::new(AtomicBool::new(false)), stop.clone());
            drop(session.open().await.expect("open one stream"));
            let mut closing = std::pin::pin!(session.finish_replies());
            tokio::select! {
                biased;
                result = &mut closing => return Err(io::Error::other(format!("full upload pipe acknowledged an end: {result:?}"))),
                () = std::future::ready(()) => {}
            }
            stop.cancel();
            assert_eq!(closing.await.expect_err("revoked upload").kind(), io::ErrorKind::ConnectionAborted);
            for task in tasks {
                task.await.expect("join cancelled driver");
            }
            Ok(())
        }).await.expect("bounded blocked upload").expect("block before upload cancellation");
    }
}
