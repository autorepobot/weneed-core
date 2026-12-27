// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Read and write can finish at different times, with separate task wakers.
use super::*;
use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream};

type Reply = tokio::sync::oneshot::Sender<io::Result<()>>;

#[cfg(feature = "udp-relay")]
#[tokio::test(start_paused = true)]
async fn datagram_teardown_inherits_the_download_deadline_and_excludes_reader_reentry() {
    let (mut stream, mut get, _reply) = pair();
    let close = crate::CancellationToken::new();
    stream.session.datagram_close = Some(close.clone());
    stream.shutdown().await.expect("directional end");
    get.shutdown().await.expect("GET end");
    std::future::poll_fn(|cx| {
        let mut buffer = [0];
        assert!(Pin::new(&mut stream).poll_read(cx, &mut ReadBuf::new(&mut buffer)).is_pending());
        Poll::Ready(())
    }).await;
    tokio::time::advance(std::time::Duration::from_secs(2)).await;
    close.cancel();
    std::future::poll_fn(|cx| {
        assert!(Pin::new(&mut stream).poll_shutdown(cx).is_pending());
        Poll::Ready(())
    }).await;
    assert_eq!(stream.read(&mut [0]).await.expect_err("reader was released").kind(),
        io::ErrorKind::ConnectionAborted);
    tokio::time::advance(std::time::Duration::from_millis(1500)).await;
    std::future::poll_fn(|cx| {
        let result = Pin::new(&mut stream).poll_shutdown(cx);
        assert!(matches!(result, Poll::Ready(Err(ref e)) if e.kind() == io::ErrorKind::TimedOut),
            "expected the first deadline, got {result:?}");
        Poll::Ready(())
    }).await;
}

fn pair() -> (ClientIo, DuplexStream, Reply) {
    let (tx, rx) = tokio::sync::oneshot::channel();
    let (reader, peer) = tokio::io::duplex(32);
    let stream = ClientIo {
        session: crate::vless_raw_io::XhttpSessionMetadata::new(
            XhttpClientMode::StreamUp,
            "unit",
            None,
        ),
        download: Reader::new(ReadState::External(Box::new(reader))),
        download_finished: false,
        response_close: FinalResponse::default(),
        upload: WriteState::Busy(Box::pin(async { Ok(None) })),
        post: PostResponse::Pending(
            Box::pin(async move { rx.await.map_err(|_| io::ErrorKind::UnexpectedEof)? }),
            Arc::new(PostWaiters::default()),
        ),
        flights: None,
        _parent: None,
        download_parent: None,
    };
    assert!(matches!(stream.post, PostResponse::Pending(..)));
    (stream, peer, tx)
}

#[tokio::test(start_paused = true)]
async fn closing_upload_first_preserves_a_slow_download_and_the_late_status() {
    let (mut stream, mut peer, reply) = pair();
    tokio::time::timeout(std::time::Duration::from_secs(5), stream.shutdown())
        .await
        .expect("the first FIN cannot wait for POST status")
        .expect("write close");
    tokio::time::advance(std::time::Duration::from_secs(9)).await;
    peer.write_all(b"late").await.expect("late body");
    assert_eq!(
        stream.read_u32().await.expect("preserved download"),
        u32::from_be_bytes(*b"late")
    );
    peer.shutdown().await.expect("GET end");
    let mut buffer = [0; 1];
    let mut last = Box::pin(stream.read(&mut buffer));
    std::future::poll_fn(|cx| {
        assert!(last.as_mut().poll(cx).is_pending(), "no status yet");
        Poll::Ready(())
    })
    .await;
    reply
        .send(Err(io::ErrorKind::ConnectionRefused.into()))
        .expect("reply receiver");
    assert_eq!(
        last.await.expect_err("rejected POST").kind(),
        io::ErrorKind::ConnectionRefused
    );
    assert_eq!(
        stream
            .shutdown()
            .await
            .expect_err("sticky write failure")
            .kind(),
        io::ErrorKind::ConnectionRefused
    );
}

#[tokio::test(start_paused = true)]
async fn closing_download_first_arms_one_deadline_only_after_fin() {
    let (mut stream, mut peer, _reply) = pair();
    peer.shutdown().await.expect("GET end");
    assert_eq!(stream.read(&mut [0; 1]).await.expect("first half"), 0);
    tokio::time::advance(std::time::Duration::from_secs(8)).await;
    let poll_once = |io: &mut ClientIo, cx: &mut Context<'_>| Pin::new(io).poll_shutdown(cx);
    std::future::poll_fn(|cx| {
        assert!(poll_once(&mut stream, cx).is_pending());
        Poll::Ready(())
    })
    .await;
    tokio::time::advance(std::time::Duration::from_secs(2)).await;
    assert_eq!(
        stream
            .read(&mut [0; 1])
            .await
            .expect("idempotent first half"),
        0
    );
    std::future::poll_fn(|cx| {
        assert!(poll_once(&mut stream, cx).is_pending());
        Poll::Ready(())
    })
    .await;
    let failed = tokio::time::timeout(std::time::Duration::from_secs(2), stream.shutdown())
        .await
        .expect("deadline must not be renewed")
        .expect_err("silent POST");
    assert_eq!(failed.kind(), io::ErrorKind::TimedOut);
    assert_eq!(
        stream
            .read(&mut [0; 1])
            .await
            .expect_err("sticky read failure")
            .kind(),
        io::ErrorKind::TimedOut
    );
}
