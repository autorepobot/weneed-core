// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::*;
use std::future::poll_fn;
use std::sync::atomic::{AtomicBool, Ordering};
use std::task::Poll;
use std::time::Duration;
use tokio::io::duplex;

#[tokio::test(start_paused = true)]
async fn admitted_upload_does_not_inherit_the_connection_age() {
    let (mut socket, mut client) = duplex(128);
    let (mut destination, mut receiver) = duplex(128);
    let boundary = crate::upload_boundary::UploadBoundary::default();
    let stop = CancellationToken::new();
    let ctx = H1DuplexIo {
        boundary: &boundary,
        lifetime: H1ServerPolicy::default().with_application_lifetime().body_lifetime(Instant::now()),
        forced: &stop,
        limits: H1CodecLimits::default(),
        upload_finished: None,
        max_chunk_body: 16_384,
    };
    let mut wire = Vec::new();
    let mut read = 0;
    let pending = read_duplex_request(
        &mut socket, &mut destination, &mut wire, H1BodyFraming::Chunked, &mut read, &ctx, None,
    );
    tokio::pin!(pending);
    poll_fn(|cx| {
        assert!(pending.as_mut().poll(cx).is_pending());
        Poll::Ready(())
    }).await;
    tokio::time::advance(Duration::from_mins(15)).await;
    client.write_all(b"3\r\nnew\r\n0\r\n\r\n").await.expect("send after rotation");
    assert_eq!(pending.await, Ok(3));
    let mut payload = Vec::new();
    receiver.read_to_end(&mut payload).await.expect("receiver end");
    assert_eq!(payload, b"new");
}

#[tokio::test(start_paused = true)]
async fn transport_delimited_datagrams_need_a_complete_request_and_a_separate_tls_end() {
    for (tls, framed, count) in [
        (true, false, 4), (true, false, 3), (false, false, 4), (true, true, 4),
    ] {
        let marker = crate::upload_boundary::UploadBoundary::default();
        marker.track_application();
        if framed {
            marker.track_datagrams();
        }
        let request = marker.duplex_request(std::future::ready(Ok::<_, H1ServerConnectionEnd>(4)));
        let (mut sender, receiver) = duplex(64);
        let (finish, completed) = tokio::sync::oneshot::channel();
        let reply = async {
            completed.await.expect("explicit download finish");
            Ok(())
        };
        let operation = single_response(
            async { request.await.map(|n| (n, receiver)) },
            reply, &marker, tls,
        );
        tokio::pin!(operation);
        marker.consumed(count);
        poll_fn(|cx| {
            assert!(operation.as_mut().poll(cx).is_pending(), "HTTP end alone");
            Poll::Ready(())
        }).await;
        marker.transport_datagrams_drained();
        assert!(marker.protocol_end().is_none(), "no inner terminal was received");
        if count != 4 {
            assert!(matches!(
                operation.await,
                Err(H1ServerConnectionEnd::IncompleteUpload(io::ErrorKind::InvalidData))
            ));
            continue;
        }
        poll_fn(|cx| {
            assert!(operation.as_mut().poll(cx).is_pending(), "a late reply is still permitted");
            Poll::Ready(())
        }).await;
        sender.shutdown().await.expect("peer stopped sending");
        if tls && !framed {
            let result = tokio::time::timeout(Duration::from_secs(15), operation)
                .await.expect("close was not observed");
            assert!(matches!(result, Err(H1ServerConnectionEnd::PeerClosed)));
            assert!(marker.response_aborted().is_cancelled());
        } else {
            poll_fn(|cx| {
                assert!(operation.as_mut().poll(cx).is_pending(), "lost a valid reply path");
                Poll::Ready(())
            }).await;
            finish.send(()).expect("late response");
            assert_eq!(operation.await.expect("full response"), 4);
            assert!(!marker.response_aborted().is_cancelled());
        }
    }
}

#[tokio::test]
async fn only_a_consumed_datagram_terminal_and_separate_tls_end_withdraw_the_reply() {
    for (packets, tls) in [(false, false), (false, true), (true, false), (true, true)] {
        let marker = crate::upload_boundary::UploadBoundary::default();
        marker.track_application();
        if packets {
            marker.track_datagrams();
        }
        marker.consumed(4);
        marker.protocol_finished();
        let (mut sender, receiver) = duplex(64);
        let (finish, completed) = tokio::sync::oneshot::channel();
        let reply = async {
            completed.await.expect("explicit download finish");
            Ok(())
        };
        let operation = single_response(std::future::ready(Ok((4, receiver))), reply, &marker, tls);
        tokio::pin!(operation);
        poll_fn(|cx| {
            assert!(operation.as_mut().poll(cx).is_pending());
            Poll::Ready(())
        }).await;
        sender.shutdown().await.expect("peer stopped sending");
        poll_fn(|cx| {
            assert!(operation.as_mut().poll(cx).is_pending(), "premature end before delivery");
            Poll::Ready(())
        }).await;
        marker.datagrams_consumed();
        if packets && tls {
            assert!(matches!(operation.await, Err(H1ServerConnectionEnd::PeerClosed)));
            assert!(marker.response_aborted().is_cancelled());
            assert!(!marker.response_failed());
        } else {
            poll_fn(|cx| {
                assert!(operation.as_mut().poll(cx).is_pending(), "lost a valid half-close");
                Poll::Ready(())
            }).await;
            finish.send(()).expect("late response");
            assert_eq!(operation.await.expect("full response"), 4);
            assert!(!marker.response_aborted().is_cancelled());
        }
    }
}

#[tokio::test]
async fn h1_datagram_retirement_rejects_extra_bytes_and_incomplete_delivery() {
    for submitted in [4, 5] {
        let marker = crate::upload_boundary::UploadBoundary::default();
        marker.track_datagrams();
        marker.consumed(4);
        marker.protocol_finished();
        marker.datagrams_consumed();
        let (mut sender, receiver) = duplex(64);
        if submitted == 4 {
            sender.write_all(b"x").await.expect("unexpected byte");
        }
        sender.shutdown().await.expect("close");
        let result = single_response(
            std::future::ready(Ok((submitted, receiver))),
            std::future::pending(),
            &marker,
            true,
        ).await;
        assert!(matches!(result, Err(H1ServerConnectionEnd::IncompleteUpload(io::ErrorKind::InvalidData))));
        assert!(marker.response_failed());
    }
}

async fn after_consumer(
    parts: &[&[u8]],
    cancel: bool,
) -> (Result<(), H1ServerConnectionEnd>, bool, u64) {
    let (mut source, mut peer) = duplex(1024);
    let (mut destination, mut consumer) = duplex(32);
    let boundary = crate::upload_boundary::UploadBoundary::default();
    let finished = AtomicBool::new(false);
    let stop = CancellationToken::new();
    let ctx = H1DuplexIo {
        boundary: &boundary,
        lifetime: (Instant::now() + Duration::from_secs(60)).into(),
        forced: &stop,
        limits: H1CodecLimits::default(),
        upload_finished: Some(&finished),
        max_chunk_body: 16_384,
    };
    let mut pending = b"3\r\nend\r\n".to_vec();
    let mut bytes_read = 0;
    let outcome = {
        let reading = read_duplex_request(
            &mut source,
            &mut destination,
            &mut pending,
            H1BodyFraming::Chunked,
            &mut bytes_read,
            &ctx,
            None,
        );
        tokio::pin!(reading);
        poll_fn(|cx| {
            assert!(reading.as_mut().poll(cx).is_pending(), "wait for request suffix");
            Poll::Ready(())
        })
        .await;
        let mut delivered = [0; 3];
        consumer.read_exact(&mut delivered).await.expect("initial request data");
        assert_eq!(&delivered, b"end");
        boundary.consumed(delivered.len());
        boundary.protocol_finished();
        drop(consumer);
        for part in parts {
            poll_fn(|cx| {
                assert!(
                    reading.as_mut().poll(cx).is_pending(),
                    "premature return before request end"
                );
                Poll::Ready(())
            })
            .await;
            assert!(!finished.load(Ordering::Acquire));
            peer.write_all(part).await.expect("request suffix");
        }
        if cancel {
            stop.cancel();
        } else if !parts.is_empty() {
            peer.shutdown().await.expect("transport EOF");
        }
        timeout(Duration::from_secs(15), reading)
            .await
            .expect("bounded request tail")
    };
    (outcome.map(|_| ()), finished.load(Ordering::Acquire), bytes_read)
}

#[tokio::test]
async fn early_consumer_exit_still_validates_a_fragmented_terminal_chunk() {
    let (result, finished, bytes) = after_consumer(&[b"0\r", b"\n", b"\r\n"], false).await;
    assert_eq!(result, Ok(()));
    assert!(finished);
    assert_eq!(bytes, 5);
}

#[tokio::test]
async fn no_terminal_is_reported_for_extra_payload_malformed_or_truncated_input() {
    for (part, kind) in [
        (
            b"1\r\nx\r\n0\r\n\r\n".as_slice(),
            io::ErrorKind::InvalidData,
        ),
        (b"0\r\n", io::ErrorKind::UnexpectedEof),
        (b"bad size\r\n", io::ErrorKind::InvalidData),
    ] {
        let (result, finished, _) = after_consumer(&[part], false).await;
        assert_eq!(result, Err(H1ServerConnectionEnd::IncompleteUpload(kind)));
        assert!(!finished);
    }
}

#[tokio::test]
async fn a_silent_upload_cannot_consume_the_full_connection_lifetime() {
    let (result, finished, _) = after_consumer(&[], false).await;
    assert_eq!(
        result,
        Err(H1ServerConnectionEnd::IncompleteUpload(
            io::ErrorKind::TimedOut
        ))
    );
    assert!(!finished);
}

#[tokio::test]
async fn forced_shutdown_can_interrupt_a_partial_terminal_chunk() {
    let (result, finished, _) = after_consumer(&[b"0\r"], true).await;
    assert_eq!(result, Err(H1ServerConnectionEnd::Cancelled));
    assert!(!finished);
}

async fn released_reader(
    framing: H1BodyFraming,
    suffix: &[u8],
    close_socket: bool,
) -> (Result<(), H1ServerConnectionEnd>, bool) {
    let (mut source, mut peer) = duplex(1024);
    let (mut destination, mut consumer) = duplex(64 * 1024);
    let boundary = crate::upload_boundary::UploadBoundary::default();
    let finished = AtomicBool::new(false);
    let stop = CancellationToken::new();
    let ctx = H1DuplexIo {
        boundary: &boundary,
        lifetime: (Instant::now() + Duration::from_secs(120)).into(),
        forced: &stop,
        limits: H1CodecLimits::default(),
        upload_finished: Some(&finished),
        max_chunk_body: 16_384,
    };
    let mut pending = if matches!(framing, H1BodyFraming::Chunked) {
        b"3\r\nend\r\n".to_vec()
    } else {
        b"end".to_vec()
    };
    let mut bytes_read = 0;
    let consuming = async {
        let mut payload = [0; 3];
        consumer.read_exact(&mut payload).await.expect("accepted terminal");
        assert_eq!(&payload, b"end");
        boundary.consumed(payload.len());
        boundary.protocol_finished();
        drop(consumer);
        if !suffix.is_empty() {
            peer.write_all(suffix).await.expect("send HTTP suffix");
        }
        if close_socket {
            peer.shutdown().await.expect("send transport EOF");
        }
        peer
    };
    let transfer = read_duplex_request(
        &mut source,
        &mut destination,
        &mut pending,
        framing,
        &mut bytes_read,
        &ctx,
        None,
    );
    let (outcome, _peer) = timeout(Duration::from_secs(12), async {
        tokio::join!(transfer, consuming)
    })
    .await
    .expect("silence after consumer release must not use the connection lifetime");
    (outcome.map(|_| ()), finished.load(Ordering::Acquire))
}

#[tokio::test]
async fn consumed_terminal_without_a_last_chunk_has_a_separate_deadline() {
    let (outcome, finished) = released_reader(H1BodyFraming::Chunked, b"", false).await;
    assert_eq!(outcome, Err(H1ServerConnectionEnd::IncompleteUpload(io::ErrorKind::TimedOut)));
    assert!(!finished);
}

#[tokio::test]
async fn consumed_terminal_does_not_hide_coalesced_data_or_short_content_length() {
    for (framing, bytes) in [
        (H1BodyFraming::Chunked, b"1\r\nx\r\n1\r\ny\r\n0\r\n\r\n".as_slice()),
        (H1BodyFraming::ContentLength(5), b"x"),
    ] {
        let (outcome, finished) = released_reader(framing, bytes, true).await;
        assert!(matches!(outcome, Err(H1ServerConnectionEnd::IncompleteUpload(_))), "{outcome:?}");
        assert!(!finished);
    }
}

#[tokio::test]
async fn consumed_terminal_allows_the_final_chunk_without_extra_payload() {
    let (outcome, finished) = released_reader(H1BodyFraming::Chunked, b"0\r\n\r\n", false).await;
    assert_eq!(outcome, Ok(()));
    assert!(finished);
}

#[tokio::test]
async fn an_unaccepted_first_payload_is_not_a_completed_message() {
    for (framing, wire) in [
        (H1BodyFraming::Chunked, b"1\r\na\r\n1\r\nb\r\n0\r\n\r\n".as_slice()),
        (H1BodyFraming::ContentLength(2), b"ab"),
        (H1BodyFraming::ContentLength(3), b"ab"),
    ] {
        let (mut destination, consumer) = duplex(16);
        drop(consumer);
        let boundary = crate::upload_boundary::UploadBoundary::default();
        let finished = AtomicBool::new(false);
        let stop = CancellationToken::new();
        let ctx = H1DuplexIo {
            lifetime: (Instant::now() + Duration::from_secs(60)).into(),
            forced: &stop,
            limits: H1CodecLimits::default(),
            upload_finished: Some(&finished),
            boundary: &boundary,
            max_chunk_body: 16_384,
        };
        let mut read = 0;
        let result = read_duplex_request(
            &mut tokio::io::empty(),
            &mut destination,
            &mut wire.to_vec(),
            framing,
            &mut read,
            &ctx,
            None,
        )
        .await;
        assert_eq!(result, Err(H1ServerConnectionEnd::IncompleteUpload(io::ErrorKind::BrokenPipe)));
        assert!(!finished.load(Ordering::Acquire));
    }
}

#[tokio::test]
async fn split_post_defers_its_last_chunk_until_request_validation() {
    let boundary = crate::upload_boundary::UploadBoundary::default();
    let finished = AtomicBool::new(false);
    let stop = CancellationToken::new();
    let mut response = Vec::new();
    let mut written = 0;
    let ctx = H1DuplexIo {
        lifetime: (Instant::now() + Duration::from_secs(60)).into(),
        forced: &stop,
        limits: H1CodecLimits::default(),
        upload_finished: Some(&finished),
        boundary: &boundary,
        max_chunk_body: 16_384,
    };
    write_duplex_body(&mut b"pad".as_slice(), &mut response, &mut written, ctx)
        .await
        .expect("padding");
    assert_eq!(response, b"3\r\npad\r\n");
    assert_eq!(written, response.len() as u64);
}

#[tokio::test]
async fn reader_release_without_a_protocol_end_does_not_start_a_suffix_timer() {
    let boundary = crate::upload_boundary::UploadBoundary::default();
    let stop = CancellationToken::new();
    let ctx = H1DuplexIo {
        lifetime: (Instant::now() + Duration::from_secs(60)).into(),
        forced: &stop,
        limits: H1CodecLimits::default(),
        upload_finished: None,
        boundary: &boundary,
        max_chunk_body: 16_384,
    };
    let (mut socket, _peer) = duplex(8);
    let mut output = Vec::new();
    let mut pending = Vec::new();
    let mut count = 0;
    let read = read_duplex_request(
        &mut socket, &mut output, &mut pending, H1BodyFraming::Chunked, &mut count, &ctx, None,
    );
    tokio::pin!(read);
    poll_fn(|cx| {
        assert!(read.as_mut().poll(cx).is_pending());
        boundary.finish();
        assert!(matches!(
            read.as_mut().poll(cx),
            Poll::Ready(Err(H1ServerConnectionEnd::IncompleteUpload(io::ErrorKind::ConnectionAborted)))
        ));
        Poll::Ready(())
    }).await;
}
