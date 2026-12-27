// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::session_io::{LegacySessionControl, legacy_downlink_channel};
use super::wire_and_close::pump_downlink_response;
use super::{Bytes, CancellationToken, Duration, LegacyDownlinkWriter};
use std::future::poll_fn;
use std::io;
use std::pin::Pin;
use std::task::Poll;

async fn poll_once<T>(mut work: Pin<&mut impl Future<Output = T>>) -> Poll<T> {
    poll_fn(|cx| Poll::Ready(work.as_mut().poll(cx))).await
}

#[tokio::test]
async fn a_pending_post_cannot_receive_a_successful_end_on_expiry() {
    use crate::xhttp_session_registry::XhttpSessionRegistry;
    use crate::xhttp_session_registry::{XhttpH2ApplicationPolicy, XhttpSessionRegistryPolicy};
    let expiry = XhttpH2ApplicationPolicy::new(
        XhttpH2ApplicationPolicy::default().packet_limits(), Duration::from_secs(1),
    ).expect("timed policy");
    let registry = XhttpSessionRegistry::spawn_with_application_policy(
        CancellationToken::new(), XhttpSessionRegistryPolicy::default(), expiry,
    ).expect("registry");
    let mut controls = Vec::new();
    for (name, finished) in [("still-writing", false), ("complete", true)] {
        let (_tx, rx) = super::session_io::legacy_upload_channel(2, &LegacySessionControl::new());
        let post = registry.register_stream_up(name, rx).expect("independent POST");
        post.mark_stream_up_payload();
        if finished {
            post.control().upload_boundary().record_request_end(4);
        }
        controls.push(post);
    }
    tokio::time::timeout(Duration::from_secs(30), async {
        for post in &controls {
            post.control().cancelled().await;
            assert!(post.control().error_termination(), "an unpaired upload was acknowledged");
        }
    }).await.expect("pending expiry");
    assert_eq!(registry.session_count(), 0);
}

#[tokio::test]
async fn losing_a_post_guard_is_distinct_from_an_acknowledgement_or_local_shutdown() {
    use super::wire_and_close::LegacyRequestGuard;
    use crate::xhttp_session_registry::XhttpSessionRegistry;

    for name in ["lost", "acknowledged", "stop"] {
        let stop = CancellationToken::new();
        let registry = XhttpSessionRegistry::spawn(CancellationToken::new()).expect("registry");
        let app = registry.claim_legacy_application(name).expect("GET");
        let guard = LegacyRequestGuard::post(app.lease, &stop);
        if name == "acknowledged" {
            guard.post_sent();
        } else {
            if name == "stop" {
                stop.cancel();
            }
            drop(guard);
        }
        assert!(app.control.is_cancelled());
        assert_eq!(app.control.error_termination(), name == "lost");
        assert_eq!(app.control.upload_boundary().response_aborted().is_cancelled(), name == "lost");
        assert_eq!(registry.session_count(), 0);
    }
}

#[tokio::test]
async fn losing_get_interrupts_a_datagram_wait_but_preserves_post_validation() {
    use super::wire_and_close::LegacyRequestGuard;
    use crate::xhttp_session_registry::XhttpSessionRegistry;

    let registry = XhttpSessionRegistry::spawn(CancellationToken::new()).expect("registry");
    for (name, sent) in [("ended", true), ("withdrawn", false)] {
        let app = registry.claim_legacy_application(name).expect("GET");
        let guard = LegacyRequestGuard::new(app.lease.clone());
        let boundary = app.control.upload_boundary();
        boundary.track_application();
        boundary.consumed(4);
        boundary.protocol_finished();
        if sent {
            boundary.release_download();
            guard.download_sent();
        } else {
            drop(guard);
        }
        assert_eq!(boundary.response_aborted().is_cancelled(), !sent);
        assert!(!app.control.surplus_after_terminal(4));
        assert!(app.control.surplus_after_terminal(5));
        assert!(!app.control.error_termination());
        app.lease.cancel();
    }
}

#[tokio::test]
async fn cancelled_writer_leaves_both_a_full_queue_and_an_unclaimed_receipt() {
    for full in [false, true] {
        let control = LegacySessionControl::new();
        let (writer, mut receiver) = legacy_downlink_channel(1, &control);
        let in_queue = writer.write_async(Bytes::from_static(b"queued"));
        tokio::pin!(in_queue);
        assert!(poll_once(in_queue.as_mut()).await.is_pending());
        let behind = writer.write_async(Bytes::from_static(b"waiting"));
        tokio::pin!(behind);
        if full {
            assert!(poll_once(behind.as_mut()).await.is_pending());
        }
        control.cancel_with_error();
        let result = if full {
            poll_once(behind.as_mut()).await
        } else {
            poll_once(in_queue.as_mut()).await
        };
        assert!(matches!(result, Poll::Ready(Err(ref e)) if e.kind() == io::ErrorKind::ConnectionAborted),
            "blocked writer on cancellation, full={full}, result={result:?}");
        assert_eq!(receiver.receiver.try_recv().expect("first command").bytes, b"queued"[..]);
        assert!(receiver.receiver.is_empty());
    }
}

#[tokio::test]
async fn an_h1_writer_does_not_depend_on_a_dead_flush_consumer() {
    let control = LegacySessionControl::new();
    let (events, mut rx) = tokio::sync::mpsc::channel(2);
    let writer = LegacyDownlinkWriter::for_h1(events, &control);
    let writing = writer.write_async(Bytes::from_static(b"payload"));
    tokio::pin!(writing);
    assert!(poll_once(writing.as_mut()).await.is_pending());
    assert_eq!(rx.len(), 2);
    control.cancel_with_error();
    let result = poll_once(writing.as_mut()).await;
    assert!(matches!(result, Poll::Ready(Err(ref e)) if e.kind() == io::ErrorKind::ConnectionAborted),
        "H1 receipt after cancellation: {result:?}");
    rx.close();
}

#[tokio::test]
async fn withdrawal_explains_a_closed_get_queue_but_not_undelivered_data() {
    for (lost, full) in [(true, false), (false, false), (true, true)] {
        let control = LegacySessionControl::new();
        let (sender, mut receiver) = tokio::sync::mpsc::channel(1);
        if full {
            assert!(sender.try_send(super::H1ServerStreamEvent::Data(Bytes::from_static(b"pending"))).is_ok());
        } else {
            receiver.close();
        }
        let writer = LegacyDownlinkWriter::for_h1(sender, &control);
        if lost {
            control.download_lost();
        }
        drop(writer);
        assert_eq!(control.error_termination(), !lost || full, "lost={lost} full={full}");
    }
}

#[tokio::test]
async fn external_cancel_before_dequeue_never_waits_for_the_application_that_owns_the_write() {
    let (client_io, server_io) = tokio::io::duplex(16 * 1024);
    let host = async {
        let mut conn = h2::server::handshake(server_io).await.expect("server handshake");
        let (_req, mut reply) = conn.accept().await.expect("request").expect("GET");
        let response = reply.send_response(http::Response::new(()), false).expect("head");
        let control = LegacySessionControl::new();
        let boundary = control.upload_boundary();
        boundary.track_application();
        let (writer, receiver) = legacy_downlink_channel(1, &control);
        let write = writer.write_async(Bytes::from_static(b"waiting for receipt"));
        tokio::pin!(write);
        assert!(poll_once(write.as_mut()).await.is_pending());
        assert_eq!(receiver.receiver.len(), 1);
        control.cancel();
        let pump = pump_downlink_response(
            response, receiver, control.clone(), CancellationToken::new(),
            Duration::from_millis(10), None,
        );
        tokio::pin!(pump);
        let result = poll_once(pump.as_mut()).await;
        assert!(matches!(result, Poll::Ready(Ok(()))), "circular wait: {result:?}");
        assert!(control.error_termination());
        assert!(matches!(poll_once(write.as_mut()).await, Poll::Ready(Err(_))));
        panic!("unexpected second request or early server close: {:?}", conn.accept().await);
    };
    let peer = async {
        let (mut client, driver) = h2::client::handshake(client_io).await.expect("client");
        let request = http::Request::get("https://example.com/xhttp/test").body(()).expect("GET");
        let (headers, upload) = client.send_request(request, true).expect("send GET");
        let read = async move {
            let err = match headers.await {
                Ok(head) => head.into_body().data().await.expect("no clean EOF").expect_err("reset"),
                Err(err) => err,
            };
            assert_eq!(err.reason(), Some(h2::Reason::CANCEL));
            drop((client, upload));
        };
        tokio::select! {
            biased;
            () = read => {}
            result = driver => panic!("client driver exited before observing reset: {result:?}"),
        }
    };
    tokio::time::timeout(Duration::from_secs(30), async {
        tokio::select! {
            () = peer => {}
            () = host => panic!("server terminated before the peer observed the reset"),
        }
    }).await.expect("downlink reset");
}
