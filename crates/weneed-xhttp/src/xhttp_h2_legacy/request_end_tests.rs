// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::{Bytes, CancellationToken, Duration, LegacySessionControl, XhttpH2LegacyError};
use super::{session_io::legacy_upload_channel, wire_and_close::pump_upload_body};
use std::future::{Future, poll_fn};
use std::task::Poll;

#[derive(Clone, Copy, PartialEq)]
enum Tail {
    DataEnd,
    Trailers,
    Surplus,
    Queued,
    Stop,
    Missing,
}

async fn exchange(tail: Tail) {
    let (client, server) = tokio::io::duplex(8192);
    let (sender, driver) = h2::client::handshake(client)
        .await
        .expect("client handshake");
    let driver = tokio::spawn(driver);
    let mut server = h2::server::handshake(server)
        .await
        .expect("server handshake");
    let mut sender = sender.ready().await.expect("request slot");
    let request = http::Request::post("https://loopback.test/upload")
        .body(())
        .expect("head");
    let (response, mut send) = sender.send_request(request, false).expect("request");
    let (request, mut reply) = server.accept().await.expect("request").expect("POST");
    let server = tokio::spawn(async move {
        assert!(server.accept().await.is_none(), "unexpected request");
    });
    let stop = CancellationToken::new();
    let control = LegacySessionControl::new();
    let (upload, mut reader) = legacy_upload_channel(1, &control);
    let body = pump_upload_body(
        request.into_body(),
        upload,
        control.clone(),
        stop.clone(),
        Duration::from_millis(5),
        None,
        None,
    );
    tokio::pin!(body);
    send.send_data(Bytes::from_static(b"eof"), false)
        .expect("terminal");
    let mut head = [0; 3];
    tokio::select! {
        result = &mut body => panic!("premature request end: {result:?}"),
        bytes = reader.read_async(&mut head) => assert_eq!(bytes.expect("terminal"), 3),
    }
    assert_eq!(&head, b"eof");
    let marker = control.upload_boundary();
    marker.consumed(if tail == Tail::Queued { 2 } else { 3 });
    marker.protocol_finished();
    // Keep the application and response alive. A protocol end must arm
    // the request deadline even if session cancellation has not happened.
    if tail != Tail::Queued {
        poll_fn(|cx| {
            assert!(body.as_mut().poll(cx).is_pending());
            Poll::Ready(())
        })
        .await;
    }
    match tail {
        Tail::DataEnd => send.send_data(Bytes::new(), true).expect("request FIN"),
        Tail::Trailers => send
            .send_trailers(http::HeaderMap::new())
            .expect("trailers"),
        Tail::Surplus => send
            .send_data(Bytes::from_static(b"extra"), true)
            .expect("surplus"),
        Tail::Stop => stop.cancel(),
        Tail::Missing | Tail::Queued => {}
    }
    let result = body.await;
    if matches!(tail, Tail::DataEnd | Tail::Trailers | Tail::Stop) {
        marker.track_application();
        marker.withdraw_download();
        assert_eq!(marker.unconfirmed_after_withdrawal(3), tail == Tail::Stop);
    }
    if matches!(tail, Tail::Queued | Tail::Surplus | Tail::Missing) {
        assert!(
            matches!(result, Err(XhttpH2LegacyError::Upload(_))),
            "{result:?}"
        );
        assert!(control.error_termination());
    } else {
        result.expect("regular request end");
        assert!(
            !control.is_cancelled(),
            "request completion must not end the response"
        );
    }
    if matches!(tail, Tail::DataEnd | Tail::Trailers) {
        reply
            .send_response(http::Response::new(()), true)
            .expect("response");
        assert!(
            response
                .await
                .expect("complete response")
                .body()
                .is_end_stream()
        );
    } else {
        drop(response);
    }
    drop((send, sender, reply));
    driver
        .await
        .expect("driver task")
        .expect("client connection");
    server.await.expect("server task");
}

#[tokio::test]
async fn request_suffix_keeps_the_response_open_and_rejects_late_or_missing_data() {
    for tail in [
        Tail::DataEnd,
        Tail::Trailers,
        Tail::Surplus,
        Tail::Queued,
        Tail::Stop,
        Tail::Missing,
    ] {
        tokio::time::timeout(Duration::from_secs(25), exchange(tail))
            .await
            .expect("HTTP/2 suffix completion");
    }
}

async fn held_post(padding: bool, malformed: bool) {
    use super::{
        XhttpH2LegacyApplicationDispatcher, XhttpH2LegacyDispatchError, XhttpH2LegacyExecutor,
        XhttpSessionRegistry, tests::native_inbound_xhttp,
    };

    let stop = CancellationToken::new();
    let registry = XhttpSessionRegistry::spawn(stop.clone()).expect("registry");
    let mut app = registry.claim_legacy_application("s").expect("application");
    let handler = XhttpH2LegacyExecutor::spawn(
        &native_inbound_xhttp(r#"{"mode":"stream-up"}"#),
        registry,
        XhttpH2LegacyApplicationDispatcher::new(|_| Err(XhttpH2LegacyDispatchError::Closed)),
        stop,
        Duration::from_millis(5),
    );
    let (client, server) = tokio::io::duplex(16384);
    let (sender, driver) = h2::client::handshake(client).await.expect("client");
    let driver = tokio::spawn(driver);
    let mut conn = h2::server::handshake(server).await.expect("server");
    let mut sender = sender.ready().await.expect("request slot");
    let head = http::Request::post("https://loopback.test/s")
        .body(())
        .expect("POST");
    let (response, mut send) = sender.send_request(head, false).expect("request");
    send.send_data(Bytes::from_static(b"end"), !malformed)
        .expect("terminal");
    if malformed {
        send.send_data(Bytes::from_static(b"xx"), true)
            .expect("suffix");
    }
    let (request, reply) = conn.accept().await.expect("incoming").expect("request");
    let peer = tokio::spawn(async move {
        assert!(
            conn.accept().await.is_none(),
            "unexpected additional stream"
        );
    });
    let service =
        handler.handle_stream_up("s".into(), request, reply, http::HeaderMap::new(), padding);
    let consumer = async {
        let mut response = response.await.expect("POST response head").into_body();
        let mut bytes = Vec::new();
        loop {
            let mut buf = [0; 8];
            let n = app.upload.read_async(&mut buf, true).await.expect("buffer");
            if n == 0 {
                break;
            }
            bytes.extend_from_slice(buf.get(..n).expect("read bounds"));
        }
        assert_eq!(
            bytes.as_slice(),
            if malformed {
                &b"endxx"[..]
            } else {
                &b"end"[..]
            }
        );
        // Withhold the parser result until HTTP has queued the whole request.
        let marker = app.control.upload_boundary();
        marker.consumed(3);
        marker.protocol_finished();
        app.control.cancel();
        while let Some(data) = response.data().await {
            match data {
                Ok(data) => response
                    .flow_control()
                    .release_capacity(data.len())
                    .expect("credit"),
                Err(error) => return Some(error.reason()),
            }
        }
        None
    };
    let (result, reset) = tokio::join!(service, consumer);
    if malformed {
        assert!(matches!(result, Err(XhttpH2LegacyError::Upload(_))));
        assert_eq!(reset, Some(Some(h2::Reason::CANCEL)));
    } else {
        result.expect("valid upload");
        assert_eq!(reset, None);
    }
    drop((send, sender));
    driver
        .await
        .expect("driver task")
        .expect("client connection");
    peer.await.expect("server task");
}

#[tokio::test]
async fn unclaimed_post_does_not_receive_end_stream_on_shutdown() {
    for (close_registry, claim) in [(false, false), (true, false), (true, true)] {
        tokio::time::timeout(Duration::from_secs(30), orphaned_request(close_registry, claim))
            .await.expect("unclaimed POST cancellation");
    }
}

async fn orphaned_request(close_registry: bool, claim: bool) {
    use super::{XhttpH2LegacyApplicationDispatcher, XhttpH2LegacyExecutor};
    use crate::xhttp_session_registry::XhttpSessionRegistry;
    let stop = CancellationToken::new();
    let (client, server) = tokio::io::duplex(16 * 1024);
    let registry = XhttpSessionRegistry::spawn(stop.clone()).expect("registry");
    let handler = XhttpH2LegacyExecutor::spawn(
        &super::tests::native_inbound_xhttp(r#"{"mode":"stream-up"}"#),
        registry.clone(),
        XhttpH2LegacyApplicationDispatcher::new(|_| Err(super::XhttpH2LegacyDispatchError::Closed)),
        stop.clone(),
        Duration::from_millis(50),
    );
    let host = async {
        let mut connection = h2::server::handshake(server).await.expect("server");
        let (request, reply) = connection.accept().await.expect("POST").expect("request");
        let service = handler.handle_stream_up("unclaimed".into(), request, reply, http::HeaderMap::new(), false);
        let drive = async {
            assert!(connection.accept().await.is_none(), "unexpected extra request");
        };
        let (result, ()) = tokio::join!(service, drive);
        result
    };
    let peer = async {
        let (mut client, driver) = h2::client::handshake(client).await.expect("client");
        let request = http::Request::post("https://test.invalid/post").body(()).expect("POST");
        let (headers, _body) = client.send_request(request, true).expect("send");
        let response = async {
            let mut response = headers.await.expect("POST head").into_body();
            assert_eq!(registry.session_count(), 1);
            let _binding = claim.then(|| registry.claim_legacy_application("unclaimed").expect("claim before dispatch"));
            if close_registry {
                registry.close_all();
            } else {
                stop.cancel();
            }
            let terminal = response.data().await;
            assert!(matches!(terminal, Some(Err(ref e)) if e.reason() == Some(h2::Reason::CANCEL)),
                "expected request reset, got {terminal:?}");
        };
        tokio::select! {
            biased;
            () = response => {}
            result = driver => panic!("driver closed early: {result:?}"),
        }
    };
    tokio::select! {
        biased;
        () = peer => {}
        result = host => panic!("server closed early: {result:?}"),
    }
}

#[tokio::test]
async fn split_post_acknowledgement_requires_a_validated_request_even_after_end_stream() {
    for pad in [false, true] {
        for surplus in [false, true] {
            tokio::time::timeout(Duration::from_secs(25), held_post(pad, surplus))
                .await
                .expect("POST request validation stalled");
        }
    }
}
