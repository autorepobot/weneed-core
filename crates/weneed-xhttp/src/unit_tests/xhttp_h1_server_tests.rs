// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::collections::VecDeque;
use std::io::{Read, Write};
use std::net::{Ipv4Addr, Shutdown, SocketAddr, SocketAddrV4, TcpStream as StdTcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::Notify;

use super::*;
fn policy(max_connections: usize, max_requests: usize) -> H1ServerPolicy {
    H1ServerPolicy::new(
        max_connections,
        max_requests,
        H1ServerTimeouts::new(
            Duration::from_secs(1),
            Duration::from_secs(1),
            Duration::from_secs(5),
            Duration::from_millis(50),
            Duration::from_millis(50),
            Duration::from_secs(1),
        )
        .unwrap(),
        H1CodecLimits::default(),
    )
    .unwrap()
}

#[tokio::test(flavor = "current_thread")]
async fn connection_handles_pipelined_content_length_chunked_and_client_half_close() {
    let observed = Arc::new(Mutex::new(Vec::new()));
    let handler_observed = Arc::clone(&observed);
    let handler = Arc::new(move |request: H1ServerRequest| {
        let target = request.head().target().to_owned();
        let headers = request
            .head()
            .headers()
            .iter()
            .map(|header| header.name().to_owned())
            .collect::<Vec<_>>();
        handler_observed
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .push((target.clone(), headers, request.body().to_vec()));
        async move {
            H1ServerResponse::new(
                200,
                vec![H1Header::new("X-Target", target.into_bytes()).unwrap()],
                b"ok".to_vec(),
                false,
            )
        }
    });
    let (mut client, server) = tokio::io::duplex(16 * 1_024);
    let serving = tokio::spawn(serve_h1_connection(
        server,
        handler,
        CancellationToken::new(),
        CancellationToken::new(),
        policy(1, 8),
    ));

    client
        .write_all(
            b"POST /one HTTP/1.1\r\nHost: example.com\r\nX-CaSe: yes\r\nContent-Length: 4\r\n\r\nbody\
POST /two HTTP/1.1\r\nHost: example.com\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n4\r\nmore\r\n0\r\nX-End: yes\r\n\r\n",
        )
        .await
        .unwrap();
    client.shutdown().await.unwrap();
    let mut response = Vec::new();
    client.read_to_end(&mut response).await.unwrap();
    let report = serving.await.unwrap();

    assert_eq!(report.end(), H1ServerConnectionEnd::RequestClose);
    assert_eq!(report.requests(), 2);
    assert_eq!(
        response
            .windows(12)
            .filter(|part| *part == b"HTTP/1.1 200")
            .count(),
        2
    );
    let observed = observed
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    assert_eq!(observed[0].0, "/one");
    assert_eq!(observed[0].1, ["Host", "X-CaSe", "Content-Length"]);
    assert_eq!(observed[0].2, b"body");
    assert_eq!(observed[1].0, "/two");
    assert_eq!(observed[1].2, b"more");
}

#[tokio::test(flavor = "current_thread")]
async fn malformed_framing_and_partial_head_fail_without_handler_handoff() {
    let calls = Arc::new(AtomicBool::new(false));
    let handler_calls = Arc::clone(&calls);
    let handler = Arc::new(move |_request: H1ServerRequest| {
        handler_calls.store(true, Ordering::SeqCst);
        async { H1ServerResponse::new(200, Vec::new(), Vec::new(), false) }
    });
    let (mut client, server) = tokio::io::duplex(4 * 1_024);
    let serving = tokio::spawn(serve_h1_connection(
        server,
        Arc::clone(&handler),
        CancellationToken::new(),
        CancellationToken::new(),
        policy(1, 1),
    ));
    client
        .write_all(
            b"POST / HTTP/1.1\r\nHost: example.com\r\nContent-Length: 0\r\nContent-Length: 0\r\n\r\n",
        )
        .await
        .unwrap();
    client.shutdown().await.unwrap();
    let report = serving.await.unwrap();
    assert_eq!(
        report.end(),
        H1ServerConnectionEnd::Framing(H1CodecError::RepeatedContentLength)
    );
    assert!(!calls.load(Ordering::SeqCst));

    let timeouts = H1ServerTimeouts::new(
        Duration::from_secs(1),
        Duration::from_millis(10),
        Duration::from_secs(1),
        Duration::from_secs(1),
        Duration::from_secs(1),
        Duration::from_secs(1),
    )
    .unwrap();
    let timeout_policy = H1ServerPolicy::new(1, 1, timeouts, H1CodecLimits::default()).unwrap();
    let (mut client, server) = tokio::io::duplex(4 * 1_024);
    let serving = tokio::spawn(serve_h1_connection(
        server,
        handler,
        CancellationToken::new(),
        CancellationToken::new(),
        timeout_policy,
    ));
    client.write_all(b"POST / HTTP/1.1\r\nHo").await.unwrap();
    let report = serving.await.unwrap();
    assert_eq!(report.end(), H1ServerConnectionEnd::RequestTimeout);
}

#[tokio::test(flavor = "current_thread")]
async fn forced_cancellation_drops_pending_handler_and_connection() {
    let entered = Arc::new(Notify::new());
    let started = Arc::clone(&entered);
    let handler = Arc::new(move |_request: H1ServerRequest| {
        started.notify_one();
        std::future::pending::<H1ServerResponse>()
    });
    let draining = CancellationToken::new();
    let forced = CancellationToken::new();
    let (mut client, server) = tokio::io::duplex(4 * 1_024);
    let serving = tokio::spawn(serve_h1_connection(
        server,
        handler,
        draining,
        forced.clone(),
        policy(1, 1),
    ));
    client
        .write_all(b"POST / HTTP/1.1\r\nHost: example.com\r\nContent-Length: 0\r\n\r\n")
        .await
        .unwrap();
    tokio::time::timeout(Duration::from_secs(5), entered.notified())
        .await
        .expect("handler did not start");
    forced.cancel();
    let report = serving.await.unwrap();
    assert_eq!(report.end(), H1ServerConnectionEnd::Cancelled);
    assert_eq!(report.requests(), 1);
    let mut response = Vec::new();
    client.read_to_end(&mut response).await.unwrap();
    assert_eq!(response, [] as [u8; 0]);
}

#[tokio::test(flavor = "current_thread")]
async fn streaming_response_is_bounded_chunked_and_connection_exclusive() {
    let ready = Arc::new(AtomicBool::new(false));
    let callback_ready = Arc::clone(&ready);
    let (events, mut stream) = H1ServerResponseStream::channel(2);
    stream.set_ready_callback(move |attached| {
        callback_ready.store(attached, Ordering::SeqCst);
    });
    let stream = Arc::new(Mutex::new(Some(stream)));
    let handler_stream = Arc::clone(&stream);
    let handler = Arc::new(move |_request: H1ServerRequest| {
        let body = handler_stream
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take()
            .expect("one streaming request");
        async move {
            H1ServerResponse::streaming(
                200,
                vec![H1Header::new("X-Stream", b"yes".to_vec()).unwrap()],
                body,
            )
        }
    });
    let (mut client, server) = tokio::io::duplex(4 * 1_024);
    let serving = tokio::spawn(serve_h1_connection(
        server,
        handler,
        CancellationToken::new(),
        CancellationToken::new(),
        policy(1, 8),
    ));
    client
        .write_all(b"GET /down HTTP/1.1\r\nHost: example.com\r\n\r\n")
        .await
        .unwrap();
    events
        .send(H1ServerStreamEvent::Data(Bytes::from_static(b"abc")))
        .await
        .unwrap();
    events.send(H1ServerStreamEvent::Ready).await.unwrap();
    events
        .send(H1ServerStreamEvent::Data(Bytes::from_static(b"def")))
        .await
        .unwrap();
    events.send(H1ServerStreamEvent::Finish).await.unwrap();
    drop(events);

    let mut response = Vec::new();
    client.read_to_end(&mut response).await.unwrap();
    let report = serving.await.unwrap();
    assert_eq!(report.end(), H1ServerConnectionEnd::ResponseClose);
    assert!(ready.load(Ordering::SeqCst));
    assert_eq!(
        response,
        b"HTTP/1.1 200 OK\r\nX-Stream: yes\r\nConnection: close\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n3\r\ndef\r\n0\r\n\r\n"
    );
}

#[test]
fn dropping_stream_rejects_pending_confirmed_chunks_and_runs_close_callback() {
    let closed = Arc::new(AtomicBool::new(false));
    let callback_closed = Arc::clone(&closed);
    let (events, mut stream) = H1ServerResponseStream::channel(1);
    stream.set_close_callback(move || callback_closed.store(true, Ordering::SeqCst));
    let (completed, completion) = std::sync::mpsc::sync_channel(1);
    events
        .try_send(H1ServerStreamEvent::ConfirmedData {
            bytes: Bytes::from_static(b"pending"),
            completed,
        })
        .unwrap();

    drop(stream);

    assert!(!completion.recv().unwrap());
    assert!(closed.load(Ordering::SeqCst));
    assert!(events.is_closed());
}

#[tokio::test]
async fn a_get_write_fin_cannot_withdraw_the_pending_response() {
    use super::connection_io::write_server_streaming_body;
    use std::future::poll_fn;
    use std::task::Poll;

    let (mut wire, mut peer) = tokio::io::duplex(512);
    let (events, mut stream) = H1ServerResponseStream::channel(4);
    let stop = CancellationToken::new();
    let mut written = 0;
    let (ready, started) = tokio::sync::oneshot::channel();
    stream.set_ready_callback(move |status| ready.send(status).expect("ready observer"));
    let transfer = write_server_streaming_body(
        &mut wire, &mut stream, Instant::now() + Duration::from_secs(30),
        &stop, &mut written, true, None, None, None,
    );
    tokio::pin!(transfer);
    tokio::time::timeout(Duration::from_secs(35), async {
        events.send(H1ServerStreamEvent::Ready).await.expect("ready");
        tokio::select! {
            status = started => assert!(status.expect("dispatch")),
            outcome = &mut transfer => panic!("early response end: {outcome:?}"),
        }
        peer.shutdown().await.expect("request half-close");
        // No response event can race this poll. The reader observes the FIN.
        poll_fn(|cx| {
            let turn = transfer.as_mut().poll(cx);
            assert!(turn.is_pending(), "GET was lost on peer FIN: {turn:?}");
            Poll::Ready(())
        }).await;
        events.send(H1ServerStreamEvent::Data(Bytes::from_static(b"late"))).await.expect("late data");
        events.send(H1ServerStreamEvent::Finish).await.expect("HTTP end");
        transfer.await.expect("response after FIN");
        let mut body = [0; 14];
        peer.read_exact(&mut body).await.expect("complete response");
        assert_eq!(&body, b"4\r\nlate\r\n0\r\n\r\n");
    }).await.expect("bounded exchange");
}

#[cfg(feature = "transport-xhttp")]
#[tokio::test(start_paused = true)]
async fn admitted_download_can_outlive_rotation_and_still_observe_forced_shutdown() {
    use super::connection_io::write_server_streaming_body;
    use std::future::poll_fn;
    use std::task::Poll;

    for forced in [false, true] {
        let (mut wire, mut peer) = tokio::io::duplex(128);
        let (events, mut stream) = H1ServerResponseStream::channel(4);
        let stop = CancellationToken::new();
        let mut written = 0;
        let policy = H1ServerPolicy::default().with_application_lifetime();
        let rotation = Instant::now() + Duration::from_secs(1);
        let transfer = write_server_streaming_body(
            &mut wire, &mut stream, policy.body_lifetime(rotation),
            &stop, &mut written, true, None, None, None,
        );
        tokio::pin!(transfer);
        events.try_send(H1ServerStreamEvent::Ready).expect("ready");
        peer.shutdown().await.expect("GET upload complete");
        poll_fn(|cx| {
            assert!(transfer.as_mut().poll(cx).is_pending());
            Poll::Ready(())
        }).await;
        tokio::time::advance(Duration::from_mins(15)).await;
        if forced {
            stop.cancel();
            assert_eq!(transfer.await, Err(H1ServerConnectionEnd::Cancelled));
        } else {
            events.try_send(H1ServerStreamEvent::Data(Bytes::from_static(b"ok"))).expect("payload");
            events.try_send(H1ServerStreamEvent::Finish).expect("end");
            transfer.await.expect("late response");
            let mut received = [0; 12];
            peer.read_exact(&mut received).await.expect("response body");
            assert_eq!(&received, b"2\r\nok\r\n0\r\n\r\n");
        }
    }
}

#[tokio::test]
async fn download_completion_requires_the_final_chunk_to_reach_the_writer() {
    use super::connection_io::write_server_streaming_body;
    use std::future::poll_fn;
    use std::task::Poll;
    use tokio::sync::oneshot;

    for complete in [false, true] {
        let (mut wire, mut peer) = tokio::io::duplex(1);
        let (events, mut stream) = H1ServerResponseStream::channel(2);
        let (ack, mut result) = oneshot::channel();
        stream.set_response_end_callback(move |sent| ack.send(sent).expect("receipt"));
        events.try_send(H1ServerStreamEvent::Ready).expect("ready");
        events.try_send(H1ServerStreamEvent::Finish).expect("finish");
        let stop = CancellationToken::new();
        let mut written = 0;
        {
            let finish = write_server_streaming_body(
                &mut wire, &mut stream,
                std::time::Instant::now() + Duration::from_secs(30),
                &stop, &mut written, false, None, None, None,
            );
            tokio::pin!(finish);
            poll_fn(|cx| {
                assert!(finish.as_mut().poll(cx).is_pending());
                Poll::Ready(())
            }).await;
            assert_eq!(result.try_recv(), Err(oneshot::error::TryRecvError::Empty));
            if complete {
                let mut last = [0; 5];
                let (sent, received) = tokio::time::timeout(Duration::from_secs(15), async {
                    tokio::join!(finish, peer.read_exact(&mut last))
                }).await.expect("last five bytes stalled");
                sent.expect("flush");
                received.expect("terminal");
                assert_eq!(&last, b"0\r\n\r\n");
            }
        }
        drop(stream);
        let expected = if complete { super::StreamEnd::Flushed } else { super::StreamEnd::Interrupted };
        assert_eq!(result.await.expect("exactly one outcome"), expected);
    }
}

#[test]
fn endpoint_graceful_drain_finishes_active_handler_and_marks_response_close() {
    let (handler_entered, entered) = std::sync::mpsc::channel();
    let release = Arc::new(Notify::new());
    let handler_release = Arc::clone(&release);
    let server = H1ServerEndpoint::spawn(
        SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0)),
        move |_request: H1ServerRequest| {
            let release = Arc::clone(&handler_release);
            handler_entered.send(()).unwrap();
            async move {
                release.notified().await;
                H1ServerResponse::new(200, Vec::new(), b"done".to_vec(), false)
            }
        },
        policy(2, 8),
    )
    .unwrap();
    let mut client = StdTcpStream::connect(server.local_address()).unwrap();
    client
        .write_all(b"POST / HTTP/1.1\r\nHost: example.com\r\nContent-Length: 0\r\n\r\n")
        .unwrap();
    client.shutdown(Shutdown::Write).unwrap();
    entered.recv_timeout(Duration::from_secs(5)).expect("handler did not start");
    server.begin_draining();
    release.notify_one();
    let mut response = Vec::new();
    client.read_to_end(&mut response).unwrap();
    assert!(
        response
            .windows(b"Connection: close\r\n".len())
            .any(|part| { part == b"Connection: close\r\n" })
    );
    assert!(response.ends_with(b"done"));

    // EOF can precede publication of the connection report. Wait for the
    // handler's natural terminal state before joining the endpoint.
    let deadline = Instant::now() + Duration::from_secs(5);
    while server.snapshot().completed_connections() == 0 {
        assert!(Instant::now() < deadline, "missing drain completion");
        std::thread::sleep(Duration::from_millis(5));
    }
    assert_eq!(server.snapshot().last_end(), Some(H1ServerConnectionEnd::Draining));
    let report = server.shutdown().unwrap();
    assert!(!report.drain_timed_out());
    assert_eq!(report.snapshot().forced_aborts(), 0);
    assert_eq!(
        report.snapshot().last_end(),
        Some(H1ServerConnectionEnd::Draining)
    );
    assert_eq!(report.snapshot().live_connections(), 0);
}

#[test]
fn endpoint_escalates_after_drain_budget_and_joins_cooperative_force() {
    let (handler_entered, entered) = std::sync::mpsc::channel();
    let timeouts = H1ServerTimeouts::new(
        Duration::from_secs(1),
        Duration::from_secs(1),
        Duration::from_secs(5),
        Duration::from_millis(10),
        Duration::from_millis(50),
        Duration::from_secs(1),
    )
    .unwrap();
    let endpoint_policy = H1ServerPolicy::new(1, 1, timeouts, H1CodecLimits::default()).unwrap();
    let server = H1ServerEndpoint::spawn(
        SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0)),
        move |_request: H1ServerRequest| {
            handler_entered.send(()).unwrap();
            std::future::pending::<H1ServerResponse>()
        },
        endpoint_policy,
    )
    .unwrap();
    let mut client = StdTcpStream::connect(server.local_address()).unwrap();
    client
        .write_all(b"POST / HTTP/1.1\r\nHost: example.com\r\nContent-Length: 0\r\n\r\n")
        .unwrap();
    entered.recv_timeout(Duration::from_secs(5)).expect("handler did not start");

    let report = server.shutdown().unwrap();
    let terminal = report.snapshot();
    assert!(report.drain_timed_out());
    assert_eq!(terminal.last_end(), Some(H1ServerConnectionEnd::Cancelled));
    assert_eq!(terminal.completed_connections(), 1);
    assert_eq!(terminal.completed_requests(), 1);
    assert_eq!(terminal.forced_aborts(), 0);
    assert_eq!(terminal.live_workers(), 0);
    assert_eq!(terminal.live_connections(), 0);
    assert_eq!(terminal.live_requests(), 0);
    let mut response = Vec::new();
    client.read_to_end(&mut response).unwrap();
    assert_eq!(response, [] as [u8; 0]);
}

#[test]
fn endpoint_admission_never_exceeds_configured_connection_bound() {
    let server = H1ServerEndpoint::spawn(
        SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0)),
        |_request: H1ServerRequest| async {
            H1ServerResponse::new(200, Vec::new(), Vec::new(), false)
        },
        policy(2, 1),
    )
    .unwrap();
    let mut clients = VecDeque::new();
    for _ in 0..6 {
        clients.push_back(StdTcpStream::connect(server.local_address()).unwrap());
    }
    let deadline = Instant::now() + Duration::from_secs(1);
    while server.snapshot().live_connections() < 2 {
        assert!(
            Instant::now() < deadline,
            "server did not fill its admission bound"
        );
        std::thread::sleep(Duration::from_millis(5));
    }
    assert_eq!(server.snapshot().accepted_connections(), 2);
    assert_eq!(server.snapshot().peak_connections(), 2);

    let report = server.shutdown().unwrap();
    assert!(report.snapshot().peak_connections() <= 2);
    assert_eq!(report.snapshot().live_connections(), 0);
    drop(clients);
}
