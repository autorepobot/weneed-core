// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::*;
use tokio::net::TcpStream;
use weneed_xhttp::xhttp_h1_server::{
    H1ServerConnectionDiagnosticPhase, H1ServerConnectionDiagnostics, H1ServerConnectionEnd,
    H1ServerEndpoint, H1ServerPolicy, H1ServerRequest, H1ServerResponse, H1ServerResponseStream,
    H1ServerStreamEvent, H1ServerTimeouts,
};

const SERVER_LIFETIME: Duration = Duration::from_millis(800);

fn short_server_policy() -> H1ServerPolicy {
    H1ServerPolicy::new(
        1,
        8,
        H1ServerTimeouts::new(
            Duration::from_secs(1),
            Duration::from_secs(1),
            SERVER_LIFETIME,
            Duration::from_secs(1),
            Duration::from_millis(100),
            Duration::from_secs(1),
        )
        .unwrap(),
        H1CodecLimits::default(),
    )
    .unwrap()
}

struct RecordingRead<R> {
    inner: R,
    bytes: Vec<u8>,
    last: usize,
}

impl<R: AsyncRead + Unpin> AsyncRead for RecordingRead<R> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let start = buf.filled().len();
        ready!(Pin::new(&mut self.inner).poll_read(cx, buf))?;
        let bytes = &buf.filled()[start..];
        self.last = bytes.len();
        self.bytes.extend_from_slice(bytes);
        Poll::Ready(Ok(()))
    }
}

#[tokio::test]
async fn native_h1_read_distinguishes_server_lifetime_from_a_complete_chunked_body() {
    for finish in [false, true] {
        tokio::time::timeout(Duration::from_secs(10), read_from_server(finish))
            .await
            .unwrap();
    }
}

#[allow(
    clippy::too_many_lines,
    reason = "one fixture covers chunk boundaries, ready/finish transitions, cancellation, and exact lifecycle receipts"
)]
async fn read_from_server(finish: bool) {
    let (events, body) = H1ServerResponseStream::channel(4);
    for chunk in [b"preface01".as_slice(), b"payload-frame-16"] {
        events
            .try_send(H1ServerStreamEvent::Data(Bytes::from_static(chunk)))
            .unwrap();
    }
    events.try_send(H1ServerStreamEvent::Ready).unwrap();
    if finish {
        events.try_send(H1ServerStreamEvent::Finish).unwrap();
    }
    let body = Mutex::new(Some(body));
    let server = H1ServerEndpoint::spawn(
        "127.0.0.1:0".parse().unwrap(),
        move |_: H1ServerRequest| {
            let body = body
                .lock()
                .unwrap()
                .take()
                .expect("one request per fixture");
            async move { H1ServerResponse::streaming(200, Vec::new(), body) }
        },
        short_server_policy(),
    )
    .unwrap();
    let diagnostics = H1ServerConnectionDiagnostics::new(4).unwrap();
    server.set_connection_diagnostics(Arc::clone(&diagnostics));
    let address = server.local_address();
    let mut socket = TcpStream::connect(address).await.unwrap();
    let local = socket.local_addr().unwrap();
    socket
        .write_all(b"GET /diag/lifetime HTTP/1.1\r\nHost: localhost\r\n\r\n")
        .await
        .unwrap();
    let (input, output) = socket.into_split();
    let io = tokio::io::join(
        RecordingRead {
            inner: input,
            bytes: Vec::new(),
            last: 0,
        },
        output,
    );
    let mut response = H1ConnectionIo::new(io, "GET".into(), false);
    let mut received = Vec::new();
    let result = response.read_to_end(&mut received).await;
    assert_eq!(received, b"preface01payload-frame-16");
    if finish {
        assert_eq!(result.unwrap(), 25);
        assert!(matches!(response.response, ResponseState::Complete));
    } else {
        assert_eq!(result.unwrap_err().kind(), io::ErrorKind::UnexpectedEof);
        let ResponseState::Chunked(decoder) = &response.response else {
            panic!("lost partial chunk state")
        };
        assert_eq!(decoder.decoded_bytes(), 25);
        assert_eq!(decoder.diagnostic_state(), ("Size", None));
        assert!(!decoder.is_complete());
    }
    let (input, output) = response.io.into_inner();
    let head_end = input
        .bytes
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .unwrap()
        + 4;
    let wire_bytes = input.bytes.len() - head_end;
    if !finish {
        assert_eq!(input.last, 0);
    }
    drop((input, output, events));
    // Wait for the server connection to finish naturally and publish its diagnostic
    // record before `server.shutdown()` sets the endpoint draining token.
    let wait_deadline = Instant::now() + Duration::from_secs(3);
    let summary = loop {
        let report = diagnostics.take_report();
        if report.observed > 0 {
            break report;
        }
        assert!(
            Instant::now() < wait_deadline,
            "timed out waiting for server connection diagnostic before shutdown (finish={finish})"
        );
        tokio::time::sleep(Duration::from_millis(5)).await;
    };
    let stopped = tokio::task::spawn_blocking(move || server.shutdown().unwrap())
        .await
        .unwrap();
    assert_eq!(stopped.snapshot().live_connections(), 0);
    assert_eq!(stopped.snapshot().live_requests(), 0);
    let post_shutdown = diagnostics.take_report();
    assert_eq!(
        (post_shutdown.observed, post_shutdown.dropped, post_shutdown.records.len()),
        (1, 0, 0)
    );
    assert_eq!(
        (summary.observed, summary.dropped, summary.records.len()),
        (1, 0, 1)
    );
    let record = &summary.records[0];
    assert_eq!(record.connection, 1);
    assert_eq!(record.local, Some(address));
    assert_eq!(record.peer, Some(local));
    assert_eq!(record.last_request_target, "/diag/lifetime");
    assert!(!record.target_omitted);
    assert_eq!(record.requests, 1);
    assert!(
        record.bytes_read > 0
            && record.bytes_written > record.stream_body_wire_bytes
            && record.response_head_complete
    );
    assert!(!record.cancellation.forced && !record.cancellation.draining);
    let born = record.born.unwrap();
    let deadline = record.lifetime_deadline.unwrap();
    assert_eq!(deadline.duration_since(born), SERVER_LIFETIME);
    assert!(record.accepted_at <= born);
    assert_eq!(wire_bytes, if finish { 41 } else { 36 });
    assert_eq!(record.stream_body_wire_bytes, wire_bytes as u64);
    assert_eq!(record.chunked_completion.finish_seen, finish);
    assert_eq!(record.chunked_completion.zero_chunk_write_complete, finish);
    assert_eq!(record.chunked_completion.zero_chunk_flush_complete, finish);
    if finish {
        assert_eq!(record.end, Some(H1ServerConnectionEnd::ResponseClose));
        assert_eq!(
            record.phase,
            H1ServerConnectionDiagnosticPhase::ResponseComplete
        );
    } else {
        assert!(record.at >= deadline);
        assert_eq!(record.end, Some(H1ServerConnectionEnd::MaxLifetime));
        assert_eq!(
            record.phase,
            H1ServerConnectionDiagnosticPhase::StreamWaitEvent
        );
    }
}
