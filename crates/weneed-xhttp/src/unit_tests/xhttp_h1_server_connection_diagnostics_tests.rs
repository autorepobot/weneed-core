// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::future::{Future, poll_fn};
use std::task::Poll;
use std::time::Duration;
use super::super::accept_loop::{H1ServeOptions, connection_report, serve_h1_connection_observed};
use super::super::{
    H1ServerPolicy, H1ServerRequest, H1ServerResponse, H1ServerTimeouts,
};
use super::*;
use weneed_stream_transport::http1::H1CodecLimits;

const SERVER_LIFETIME: Duration = Duration::from_millis(200);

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

#[tokio::test(flavor = "current_thread")]
async fn dropped_pending_serve_has_unknown_end_and_no_duplicate_report() {
    let sink = H1ServerConnectionDiagnostics::new(2).unwrap();
    let forced = CancellationToken::new();
    let draining = CancellationToken::new();
    let diagnostic = sink.start(None, None, forced.clone(), draining.clone());
    let (_peer, io) = tokio::io::duplex(64);
    let handler = Arc::new(|_: H1ServerRequest| async {
        H1ServerResponse::new(200, Vec::new(), Vec::new(), false)
    });
    let mut serving = Box::pin(serve_h1_connection_observed(
        io,
        handler,
        H1ServeOptions {
            draining,
            forced,
            policy: short_server_policy(),
            peer: None,
            endpoint: None,
            observer: None,
            mtls_admission: None,
            effective_max_plaintext: None,
            diagnostic,
        },
    ));
    let pending = poll_fn(|context| Poll::Ready(serving.as_mut().poll(context).is_pending())).await;
    assert!(pending);
    drop(serving);
    let report = sink.take_report();
    assert_eq!(report.observed, 1);
    assert_eq!(report.dropped, 0);
    assert_eq!(report.records.len(), 1);
    assert_eq!(report.records[0].end, None);
    assert_eq!(
        report.records[0].phase,
        H1ServerConnectionDiagnosticPhase::RequestIdleRead
    );
    assert!(report.records[0].born.is_some());
    assert_eq!(report.records[0].requests, 0);
    assert!(sink.take_report().records.is_empty());
}

#[test]
fn diagnostic_target_and_event_storage_are_bounded() {
    assert!(H1ServerConnectionDiagnostics::new(0).is_err());
    assert!(H1ServerConnectionDiagnostics::new(8193).is_err());
    let sink = H1ServerConnectionDiagnostics::new(1).unwrap();
    for _ in 0..2 {
        let mut diagnostic = sink
            .start(
                None,
                None,
                CancellationToken::new(),
                CancellationToken::new(),
            )
            .unwrap();
        diagnostic.request_head(&"界".repeat(100));
        diagnostic.finish(connection_report(
            H1ServerConnectionEnd::PeerClosed,
            0,
            0,
            0,
        ));
        drop(diagnostic);
    }
    let report = sink.take_report();
    assert_eq!(report.observed, 2);
    assert_eq!(report.dropped, 1);
    assert_eq!(report.records.len(), 1);
    assert!(report.records[0].target_omitted);
    assert_eq!(report.records[0].last_request_target.len(), 255);
    assert_eq!(report.records[0].last_request_target, "界".repeat(85));
    assert_eq!(
        report.records[0].end,
        Some(H1ServerConnectionEnd::PeerClosed)
    );
}

#[tokio::test(flavor = "current_thread")]
async fn max_h1_chunk_body_and_single_write_streaming_chunk_preserve_diagnostics() {
    use std::io;
    use std::pin::Pin;
    use std::task::Context;
    use super::super::{H1ServerResponseStream, H1ServerStreamEvent, max_h1_chunk_body_for_record};
    use bytes::Bytes;
    use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, ReadBuf};

    struct RecordingIo {
        inner: tokio::io::DuplexStream,
        writes: Arc<Mutex<Vec<usize>>>,
    }

    impl AsyncRead for RecordingIo {
        fn poll_read(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            Pin::new(&mut self.inner).poll_read(cx, buf)
        }
    }

    impl AsyncWrite for RecordingIo {
        fn poll_write(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            let res = Pin::new(&mut self.inner).poll_write(cx, buf);
            if let Poll::Ready(Ok(n)) = &res {
                self.writes.lock().expect("lock writes").push(*n);
            }
            res
        }

        fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Pin::new(&mut self.inner).poll_flush(cx)
        }

        fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Pin::new(&mut self.inner).poll_shutdown(cx)
        }
    }

    assert_eq!(max_h1_chunk_body_for_record(16_384), 16_376);
    assert_eq!(max_h1_chunk_body_for_record(16_383), 16_375);
    let aligned_h1_chunk = max_h1_chunk_body_for_record(16_384);
    let aligned_duplex_capacity =
        weneed_platform_net::aligned_read_len(64 * 1024, Some(aligned_h1_chunk));
    assert_eq!(aligned_duplex_capacity, 65_504);

    let (mut client, server) = tokio::io::duplex(aligned_duplex_capacity);
    let writes = Arc::new(Mutex::new(Vec::new()));
    let io = RecordingIo {
        inner: server,
        writes: Arc::clone(&writes),
    };
    let sink = H1ServerConnectionDiagnostics::new(2).expect("diagnostics sink");
    let forced = CancellationToken::new();
    let draining = CancellationToken::new();
    let diagnostic = sink.start(None, None, forced.clone(), draining.clone());
    let (tx, rx) = H1ServerResponseStream::channel(4);
    let rx_slot = Arc::new(Mutex::new(Some(rx)));
    let handler = Arc::new(move |_: H1ServerRequest| {
        let rx_slot = Arc::clone(&rx_slot);
        async move {
            let stream = rx_slot
                .lock()
                .expect("lock stream slot")
                .take()
                .expect("single streaming response");
            H1ServerResponse::streaming(200, Vec::new(), stream)
        }
    });
    let serve_task = tokio::spawn(serve_h1_connection_observed(
        io,
        handler,
        H1ServeOptions {
            draining,
            forced,
            policy: short_server_policy(),
            peer: None,
            endpoint: None,
            observer: None,
            mtls_admission: None,
            effective_max_plaintext: Some(16_384),
            diagnostic,
        },
    ));
    tokio::io::AsyncWriteExt::write_all(
        &mut client,
        b"GET /stream HTTP/1.1\r\nHost: loopback.test\r\nConnection: close\r\n\r\n",
    )
    .await
    .expect("send request");
    tx.send(H1ServerStreamEvent::Ready)
        .await
        .expect("send ready");
    tx.send(H1ServerStreamEvent::Data(Bytes::from(vec![0x5a_u8; 16_376])))
        .await
        .expect("send aligned chunk");
    tx.send(H1ServerStreamEvent::Finish)
        .await
        .expect("send finish");
    drop(tx);
    let mut raw_response = Vec::new();
    client
        .read_to_end(&mut raw_response)
        .await
        .expect("read full response");
    let _report = serve_task.await.expect("serve task join");
    let recorded = writes.lock().expect("lock writes").clone();
    assert!(
        recorded.contains(&16_384),
        "expected single 16384-byte write (3FF8\\r\\n + 16376B + \\r\\n), got {recorded:?}"
    );
    let body_pos = raw_response
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .expect("HTTP header separator")
        + 4;
    assert!(raw_response[body_pos..].starts_with(b"3FF8\r\n"));
    let diag = sink.take_report();
    assert_eq!(diag.observed, 1);
    assert_eq!(diag.records.len(), 1);
    assert_eq!(diag.records[0].end, Some(H1ServerConnectionEnd::ResponseClose));

    #[cfg(feature = "transport-xhttp")]
    {
        struct ChunkLenSink {
            lens: Vec<usize>,
            starts_with_20_crlf: bool,
        }

        impl AsyncWrite for ChunkLenSink {
            fn poll_write(
                mut self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
                buf: &[u8],
            ) -> Poll<io::Result<usize>> {
                self.lens.push(buf.len());
                if buf.starts_with(b"20\r\n") {
                    self.starts_with_20_crlf = true;
                }
                Poll::Ready(Ok(buf.len()))
            }

            fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
                Poll::Ready(Ok(()))
            }

            fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
                Poll::Ready(Ok(()))
            }
        }

        let (mut app, mut conn) = tokio::io::duplex(aligned_duplex_capacity);
        let chunk_count = 16_usize;
        let payload = vec![0x6b_u8; aligned_h1_chunk];
        let producer = tokio::spawn(async move {
            for _ in 0..chunk_count {
                tokio::io::AsyncWriteExt::write_all(&mut app, &payload)
                    .await
                    .expect("write aligned duplex chunk");
            }
            tokio::io::AsyncWriteExt::shutdown(&mut app)
                .await
                .expect("shutdown duplex producer");
        });
        let mut sink = ChunkLenSink {
            lens: Vec::new(),
            starts_with_20_crlf: false,
        };
        let mut bytes_written = 0_u64;
        let forced = CancellationToken::new();
        super::super::connection_io::write_duplex_body(
            &mut conn,
            &mut sink,
            &mut bytes_written,
            super::super::connection_io::H1DuplexIo {
                lifetime: (Instant::now() + Duration::from_secs(10)).into(),
                forced: &forced,
                limits: weneed_stream_transport::http1::H1CodecLimits::default(),
                upload_finished: None,
                boundary: &crate::upload_boundary::UploadBoundary::default(),
                max_chunk_body: aligned_h1_chunk,
            },
        )
        .await
        .expect("write_duplex_body succeeds");
        producer.await.expect("producer join");
        assert!(!sink.starts_with_20_crlf, "unexpected 32-byte (20\\r\\n) remainder chunk");
        let mut expected_lens = vec![16_384; chunk_count];
        expected_lens.push(5); // terminal "0\r\n\r\n"
        assert_eq!(sink.lens, expected_lens);
    }
}
