// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::*;

mod empty_end;

async fn frame(peer: &mut tokio::io::DuplexStream) -> (u8, u8, u32, Vec<u8>) {
    let mut header = [0; 9];
    peer.read_exact(&mut header).await.expect("HTTP/2 header");
    let [high, mid, low, ty, flags, id3, id2, id1, id0] = header;
    let size = usize::try_from(u32::from_be_bytes([0, high, mid, low])).expect("24-bit frame size");
    assert!(size <= 16_384, "test peer uses the default frame limit");
    let mut data = vec![0; size];
    peer.read_exact(&mut data).await.expect("HTTP/2 payload");
    (ty, flags, u32::from_be_bytes([id3, id2, id1, id0]), data)
}

#[tokio::test(start_paused = true)]
async fn reciprocal_goaway_can_precede_fin_but_is_not_required_for_progress() {
    for reciprocal in [true, false] {
        let (client, mut wire) = tokio::io::duplex(4096);
        let peer = async {
            let mut preface = [0; 24];
            wire.read_exact(&mut preface).await.expect("preface");
            assert_eq!(&preface, b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n");
            wire.write_all(&[0, 0, 0, 4, 0, 0, 0, 0, 0])
                .await
                .expect("SETTINGS");
            while frame(&mut wire).await.0 != 1 {}
            // HPACK indexed :status 200 followed by empty terminal DATA.
            wire.write_all(&[0, 0, 1, 1, 4, 0, 0, 0, 1, 0x88, 0, 0, 0, 0, 1, 0, 0, 0, 1])
                .await
                .expect("response");
            let mut ends = 0;
            loop {
                let (kind, flags, stream, payload) = frame(&mut wire).await;
                if kind == 0 && flags & 1 != 0 {
                    assert_eq!(stream, 1);
                    assert_eq!(payload, b"");
                    ends += 1;
                }
                if kind == 7 {
                    assert_eq!(stream, 0);
                    break;
                }
            }
            assert_eq!(ends, 1);
            poll_fn(|cx| {
                let mut byte = [0];
                let mut buf = ReadBuf::new(&mut byte);
                assert!(
                    Pin::new(&mut wire).poll_read(cx, &mut buf).is_pending(),
                    "GOAWAY must not race immediate transport FIN"
                );
                Poll::Ready(())
            })
            .await;
            if reciprocal {
                wire.write_all(&[0, 0, 8, 7, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0])
                    .await
                    .expect("reciprocal GOAWAY");
            }
            assert_eq!(wire.read(&mut [0]).await.expect("client FIN"), 0);
            wire.shutdown().await.expect("peer EOF");
        };
        let business = async {
            let mut stream = ClientIo::open(RawIo::TestStream(client), true, &plan())
                .await
                .expect("open");
            assert_eq!(stream.read(&mut [0]).await.expect("response end"), 0);
            stream.shutdown().await.expect("normal retirement");
        };
        tokio::time::timeout(Duration::from_secs(60), async {
            tokio::join!(business, peer);
        })
        .await
        .expect("retirement converges");
    }
}

#[tokio::test]
async fn framed_eof_requires_the_http_end_and_rejects_additional_data() {
    for extra in [false, true] {
        let (client, server) = tokio::io::duplex(4096);
        let peer = async {
            let mut conn = h2::server::handshake(server)
                .await
                .expect("server handshake");
            let (request, mut response) = conn
                .accept()
                .await
                .expect("request")
                .expect("valid headers");
            let mut send = response
                .send_response(http::Response::new(()), false)
                .expect("response headers");
            let reply = async {
                let mut upload = request.into_body();
                while let Some(data) = upload.data().await {
                    assert_eq!(data.expect("upload end"), Bytes::new());
                }
                let tail = if extra {
                    Bytes::from_static(b"late")
                } else {
                    Bytes::new()
                };
                send.send_data(tail, true).expect("terminal response");
            };
            tokio::join!(reply, async { while conn.accept().await.is_some() {} });
        };
        let business = async {
            let mut stream = ClientIo::open(RawIo::TestStream(client), true, &plan())
                .await
                .expect("open");
            let terminal = stream.framed_response_terminal();
            stream.shutdown().await.expect("request end");
            terminal.received();
            for _ in 0..2 {
                let result = stream.shutdown().await;
                if extra {
                    assert_eq!(
                        result.expect_err("trailing data").kind(),
                        io::ErrorKind::InvalidData
                    );
                } else {
                    result.expect("HTTP/2 end after protocol terminal");
                    assert!(stream.driver.is_none(), "driver must be retired");
                }
            }
        };
        tokio::time::timeout(Duration::from_secs(30), async {
            tokio::join!(business, peer);
        })
        .await
        .expect("framed retirement must converge");
    }
}

#[tokio::test(start_paused = true)]
async fn peer_that_never_closes_cannot_hold_retirement_or_fake_success() {
    let (client, server) = tokio::io::duplex(4096);
    let (drained_tx, drained_rx) = tokio::sync::oneshot::channel();
    let peer = async {
        let mut conn = h2::server::handshake(server)
            .await
            .expect("server handshake");
        let (request, mut response) = conn
            .accept()
            .await
            .expect("request stream")
            .expect("valid request");
        let mut send = response
            .send_response(http::Response::new(()), false)
            .expect("response headers");
        send.send_data(Bytes::from_static(b"complete"), true)
            .expect("response EOF");
        let drained = poll_fn(|cx| send.poll_send_drain(cx));
        tokio::select! {
            state = drained => {
                assert!(!state.has_pending_data(), "{state:?}");
                assert!(!state.has_discarded_data(), "{state:?}");
            }
            stream = conn.accept() => panic!("unexpected stream or close: {stream:?}"),
        }
        assert!(
            send.send_error().is_none(),
            "response drain ended with a send error"
        );
        drained_tx.send(()).expect("notify response drain");
        // Keep the peer alive without driving GOAWAY or transport EOF.
        std::future::pending::<()>().await;
        drop(request);
    };
    let client = async {
        let mut io = ClientIo::open(RawIo::TestStream(client), true, &plan())
            .await
            .expect("open stream");
        let mut response = Vec::new();
        io.read_to_end(&mut response)
            .await
            .expect("response before upload EOF");
        assert_eq!(response, b"complete");
        // Retirement must not race the peer's observation of the response drain.
        drained_rx.await.expect("server response drained");
        for _ in 0..2 {
            let err = io.shutdown().await.expect_err("peer withheld EOF");
            assert_eq!(err.kind(), io::ErrorKind::TimedOut);
        }
    };
    tokio::select! {
        () = peer => panic!("peer must remain open"),
        result = tokio::time::timeout(Duration::from_secs(60), client) => {
            result.expect("retirement must have a finite deadline");
        }
    }
}

#[tokio::test]
async fn empty_end_stream_needs_a_driver_flush_even_after_payload_drain() {
    tokio::time::timeout(Duration::from_secs(20), async {
        let (client, server) = tokio::io::duplex(4096);
        let peer = async {
            let mut conn = h2::server::handshake(server)
                .await
                .expect("server handshake");
            let (request, mut response) = conn
                .accept()
                .await
                .expect("request stream")
                .expect("valid request");
            let send = response
                .send_response(http::Response::new(()), false)
                .expect("response headers");
            let mut body = BodyIo::server(request.into_body(), send);
            // No driver poll can have consumed the empty END_STREAM yet.
            poll_fn(|cx| {
                assert!(Pin::new(&mut body).poll_shutdown(cx).is_pending());
                assert!(Pin::new(&mut body).poll_shutdown(cx).is_pending());
                Poll::Ready(())
            })
            .await;
            let finish = async {
                body.shutdown().await.expect("flush empty end");
                body.shutdown().await.expect("idempotent end");
                let mut bytes = Vec::new();
                body.read_to_end(&mut bytes)
                    .await
                    .expect("read reverse data");
                assert_eq!(bytes, b"after eof");
            };
            tokio::join!(finish, async { while conn.accept().await.is_some() {} });
        };
        let business = async {
            let mut io = ClientIo::open(RawIo::TestStream(client), true, &plan())
                .await
                .expect("open stream");
            let mut response = Vec::new();
            io.read_to_end(&mut response).await.expect("response EOF");
            assert_eq!(response, b"");
            io.write_all(b"after eof")
                .await
                .expect("write after response EOF");
            io.shutdown().await.expect("upload EOF");
        };
        tokio::join!(business, peer);
    })
    .await
    .expect("both halves must complete");
}
