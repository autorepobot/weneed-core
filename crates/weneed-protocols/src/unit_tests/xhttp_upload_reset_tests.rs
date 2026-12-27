// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! A split upload's response and reset are independent of the download.

use std::future::poll_fn;
use std::time::Duration;

use super::{Bytes, PostResponse, StatusCode, StreamingUpload};
use tokio::io::AsyncWriteExt as _;

#[derive(Clone, Copy, Debug)]
enum End {
    Complete,
    Early,
    Cancel,
    Rejected,
    Discarded,
}

async fn check_reset(end: End) {
    let (client, server) = tokio::io::duplex(8192);
    let reason = if matches!(end, End::Cancel) {
        h2::Reason::CANCEL
    } else {
        h2::Reason::NO_ERROR
    };
    let peer = async {
        let mut conn = h2::server::handshake(server)
            .await
            .expect("server handshake");
        let (req, mut respond) = conn.accept().await.expect("POST").expect("upload request");
        let mut body = req.into_body();
        let status = if matches!(end, End::Rejected) {
            StatusCode::FORBIDDEN
        } else {
            StatusCode::OK
        };
        let head = http::Response::builder()
            .status(status)
            .body(())
            .expect("response status");
        let mut reply = respond
            .send_response(head, false)
            .expect("response headers");
        let serve = async {
            let bytes = body
                .data()
                .await
                .expect("request data")
                .expect("upload bytes");
            if matches!(end, End::Discarded) {
                assert!(!bytes.is_empty());
                // Keep the remaining request behind the flow-control limit.
                // END_STREAM cannot acknowledge discarded outbound data.
            } else {
                assert_eq!(bytes.as_ref(), b"request");
                body.flow_control()
                    .release_capacity(bytes.len())
                    .expect("restore capacity");
            }
            reply
                .send_data(Bytes::from_static(b"pad"), !matches!(end, End::Early))
                .expect("response DATA");
            let sent = poll_fn(|cx| reply.poll_send_drain(cx)).await;
            assert_eq!(sent.discarded_data_bytes, 0);
            reply.send_reset(reason);
        };
        tokio::join!(serve, async {
            if let Some(incoming) = conn.accept().await {
                incoming.expect("unexpected connection failure");
                panic!("unexpected additional request");
            }
        });
    };
    let application = async {
        let (sender, driver) = h2::client::handshake(client)
            .await
            .expect("client handshake");
        let driver = tokio::spawn(driver);
        let mut sender = sender.ready().await.expect("request capacity");
        let request = http::Request::post("https://loopback.test/upload")
            .body(())
            .expect("POST head");
        let (headers, stream) = sender.send_request(request, false).expect("submit upload");
        let mut upload = StreamingUpload {
            stream,
            closed: false,
            duplex: false,
            response: PostResponse::Headers(headers),
            path: None,
            max_frame: None,
        };
        if matches!(end, End::Discarded) {
            upload
                .stream
                .send_data(Bytes::from(vec![3; 131_072]), false)
                .expect("queue request");
        } else {
            upload.write_all(b"request").await.expect("write request");
        }
        let reset = poll_fn(|cx| upload.stream.poll_reset(cx))
            .await
            .expect("remote reset");
        assert_eq!(reset, reason);
        let state = upload.stream.send_state();
        let remote = state.remote_reset.expect("reset evidence");
        assert_eq!(remote.after_end_stream, !matches!(end, End::Early));
        assert_eq!(
            state.discarded_data_bytes > 0,
            matches!(end, End::Discarded)
        );
        let result = poll_fn(|cx| upload.poll_response(cx)).await;
        if matches!(end, End::Complete) {
            result.expect("complete POST response survives NO_ERROR");
            upload
                .shutdown()
                .await
                .expect("all accepted bytes were drained");
            assert!(upload.write_all(b"late").await.is_err());
        } else {
            assert!(result.is_err(), "unexpected completion for {end:?}");
            assert!(upload.shutdown().await.is_err());
        }
        drop((upload, sender));
        driver
            .await
            .expect("client driver task")
            .expect("client driver");
    };
    tokio::time::timeout(Duration::from_secs(30), async {
        tokio::join!(peer, application);
    })
    .await
    .expect("bounded H2 reset exchange");
}

#[tokio::test]
async fn split_upload_only_accepts_a_remote_no_error_after_a_complete_success() {
    for end in [
        End::Complete,
        End::Early,
        End::Cancel,
        End::Rejected,
        End::Discarded,
    ] {
        check_reset(end).await;
    }
}

#[tokio::test]
async fn packet_post_sets_end_stream_on_last_data_frame_without_empty_tail() {
    use std::io;
    use std::pin::Pin;
    use std::sync::{Arc, Mutex};
    use std::task::{Context, Poll};
    use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

    struct CaptureClientIo {
        inner: tokio::io::DuplexStream,
        written: Arc<Mutex<Vec<u8>>>,
    }

    impl AsyncRead for CaptureClientIo {
        fn poll_read(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            Pin::new(&mut self.inner).poll_read(cx, buf)
        }
    }

    impl AsyncWrite for CaptureClientIo {
        fn poll_write(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            let res = Pin::new(&mut self.inner).poll_write(cx, buf);
            if let Poll::Ready(Ok(n)) = &res
                && let Some(chunk) = buf.get(..*n)
            {
                self.written.lock().expect("lock wire bytes").extend_from_slice(chunk);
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

    let (client_raw, server) = tokio::io::duplex(64 * 1024);
    let captured = Arc::new(Mutex::new(Vec::new()));
    let client = CaptureClientIo {
        inner: client_raw,
        written: Arc::clone(&captured),
    };
    let peer = async {
        let mut conn = h2::server::handshake(server)
            .await
            .expect("server handshake");
        let (req, mut respond) = conn.accept().await.expect("accept POST").expect("POST");
        let mut body = req.into_body();
        let serve = async move {
            let mut total = 0_usize;
            while let Some(chunk) = body.data().await {
                let chunk = chunk.expect("data chunk");
                total += chunk.len();
                body.flow_control()
                    .release_capacity(chunk.len())
                    .expect("release capacity");
            }
            assert_eq!(total, 1_024);
            let resp = http::Response::builder()
                .status(StatusCode::OK)
                .body(())
                .expect("response");
            respond.send_response(resp, true).expect("send 200");
        };
        tokio::join!(serve, async {
            assert!(conn.accept().await.is_none());
        });
    };
    let app = async {
        let (sender, driver) = h2::client::handshake(client)
            .await
            .expect("client handshake");
        let driver = tokio::spawn(driver);
        let mut sender = sender.ready().await.expect("ready");
        let req = http::Request::post("https://loopback.test/packet")
            .body(())
            .expect("request");
        let (resp_fut, mut stream) = sender.send_request(req, false).expect("send headers");
        let body = Bytes::from(vec![0x5a_u8; 1_024]);
        let sent = poll_fn(|cx| {
            super::poll_h2_send(
                &mut stream,
                cx,
                super::UploadData::Packet(&body),
                None,
                Some(16_375),
            )
        })
        .await
        .expect("send finite packet");
        assert_eq!(sent, 1_024);
        let resp = resp_fut.await.expect("response");
        assert_eq!(resp.status(), StatusCode::OK);
        drop((resp, stream, sender));
        driver
            .await
            .expect("driver join")
            .expect("driver result");
    };
    tokio::time::timeout(Duration::from_secs(10), async {
        tokio::join!(peer, app);
    })
    .await
    .expect("bounded packet exchange");

    let wire = captured.lock().expect("lock wire bytes").clone();
    assert!(wire.starts_with(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"));
    let mut offset = 24_usize;
    let mut data_frames = Vec::new();
    while offset + 9 <= wire.len() {
        let len = usize::try_from(u32::from_be_bytes([
            0,
            wire[offset],
            wire[offset + 1],
            wire[offset + 2],
        ]))
        .expect("frame length");
        let ftype = wire[offset + 3];
        let flags = wire[offset + 4];
        if ftype == 0x00 {
            data_frames.push((len, flags));
        }
        offset += 9 + len;
    }
    assert_eq!(offset, wire.len(), "wire stream must end on a frame boundary");
    assert_eq!(
        data_frames,
        vec![(1_024, 0x01)],
        "expected a single DATA frame with END_STREAM and zero empty tail"
    );
}
