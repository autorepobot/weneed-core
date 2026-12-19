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
