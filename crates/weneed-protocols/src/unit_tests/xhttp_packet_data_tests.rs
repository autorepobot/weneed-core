// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::{Bytes, StatusCode, UploadData};
use std::future::poll_fn;
use std::time::Duration;

#[tokio::test]
async fn packet_data_keeps_the_existing_body_owner_until_sent() {
    use std::sync::Arc;

    tokio::time::timeout(Duration::from_secs(30), async {
        let (client, server) = tokio::io::duplex(4096);
        let (client, server) =
            tokio::join!(h2::client::handshake(client), h2::server::handshake(server));
        let (mut sender, driver) = client.expect("client");
        let mut peer = server.expect("server");
        let mut jobs = tokio::task::JoinSet::new();
        jobs.spawn(async move { driver.await.expect("drive client") });
        let request = http::Request::post("https://loopback.test/finite")
            .body(())
            .expect("request");
        let (reply, mut tx) = sender.send_request(request, false).expect("open post");
        let owner = Arc::<[u8]>::from(vec![0x4a; 8192]);
        let lease = Arc::downgrade(&owner);
        let body = Bytes::from_owner(owner);
        let written = poll_fn(|cx| {
            super::poll_h2_send(&mut tx, cx, UploadData::Packet(&body), None, Some(8192))
        })
        .await
        .expect("queue body");
        assert_eq!(written, body.len());
        // The current-thread driver cannot drain newly queued bytes before
        // the next suspension. The application can release its own handle.
        drop(body);
        assert_eq!(lease.strong_count(), 1, "body was copied before submission");
        let (request, mut respond) = peer.accept().await.expect("request").expect("post");
        let mut received = request.into_body();
        let _reply = respond
            .send_response(http::Response::new(()), true)
            .expect("response");
        jobs.spawn(async move { assert!(peer.accept().await.is_none()) });
        let chunk = received.data().await.expect("data").expect("body");
        assert_eq!(chunk.as_ref(), &[0x4a; 8192]);
        assert!(received.data().await.is_none());
        assert_eq!(
            reply.await.expect("client response").status(),
            StatusCode::OK
        );
        assert_eq!(lease.strong_count(), 0, "body retained after full delivery");
        jobs.shutdown().await;
    })
    .await
    .expect("bounded finite body exchange");
}

#[tokio::test]
async fn packet_data_survives_an_exhausted_window_and_ends_only_on_its_last_byte() {
    use bytes::Buf;
    use std::sync::Arc;

    tokio::time::timeout(Duration::from_secs(30), async {
        let (client, server) = tokio::io::duplex(4096);
        let (client, server) =
            tokio::join!(h2::client::handshake(client), h2::server::handshake(server));
        let (mut sender, driver) = client.expect("client");
        let mut peer = server.expect("server");
        let mut jobs = tokio::task::JoinSet::new();
        jobs.spawn(async move { driver.await.expect("drive client") });
        let request = http::Request::post("https://loopback.test/large")
            .body(())
            .expect("request");
        let (reply, mut tx) = sender.send_request(request, false).expect("post headers");
        let bytes: Arc<[u8]> = (0..66_050_u32)
            .map(|i| i.to_be_bytes()[3])
            .collect::<Vec<_>>()
            .into();
        let expected = Arc::clone(&bytes);
        let (blocked, release) = tokio::sync::oneshot::channel();
        let send = async move {
            let mut body = Bytes::from_owner(bytes);
            let mut stalled = Some(blocked);
            while !body.is_empty() {
                let n = poll_fn(|cx| {
                    let result = super::poll_h2_send(
                        &mut tx,
                        cx,
                        UploadData::Packet(&body),
                        None,
                        Some(16_375),
                    );
                    if result.is_pending()
                        && body.len() == 515
                        && let Some(ready) = stalled.take()
                    {
                        ready.send(()).expect("consumer");
                    }
                    result
                })
                .await
                .expect("send packet chunk");
                assert!((1..=16_375).contains(&n));
                body.advance(n);
            }
            assert!(stalled.is_none());
            assert_eq!(reply.await.expect("reply").status(), StatusCode::OK);
        };
        let receive = async {
            let (request, mut respond) = peer.accept().await.expect("request").expect("post");
            jobs.spawn(async move { assert!(peer.accept().await.is_none()) });
            let mut reader = request.into_body();
            let mut bytes = Vec::new();
            let mut release = Some(release);
            while let Some(chunk) = reader.data().await {
                let data = chunk.expect("read packet");
                assert!(!data.is_empty());
                bytes.extend_from_slice(&data);
                if bytes.len() == 65_535 {
                    release.take().expect("first window").await.expect("stall");
                    reader
                        .flow_control()
                        .release_capacity(bytes.len())
                        .expect("return credit");
                }
            }
            assert!(release.is_none());
            assert_eq!(bytes, expected.as_ref());
            respond
                .send_response(http::Response::new(()), true)
                .expect("finish reply");
        };
        tokio::join!(send, receive);
        jobs.shutdown().await;
    })
    .await
    .expect("the remaining bytes progress after window update");
}
