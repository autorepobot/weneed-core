// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::{ReadState, ResponseReader};
use bytes::Bytes;
use std::time::Duration;
use tokio::io::AsyncReadExt;

#[tokio::test]
async fn response_credit_tracks_application_bytes_even_with_empty_data_and_trailers() {
    tokio::time::timeout(Duration::from_secs(30), async {
        let (client, server) = tokio::io::duplex(8192);
        let (client, server) =
            tokio::join!(h2::client::handshake(client), h2::server::handshake(server));
        let (mut sender, driver) = client.expect("client");
        let mut peer = server.expect("server");
        let mut jobs = tokio::task::JoinSet::new();
        jobs.spawn(async move { driver.await.expect("client IO") });
        let request = http::Request::get("https://loopback.test/response")
            .body(())
            .expect("request");
        let (reply, _stream) = sender.send_request(request, true).expect("download");
        let mut rx = ResponseReader::new(reply);
        let (_head, mut respond) = peer.accept().await.expect("request").expect("get");
        let mut stream = respond
            .send_response(http::Response::new(()), false)
            .expect("reply");
        for _ in 0..40 {
            stream.send_data(Bytes::new(), false).expect("empty data");
        }
        stream
            .send_data(vec![0xa5; 4096].into(), false)
            .expect("payload");
        let mut trailers = http::HeaderMap::new();
        trailers.insert("x-complete", http::HeaderValue::from_static("yes"));
        stream.send_trailers(trailers).expect("trailers");
        jobs.spawn(async move { assert!(peer.accept().await.is_none()) });
        let mut head = [0; 1];
        rx.read_exact(&mut head).await.expect("header-sized read");
        assert_eq!(head, [0xa5]);
        let used = |reader: &mut ResponseReader| {
            match &mut reader.state {
                ReadState::Body(body) => Some(body.used_capacity()),
                _ => None,
            }
            .expect("receiving response body")
        };
        assert_eq!(used(&mut rx), 4095, "unread data was already credited");
        let mut rest = vec![0; 4095];
        rx.read_exact(&mut rest).await.expect("rest");
        assert_eq!(rest, vec![0xa5; 4095]);
        assert_eq!(used(&mut rx), 0);
        assert_eq!(rx.read(&mut head).await.expect("EOF"), 0);
        let trailers = rx.trailers.as_ref().expect("end metadata");
        assert_eq!(trailers.get("x-complete").expect("completion"), "yes");
        assert_eq!(rx.read(&mut head).await.expect("repeat EOF"), 0);
        jobs.shutdown().await;
    })
    .await
    .expect("an empty frame burst does not block the response");
}
