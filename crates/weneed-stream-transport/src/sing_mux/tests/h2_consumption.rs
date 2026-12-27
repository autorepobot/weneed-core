// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::*;
use tokio::task::JoinSet;

#[tokio::test]
async fn h2mux_retains_unread_data_in_flow_control_after_a_short_read() {
    tokio::time::timeout(Duration::from_secs(30), async {
        let (a, b) = tokio::io::duplex(16384);
        let (outgoing, incoming) = tokio::join!(h2::client::handshake(a), h2::server::handshake(b));
        let (mut client, driver) = outgoing.expect("client");
        let mut server = incoming.expect("server");
        let mut tasks = JoinSet::new();
        tasks.spawn(async move { driver.await.expect("client IO") });
        let request = http::Request::builder()
            .uri("https://localhost/")
            .body(())
            .expect("request");
        let (_response, mut tx) = client.send_request(request, false).expect("stream");
        let block = vec![0xa3; 4096];
        tx.send_data(Bytes::copy_from_slice(&block), true)
            .expect("payload");
        let (req, mut respond) = server
            .accept()
            .await
            .expect("server stream")
            .expect("accept");
        let mut body = req.into_body();
        let flow = body.flow_control().clone();
        let response = respond
            .send_response(http::Response::new(()), false)
            .expect("headers");
        tasks.spawn(async move { assert!(server.accept().await.is_none()) });
        let mut stream = H2StreamIo::server(response, body);
        let mut head = [0; 1];
        stream
            .read_exact(&mut head)
            .await
            .expect("status-sized read");
        assert_eq!(head, [0xa3]);
        assert_eq!(
            flow.used_capacity(),
            block.len() - 1,
            "unread suffix was returned to the peer"
        );
        let mut tail = vec![0; block.len() - 1];
        stream.read_exact(&mut tail).await.expect("deliver suffix");
        assert_eq!(tail, block[1..]);
        assert_eq!(flow.used_capacity(), 0);
        assert_eq!(stream.read(&mut head).await.expect("EOF"), 0);
        tasks.shutdown().await;
    })
    .await
    .expect("partial consumption does not deadlock H2");
}

#[tokio::test]
async fn h2mux_dropping_an_unread_tail_restores_shared_connection_credit() {
    tokio::time::timeout(Duration::from_secs(30), async {
        let (a, b) = tokio::io::duplex(4096);
        let (outgoing, incoming) = tokio::join!(h2::client::handshake(a), h2::server::handshake(b));
        let (mut client, driver) = outgoing.expect("client");
        let mut server = incoming.expect("server");
        let mut tasks = JoinSet::new();
        tasks.spawn(async move { driver.await.expect("client IO") });
        let (accepted, mut arrivals) = tokio::sync::mpsc::channel(1);
        tasks.spawn(async move {
            while let Some(item) = server.accept().await {
                let (request, mut response) = item.expect("incoming request");
                let send = response
                    .send_response(http::Response::new(()), false)
                    .expect("response");
                let stream = H2StreamIo::server(send, request.into_body());
                assert!(accepted.send(stream).await.is_ok());
            }
        });
        // The cumulative unread data exceeds two initial connection windows.
        for id in 0..10_u8 {
            client = client.ready().await.expect("ready");
            let request = http::Request::builder()
                .uri("https://localhost/")
                .body(())
                .expect("request");
            let (reply, mut tx) = client.send_request(request, false).expect("stream");
            tx.send_data(vec![id; 16_375].into(), true)
                .expect("payload");
            let mut stream = arrivals.recv().await.expect("accepted stream");
            let mut head = [0; 1];
            stream.read_exact(&mut head).await.expect("status");
            assert_eq!(head, [id]);
            if id == 9 {
                let mut rest = Vec::new();
                stream.read_to_end(&mut rest).await.expect("final payload");
                assert_eq!(rest, vec![id; 16_374]);
            }
            stream.shutdown().await.expect("finish response");
            drop(stream);
            let mut body = reply.await.expect("receive response").into_body();
            while let Some(bytes) = body.data().await {
                assert!(bytes.expect("response data").is_empty());
            }
        }
        tasks.shutdown().await;
    })
    .await
    .expect("an abandoned read must not strand the next stream");
}
