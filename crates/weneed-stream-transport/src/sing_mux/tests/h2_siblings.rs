// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Saturate the shared `H2Mux` response window without relying on socket sizes
//! or how many bytes a host can queue on behalf of a stalled application.
use super::super::wire::{H2_CONN_WINDOW, H2_STREAM_WINDOW};
use super::*;
use std::future::poll_fn;
use tokio::task::JoinSet;

async fn drain(tx: &mut h2::SendStream<Bytes>) {
    let state = poll_fn(|cx| tx.poll_send_drain(cx)).await;
    assert!(
        !state.has_pending_data() && !state.has_discarded_data(),
        "{state:?}"
    );
    assert!(tx.send_error().is_none());
}

async fn receive(stream: &mut H2StreamIo, expected: &[u8]) {
    let mut bytes = Vec::new();
    stream.read_to_end(&mut bytes).await.expect("response EOF");
    assert_eq!(bytes, expected);
}

async fn siblings(full: bool) {
    let (a, b) = tokio::io::duplex(16_384);
    let mut builder = h2::client::Builder::new();
    builder
        .initial_window_size(H2_STREAM_WINDOW)
        .initial_connection_window_size(H2_CONN_WINDOW);
    let (outgoing, incoming) =
        tokio::join!(builder.handshake::<_, Bytes>(a), h2::server::handshake(b));
    let (mut client, driver) = outgoing.expect("client handshake");
    let mut server = incoming.expect("server handshake");
    let mut ping = server.ping_pong().expect("control channel");
    let mut tasks = JoinSet::new();
    tasks.spawn(async move { driver.await.expect("client driver") });
    let (opened, mut arrivals) = tokio::sync::mpsc::channel(1);
    tasks.spawn(async move {
        while let Some(next) = server.accept().await {
            let (request, mut reply) = next.expect("server stream");
            assert!(request.body().is_end_stream());
            let tx = reply
                .send_response(http::Response::new(()), false)
                .expect("response headers");
            opened.send(tx).await.expect("response writer");
        }
    });
    let mut held = Vec::new();
    let mut remaining = usize::try_from(H2_CONN_WINDOW).expect("connection window");
    if !full {
        remaining -= 1;
    }
    let stream_window = usize::try_from(H2_STREAM_WINDOW).expect("stream window");
    let (mut interactive, mut reply) = loop {
        client = client.ready().await.expect("client ready");
        let request = http::Request::get("https://localhost/")
            .body(())
            .expect("request");
        let (response, send) = client.send_request(request, true).expect("open request");
        let stream = H2StreamIo::client(send, response);
        let mut tx = arrivals.recv().await.expect("accepted writer");
        if remaining == 0 {
            break (stream, tx);
        }
        let size = remaining.min(stream_window);
        let block = Bytes::from(vec![u8::try_from(held.len()).expect("stream id"); size]);
        tx.send_data(block.clone(), true).expect("slow response");
        drain(&mut tx).await;
        held.push((stream, block));
        remaining -= size;
    };
    reply
        .send_data(Bytes::from_static(b"!"), true)
        .expect("interactive byte");
    if full {
        // The connection remains live and exchanges a PING even though no DATA
        // credit remains. Inspect actual ownership after that round trip.
        ping.ping(h2::Ping::opaque())
            .await
            .expect("control round trip");
        let state = reply.send_state();
        assert_eq!(state.queued_data_bytes, 1, "{state:?}");
        assert!(!state.has_discarded_data());
    } else {
        receive(&mut interactive, b"!").await;
    }
    for (mut stream, expected) in held {
        receive(&mut stream, &expected).await;
    }
    if full {
        receive(&mut interactive, b"!").await;
    }
    drain(&mut reply).await;
    drop((interactive, reply, ping, client));
    while let Some(joined) = tasks.join_next().await {
        joined.expect("H2 driver finished normally");
    }
}

#[tokio::test]
async fn h2mux_one_byte_of_shared_credit_distinguishes_progress_from_backpressure() {
    for full in [false, true] {
        let result = tokio::time::timeout(Duration::from_secs(30), siblings(full)).await;
        assert!(result.is_ok(), "H2Mux siblings full={full}: {result:?}");
    }
}
