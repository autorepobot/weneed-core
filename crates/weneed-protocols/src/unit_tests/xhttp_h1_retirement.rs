// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::*;
use std::future::poll_fn;
use tokio::io::{DuplexStream, duplex};
use tokio::time::{advance, timeout};

const HEAD: &[u8] = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n";
const END: &[u8] = b"0\r\n\r\n";
const WATCHDOG: Duration = Duration::from_secs(30);

async fn request(peer: &mut DuplexStream, method: &[u8]) {
    let mut header = Vec::new();
    while !header.ends_with(b"\r\n\r\n") {
        assert!(header.len() < 65536);
        header.push(peer.read_u8().await.expect("request head"));
    }
    assert!(header.starts_with(method));
}

pub(crate) async fn connected(split: bool) -> (ClientIo, DuplexStream, Option<DuplexStream>) {
    let mode = if split { "stream-up" } else { "stream-one" };
    let spec = serde_json::json!({
        "general":{"schema":{"major":1,"minor":0}},
        "inbound":[{"tag":"app","protocol":"socks","listen":{"address":"127.0.0.1","port":1080}}],
        "outbound":[{"tag":"test","protocol":"vless","server":{"address":"127.0.0.1","port":443},
          "settings":{"uuid":"00112233-4455-6677-8899-aabbccddeeff"},"security":{"type":"none"},
          "transport":{"type":"xhttp","settings":{"httpVersion":"h1","mode":mode,"path":"/x/"}}}],
        "route":{"final":"test"}
    });
    let plan = weneed_config_adapter::parse_native_config_json(&spec.to_string()).expect("plan");
    let opener = Client::prepare(plan.outbounds()[0].stream().expect("stream")).expect("client");
    let (up, mut upload) = duplex(65536);
    let (down, receive) = duplex(65536);
    let stream = opener
        .open(
            RawIo::TestStream(up),
            split.then_some(RawIo::TestStream(down)),
            opener.admit().expect("reserve"),
            Instant::now() + WATCHDOG,
            &CancellationToken::new(),
        )
        .await
        .expect("open client");
    request(&mut upload, b"POST ").await;
    let mut download = split.then_some(receive);
    if let Some(peer) = &mut download {
        request(peer, b"GET ").await;
    }
    (stream, upload, download)
}

async fn terminal(peer: &mut DuplexStream) {
    let mut bytes = [0; 5];
    peer.read_exact(&mut bytes).await.expect("terminal chunk");
    assert_eq!(&bytes, END);
}

async fn carrier_finished(peer: &mut DuplexStream) {
    let result = timeout(WATCHDOG, peer.read(&mut [0])).await;
    assert_eq!(
        result
            .expect("the carrier is still open")
            .expect("peer read"),
        0
    );
}

async fn read_pending(stream: &mut ClientIo) {
    let mut body = [0u8];
    let mut read = std::pin::pin!(stream.read(&mut body));
    poll_fn(|cx| {
        assert!(
            read.as_mut().poll(cx).is_pending(),
            "ignored the unfinished POST response"
        );
        Poll::Ready(())
    })
    .await;
}

#[tokio::test(start_paused = true)]
async fn delayed_post_terminator_is_consumed_after_the_download_completes() {
    let (mut client, mut post, get) = connected(true).await;
    let mut get = get.expect("separate GET");
    client.shutdown().await.expect("request end");
    terminal(&mut post).await;
    post.write_all(HEAD).await.expect("POST head");
    post.write_all(b"4\r\npad").await.expect("partial padding");
    get.write_all(HEAD).await.expect("GET head");
    get.write_all(b"3\r\napp\r\n0\r\n\r\n")
        .await
        .expect("GET body");
    let mut payload = [0; 3];
    client
        .read_exact(&mut payload)
        .await
        .expect("business reply");
    assert_eq!(&payload, b"app");
    read_pending(&mut client).await;
    carrier_finished(&mut get).await;
    client.shutdown().await.expect("first half stays closed");
    post.write_all(b"x\r\n0\r\n\r\n")
        .await
        .expect("padding end");
    assert_eq!(client.read(&mut [0]).await.expect("application EOF"), 0);
    carrier_finished(&mut post).await;
}

#[tokio::test(start_paused = true)]
async fn a_completed_response_never_prevents_a_late_request_body() {
    for split in [false, true] {
        let (mut client, mut post, mut get) = connected(split).await;
        if let Some(down) = &mut get {
            down.write_all(HEAD).await.expect("GET head");
            down.write_all(END).await.expect("GET end");
        }
        post.write_all(HEAD).await.expect("POST head");
        post.write_all(END).await.expect("POST end");
        assert_eq!(client.read(&mut [0]).await.expect("download EOF"), 0);
        client.write_all(b"late").await.expect("still writable");
        client.shutdown().await.expect("finish");
        client.shutdown().await.expect("idempotent finish");
        let mut request = [0; 9];
        post.read_exact(&mut request).await.expect("late upload");
        assert_eq!(&request, b"4\r\nlate\r\n");
        terminal(&mut post).await;
        carrier_finished(&mut post).await;
        if let Some(down) = &mut get {
            carrier_finished(down).await;
        }
    }
}

#[tokio::test(start_paused = true)]
async fn late_response_error_cannot_turn_into_a_successful_write_close() {
    let (mut client, mut post, get) = connected(true).await;
    let mut get = get.expect("GET");
    get.write_all(HEAD).await.expect("GET head");
    get.write_all(END).await.expect("GET end");
    assert_eq!(client.read(&mut [0]).await.expect("download EOF"), 0);
    post.write_all(b"HTTP/1.1 409 Conflict\r\nContent-Length: 0\r\n\r\n")
        .await
        .expect("rejection");
    let error = client.shutdown().await.expect_err("preserve POST failure");
    assert_eq!(error.kind(), io::ErrorKind::InvalidData);
    assert!(matches!(
        error
            .get_ref()
            .and_then(|source| source.downcast_ref::<weneed_transport_core::PacketSendError>()),
        Some(weneed_transport_core::PacketSendError::BadStatus(409))
    ));
    assert_eq!(
        client.shutdown().await.expect_err("sticky error").kind(),
        error.kind()
    );
    terminal(&mut post).await;
}

#[tokio::test(start_paused = true)]
async fn a_stalled_response_cannot_renew_the_drain_deadline_on_repoll() {
    let (mut client, mut post, get) = connected(true).await;
    let mut get = get.expect("GET");
    client.shutdown().await.expect("upload EOF");
    terminal(&mut post).await;
    get.write_all(HEAD).await.expect("GET head");
    get.write_all(END).await.expect("GET end");
    read_pending(&mut client).await;
    advance(WATCHDOG).await;
    post.write_all(HEAD).await.expect("late POST head");
    post.write_all(END).await.expect("late POST terminator");
    for _ in 0..2 {
        let e = client.read(&mut [0]).await.expect_err("expired response");
        assert_eq!(e.kind(), io::ErrorKind::TimedOut);
    }
}

#[tokio::test(start_paused = true)]
async fn an_empty_read_does_not_end_the_download_or_skip_a_response_suffix() {
    let (mut client, mut post, _) = connected(false).await;
    assert_eq!(client.read(&mut []).await.expect("empty read"), 0);
    client.shutdown().await.expect("upload end");
    terminal(&mut post).await;
    post.write_all(HEAD).await.expect("POST head");
    post.write_all(b"2\r\nok\r\n0\r\n\r\nextra")
        .await
        .expect("trailing bytes");
    let mut bytes = [0; 2];
    client.read_exact(&mut bytes).await.expect("body");
    assert_eq!(&bytes, b"ok");
    let error = client.read(&mut [0]).await.expect_err("unclaimed suffix");
    assert_eq!(error.kind(), io::ErrorKind::InvalidData);
}
