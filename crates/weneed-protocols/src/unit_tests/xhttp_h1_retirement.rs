// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::*;
#[cfg(feature = "udp-relay")]
use std::future::poll_fn;
use tokio::io::{DuplexStream, duplex};
use tokio::time::{advance, timeout};

const HEAD: &[u8] = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n";
const END: &[u8] = b"0\r\n\r\n";
const WATCHDOG: Duration = Duration::from_secs(30);

async fn request(peer: &mut DuplexStream, method: &[u8]) {
    // Only the headers have been sent at this point. Do not spend one
    // cooperative I/O operation per byte of randomized request padding.
    let mut header = Vec::new();
    let mut block = [0; 1024];
    while !header.ends_with(b"\r\n\r\n") {
        let count = timeout(WATCHDOG, peer.read(&mut block))
            .await
            .expect("request head stalled")
            .expect("request head");
        assert_ne!(count, 0, "truncated request head");
        header.extend_from_slice(&block[..count]);
        assert!(header.len() <= 65536, "oversized request head");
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
    timeout(WATCHDOG, peer.read_exact(&mut bytes))
        .await
        .expect("missing terminal chunk")
        .expect("terminal chunk");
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

#[cfg(feature = "udp-relay")]
#[tokio::test(start_paused = true)]
async fn transport_delimited_associations_own_the_http_end_and_the_split_post_receipt() {
    use crate::vless_raw_io::OwnedRawIo;
    use crate::vless_raw_state::{RawCounters, RawSessionFacts};
    use std::sync::Arc;

    for split in [true, false] {
        let (client, mut post, get) = connected(split).await;
        let mut io = OwnedRawIo::new(
            RawIo::XhttpH1(Box::new(client)),
            Arc::new(RawSessionFacts::new()),
            &Arc::new(RawCounters::default()),
        ).expect("raw datagram carrier").with_datagram_shutdown();
        if let Some(mut get) = get {
            let mut closing = std::pin::pin!(io.shutdown());
            poll_fn(|cx| {
                assert!(closing.as_mut().poll(cx).is_pending(), "missing POST receipt");
                Poll::Ready(())
            }).await;
            terminal(&mut post).await;
            post.write_all(HEAD).await.expect("response head");
            post.write_all(END).await.expect("complete response");
            closing.await.expect("POST acknowledgement");
            carrier_finished(&mut get).await;
        } else {
            io.shutdown().await.expect("withdraw single response");
            terminal(&mut post).await;
        }
        carrier_finished(&mut post).await;
        io.shutdown().await.expect("repeat retirement");
    }
}

async fn wait_for_post(stream: &mut ClientIo, get: &mut DuplexStream) {
    // Pending alone is not evidence that the GET was consumed. Keep
    // driving the reader until the peer actually observes its closure.
    let mut body = [0u8];
    let premature = tokio::select! {
        biased;
        result = stream.read(&mut body) => Some(result),
        () = carrier_finished(get) => None,
    };
    assert!(premature.is_none(), "ignored the unfinished POST response: {premature:?}");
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
    wait_for_post(&mut client, &mut get).await;
    client.shutdown().await.expect("first half stays closed");
    post.write_all(b"x\r\n0\r\n\r\n")
        .await
        .expect("padding end");
    assert_eq!(client.read(&mut [0]).await.expect("application EOF"), 0);
    carrier_finished(&mut post).await;
}

#[cfg(feature = "udp-relay")]
#[tokio::test]
async fn a_single_request_handoff_resumes_the_blocked_socket_shutdown() {
    use std::net::Ipv4Addr;
    use tokio::net::{TcpListener, TcpStream};
    timeout(WATCHDOG, async {
        for fail in [false, true] {
            let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.expect("listen");
            let (socket, peer) = tokio::join!(
                TcpStream::connect(listener.local_addr().expect("ephemeral address")),
                listener.accept()
            );
            let (mut peer, _) = peer.expect("accept");
            let (release, gate) = tokio::sync::oneshot::channel();
            let (mut client, _, _) = connected(false).await;
            let io = RawIo::ShutdownGate { socket: socket.expect("connect"), ready: Some(gate) };
            let mut post = H1ConnectionIo::new(io, "POST".into(), true);
            post.incoming.extend_from_slice(HEAD);
            post.incoming.extend_from_slice(END);
            client.io = Dedicated::exchange(post, None);
            let close = CancellationToken::new();
            client.session.datagram_close = Some(close.clone());
            client.shutdown().await.expect("request end");
            let mut end = [0u8; 5];
            peer.read_exact(&mut end).await.expect("request bytes");
            assert_eq!(&end, END);
            poll_fn(|cx| {
                // The complete response is already buffered. Only the
                // gate at the real socket shutdown can suspend this read.
                let mut byte = [0];
                assert!(Pin::new(&mut client).poll_read(cx, &mut ReadBuf::new(&mut byte)).is_pending());
                Poll::Ready(())
            }).await;
            close.cancel();
            poll_fn(|cx| {
                assert!(Pin::new(&mut client).poll_shutdown(cx).is_pending(), "abandoned local shutdown");
                Poll::Ready(())
            }).await;
            assert_eq!(client.read(&mut [0]).await.expect_err("withdrawn").kind(), io::ErrorKind::ConnectionAborted);
            if fail {
                drop(release);
                for _ in 0..2 {
                    assert_eq!(client.shutdown().await.expect_err("sticky error").kind(), io::ErrorKind::Interrupted);
                }
            } else {
                release.send(()).expect("shutdown owner");
                client.shutdown().await.expect("resumed socket shutdown");
                assert_eq!(peer.read(&mut [0]).await.expect("socket FIN"), 0);
            }
        }
    }).await.expect("bounded shutdown handoff");
}

#[cfg(feature = "udp-relay")]
#[tokio::test(start_paused = true)]
async fn an_early_post_ack_releases_the_independent_get_on_full_close() {
    let (mut stream, mut post, get) = connected(true).await;
    let mut get = get.expect("GET");
    let signal = CancellationToken::new();
    stream.session.datagram_close = Some(signal.clone());
    stream.shutdown().await.expect("upload");
    terminal(&mut post).await;
    post.write_all(HEAD).await.expect("response");
    post.write_all(END).await.expect("response end");
    signal.cancel();
    stream.shutdown().await.expect("full close");
    carrier_finished(&mut get).await;
    stream.shutdown().await.expect("repeat close");
}

#[cfg(feature = "udp-relay")]
#[tokio::test(start_paused = true)]
async fn a_plain_single_request_reader_is_woken_by_association_close() {
    struct Watch(std::sync::atomic::AtomicBool);
    impl std::task::Wake for Watch {
        fn wake(self: std::sync::Arc<Self>) {
            self.0.store(true, std::sync::atomic::Ordering::Release);
        }
    }
    let (mut stream, mut peer, _) = connected(false).await;
    let signal = CancellationToken::new();
    stream.session.datagram_close = Some(signal.clone());
    let fired = std::sync::Arc::new(Watch(std::sync::atomic::AtomicBool::new(false)));
    let waker = std::task::Waker::from(std::sync::Arc::clone(&fired));
    let mut cx = Context::from_waker(&waker);
    let mut data = [0];
    assert!(Pin::new(&mut stream).poll_read(&mut cx, &mut ReadBuf::new(&mut data)).is_pending());
    signal.cancel();
    stream.shutdown().await.expect("association end");
    terminal(&mut peer).await;
    assert!(fired.0.load(std::sync::atomic::Ordering::Acquire), "blocked reader was stranded");
    assert_eq!(stream.read(&mut data).await.expect_err("closed").kind(), io::ErrorKind::ConnectionAborted);
}

#[cfg(feature = "udp-relay")]
#[tokio::test(start_paused = true)]
async fn datagram_request_finish_permits_replies_until_the_association_closes() {
    struct Watch(std::sync::atomic::AtomicBool);
    impl std::task::Wake for Watch {
        fn wake(self: std::sync::Arc<Self>) {
            self.0.store(true, std::sync::atomic::Ordering::Release);
        }
    }

    let (mut client, mut post, get) = connected(true).await;
    let mut get = get.expect("GET");
    let close = CancellationToken::new();
    client.session.datagram_close = Some(close.clone());
    client.shutdown().await.expect("request end");
    terminal(&mut post).await;
    post.write_all(HEAD).await.expect("POST opened");
    get.write_all(HEAD).await.expect("GET opened");
    get.write_all(b"4\r\nlate\r\n").await.expect("reply");
    let mut buf = [0; 4];
    client.read_exact(&mut buf).await.expect("late reply");
    assert_eq!(&buf, b"late");

    let fired = std::sync::Arc::new(Watch(std::sync::atomic::AtomicBool::new(false)));
    let waker = std::task::Waker::from(std::sync::Arc::clone(&fired));
    let mut cx = Context::from_waker(&waker);
    assert!(Pin::new(&mut client).poll_read(&mut cx, &mut ReadBuf::new(&mut buf)).is_pending());
    close.cancel();
    poll_fn(|cx| {
        assert!(Pin::new(&mut client).poll_shutdown(cx).is_pending());
        Poll::Ready(())
    }).await;
    assert!(fired.0.load(std::sync::atomic::Ordering::Acquire));
    assert_eq!(client.read(&mut buf).await.expect_err("withdrawn").kind(), io::ErrorKind::ConnectionAborted);
    advance(crate::xhttp_post_response::DATAGRAM_GET_GRACE).await;
    poll_fn(|cx| {
        assert!(Pin::new(&mut client).poll_shutdown(cx).is_pending());
        Poll::Ready(())
    }).await;
    carrier_finished(&mut get).await;
    post.write_all(END).await.expect("POST acknowledgement");
    client.shutdown().await.expect("POST shutdown");
    client.shutdown().await.expect("idempotent close");
    carrier_finished(&mut post).await;
}

#[cfg(feature = "udp-relay")]
#[tokio::test(start_paused = true)]
async fn abandoning_a_datagram_get_never_confirms_a_missing_post_response() {
    let (mut client, mut post, get) = connected(true).await;
    let mut get = get.expect("GET");
    let close = CancellationToken::new();
    close.cancel();
    client.session.datagram_close = Some(close);
    let premature = tokio::select! {
        biased;
        result = client.shutdown() => Some(result),
        () = async {
            terminal(&mut post).await;
            carrier_finished(&mut get).await;
        } => None,
    };
    assert!(premature.is_none(), "shutdown before GET withdrawal: {premature:?}");
    advance(WATCHDOG).await;
    for _ in 0..2 {
        let error = client.shutdown().await.expect_err("missing POST ACK");
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
    }
}

#[cfg(feature = "udp-relay")]
#[tokio::test(start_paused = true)]
async fn datagram_close_reclaims_an_abandoned_reader_without_restarting_its_clock() {
    let (mut client, mut post, get) = connected(true).await;
    let mut get = get.expect("GET");
    let signal = CancellationToken::new();
    client.session.datagram_close = Some(signal.clone());
    client.shutdown().await.expect("directional end");
    terminal(&mut post).await;
    post.write_all(HEAD).await.expect("POST head");
    get.write_all(HEAD).await.expect("GET head");
    get.write_all(END).await.expect("GET end");
    wait_for_post(&mut client, &mut get).await;
    advance(Duration::from_secs(2)).await;
    signal.cancel();
    poll_fn(|cx| {
        assert!(Pin::new(&mut client).poll_shutdown(cx).is_pending(), "lost the POST response");
        Poll::Ready(())
    }).await;
    let mut data = [0];
    assert_eq!(client.read(&mut data).await.expect_err("reader relinquished ownership").kind(),
        io::ErrorKind::ConnectionAborted);
    advance(Duration::from_millis(1500)).await;
    let result = std::future::poll_fn(|cx| {
        Poll::Ready(Pin::new(&mut client).poll_shutdown(cx))
    }).await;
    assert!(matches!(result, Poll::Ready(Err(ref error)) if error.kind() == io::ErrorKind::TimedOut),
        "the first deadline must still control retirement: {result:?}");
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

#[cfg(feature = "udp-relay")]
#[tokio::test(start_paused = true)]
async fn a_repolled_download_cannot_steal_the_reclaimed_post_waker() {
    struct Signal(std::sync::atomic::AtomicBool);
    impl std::task::Wake for Signal {
        fn wake(self: std::sync::Arc<Self>) {
            self.0.store(true, std::sync::atomic::Ordering::Release);
        }
    }
    let (mut client, mut post, get) = connected(true).await;
    let close = CancellationToken::new();
    client.session.datagram_close = Some(close.clone());
    client.shutdown().await.expect("half close");
    terminal(&mut post).await;
    post.write_all(HEAD).await.expect("POST head");
    post.write_all(b"2\r\na").await.expect("partial POST");
    let mut get = get.expect("GET");
    get.write_all(HEAD).await.expect("GET head");
    get.write_all(END).await.expect("GET end");
    wait_for_post(&mut client, &mut get).await;
    close.cancel();
    let fired = std::sync::Arc::new(Signal(std::sync::atomic::AtomicBool::new(false)));
    let wake = std::task::Waker::from(std::sync::Arc::clone(&fired));
    let mut cx = Context::from_waker(&wake);
    assert!(Pin::new(&mut client).poll_shutdown(&mut cx).is_pending());
    fired.0.store(false, std::sync::atomic::Ordering::Release);
    let error = client.read(&mut [0]).await.expect_err("GET no longer owns the POST");
    assert_eq!(error.kind(), io::ErrorKind::ConnectionAborted);
    post.write_all(b"b\r\n0\r\n\r\n").await.expect("POST suffix");
    assert!(fired.0.load(std::sync::atomic::Ordering::Acquire), "writer must be notified");
    client.shutdown().await.expect("POST validated");
    carrier_finished(&mut post).await;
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
    wait_for_post(&mut client, &mut get).await;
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
