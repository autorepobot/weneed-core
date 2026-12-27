// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Use a single live HTTP/2 connection for multiple independent CONNECTs.
use super::*;
use crate::native_socks_transport::{NativeSocksRead, NativeSocksWrite, NativeStreamingWrite};
use crate::vless_raw_io::VlessRawUploadEnd;
use std::time::Duration;
use tokio::sync::mpsc;
use weneed_routing_core::{Host, Network};

const LIMIT: Duration = Duration::from_secs(30);
type Peer = (h2::RecvStream, h2::SendStream<Bytes>);

struct Connection {
    endpoint: HttpOutboundEndpoint,
    peers: mpsc::Receiver<Peer>,
}

impl Connection {
    async fn open(&mut self) -> (ProxyUploadReady, Peer, Arc<RawSessionFacts>) {
        let facts = Arc::new(RawSessionFacts::new());
        let target = Destination::new(Network::Tcp, Host::Ip(IpAddr::from([192, 0, 2, 1])), 443);
        let tunnel = self
            .endpoint
            .begin_h2_pooled(
                &target,
                Instant::now() + LIMIT,
                &CancellationToken::new(),
                Arc::clone(&facts),
                None,
            )
            .await
            .expect("CONNECT on the original parent");
        let peer = self.peers.recv().await.expect("matching peer");
        (tunnel, peer, facts)
    }
}

async fn exercise(run: impl AsyncFnOnce(&mut Connection)) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("listener");
    let (out, peers) = mpsc::channel(2);
    let endpoint = super::h2_admission_tests::endpoint(
        listener.local_addr().expect("address").port(),
        crate::NetworkAuthority::default(),
    );
    let mut client = Connection { endpoint, peers };
    let serve = async {
        let (socket, _) = listener.accept().await.expect("accept");
        let mut parent = h2::server::handshake(socket).await.expect("handshake");
        while let Some(request) = parent.accept().await {
            let (incoming, mut response) = request.expect("valid request");
            assert_eq!(incoming.method(), http::Method::CONNECT);
            let send = response
                .send_response(http::Response::new(()), false)
                .expect("200");
            out.send((incoming.into_body(), send))
                .await
                .expect("client waiting");
        }
    };
    Box::pin(tokio::time::timeout(LIMIT, async {
        tokio::select! {
            () = serve => panic!("parent stopped before client finished"),
            () = run(&mut client) => {}
        }
    }))
    .await
    .expect("CONNECT deadline");
    client.endpoint.shutdown_pool().await;
}

async fn receive_fin(receiver: &mut h2::RecvStream) {
    if let Some(frame) = receiver.data().await {
        let bytes = frame.expect("no stream reset");
        assert_eq!(bytes.as_ref(), b"");
        assert!(receiver.data().await.is_none());
    }
    assert!(receiver.is_end_stream());
}

#[tokio::test]
async fn completed_response_survives_only_an_ordered_peer_stop() {
    exercise(async |client| {
        for reason in [h2::Reason::NO_ERROR, h2::Reason::CANCEL] {
            let (mut tunnel, (_recv, mut send), facts) = client.open().await;
            send.send_data(Bytes::from_static(b"done"), true)
                .expect("final response");
            let drained = poll_fn(|cx| send.poll_send_drain(cx)).await;
            assert!(!drained.has_pending_data() && !drained.has_discarded_data());
            send.send_reset(reason);
            // A subsequent CONNECT on the same TCP connection is ordered
            // after the remote reset. Leave the first response unread.
            let (_sibling, _peer, _) = client.open().await;
            let mut bytes = [0; 2];
            for part in [b"do", b"ne"] {
                assert_eq!(tunnel.reader.read(&mut bytes).await.expect("data"), 2);
                assert_eq!(&bytes, part);
            }
            let end = tunnel.reader.read(&mut bytes).await;
            if reason == h2::Reason::NO_ERROR {
                assert_eq!(end.expect("completed response"), 0);
                assert!(matches!(
                    tunnel.writer.finish_upload().await,
                    Ok(VlessRawUploadEnd::Http2UploadClosed { .. })
                ));
                assert!(facts.snapshot().first_failure.is_none());
            } else {
                assert_eq!(
                    end.expect_err("not a clean end").kind(),
                    io::ErrorKind::ConnectionReset
                );
                assert!(tunnel.writer.finish_upload().await.is_err());
            }
            assert!(facts.snapshot().write_shutdown_at.is_none());
        }
    })
    .await;
}

#[tokio::test]
async fn trailers_on_an_established_connect_are_a_stream_error() {
    exercise(async |client| {
        let (mut tunnel, (_recv, mut send), facts) = client.open().await;
        send.send_data(Bytes::from_static(b"x"), false)
            .expect("data");
        let mut trailers = http::HeaderMap::new();
        trailers.insert("x-end", http::HeaderValue::from_static("unexpected"));
        send.send_trailers(trailers).expect("forbidden trailer");
        let mut data = [0];
        assert_eq!(tunnel.reader.read(&mut data).await.expect("prefix"), 1);
        assert_eq!(&data, b"x");
        for _ in 0..2 {
            let error = tunnel
                .reader
                .read(&mut data)
                .await
                .expect_err("trailer failure");
            assert_eq!(error.kind(), io::ErrorKind::InvalidData);
        }
        tunnel
            .writer
            .close_session()
            .await
            .expect("reset malformed tunnel");
        assert!(facts.snapshot().write_shutdown_at.is_none());
        let (mut next, (mut recv, _), _) = client.open().await;
        next.writer
            .finish_upload()
            .await
            .expect("sibling unaffected");
        receive_fin(&mut recv).await;
    })
    .await;
}

#[tokio::test]
async fn abandoned_connect_end_cannot_restart_its_deadline() {
    exercise(async |client| {
        let (mut tunnel, (_recv, _send), facts) = client.open().await;
        tokio::time::pause();
        {
            let finish = tunnel.writer.finish_upload();
            tokio::pin!(finish);
            poll_fn(|cx| {
                assert!(finish.as_mut().poll(cx).is_pending());
                std::task::Poll::Ready(())
            })
            .await;
        }
        tokio::time::advance(Duration::from_secs(6)).await;
        for _ in 0..2 {
            let error = tunnel
                .writer
                .finish_upload()
                .await
                .expect_err("expired end");
            assert_eq!(error.kind(), io::ErrorKind::TimedOut);
        }
        assert!(facts.snapshot().write_shutdown_at.is_none());
        tokio::time::resume();
    })
    .await;
}

#[tokio::test]
async fn connect_reset_aborts_upload_without_fabricating_a_shutdown_time() {
    exercise(async |client| {
        for reason in [
            h2::Reason::CONNECT_ERROR,
            h2::Reason::CANCEL,
            h2::Reason::NO_ERROR,
        ] {
            let (mut tunnel, (_receiver, mut sender), facts) = client.open().await;
            sender.send_reset(reason);
            let observed = tunnel
                .reader
                .read(&mut [0])
                .await
                .expect_err("reset before response FIN");
            assert_eq!(observed.kind(), io::ErrorKind::ConnectionReset);
            for _ in 0..2 {
                let error = tunnel
                    .writer
                    .finish_upload()
                    .await
                    .expect_err("no END after reset");
                assert_eq!(error.kind(), observed.kind());
                let again = tunnel
                    .reader
                    .read(&mut [0])
                    .await
                    .expect_err("reset stays terminal");
                assert_eq!(again.kind(), observed.kind());
            }
            assert!(facts.snapshot().write_shutdown_at.is_none());
        }
    })
    .await;
}

#[tokio::test]
async fn direct_close_reports_the_peer_reset_and_does_not_poison_the_parent() {
    exercise(async |client| {
        let (mut tunnel, (_recv, mut send), facts) = client.open().await;
        send.send_reset(h2::Reason::CONNECT_ERROR);
        tunnel
            .reader
            .read(&mut [0])
            .await
            .expect_err("peer reset received");
        for _ in 0..2 {
            let error = tunnel
                .writer
                .close_session()
                .await
                .expect_err("no graceful close");
            assert_eq!(error.kind(), io::ErrorKind::ConnectionReset);
        }
        assert!(facts.snapshot().write_shutdown_at.is_none());
        drop(tunnel);
        let (mut next, (mut recv, mut send), _) = client.open().await;
        next.writer.close_session().await.expect("second close");
        receive_fin(&mut recv).await;
        send.send_data(Bytes::from_static(b"B"), true)
            .expect("reply");
        let mut reply = [0];
        assert_eq!(next.reader.read(&mut reply).await.expect("byte"), 1);
        assert_eq!(reply, *b"B");
        assert_eq!(next.reader.read(&mut reply).await.expect("EOF"), 0);
    })
    .await;
}

#[tokio::test]
async fn resuming_connect_end_submits_once_without_claiming_tcp_shutdown() {
    exercise(async |client| {
        let (mut tunnel, (mut recv, mut send), facts) = client.open().await;
        send.send_data(Bytes::new(), true).expect("peer FIN");
        assert_eq!(tunnel.reader.read(&mut [0]).await.expect("download FIN"), 0);
        assert_eq!(tunnel.writer.write(b"late").await.expect("still upload"), 4);
        let body = recv.data().await.expect("late DATA").expect("payload");
        assert_eq!(&body[..], b"late");
        {
            let finish = tunnel.writer.finish_upload();
            tokio::pin!(finish);
            poll_fn(|cx| {
                assert!(finish.as_mut().poll(cx).is_pending());
                std::task::Poll::Ready(())
            })
            .await;
        }
        let end = tunnel
            .writer
            .finish_upload()
            .await
            .expect("resume terminal");
        let VlessRawUploadEnd::Http2UploadClosed { at } = end else {
            panic!("wrong CONNECT end: {end:?}");
        };
        assert_eq!(facts.snapshot().write_shutdown_at, Some(at));
        assert_eq!(
            tunnel.writer.finish_upload().await.expect("already sent"),
            end
        );
        receive_fin(&mut recv).await;
        tunnel.writer.close_session().await.expect("retire stream");
    })
    .await;
}

#[tokio::test]
async fn aborted_connect_resets_only_its_stream_and_never_gracefully_finishes() {
    exercise(async |client| {
        let (mut tunnel, (_recv, mut send), facts) = client.open().await;
        tunnel.writer.skip_graceful_close();
        tunnel
            .writer
            .close_session()
            .await
            .expect("abort releases stream");
        assert!(facts.snapshot().write_shutdown_at.is_none());
        assert_eq!(
            poll_fn(|cx| send.poll_reset(cx)).await.expect("peer reset"),
            h2::Reason::CANCEL
        );
        let (mut next, (mut recv, _sender), _) = client.open().await;
        next.writer
            .finish_upload()
            .await
            .expect("unaffected sibling end");
        receive_fin(&mut recv).await;
    })
    .await;
}
