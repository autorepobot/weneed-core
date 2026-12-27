// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Reproduce the split between receiving the request headers and writing the last
//! optional frame. For early responses a received `STOP_SENDING` is the barrier.

use super::*;
use std::{net::Ipv4Addr, time::Duration};
use weneed_h3_transport::{client::start_http3, h3::error::Code, tls};

enum Reply {
    Status(u16),
    Content {
        lengths: &'static [&'static str],
        pieces: &'static [&'static [u8]],
        trailer_length: bool,
    },
    Reset,
    ResetAfterHead,
    Withheld,
}

async fn stopped_post(code: Code, reply: Reply) -> Result<Response<()>, VlessRawFailure> {
    exchange_post(Some(code), reply).await
}

async fn exchange_post(stop: Option<Code>, reply: Reply) -> Result<Response<()>, VlessRawFailure> {
    tokio::time::timeout(Duration::from_secs(15), async {
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()])
            .expect("create H3 test identity");
        let leaf = cert.cert.der().clone();
        let key = rustls::pki_types::PrivatePkcs8KeyDer::from(cert.signing_key.serialize_der());
        let mut roots = rustls::RootCertStore::empty();
        roots.add(leaf.clone()).expect("trust local peer");
        let addr = (Ipv4Addr::LOCALHOST, 0).into();
        let listener = quinn::Endpoint::server(
            tls::server_config(vec![leaf], key.into()).expect("server TLS"),
            addr,
        )
        .expect("bind server");
        let endpoint = quinn::Endpoint::client(addr).expect("bind client");
        let dial = endpoint
            .connect_with(
                tls::client_config(roots).expect("client TLS"),
                listener.local_addr().expect("peer socket"),
                "localhost",
            )
            .expect("start QUIC");
        let (client, server) = tokio::join!(dial, async {
            listener.accept().await.expect("incoming QUIC").await
        });
        let client = client.expect("client handshake");
        let (_driver, mut sender) = start_http3(&client).await.expect("start client H3");
        let mut server: h3::server::Connection<_, Bytes> = h3::server::builder()
            .build(h3_quinn::Connection::new(server.expect("server handshake")))
            .await
            .expect("start server H3");
        let stream = sender
            .send_request(request("test-only", 0).expect("credential headers"))
            .await
            .expect("send auth headers");
        let resolver = server
            .accept()
            .await
            .expect("server accept")
            .expect("auth stream");
        let (post, mut peer) = resolver.resolve_request().await.expect("auth POST");
        assert_eq!(post.method(), http::Method::POST);
        assert_eq!(post.uri().path(), "/auth");
        if let Some(code) = stop {
            let initial = client.stats().frame_rx.stop_sending;
            peer.stop_sending(code);
            while client.stats().frame_rx.stop_sending == initial {
                tokio::task::yield_now().await;
            }
        }
        match reply {
            Reply::Content {
                lengths,
                pieces,
                trailer_length,
            } => {
                let mut head = Response::builder().status(233);
                for value in lengths {
                    head = head.header(http::header::CONTENT_LENGTH, *value);
                }
                peer.send_response(head.body(()).expect("content headers"))
                    .await
                    .expect("send auth head");
                for piece in pieces {
                    peer.send_data(Bytes::from_static(piece))
                        .await
                        .expect("send auth data");
                }
                if trailer_length {
                    let mut trailers = http::HeaderMap::new();
                    trailers.insert(
                        http::header::CONTENT_LENGTH,
                        http::HeaderValue::from_static("2"),
                    );
                    peer.send_trailers(trailers)
                        .await
                        .expect("send misplaced length");
                }
                peer.finish().await.expect("response FIN");
            }
            Reply::Status(status) => {
                let head = Response::builder()
                    .status(status)
                    .header(HEADER_CC_RX, "123")
                    .body(())
                    .expect("response");
                peer.send_response(head).await.expect("send auth result");
                peer.finish().await.expect("end auth response");
            }
            Reply::Reset => peer.stop_stream(Code::H3_REQUEST_CANCELLED),
            Reply::ResetAfterHead => {
                let head = Response::builder()
                    .status(233)
                    .body(())
                    .expect("early status");
                peer.send_response(head).await.expect("early auth headers");
            }
            Reply::Withheld => {}
        }
        let mut receive = Box::pin(response(stream, &client));
        if matches!(reply, Reply::Withheld | Reply::ResetAfterHead) {
            tokio::select! {
                biased;
                result = &mut receive => panic!("incomplete auth response: {result:?}"),
                () = std::future::ready(()) => {}
            }
            peer.stop_stream(Code::H3_REQUEST_CANCELLED);
        }
        let result = receive.await;
        if result.is_ok() {
            assert!(
                client.close_reason().is_none(),
                "a successful response must leave the carrier usable"
            );
        }
        result
    })
    .await
    .expect("bounded stopped authentication exchange")
}

#[tokio::test]
async fn successful_auth_response_requires_consistent_lengths_and_complete_data() {
    type Case = (&'static [&'static str], &'static [&'static [u8]], bool);
    const CASES: &[Case] = &[
        (&[], &[], true),
        (&[], &[b"a", b"b"], true),
        (&["0"], &[], true),
        (&["2"], &[b"a", b"b"], true),
        (&["2", "02"], &[b"ab"], true),
        (&["2, 2"], &[b"a", b"b"], true),
        (&["1"], &[], false),
        (&["1"], &[b"a", b"b"], false),
        (&["0"], &[b"a"], false),
        (&["2", "1"], &[b"ab"], false),
        (&["1, 2"], &[b"a"], false),
        (&["2, "], &[b"ab"], false),
        (&["", "2"], &[b"ab"], false),
        (&["+2"], &[b"ab"], false),
        (&["18446744073709551616"], &[], false),
        (&["invalid"], &[], false),
    ];
    let mut unexpected = Vec::new();
    for stop in [
        None,
        Some(Code::H3_NO_ERROR),
        Some(Code::from(0)),
        Some(Code::from(0x1234)),
    ] {
        for &(lengths, pieces, expected) in CASES {
            let reply = Reply::Content {
                lengths,
                pieces,
                trailer_length: false,
            };
            let accepted = exchange_post(stop, reply).await.is_ok();
            if accepted != expected {
                unexpected.push((stop, lengths, pieces, accepted));
            }
        }
    }
    assert!(
        unexpected.is_empty(),
        "incorrect length decisions: {unexpected:?}"
    );
}

#[tokio::test]
async fn successful_auth_response_cannot_replace_truncated_data_with_trailers() {
    for stop in [None, Some(Code::from(0))] {
        let reply = Reply::Content {
            lengths: &[],
            pieces: &[b"ok"],
            trailer_length: true,
        };
        exchange_post(stop, reply)
            .await
            .expect_err("trailer cannot supply the message length");
        exchange_post(stop, Reply::ResetAfterHead)
            .await
            .expect_err("reset is not a complete response");
    }
}

#[tokio::test]
async fn stopped_auth_upload_preserves_the_success_response() {
    for code in [Code::from(0), Code::H3_NO_ERROR, Code::from(0x21)] {
        let head = stopped_post(code, Reply::Status(233))
            .await
            .expect("complete early authentication");
        assert_eq!(head.status().as_u16(), 233);
        assert_eq!(head.headers()[HEADER_CC_RX], "123");
    }
}

#[tokio::test]
async fn stopped_auth_upload_still_requires_the_server_status() {
    let rejected = stopped_post(Code::from(0), Reply::Status(403))
        .await
        .expect_err("denied credentials");
    assert_eq!(rejected.kind, Kind::Authentication);
    for reply in [Reply::Reset, Reply::Withheld, Reply::ResetAfterHead] {
        let failure = stopped_post(Code::H3_NO_ERROR, reply)
            .await
            .expect_err("no auth head");
        assert_eq!(failure.phase, Phase::Authentication);
    }
}

#[tokio::test]
async fn explicit_auth_stream_errors_do_not_admit_the_session() {
    for code in [
        Code::H3_REQUEST_CANCELLED,
        Code::H3_REQUEST_REJECTED,
        Code::H3_INTERNAL_ERROR,
        Code::QPACK_DECOMPRESSION_FAILED,
        Code::H3_DATAGRAM_ERROR,
    ] {
        let error = stopped_post(code, Reply::Status(233))
            .await
            .expect_err("explicit error");
        assert_eq!(error.phase, Phase::Authentication);
    }
}
