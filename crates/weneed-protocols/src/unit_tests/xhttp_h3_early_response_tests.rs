// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::{Reader, RequestStream, Sender, Trace, finish_get};
use crate::vless_raw_state::{VlessRawFailure, VlessRawFailureKind, VlessRawPhase};
use bytes::Bytes;
use http::{Request, Response, StatusCode};
use rustls::pki_types::{CertificateDer, PrivatePkcs8KeyDer};
use std::net::Ipv4Addr;
use std::time::Duration;
use tokio::io::AsyncReadExt as _;
use weneed_h3_transport::{
    client::start_http3,
    endpoint::STEP_TIMEOUT,
    h3::{
        self,
        error::{Code, StreamError},
    },
    h3_quinn, tls,
};

type ServerStream = h3::server::RequestStream<h3_quinn::BidiStream<Bytes>, Bytes>;
const TRACE: Trace = Trace {
    id: None,
    mode: "packet-up",
    local_port: 0,
    connection: 0,
};

struct Peer {
    client: quinn::Connection,
    sender: Sender,
    server: h3::server::Connection<h3_quinn::Connection, Bytes>,
}

fn pending_post(upload: super::WriteState) -> super::ClientIo {
    super::ClientIo {
        session: crate::vless_raw_io::XhttpSessionMetadata::new(
            weneed_xhttp::xhttp_client_request::XhttpClientMode::StreamUp, "exchange", None,
        ),
        download: Reader::new(super::ReadState::End),
        download_finished: false,
        response_close: super::FinalResponse::default(),
        upload,
        post: super::PostResponse::Pending(Box::pin(std::future::pending()), std::sync::Arc::default()),
        flights: None,
        primary: None,
        download_parent: None,
    }
}

#[tokio::test(start_paused = true)]
async fn failed_upload_never_changes_into_a_successful_shutdown_or_response_timeout() {
    use std::io::{Error, ErrorKind};
    use tokio::io::AsyncWriteExt as _;
    let mut stream = pending_post(super::WriteState::Busy(Box::pin(async {
        Err(Error::new(ErrorKind::BrokenPipe, "upload lost before FIN"))
    })));
    let first = stream.flush().await.expect_err("upload failure");
    assert_eq!(first.kind(), ErrorKind::BrokenPipe);
    let retry = stream.shutdown().await.expect_err("failure must persist");
    assert_eq!(retry.to_string(), first.to_string());
    let eof = stream.read(&mut [0]).await.expect_err("no final response deadline after failure");
    assert_eq!(eof.kind(), ErrorKind::BrokenPipe);
    assert_eq!(eof.to_string(), first.to_string());
}

#[cfg(feature = "udp-relay")]
#[tokio::test(start_paused = true)]
async fn full_datagram_close_requires_the_split_quic_reply() {
    use tokio::io::AsyncWriteExt as _;
    let mut stream = pending_post(super::WriteState::Closed);
    let end = crate::CancellationToken::new();
    stream.session.datagram_close = Some(end.clone());
    stream.shutdown().await.expect("directional finish");
    end.cancel();
    for _ in 0..2 {
        assert_eq!(stream.shutdown().await.expect_err("POST never finished").kind(),
            std::io::ErrorKind::TimedOut);
    }
}

async fn with_peer(test: impl AsyncFnOnce(Peer)) {
    tokio::time::timeout(STEP_TIMEOUT, async {
        let cert = rcgen::generate_simple_self_signed(vec!["h3.test".to_owned()]).unwrap();
        let leaf = CertificateDer::from(cert.cert);
        let key = PrivatePkcs8KeyDer::from(cert.signing_key.serialize_der());
        let mut roots = rustls::RootCertStore::empty();
        roots.add(leaf.clone()).unwrap();
        let addr = (Ipv4Addr::LOCALHOST, 0).into();
        let listener =
            quinn::Endpoint::server(tls::server_config(vec![leaf], key.into()).unwrap(), addr)
                .unwrap();
        let endpoint = quinn::Endpoint::client(addr).unwrap();
        let dial = endpoint
            .connect_with(
                tls::client_config(roots).unwrap(),
                listener.local_addr().unwrap(),
                "h3.test",
            )
            .unwrap();
        let (client, server) = tokio::join!(dial, async { listener.accept().await.unwrap().await });
        let client = client.unwrap();
        let (_driver, sender) = start_http3(&client).await.unwrap();
        let server = h3::server::builder()
            .build(h3_quinn::Connection::new(server.unwrap()))
            .await
            .unwrap();
        let peer = Peer {
            client,
            sender,
            server,
        };
        test(peer).await;
    })
    .await
    .expect("H3 early response exchange stalled");
}

impl Peer {
    async fn stopped_get(&mut self, code: Code) -> (RequestStream, ServerStream) {
        // Match StreamReservation::h3_sender: a fresh clone can send GREASE even
        // on a reused connection. Only one request is outstanding at a time.
        let request = Request::get("https://h3.test/download").body(()).unwrap();
        let stream = self.sender.clone().send_request(request).await.unwrap();
        let incoming = self.server.accept().await.unwrap().unwrap();
        let (request, mut response) = incoming.resolve_request().await.unwrap();
        assert_eq!(request.method(), http::Method::GET);
        let before = self.client.stats().frame_rx.stop_sending;
        response.stop_sending(code);
        // Synchronize on the observed QUIC frame, not a guessed round trip.
        while self.client.stats().frame_rx.stop_sending == before {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
        (stream, response)
    }
}

#[cfg(feature = "udp-relay")]
#[tokio::test]
async fn a_quic_datagram_close_withdraws_only_get_and_waits_for_post_fin() {
    use tokio::io::AsyncWriteExt as _;
    use super::{PostResponse, StreamUpload, Upload, WriteState};

    with_peer(async |mut peer| {
        let mut sender = peer.sender.clone();
        let get = sender.send_request(Request::get("https://h3.test/s").body(()).expect("GET"))
            .await.expect("open GET");
        let get = finish_get(get).await.expect("submit GET");
        let (_, mut reply) = peer.server.accept().await.expect("accept GET")
            .expect("incoming GET").resolve_request().await.expect("read GET");
        reply.send_response(Response::new(())).await.expect("GET status");
        let post = sender.send_request(Request::post("https://h3.test/s").body(()).expect("POST"))
            .await.expect("open POST");
        let (_, mut ack) = peer.server.accept().await.expect("accept POST")
            .expect("incoming POST").resolve_request().await.expect("read POST");
        let (upload, receive) = StreamUpload::split(post, TRACE);
        let mut io = pending_post(WriteState::Ready(Upload::Stream(Box::new(upload))));
        io.download = Reader::h3(get, TRACE, "download");
        io.post = PostResponse::Pending(
            Box::pin(super::drain_upload_response(receive, TRACE, "stream-post")),
            std::sync::Arc::default(),
        );
        let signal = crate::CancellationToken::new();
        io.session.datagram_close = Some(signal.clone());
        io.write_all(b"last").await.expect("payload");
        io.shutdown().await.expect("directional FIN");
        let mut request_bytes = Vec::new();
        while let Some(mut chunk) = ack.recv_data().await.expect("POST data and FIN") {
            use bytes::Buf as _;
            request_bytes.extend_from_slice(&chunk.copy_to_bytes(chunk.remaining()));
        }
        assert_eq!(request_bytes, b"last");
        ack.send_response(Response::new(())).await.expect("POST headers");
        reply.send_data(Bytes::from_static(b"L")).await.expect("late GET data");
        assert_eq!(io.read_u8().await.expect("GET still open"), b'L');
        signal.cancel();
        let mut close = Box::pin(io.shutdown());
        tokio::select! {
            biased;
            result = &mut close => panic!("closed before POST FIN: {result:?}"),
            result = ack.stopped() => panic!("POST aborted before confirmation: {result:?}"),
            result = reply.stopped() => assert!(result.expect("GET stream").is_some()),
        }
        ack.finish().await.expect("POST FIN still writable");
        close.await.expect("acknowledgement observed");
        io.shutdown().await.expect("idempotent close");
    }).await;
}

#[tokio::test]
async fn stopped_get_preserves_early_body_and_typed_http_errors_on_reuse() {
    with_peer(async |mut peer| {
        for (code, status) in [
            (Code::H3_NO_ERROR, StatusCode::OK),
            (Code::H3_NO_ERROR, StatusCode::FORBIDDEN),
            (Code::H3_NO_ERROR, StatusCode::BAD_GATEWAY),
            (Code::from(0), StatusCode::OK),
            (Code::from(0x21), StatusCode::FORBIDDEN),
            (Code::from(0x1234), StatusCode::BAD_GATEWAY),
        ] {
            let (stream, mut response) = peer.stopped_get(code).await;
            let head = Response::builder().status(status).body(()).unwrap();
            response.send_response(head).await.unwrap();
            response
                .send_data(Bytes::from_static(b"downlink"))
                .await
                .unwrap();
            response.finish().await.unwrap();
            let recv = finish_get(stream).await.unwrap();
            let mut reader = Reader::h3(recv, TRACE, "download");
            let mut body = Vec::new();
            let result = reader.read_to_end(&mut body).await;
            if status == StatusCode::OK {
                assert_eq!(result.unwrap(), b"downlink".len());
                assert_eq!(body, b"downlink");
            } else {
                let failure =
                    VlessRawFailure::io(VlessRawPhase::ResponseHeader, &result.unwrap_err());
                assert_eq!(
                    failure.kind,
                    VlessRawFailureKind::XhttpH3Status(status.as_u16())
                );
                assert_eq!(body, b"");
                let retry = reader.read(&mut [0; 1]).await.expect_err("failed GET stays failed");
                assert_eq!(
                    VlessRawFailure::io(VlessRawPhase::ResponseHeader, &retry).kind,
                    VlessRawFailureKind::XhttpH3Status(status.as_u16())
                );
            }
        }
    })
    .await;
}

#[tokio::test]
async fn stopped_get_propagates_explicit_request_and_protocol_errors() {
    with_peer(async |mut peer| {
        for reason in [
            Code::H3_REQUEST_CANCELLED,
            Code::H3_REQUEST_REJECTED,
            Code::H3_INTERNAL_ERROR,
            Code::H3_DATAGRAM_ERROR,
            Code::QPACK_DECOMPRESSION_FAILED,
        ] {
            let (stream, _response) = peer.stopped_get(reason).await;
            let Err(error) = finish_get(stream).await else {
                panic!("lost remote error {reason}");
            };
            assert!(
                matches!(
                    error.get_ref().and_then(|e| e.downcast_ref::<StreamError>()),
                    Some(StreamError::RemoteTerminate { code, .. }) if *code == reason
                ),
                "{error:?}"
            );
        }
    })
    .await;
}

#[tokio::test]
async fn get_finish_propagates_connection_close_even_with_no_error() {
    with_peer(async |peer| {
        let request = Request::get("https://h3.test/download").body(()).unwrap();
        let stream = peer.sender.clone().send_request(request).await.unwrap();
        // Dropping the server sends a connection-level H3_NO_ERROR.
        drop(peer.server);
        assert!(matches!(
            peer.client.closed().await,
            quinn::ConnectionError::ApplicationClosed(close)
                if close.error_code.into_inner() == Code::H3_NO_ERROR.value()
        ));
        let Err(error) = finish_get(stream).await else {
            panic!("a connection close cannot preserve a response stream");
        };
        assert!(
            matches!(
                error
                    .get_ref()
                    .and_then(|e| e.downcast_ref::<StreamError>()),
                Some(StreamError::ConnectionError { .. })
            ),
            "{error:?}"
        );
    })
    .await;
}

#[tokio::test]
async fn body_reset_after_delivery_stays_an_error_when_read_again() {
    with_peer(async |mut peer| {
        let (stream, mut response) = peer.stopped_get(Code::H3_NO_ERROR).await;
        let mut reader = Reader::h3(finish_get(stream).await.expect("GET end"), TRACE, "download");
        response.send_response(Response::new(())).await.expect("response");
        response.send_data(Bytes::from_static(b"first")).await.expect("body prefix");
        let mut prefix = [0; 5];
        reader.read_exact(&mut prefix).await.expect("delivered prefix");
        assert_eq!(&prefix, b"first");

        // Observe the prefix before resetting, so the reset tests the body
        // state independently of QUIC packet arrival order.
        response.stop_stream(Code::H3_REQUEST_CANCELLED);
        let error = reader.read_u8().await.expect_err("response was cancelled");
        assert!(matches!(
            error.get_ref().and_then(|cause| cause.downcast_ref::<StreamError>()),
            Some(StreamError::RemoteTerminate { code: Code::H3_REQUEST_CANCELLED, .. })
        ), "{error:?}");
        for _ in 0..2 {
            assert_eq!(reader.read_u8().await.expect_err("body reset became EOF").kind(), error.kind());
        }
    }).await;
}

#[tokio::test]
async fn stopped_get_keeps_response_reset_and_deadline_observable() {
    with_peer(async |mut peer| {
        let (stream, mut response) = peer.stopped_get(Code::H3_NO_ERROR).await;
        let mut reader = Reader::h3(finish_get(stream).await.unwrap(), TRACE, "download");
        response.stop_stream(Code::H3_NO_ERROR);
        let error = reader.read_u8().await.unwrap_err();
        assert_eq!(
            reader.read(&mut [0; 1]).await.expect_err("reset stays failed").kind(),
            error.kind()
        );
        assert!(
            matches!(
                error
                    .get_ref()
                    .and_then(|e| e.downcast_ref::<StreamError>()),
                Some(StreamError::RemoteTerminate {
                    code: Code::H3_NO_ERROR,
                    ..
                })
            ),
            "{error:?}"
        );

        // Withhold HEADERS. Finishing the GET must leave the caller in control
        // of its response deadline and dropping the read half must cancel it.
        let (stream, response) = peer.stopped_get(Code::H3_NO_ERROR).await;
        let mut reader = Reader::h3(finish_get(stream).await.unwrap(), TRACE, "download");
        assert!(
            tokio::time::timeout(Duration::from_millis(10), reader.read_u8())
                .await
                .is_err()
        );
        drop(reader);
        assert!(response.stopped().await.unwrap().is_some());
    })
    .await;
}
