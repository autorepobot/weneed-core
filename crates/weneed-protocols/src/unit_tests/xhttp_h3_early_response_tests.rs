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
