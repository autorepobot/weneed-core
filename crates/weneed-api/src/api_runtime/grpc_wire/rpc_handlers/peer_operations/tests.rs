// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Exercise typed results and errors over an actual HTTP/2 response stream.
use super::super::{GRPC_OK, decode_proto_fields, send_grpc_unary_ok, unwrap_single_grpc_frame};
use super::{Answer, Progress, ProtoField, RpcError, WriteError, output};
use crate::api_runtime::operations::{Failure, PeerDetails, PeerResult};
use http::StatusCode;
use std::time::Duration;

async fn round_trip(
    progress: Result<Progress, WriteError>,
    expected: &'static str,
    accepted: Option<bool>,
) {
    let (client_io, server_io) = tokio::io::duplex(4096);
    let (outbound, inbound) = tokio::join!(
        h2::client::handshake(client_io),
        h2::server::handshake(server_io)
    );
    let (client, driver) = outbound.expect("client handshake");
    let mut server = inbound.expect("server handshake");
    let driver = tokio::spawn(driver);
    let server = tokio::spawn(async move {
        let (_, mut reply) = server
            .accept()
            .await
            .expect("one request")
            .expect("request");
        match progress.and_then(output::progress) {
            Ok(body) => send_grpc_unary_ok(&mut reply, &body),
            Err(error) => {
                let head = RpcError::Write(error)
                    .into_response(
                        http::Response::builder().header("content-type", "application/grpc+proto"),
                    )
                    .body(())
                    .expect("static error headers");
                drop(
                    reply
                        .send_response(head, true)
                        .expect("deliver error metadata"),
                );
            }
        }
        drop(reply);
        assert!(
            server.accept().await.is_none(),
            "unexpected additional request"
        );
    });
    let mut client = client.ready().await.expect("ready");
    let request = http::Request::post("https://localhost/")
        .body(())
        .expect("request headers");
    let (response, stream) = client.send_request(request, true).expect("local request");
    let response = response.await.expect("reply");
    assert_eq!(response.status(), StatusCode::OK);
    if expected == GRPC_OK {
        let mut body = response.into_body();
        let mut data = Vec::new();
        while let Some(frame) = body.data().await {
            data.extend_from_slice(&frame.expect("gRPC response DATA"));
        }
        let trailers = body.trailers().await.expect("trailers").expect("status");
        assert_eq!(trailers["grpc-status"], GRPC_OK);
        let proto = unwrap_single_grpc_frame(&data).expect("complete message");
        let fields = decode_proto_fields(proto).expect("typed receipt");
        let result = fields
            .iter()
            .find_map(|(number, value)| {
                assert_ne!(*number, 1, "removed result wrapper");
                match (number, value) {
                    (4, ProtoField::Len(data)) => Some(*data),
                    _ => None,
                }
            })
            .expect("confirmed outcome");
        let values = decode_proto_fields(result).expect("outcome fields");
        let number = |tag| {
            values.iter().find_map(|(key, value)| match value {
                ProtoField::Varint(value) if *key == tag => Some(*value),
                _ => None,
            })
        };
        assert_eq!(number(6), Some(80));
        assert_eq!(number(1), Some(17));
        assert_eq!(number(2), Some(0));
    } else {
        assert_eq!(response.headers()["grpc-status"], expected);
        let metadata = response.headers();
        assert!(metadata.contains_key("weneed-error-code"));
        assert!(metadata.contains_key("weneed-retry-hint"));
        assert_eq!(
            metadata
                .get("weneed-accepted")
                .map(http::HeaderValue::as_bytes),
            accepted.map(|yes| if yes {
                b"true".as_slice()
            } else {
                b"false".as_slice()
            })
        );
        if expected == "2" {
            let detail = metadata["grpc-message"].to_str().expect("safe message");
            assert!(detail.contains("unknown"), "{detail}");
        }
        let mut body = response.into_body();
        assert!(
            body.data().await.is_none(),
            "a failed command emitted a success body"
        );
    }
    drop((stream, client));
    driver.await.expect("client task").expect("client finished");
    server.await.expect("server finished");
}

#[tokio::test]
async fn peer_receipt_projection_preserves_status_and_first_cancellation_count() {
    let confirmed = Answer::Success {
        account: "test-account".into(),
        version: 17,
        dirty: false,
        kicked: 80,
        result: PeerResult::new("wg-local".into(), "wireguard", PeerDetails::Kicked),
    };
    let completed = |answer: Answer| Ok(Progress::Finished(answer.into()));
    let refused = |reason| completed(Answer::Refused(reason));
    for (response, expected, accepted) in [
        (completed(confirmed), GRPC_OK, None),
        (refused(Failure::Busy), "8", Some(true)),
        (refused(Failure::Unavailable), "14", Some(true)),
        (
            refused(Failure::Rejected("peer unavailable")),
            "9",
            Some(true),
        ),
        (completed(Answer::Lost), "2", Some(true)),
        (refused(Failure::Superseded), "10", Some(true)),
        (Err(WriteError::invalid("bad input")), "3", Some(false)),
        (Err(WriteError::result_unavailable()), "13", Some(true)),
        (Err(super::Problem::Forbidden.into()), "7", None),
    ] {
        tokio::time::timeout(
            Duration::from_secs(20),
            round_trip(response, expected, accepted),
        )
        .await
        .expect("response and driver shutdown");
    }
}

#[test]
fn pending_is_a_normal_response_without_a_success_payload() {
    let body = output::progress(Progress::InFlight).expect("accepted and pending");
    let fields = decode_proto_fields(&body).expect("pending receipt");
    assert!(
        fields
            .iter()
            .any(|(id, value)| { *id == 2 && matches!(value, ProtoField::Len(b"pending")) })
    );
    assert!(fields.iter().all(|(id, _)| !matches!(id, 1 | 4)));
}

#[test]
fn published_peer_service_declares_the_six_registered_calls() {
    let schema = include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/proto/weneed/api/v1/management.proto"
    ));
    assert!(
        schema
            .lines()
            .any(|line| line.trim() == "package weneed.api.v1;")
    );
    assert!(
        schema
            .lines()
            .any(|line| line.trim() == "service ManagementService {")
    );
    let mut methods = std::collections::BTreeSet::new();
    for rpc in schema
        .lines()
        .filter_map(|line| line.trim().strip_prefix("rpc "))
    {
        let (method, _) = rpc.split_once('(').expect("RPC declaration");
        assert!(methods.insert(method));
        assert!(
            super::Operation::from_path(&format!("/weneed.api.v1.ManagementService/{method}"))
                .is_some()
        );
    }
    assert_eq!(methods.len(), 6);
}
