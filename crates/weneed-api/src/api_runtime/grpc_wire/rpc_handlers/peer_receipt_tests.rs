// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Exercise the existing gRPC response framing without allocating a new RPC path.
//! Peer request names and Protobuf message layouts are not part of this fixture.
use super::{
    GRPC_OK, encode_proto_string_msg, send_grpc_error, send_grpc_unary_ok, unwrap_single_grpc_frame,
};
use crate::api_runtime::handlers::peer_receipts;
use crate::inbound_accounts::InboundAccountError;
use http::StatusCode;
use std::time::Duration;

async fn round_trip(error: Option<InboundAccountError>, expected: &'static str) {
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
        if let Some(error) = error {
            let (_, status, message) = peer_receipts::failure(&error);
            send_grpc_error(&mut reply, status, &message);
        } else {
            let body = peer_receipts::kick(17, false, "wg-local", "wireguard", "test-account", 80);
            send_grpc_unary_ok(&mut reply, &encode_proto_string_msg(1, &body));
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
        let fields = super::decode_proto_fields(proto).expect("existing envelope");
        let [(1, super::ProtoField::Len(text))] = fields.as_slice() else {
            panic!("expected one JSON field");
        };
        let result: serde_json::Value = serde_json::from_slice(text).expect("JSON body");
        assert_eq!(result["kickedSessions"], 80);
        assert_eq!(result["configGen"], 17);
        assert_eq!(result["hasRuntimeMutations"], false);
    } else {
        assert_eq!(response.headers()["grpc-status"], expected);
        if matches!(expected, "2" | "4") {
            let detail = response.headers()["grpc-message"]
                .to_str()
                .expect("safe message");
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
    use InboundAccountError as Error;
    for (error, expected) in [
        (None, GRPC_OK),
        (Some(Error::DeviceBusy), "8"),
        (Some(Error::DeviceUnavailable), "14"),
        (Some(Error::DeviceRejected("peer unavailable".into())), "9"),
        (Some(Error::DeviceTimedOut), "4"),
        (Some(Error::DeviceReceiptLost), "2"),
        (Some(Error::PeerOwnerChanged), "10"),
        (Some(Error::Validation("bad input".into())), "3"),
    ] {
        tokio::time::timeout(Duration::from_secs(20), round_trip(error, expected))
            .await
            .expect("response and driver shutdown");
    }
}
