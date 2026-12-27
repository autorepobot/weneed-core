// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::sync::Arc;
use std::time::Duration;
use std::{io::Read, io::Write, net::Ipv4Addr, net::SocketAddr, net::SocketAddrV4};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use weneed_config_adapter::{XhttpPlan, parse_native_config_json};

use super::*;
use weneed_stream_transport::http1::{
    H1BodyFraming, H1CodecLimits, H1HeadDecode, H1ResponseHead, decode_h1_response_head,
};
use crate::xhttp_h1_server::{
    H1ServerConnectionEnd, H1ServerPolicy, H1ServerTimeouts, serve_h1_connection,
};
fn server_policy() -> H1ServerPolicy {
    H1ServerPolicy::new(
        1,
        8,
        H1ServerTimeouts::new(
            Duration::from_secs(1),
            Duration::from_secs(1),
            Duration::from_secs(5),
            Duration::from_secs(1),
            Duration::from_secs(1),
            Duration::from_secs(1),
        )
        .unwrap(),
        H1CodecLimits::default(),
    )
    .unwrap()
}

fn response_heads(mut bytes: &[u8]) -> Vec<H1ResponseHead> {
    let mut heads = Vec::new();
    while !bytes.is_empty() {
        let H1HeadDecode::Complete { head, consumed } =
            decode_h1_response_head(bytes, "POST", H1CodecLimits::default()).unwrap()
        else {
            panic!("response head was incomplete");
        };
        let body_length = match head.framing() {
            H1BodyFraming::None => 0,
            H1BodyFraming::ContentLength(length) => length,
            other => panic!("unexpected response framing: {other:?}"),
        };
        bytes = &bytes[consumed + body_length..];
        heads.push(head);
    }
    heads
}

fn header<'a>(head: &'a H1ResponseHead, name: &str) -> Option<&'a [u8]> {
    head.headers()
        .iter()
        .find(|header| header.name().eq_ignore_ascii_case(name))
        .map(H1Header::value)
}

fn native_inbound_xhttp(settings: &str) -> XhttpPlan {
    let json = format!(
        r#"{{
            "general": {{"schema": {{"major": 1, "minor": 0}}}},
            "inbound": [{{
                "tag": "server",
                "protocol": "vless",
                "listen": {{"address": "127.0.0.1", "port": 8080}},
                "settings": {{"users": [{{"uuid": "00112233-4455-6677-8899-aabbccddeeff"}}]}},
                "transport": {{"type": "xhttp", "settings": {settings}}},
                "security": {{"type": "none"}}
            }}],
            "outbound": [{{"tag": "direct", "protocol": "direct"}}],
            "route": {{"final": "direct"}}
        }}"#
    );
    let core = parse_native_config_json(&json).unwrap();
    core.inbounds()[0].stream().unwrap().xhttp().unwrap().clone()
}

#[tokio::test(flavor = "current_thread")]
async fn dropping_a_get_before_ready_rejects_its_unclaimed_post() {
    use crate::xhttp_h2_legacy::XhttpH2LegacyApplicationUpload;
    let plan = native_inbound_xhttp(r#"{"path":"/xhttp/","mode":"packet-up"}"#);
    let router = XhttpH1PacketApplicationRouter::spawn(&plan, CancellationToken::new())
        .expect("packet router");
    let (app, _) = XhttpH2LegacyApplication::for_test(bytes::Bytes::from_static(b"body"));
    let (upload, _writer, _original) = app.into_duplex().into_parts();
    let XhttpH2LegacyApplicationUpload::Direct(reader) = upload else {
        panic!("the test fixture must expose a direct reader");
    };
    let lease = router.application.registry().register_stream_up("paired", reader).expect("POST");
    lease.mark_stream_up_payload();
    #[cfg(feature = "transport-xhttp")]
    lease.control().upload_boundary().record_request_end(4);
    let response = router.route_legacy_stream_down("paired", HeaderMap::new(), None);
    assert!(!lease.control().is_cancelled());
    drop(response);
    assert!(lease.control().is_cancelled());
    assert!(lease.control().error_termination(), "unclaimed POST was accepted");
    assert!(router.take_ready_vless_application().expect("queue").is_none());
}

#[tokio::test(flavor = "current_thread")]
async fn h1_packet_router_rejects_duplicate_and_conflict_sequences() {
    let plan = native_inbound_xhttp(
        r#"{
            "path":"/xhttp/", "mode":"packet-up",
            "placement":{"uplinkData":{"in":"body"}},
            "limits":{"maxEachPostBytes":32,"maxBufferedPosts":2}
        }"#,
    );
    let cancellation = CancellationToken::new();
    let router = XhttpH1PacketApplicationRouter::spawn(&plan, cancellation.clone()).unwrap();
    let (mut client, server) = tokio::io::duplex(8 * 1_024);
    let serving = tokio::spawn(serve_h1_connection(
        server,
        Arc::new(router.clone()),
        CancellationToken::new(),
        CancellationToken::new(),
        server_policy(),
    ));

    client
        .write_all(
            b"POST /xhttp/session/0 HTTP/1.1\r\nHost: example.com\r\nContent-Length: 4\r\n\r\nsame\
POST /xhttp/session/0 HTTP/1.1\r\nHost: example.com\r\nContent-Length: 4\r\n\r\nsame\
POST /xhttp/session/0 HTTP/1.1\r\nHost: example.com\r\nContent-Length: 9\r\nConnection: close\r\n\r\ndifferent",
        )
        .await
        .unwrap();
    client.shutdown().await.unwrap();
    let mut response = Vec::new();
    client.read_to_end(&mut response).await.unwrap();
    let report = serving.await.unwrap();
    let heads = response_heads(&response);

    assert_eq!(
        heads.iter().map(H1ResponseHead::status).collect::<Vec<_>>(),
        [200, 409, 409]
    );
    assert_eq!(header(&heads[0], "cache-control"), Some(&b"no-store"[..]));
    assert_eq!(report.end(), H1ServerConnectionEnd::RequestClose);
    assert_eq!(report.requests(), 3);
    assert_eq!(router.session_count(), 1);
    router.close();
    cancellation.cancel();
    assert_eq!(router.session_count(), 0);
}

#[tokio::test(flavor = "current_thread")]
async fn h1_packet_router_preserves_header_payload_rules_and_statuses() {
    let plan = native_inbound_xhttp(
        r#"{
            "path":"/xhttp/", "mode":"packet-up",
            "placement":{"uplinkData":{"in":"header","key":"X-Data"}},
            "limits":{"maxEachPostBytes":4,"maxBufferedPosts":2}
        }"#,
    );
    let cancellation = CancellationToken::new();
    let router = XhttpH1PacketApplicationRouter::spawn(&plan, cancellation.clone()).unwrap();
    let (mut client, server) = tokio::io::duplex(8 * 1_024);
    let serving = tokio::spawn(serve_h1_connection(
        server,
        Arc::new(router.clone()),
        CancellationToken::new(),
        CancellationToken::new(),
        server_policy(),
    ));

    client
        .write_all(
            b"POST /wrong/session/0 HTTP/1.1\r\nHost: example.com\r\nContent-Length: 0\r\n\r\n\
POST /xhttp/session/0 HTTP/1.1\r\nHost: example.com\r\nX-Data-0: %\r\nContent-Length: 0\r\n\r\n\
POST /xhttp/session/0 HTTP/1.1\r\nHost: example.com\r\nX-Data-0: cGFydA\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
        )
        .await
        .unwrap();
    client.shutdown().await.unwrap();
    let mut response = Vec::new();
    client.read_to_end(&mut response).await.unwrap();
    let report = serving.await.unwrap();
    let heads = response_heads(&response);

    assert_eq!(
        heads.iter().map(H1ResponseHead::status).collect::<Vec<_>>(),
        [404, 400, 200]
    );
    assert_eq!(header(&heads[2], "cache-control"), Some(&b"no-store"[..]));
    assert_eq!(report.end(), H1ServerConnectionEnd::RequestClose);
    assert_eq!(router.session_count(), 1);
    router.close();
    cancellation.cancel();
}

#[test]
fn h1_packet_router_rejects_unsupported_mode_and_missing_runtime() {
    let auto = native_inbound_xhttp(r#"{"path":"/xhttp/","mode":"auto"}"#);
    assert_eq!(
        XhttpH1PacketApplicationRouter::spawn(&auto, CancellationToken::new()).unwrap_err(),
        XhttpH1ApplicationRouterBuildError::UnsupportedMode
    );

    let packet = native_inbound_xhttp(r#"{"path":"/xhttp/","mode":"packet-up"}"#);
    assert_eq!(
        XhttpH1PacketApplicationRouter::spawn(&packet, CancellationToken::new()).unwrap_err(),
        XhttpH1ApplicationRouterBuildError::RuntimeUnavailable
    );
}

#[test]
fn owned_tcp_endpoint_closes_transport_and_application_state_to_zero() {
    let plan = native_inbound_xhttp(
        r#"{
            "path":"/xhttp/", "mode":"packet-up",
            "placement":{"uplinkData":{"in":"body"}},
            "limits":{"maxEachPostBytes":32,"maxBufferedPosts":2}
        }"#,
    );
    let endpoint = XhttpH1PacketApplicationRouter::spawn_endpoint(
        SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0)),
        &plan,
        server_policy(),
    )
    .unwrap();
    let mut client = std::net::TcpStream::connect(endpoint.local_address()).unwrap();
    client
        .write_all(
            b"POST /xhttp/session/0 HTTP/1.1\r\nHost: example.com\r\nContent-Length: 7\r\nConnection: close\r\n\r\npayload",
        )
        .unwrap();
    let mut response = Vec::new();
    client.read_to_end(&mut response).unwrap();
    let heads = response_heads(&response);

    assert_eq!(heads.len(), 1);
    assert_eq!(heads[0].status(), 200);
    assert_eq!(endpoint.session_count(), 1);

    let report = endpoint.shutdown().unwrap();
    assert_eq!(report.live_sessions(), 0);
    let terminal = report.transport().snapshot();
    assert_eq!(terminal.live_workers(), 0);
    assert_eq!(terminal.live_connections(), 0);
    assert_eq!(terminal.live_requests(), 0);
}
