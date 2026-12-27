// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::io::{self, Read as _};
use std::sync::Arc;
use std::time::Duration;

use super::executor::{LegacyRange, LegacyResponsePlan, SystemLegacyEntropy};
use super::session_io::{
    LegacyDownlinkCommand, LegacySessionControl, LegacyStreamOneGuard, LegacyUploadMessage,
    LegacyWriteFailure, legacy_downlink_channel, legacy_upload_channel,
};
use super::wire_and_close::{hold_stream_up_response, pump_downlink_response};
use weneed_config_adapter::{XhttpPlan, parse_native_config_json};
use weneed_reality_server_flight::CancellationToken;

#[test]
fn stream_one_guard_cancels_an_abandoned_application() {
    let control = LegacySessionControl::new();
    {
        let _guard = LegacyStreamOneGuard::new(control.clone());
        assert!(!control.is_cancelled());
    }
    assert!(control.is_cancelled());
}

#[tokio::test]
async fn response_guard_preserves_only_a_successfully_submitted_download() {
    use super::wire_and_close::LegacyRequestGuard;
    use crate::xhttp_session_registry::XhttpSessionRegistry;

    let registry = XhttpSessionRegistry::spawn(CancellationToken::new()).expect("registry");
    let app = registry.claim_legacy_application("live").expect("get");
    let guard = LegacyRequestGuard::new(app.lease.clone());
    registry.admit_packet_up("live", 0, vec![1]).await.expect("pair");
    guard.download_sent();
    assert!(!app.control.is_cancelled());
    registry.admit_packet_up("live", 1, vec![2]).await.expect("still uploading");

    let reset = registry.claim_legacy_application("reset").expect("get");
    drop(LegacyRequestGuard::new(reset.lease));
    assert!(reset.control.is_cancelled());
    assert!(!app.control.is_cancelled());
    assert_eq!(registry.session_count(), 1);
    app.lease.cancel();
    assert_eq!(registry.session_count(), 0);
}

#[test]
fn explicit_upload_eof_remains_clean_after_later_cancellation() {
    let control = LegacySessionControl::new();
    let (sender, mut upload) = legacy_upload_channel(1, &control);
    sender
        .try_send(LegacyUploadMessage::End)
        .expect("explicit EOF must fit the test channel");
    control.cancel();
    drop(sender);

    assert_eq!(upload.read(&mut [0_u8; 1]).unwrap(), 0);
    assert_eq!(upload.read(&mut [0_u8; 1]).unwrap(), 0);
}

#[test]
fn upload_channel_close_without_explicit_eof_is_an_error() {
    let control = LegacySessionControl::new();
    let (sender, mut upload) = legacy_upload_channel(1, &control);
    drop(sender);

    let error = upload.read(&mut [0_u8; 1]).unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::UnexpectedEof);
    let repeated = upload.read(&mut [0_u8; 1]).unwrap_err();
    assert_eq!(repeated.kind(), io::ErrorKind::UnexpectedEof);
}

#[tokio::test(flavor = "current_thread")]
async fn cancellation_signal_wakes_without_a_polling_timer() {
    let control = LegacySessionControl::new();
    let waiter_control = control.clone();
    let waiter = tokio::spawn(async move {
        waiter_control.cancelled().await;
    });
    tokio::task::yield_now().await;
    assert!(!waiter.is_finished());
    control.cancel();
    waiter.await.unwrap();
}

pub(super) fn native_inbound_xhttp(settings: &str) -> XhttpPlan {
    let json = format!(
        r#"{{
            "general": {{"schema": {{"major": 1, "minor": 0}}}},
            "inbound": [{{
                "tag": "server",
                "protocol": "vless",
                "listen": {{"address": "127.0.0.1", "port": 443}},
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

#[test]
fn response_plan_applies_the_official_stream_up_padding_default() {
    let default_plan = native_inbound_xhttp(r#"{"mode":"stream-up"}"#);
    assert_eq!(
        LegacyResponsePlan::from_xhttp(&default_plan).stream_up_server_secs,
        LegacyRange::new(20, 80)
    );

    let explicit_plan =
        native_inbound_xhttp(r#"{"mode":"stream-up","streamUpKeepAliveSecs":{"min":7,"max":9}}"#);
    assert_eq!(
        LegacyResponsePlan::from_xhttp(&explicit_plan).stream_up_server_secs,
        LegacyRange::new(7, 9)
    );
}

#[tokio::test(flavor = "current_thread")]
async fn hold_stream_up_response_finishes_cleanly_when_cancelled_before_padding() {
    let (client_io, server_io) = tokio::io::duplex(16 * 1024);
    let plan = LegacyResponsePlan::from_xhttp(&native_inbound_xhttp(r#"{"mode":"stream-up"}"#));
    let server_task = tokio::spawn(async move {
        let mut conn = h2::server::handshake(server_io).await.unwrap();
        let (_req, mut respond) = conn.accept().await.unwrap().unwrap();
        let mut response_stream = respond
            .send_response(
                http::Response::builder()
                    .status(http::StatusCode::OK)
                    .body(())
                    .unwrap(),
                false,
            )
            .unwrap();
        let control = LegacySessionControl::new();
        // Simulate normal session completion cancelling the stream-up hold
        // before the first keep-alive padding chunk can be sent.
        control.cancel();
        let hold = tokio::spawn(async move {
            hold_stream_up_response(
                &mut response_stream,
                (true, plan, Duration::from_millis(10)),
                Arc::new(SystemLegacyEntropy::new()),
                control.clone(),
                CancellationToken::new(),
                None,
            )
            .await
            .expect("hold POST");
            super::wire_and_close::finish_legacy_response(&mut response_stream, &control)
                .expect("end POST");
        });
        while let Some(res) = conn.accept().await {
            let _ = res;
        }
        hold.await.unwrap();
    });

    let (sender, client_conn) = h2::client::handshake(client_io).await.unwrap();
    let client_driver = tokio::spawn(async move {
        let _ = client_conn.await;
    });
    let mut ready = sender.ready().await.unwrap();
    let (response_fut, send_stream) = ready
        .send_request(
            http::Request::builder()
                .method(http::Method::POST)
                .uri("https://example.com/xhttp/session")
                .body(())
                .unwrap(),
            true,
        )
        .unwrap();
    let response = tokio::time::timeout(Duration::from_secs(5), response_fut)
        .await
        .expect("stream-up response headers timed out")
        .expect("clean stream-up cancellation during padding must not reset the H2 stream");
    assert_eq!(response.status(), http::StatusCode::OK);
    let mut body = response.into_body();
    let mut received = Vec::new();
    while let Some(chunk) = tokio::time::timeout(Duration::from_secs(5), body.data())
        .await
        .expect("stream-up response body EOF timed out")
    {
        let chunk = chunk
            .expect("clean stream-up cancellation during padding must end with clean EOF, not RST");
        received.extend_from_slice(&chunk);
    }
    assert_eq!(received, [] as [u8; 0]);
    drop((body, send_stream, ready));
    tokio::time::timeout(Duration::from_secs(5), client_driver)
        .await
        .expect("H2 client connection driver timed out")
        .unwrap();
    tokio::time::timeout(Duration::from_secs(5), server_task)
        .await
        .expect("H2 server task timed out")
        .unwrap();
}

#[tokio::test(flavor = "current_thread")]
async fn pump_downlink_response_finishes_cleanly_when_cancelled_during_send() {
    let (client_io, server_io) = tokio::io::duplex(16 * 1024);
    let control = LegacySessionControl::new();
    let (downlink_writer, downlink_receiver) = legacy_downlink_channel(4, &control);
    let server_control = control.clone();
    let server_task = tokio::spawn(async move {
        let mut conn = h2::server::handshake(server_io).await.unwrap();
        let (_req, mut respond) = conn.accept().await.unwrap().unwrap();
        let response_stream = respond
            .send_response(http::Response::builder().status(http::StatusCode::OK).body(()).unwrap(), false)
            .unwrap();
        let pump = tokio::spawn(async move {
            pump_downlink_response(
                response_stream,
                downlink_receiver,
                server_control,
                CancellationToken::new(),
                Duration::from_millis(10),
                None,
            )
            .await
            .unwrap();
        });
        while let Some(res) = conn.accept().await {
            let _ = res;
        }
        pump.await.unwrap();
    });

    // Zero initial stream window forces `send_h2_bytes` to park in `poll_capacity`.
    let (sender, client_conn) = h2::client::Builder::new()
        .initial_window_size(0)
        .handshake::<_, bytes::Bytes>(client_io)
        .await
        .unwrap();
    let client_driver = tokio::spawn(async move { let _ = client_conn.await; });
    let mut ready = sender.ready().await.unwrap();
    let request = http::Request::builder()
        .method(http::Method::GET)
        .uri("https://example.com/xhttp/session")
        .body(())
        .unwrap();
    let (response_fut, send_stream) = ready.send_request(request, true).unwrap();
    let response = tokio::time::timeout(Duration::from_secs(5), response_fut)
        .await
        .expect("downlink response headers timed out")
        .expect("clean downlink cancellation during send must not reset the H2 stream");
    assert_eq!(response.status(), http::StatusCode::OK);

    let (completed_tx, mut completed_rx) = tokio::sync::oneshot::channel();
    let super::session_io::LegacyDownlinkSink::H2(downlink_sender) = &downlink_writer.sink else {
        panic!("expected H2 downlink sink");
    };
    downlink_sender
        .sender
        .send(LegacyDownlinkCommand {
            bytes: bytes::Bytes::from_static(b"blocked-by-zero-window"),
            completed: completed_tx,
        })
        .await
        .unwrap();
    tokio::task::yield_now().await;
    assert!(completed_rx.try_recv().is_err(), "write must remain parked at zero window");

    control.cancel();
    let write_outcome = tokio::time::timeout(Duration::from_secs(5), completed_rx)
        .await
        .expect("cancelled downlink command completion timed out")
        .unwrap();
    assert_eq!(write_outcome, Err(LegacyWriteFailure::Cancelled));

    let mut body = response.into_body();
    let mut received = Vec::new();
    while let Some(chunk) = tokio::time::timeout(Duration::from_secs(5), body.data())
        .await
        .expect("downlink response body EOF timed out")
    {
        let chunk = chunk.expect("clean cancellation during send must end with EOF, not RST");
        received.extend_from_slice(&chunk);
    }
    assert_eq!(received, [] as [u8; 0]);
    drop((downlink_writer, body, send_stream, ready));
    tokio::time::timeout(Duration::from_secs(5), client_driver).await.unwrap().unwrap();
    tokio::time::timeout(Duration::from_secs(5), server_task).await.unwrap().unwrap();
}
