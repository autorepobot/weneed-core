// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! A client WS Close forbids new response data. An outstanding header must still fail.

use super::VmessServerWriteHalf;
use crate::hooks::BoxedAsyncIo;
use crate::ws_transport::{WsOptions, client_upgrade, server_upgrade, shared_with_maintenance};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _, DuplexStream};
use weneed_reality_server_flight::CancellationToken;
use weneed_vmess_wire::{BodyOptions, Command, ParsedServerRequest, Security, ServerSession};

const BOUND: Duration = Duration::from_secs(30);

fn options() -> WsOptions {
    WsOptions {
        host: "loopback.test".into(),
        max_early_data: 0,
        close_timeout: BOUND,
        ..WsOptions::default()
    }
}

async fn run_server(io: DuplexStream, header_sent: bool) {
    let carrier: Box<dyn BoxedAsyncIo> = Box::new(io);
    let ws = server_upgrade(
        carrier,
        options(),
        Instant::now() + BOUND,
        CancellationToken::new(),
    )
    .await
    .expect("server upgrade");
    let (mut shared, mut maintenance) = shared_with_maintenance(ws);
    let request = ParsedServerRequest {
        request_key: [0x11; 16],
        request_iv: [0x22; 16],
        response_header_v: 0x33,
        wire_option: 1,
        security: Security::Aes128Gcm,
        command: Command::Tcp,
        destination: None,
        body_options: BodyOptions::default(),
    };
    let (header, _, encoder) = ServerSession::into_parts(&request).expect("VMess response");
    let end = super::ResponseEnd::WebSocket(maintenance.peer_close());
    let mut writer = VmessServerWriteHalf::new(shared.clone(), encoder, header, end);
    if header_sent {
        writer.flush().await.expect("initial response header");
    }
    assert_eq!(
        shared
            .read(&mut [0; 1])
            .await
            .expect("observe client Close"),
        0
    );
    if header_sent {
        writer
            .shutdown()
            .await
            .expect("peer-initiated response shutdown");
        writer.shutdown().await.expect("idempotent shutdown");
    } else {
        let err = writer
            .shutdown()
            .await
            .expect_err("pending header cannot be discarded");
        assert_eq!(err.kind(), std::io::ErrorKind::BrokenPipe);
    }
    let closure = maintenance.join_retirement().await.into_snapshot();
    assert!(closure.protocol_closed_at.is_some() && closure.peer_close.is_some());
    assert!(closure.retired_at.is_some());
}

async fn run_client(io: DuplexStream, header_sent: bool) {
    let mut client = client_upgrade(
        io,
        options(),
        Instant::now() + BOUND,
        CancellationToken::new(),
    )
    .await
    .expect("client upgrade");
    if header_sent {
        let mut data = [0; 38];
        client.read_exact(&mut data).await.expect("read response");
    }
    client
        .shutdown()
        .await
        .expect("client initiates WebSocket close");
    let snapshot = client.closure_snapshot();
    assert!(snapshot.peer_close.is_some());
    assert_eq!(snapshot.post_close_bytes, 0);
}

async fn check(header_sent: bool) {
    tokio::time::timeout(BOUND, async {
        let (client, server) = tokio::io::duplex(16384);
        tokio::join!(
            run_client(client, header_sent),
            run_server(server, header_sent)
        );
    })
    .await
    .expect("bounded WebSocket close");
}

#[tokio::test]
async fn client_close_after_response_header_prevents_new_vmess_frames() {
    check(true).await;
}

#[tokio::test]
async fn client_close_does_not_discard_a_pending_response_header() {
    check(false).await;
}
