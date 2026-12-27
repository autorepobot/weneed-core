// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Close ordering for authenticated `VMess` streams over WebSocket.

use super::{RESPONSE_PLAINTEXT, response_wire, session};
use crate::native_socks_transport::{
    NativeSocksRead, NativeSocksWrite, NativeStreamingWrite, StreamEndPolicy, StreamEndWatch,
};
use crate::vless_raw_io::{OwnedRawIo, RawIo, split_vmess};
use crate::vless_raw_state::{RawCounters, RawSessionFacts};
use crate::ws_transport::{WsClientIo, WsOptions, server_upgrade, shared_with_maintenance};
use std::future::{Future as _, poll_fn};
use std::sync::Arc;
use std::task::Poll;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::{TcpListener, TcpStream};
use weneed_reality_server_flight::CancellationToken;
use weneed_vmess_wire::Security;

const BOUND: Duration = Duration::from_secs(30);

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Closing {
    Client,
    Peer,
    LateData,
}

fn options() -> WsOptions {
    WsOptions {
        host: "loopback.test".into(),
        max_early_data: 0,
        close_timeout: BOUND,
        ..WsOptions::default()
    }
}

async fn serve(socket: TcpStream, closing: Closing) {
    let mut peer = server_upgrade(
        socket,
        options(),
        Instant::now() + BOUND,
        CancellationToken::new(),
    )
    .await
    .expect("upgrade server");
    let (header, _, _) = session(Security::Aes128Gcm).into_parts();
    let mut request = vec![0; header.len()];
    peer.read_exact(&mut request).await.expect("VMess header");
    assert_eq!(request, header);
    peer.write_all(&response_wire(Security::Aes128Gcm))
        .await
        .expect("complete response");
    peer.flush().await.expect("flush response");
    if closing == Closing::Client {
        // Padding is independently randomized. Check the authenticated empty
        // upload frame with the server decoder.
        let parsed = weneed_vmess_wire::open_request_header(
            &weneed_vmess_wire::cmd_key(&[0x77; 16]),
            request[..16].try_into().expect("authentication ID"),
            &super::material().connection_nonce,
            &request[42..],
        )
        .expect("open request header");
        let (_, mut body, _) =
            weneed_vmess_wire::ServerSession::into_parts(&parsed).expect("server body decoder");
        let mut wire = [0; 256];
        while !body.is_terminated() {
            let n = peer.read(&mut wire).await.expect("read VMess termination");
            assert_ne!(n, 0, "WS Close arrived without VMess termination");
            assert_eq!(
                body.decode(&wire[..n]).expect("decode empty frame"),
                [] as [Vec<u8>; 0]
            );
        }
    }
    peer.shutdown().await.expect("complete WS handshake");
    let state = peer.closure_snapshot();
    assert!(state.peer_close.is_some() && state.protocol_closed_at.is_some());
    assert_eq!(state.post_close_bytes, 0);
}

async fn run_client(socket: TcpStream, closing: Closing) {
    let lazy = WsClientIo::new(
        RawIo::Plain(socket),
        options(),
        Instant::now() + BOUND,
        CancellationToken::new(),
    );
    let (mut shared, mut maintenance) = shared_with_maintenance(lazy);
    let (header, upload, response) = session(Security::Aes128Gcm).into_parts();
    shared.write_all(&header).await.expect("VMess request");
    shared.flush().await.expect("flush VMess request");
    let facts = Arc::new(RawSessionFacts::new());
    let counters = Arc::new(RawCounters::default());
    let owned = OwnedRawIo::new(RawIo::Ws(Box::new(shared)), Arc::clone(&facts), &counters)
        .expect("own upgraded stream");
    let (mut reader, mut writer) = split_vmess(
        owned,
        upload,
        response,
        Arc::clone(&facts),
        Arc::clone(&counters),
    );
    let StreamEndWatch::CarrierClose(stop) = writer.end_watch() else {
        panic!("expected a physical close signal");
    };
    assert_eq!(writer.end_policy(), StreamEndPolicy::Duplex);
    assert!(!writer.end_policy().response_stops_upload());
    let mut bytes = [0; 64];
    let n = reader
        .read(&mut bytes)
        .await
        .expect("authenticated response");
    assert_eq!(&bytes[..n], RESPONSE_PLAINTEXT);
    assert_eq!(reader.read(&mut bytes).await.expect("response end"), 0);
    if closing != Closing::Client {
        poll_fn(|cx| {
            assert!(std::pin::Pin::new(&mut maintenance).poll(cx).is_pending());
            let state = maintenance
                .closure_snapshot_for_test()
                .expect("WebSocket owner");
            assert!(state.first_failure.is_none(), "{state:?}");
            if state.peer_close.is_some() {
                Poll::Ready(())
            } else {
                Poll::Pending
            }
        })
        .await;
    }
    assert_eq!(stop.is_cancelled(), closing != Closing::Client);
    if closing == Closing::LateData {
        let error = writer
            .write(b"uncommitted")
            .await
            .expect_err("no data after Close");
        assert_eq!(error.kind(), std::io::ErrorKind::BrokenPipe);
        assert!(
            writer.finish_upload().await.is_err(),
            "unsent bytes cannot be retired as a clean upload"
        );
    } else {
        let end = writer
            .finish_upload()
            .await
            .expect("orderly upload shutdown");
        assert_eq!(writer.finish_upload().await.expect("repeat closure"), end);
        if closing == Closing::Client {
            assert!(matches!(end, crate::vless_raw_io::VlessRawUploadEnd::RequestTerminalFlushed { .. }));
            assert!(facts.snapshot().write_shutdown_at.is_none());
        } else {
            assert!(matches!(end, crate::vless_raw_io::VlessRawUploadEnd::WebSocketConnectionClosed { .. }));
        }
    }
    writer
        .close_session()
        .await
        .expect("release WebSocket carrier");
    assert!(stop.is_cancelled(), "late Close did not reach upload admission");
    let snapshot = facts.snapshot();
    assert_eq!(
        snapshot.first_failure.is_some(),
        closing == Closing::LateData
    );
    if closing != Closing::LateData {
        let closure = snapshot.ws_closure.expect("closure record");
        assert!(closure.peer_close.is_some() && closure.protocol_closed_at.is_some());
        assert!(closure.first_failure.is_none());
        assert!(closure.retired_at.is_some());
    }
    drop((reader, writer, maintenance));
    assert_eq!(counters.io.values().0, 0);
    assert_eq!(counters.shutdowns.values().0, 0);
}

async fn check(closing: Closing) {
    tokio::time::timeout(BOUND, async {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind loopback peer");
        let socket = TcpStream::connect(listener.local_addr().expect("local address"))
            .await
            .expect("dial loopback");
        let (peer, _) = listener.accept().await.expect("accept loopback");
        tokio::join!(run_client(socket, closing), serve(peer, closing));
    })
    .await
    .expect("WebSocket close fixture deadline");
}

#[tokio::test]
async fn vmess_client_termination_precedes_websocket_close() {
    check(Closing::Client).await;
}

#[tokio::test]
async fn vmess_peer_close_does_not_admit_another_terminal_frame() {
    check(Closing::Peer).await;
}

#[tokio::test]
async fn vmess_late_upload_after_websocket_close_is_still_an_error() {
    check(Closing::LateData).await;
}
