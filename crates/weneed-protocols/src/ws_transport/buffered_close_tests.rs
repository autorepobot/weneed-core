// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! A complete peer Close in the same read as application EOF must affect
//! terminal-frame admission before another maintenance poll.

use super::*;
use weneed_vmess_wire::{BodyOptions, Command, ParsedServerRequest, Security, ServerSession};

fn terminal_body() -> Vec<u8> {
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
    let (_, _, mut response) = ServerSession::into_parts(&request).expect("VMess response");
    response.finish().expect("authenticated end of body")
}

#[tokio::test]
async fn final_binary_and_close_share_a_read_without_a_maintenance_poll() {
    let terminal = terminal_body();
    for (local, peer) in [
        (WsRole::Client, WsRole::Server),
        (WsRole::Server, WsRole::Client),
    ] {
        let mut input = frame(peer, 2, &terminal);
        input.extend(frame(peer, 8, &1000_u16.to_be_bytes()));
        let (io, state) = scripted(vec![Input::Bytes(input)]);
        let mut ws = stream(io, local);
        let mut received = vec![0; terminal.len()];
        ws.read_exact(&mut received).await.expect("terminal data");
        assert_eq!(received, terminal);
        assert_eq!(state.lock().expect("script").reads, 1);
        assert!(ws.closure_snapshot().peer_close.is_some());
        assert_eq!(
            ws.write(b"late frame")
                .await
                .expect_err("no data after Close")
                .kind(),
            io::ErrorKind::BrokenPipe,
        );
        ws.shutdown().await.expect("acknowledge peer Close");
        let frames = decode_frames(&state.lock().expect("script").output);
        assert_eq!(frames, [(8, 1000_u16.to_be_bytes().to_vec())]);
    }
}

#[tokio::test]
async fn buffered_controls_never_overtake_unread_payload() {
    let mut input = frame(WsRole::Server, 2, b"one");
    input.extend(frame(WsRole::Server, 2, b"two"));
    input.extend(frame(WsRole::Server, 9, b"ping"));
    input.extend(frame(WsRole::Server, 8, &[]));
    let (io, state) = scripted(vec![Input::Bytes(input)]);
    let mut ws = stream(io, WsRole::Client);
    let mut first = [0; 3];
    ws.read_exact(&mut first).await.expect("first frame");
    assert_eq!(&first, b"one");
    assert_eq!(ws.wire[ws.wire_position], 0x82, "retain next frame header");
    assert_eq!(ws.read_u8().await.expect("second frame prefix"), b't');
    assert!(ws.closure_snapshot().peer_close.is_none());
    let mut last = [0; 2];
    ws.read_exact(&mut last).await.expect("payload tail");
    assert_eq!(&last, b"wo");
    assert!(ws.closure_snapshot().peer_close.is_some());
    ws.shutdown().await.expect("pong then Close");
    let frames = decode_frames(&state.lock().expect("script").output);
    assert_eq!(frames, [(10, b"ping".to_vec()), (8, Vec::new())]);
}

#[tokio::test]
async fn partial_close_does_not_hold_data_or_require_a_speculative_socket_read() {
    let close = frame(WsRole::Server, 8, &1000_u16.to_be_bytes());
    for split in 0..close.len() {
        let mut input = frame(WsRole::Server, 2, b"x");
        input.extend_from_slice(&close[..split]);
        let (io, state) = scripted(vec![
            Input::Bytes(input),
            Input::Barrier,
            Input::Bytes(close[split..].to_vec()),
        ]);
        let mut ws = stream(io, WsRole::Client);
        assert_eq!(ws.read_u8().await.expect("application byte"), b'x');
        assert_eq!(state.lock().expect("script").reads, 1);
        assert!(ws.closure_snapshot().peer_close.is_none());
        release_input(&state);
        assert_eq!(ws.read(&mut [0; 1]).await.expect("complete Close"), 0);
        assert!(ws.closure_snapshot().peer_close.is_some());
    }
}
