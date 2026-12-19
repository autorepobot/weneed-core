// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Causal ordering between a framed protocol's two ends and WS Close.

use super::{Input, assert_pending, decode_frames, frame, options, release_input, scripted};
use crate::ws_transport::{WsRole, WsStream};
use std::io;
use std::time::Duration;
use tokio::io::AsyncWriteExt as _;
use weneed_reality_server_flight::CancellationToken;

#[tokio::test(start_paused = true)]
async fn responder_waits_for_peer_then_uses_the_same_deadline_if_it_must_initiate() {
    for peer_silent in [false, true] {
        let close = frame(WsRole::Server, 8, &1000_u16.to_be_bytes());
        let (io, state) = scripted(vec![Input::Barrier, Input::Bytes(close)]);
        let mut configured = options();
        configured.close_timeout = Duration::from_secs(180);
        let mut ws = WsStream::from_upgraded(
            io,
            WsRole::Client,
            configured,
            Vec::new(),
            Vec::new(),
            CancellationToken::new(),
        )
        .expect("wire");
        let control = ws.deadline_handle();
        control.received_terminal();
        control.sending_terminal();
        control.sending_terminal();
        let mut shutdown = Box::pin(ws.shutdown());
        assert_pending(shutdown.as_mut()).await;
        let original = control.close_deadline().expect("one bounded close");
        assert_eq!(state.lock().expect("script").output, [] as [u8; 0]);
        drop(shutdown);
        if peer_silent {
            tokio::time::advance(Duration::from_secs(120)).await;
            let mut shutdown = std::pin::pin!(ws.shutdown());
            assert_pending(shutdown.as_mut()).await;
            assert_eq!(
                decode_frames(&state.lock().expect("script").output),
                vec![(8, 1000_u16.to_be_bytes().to_vec())]
            );
        }
        assert_eq!(control.close_deadline(), Some(original));
        release_input(&state);
        ws.shutdown().await.expect("closed");
        let observed = ws.closure_snapshot();
        assert!(observed.peer_close.is_some() && observed.protocol_closed_at.is_some());
        assert_eq!(
            decode_frames(&state.lock().expect("script").output),
            vec![(8, 1000_u16.to_be_bytes().to_vec())]
        );
    }
}

#[tokio::test]
async fn the_first_writer_initiates_without_waiting_for_an_ack() {
    let close = frame(WsRole::Server, 8, &1000_u16.to_be_bytes());
    let (io, state) = scripted(vec![Input::Barrier, Input::Bytes(close)]);
    let mut ws = super::stream(io, WsRole::Client);
    let control = ws.deadline_handle();
    control.sending_terminal();
    control.received_terminal();
    let mut shutdown = Box::pin(ws.shutdown());
    assert_pending(shutdown.as_mut()).await;
    assert_eq!(
        decode_frames(&state.lock().expect("script").output),
        vec![(8, 1000_u16.to_be_bytes().to_vec())]
    );
    release_input(&state);
    shutdown.await.expect("peer acknowledged");
}

#[tokio::test]
async fn responder_rejects_data_beyond_a_framed_terminal() {
    let invalid = frame(WsRole::Server, 2, b"extra");
    let (io, _state) = scripted(vec![Input::Bytes(invalid)]);
    let mut ws = super::stream(io, WsRole::Client);
    let control = ws.deadline_handle();
    control.received_terminal();
    control.sending_terminal();
    let error = ws
        .shutdown()
        .await
        .expect_err("must not discard trailing application data");
    assert_eq!(error.kind(), io::ErrorKind::InvalidData);
    assert!(ws.closure_snapshot().protocol_closed_at.is_none());
}

#[tokio::test]
async fn ready_peer_close_is_acknowledged_before_a_local_close_is_started() {
    for (local, peer) in [
        (WsRole::Client, WsRole::Server),
        (WsRole::Server, WsRole::Client),
    ] {
        let end = 1001_u16.to_be_bytes();
        let (io, state) = scripted(vec![Input::Bytes(frame(peer, 8, &end))]);
        let mut ws = super::stream(io, local);
        let control = ws.deadline_handle();
        control.sending_terminal();
        control.received_terminal();
        ws.shutdown().await.expect("acknowledge pending peer Close");
        assert_eq!(
            decode_frames(&state.lock().expect("script").output),
            vec![(8, end.to_vec())]
        );
    }
}

#[tokio::test(start_paused = true)]
async fn initiator_rejects_data_beyond_the_last_authenticated_terminal() {
    let tail = frame(WsRole::Server, 2, b"extra");
    let (io, state) = scripted(vec![Input::Bytes(tail), Input::Barrier]);
    let mut ws = super::stream(io, WsRole::Client);
    let control = ws.deadline_handle();
    control.sending_terminal();
    control.received_terminal();
    let error = ws
        .shutdown()
        .await
        .expect_err("unexpected data after terminal");
    assert_eq!(error.kind(), io::ErrorKind::InvalidData);
    assert_eq!(state.lock().expect("script").output, [] as [u8; 0]);
    assert!(ws.closure_snapshot().protocol_closed_at.is_none());
}

#[tokio::test(start_paused = true)]
async fn late_data_during_close_is_not_mistaken_for_a_silent_peer() {
    for (local, peer) in [
        (WsRole::Client, WsRole::Server),
        (WsRole::Server, WsRole::Client),
    ] {
        let tail = frame(peer, 2, b"unexpected");
        let (io, state) = scripted(vec![Input::Barrier, Input::Bytes(tail), Input::Barrier]);
        let mut ws = super::stream(io, local);
        let control = ws.deadline_handle();
        control.sending_terminal();
        control.received_terminal();
        let mut shutdown = Box::pin(ws.shutdown());
        assert_pending(shutdown.as_mut()).await;
        let deadline = control.close_deadline().expect("close began");
        release_input(&state);
        let error = shutdown.await.expect_err("invalid application tail");
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
        assert_eq!(control.close_deadline(), Some(deadline));
        assert_eq!(
            decode_frames(&state.lock().expect("script").output),
            vec![(8, 1000_u16.to_be_bytes().to_vec())]
        );
        assert!(ws.closure_snapshot().protocol_closed_at.is_none());
    }
}
