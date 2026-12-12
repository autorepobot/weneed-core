// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Actual TLS 1.3 records with bounded scripted carrier gates. These are
//! mechanism tests, independent of operating-system reset timing.
use super::*;
use crate::ws_transport::{
    TlsFailureOperation, TlsFailureSource, WsFailureOperation, WsOptions, WsRetirementOutcome,
    WsRole, WsStream, shared_with_maintenance,
};
use weneed_reality_server_flight::CancellationToken;
use tokio::io::AsyncReadExt;

fn peer_ws_close(server: &mut ServerConnection, state: &Mutex<IoState>) {
    server.writer().write_all(&[0x88, 2, 3, 0xe8]).unwrap();
    add_wire(state, drain_server(server), false);
}

fn websocket(tls: RawTlsAsyncStream<ProbeIo>) -> WsStream<RawTlsAsyncStream<ProbeIo>> {
    WsStream::from_upgraded(
        tls,
        WsRole::Client,
        WsOptions {
            host: "raw.test".into(),
            ..WsOptions::default()
        },
        Vec::new(),
        Vec::new(),
        CancellationToken::new(),
    )
    .unwrap()
    .with_carrier_observer(|tls| Some(tls.closure_snapshot()))
}

#[tokio::test]
async fn close_observation_real_tls_both_close_notify_and_peer_eof_are_real_events() {
    let (client, mut server) = established();
    let (tls, state, _) = adapter(client);
    peer_ws_close(&mut server, &state);
    let mut ws = websocket(tls);
    ws.shutdown().await.unwrap();
    let before = ws.closure_snapshot();
    assert!(before.protocol_closed_at.is_some());
    assert_eq!(before.local_close.unwrap().code, Some(1000));
    assert_eq!(before.peer_close.unwrap().code, Some(1000));
    let tls = before.tls.unwrap();
    assert!(tls.local_close_notify_queued_at.is_some());
    assert!(
        tls.local_close_notify_written_at.unwrap() >= tls.local_close_notify_queued_at.unwrap()
    );
    assert!(
        tls.local_close_notify_flushed_at.unwrap() >= tls.local_close_notify_written_at.unwrap()
    );
    assert!(tls.local_shutdown_at.is_some());
    assert!(tls.peer_close_notify_at.is_none());
    assert!(tls.first_failure.is_none());
    // The peer independently decrypts the actual emitted notification.
    assert!(feed_server(&mut server, take_wire(&state)).unwrap());
    let close = server_plaintext(&mut server);
    assert_eq!(close.len(), 8);
    assert_eq!(close[0], 0x88);
    server.send_close_notify();
    add_wire(&state, drain_server(&mut server), true);
    let (_, mut maintenance) = shared_with_maintenance(ws);
    let snapshot = maintenance.join_retirement().await.into_snapshot();
    assert_eq!(snapshot.outcome, Some(WsRetirementOutcome::PeerEof));
    assert!(snapshot.peer_eof_at.is_some());
    assert!(snapshot.tls.unwrap().peer_close_notify_at.is_some());
    assert!(snapshot.retirement_error.is_none() && snapshot.first_failure.is_none());
    assert_eq!(state.lock().unwrap().drops, 1);
}

#[tokio::test]
async fn close_observation_read_driven_notify_write_failure_survives_preprotocol_drop() {
    let (client, mut server) = established();
    let (tls, state, _) = adapter(client);
    peer_ws_close(&mut server, &state);
    // One complete masked WS Close (8 bytes) plus TLS1.3 framing (22 bytes).
    // The next TLS write is blocked, after the complete Close was flushed.
    state.lock().unwrap().write_allowance = 30;
    let mut ws = websocket(tls);
    let mut cx = Context::from_waker(Waker::noop());
    let mut output = [0; 1];
    for _ in 0..128 {
        assert!(
            Pin::new(&mut ws)
                .poll_read(&mut cx, &mut ReadBuf::new(&mut output))
                .is_pending()
        );
        if ws
            .closure_snapshot()
            .tls
            .unwrap()
            .local_close_notify_queued_at
            .is_some()
        {
            break;
        }
    }
    let before = ws.closure_snapshot();
    assert!(before.local_close.unwrap().flushed_at.is_some());
    assert!(before.peer_close.is_some());
    let tls = before.tls.unwrap();
    assert!(tls.local_close_notify_queued_at.is_some());
    assert!(tls.local_close_notify_written_at.is_none());
    assert!(tls.local_close_notify_flushed_at.is_none());
    assert!(!feed_server(&mut server, take_wire(&state)).unwrap());
    assert_eq!(server_plaintext(&mut server).len(), 8);
    state.lock().unwrap().write_error = Some(io::Error::from_raw_os_error(10053));
    // The error is returned by the public read API, while the TLS source is Write.
    let error = ws.read(&mut output).await.unwrap_err();
    assert_eq!(error.raw_os_error(), Some(10053));
    let observed = ws.closure_snapshot();
    assert!(observed.protocol_closed_at.is_none() && observed.local_shutdown_at.is_none());
    assert_eq!(observed.local_close, before.local_close);
    assert_eq!(observed.peer_close, before.peer_close);
    assert_eq!(
        observed.first_failure.as_ref().unwrap().operation,
        // This resumed read first flushes the already closed WS writer; that
        // carrier flush advances the previously queued TLS notification.
        WsFailureOperation::FrameFlush
    );
    let tls = observed.tls.unwrap();
    let failure = tls.first_failure.unwrap();
    assert_eq!(failure.operation, TlsFailureOperation::Write);
    assert_eq!(failure.source, TlsFailureSource::Io);
    assert_eq!(failure.raw_os_error, Some(10053));
    assert!(tls.local_close_notify_written_at.is_none());
    assert!(tls.peer_close_notify_at.is_none());
    assert_eq!(state.lock().unwrap().drops, 1);
    let (_, mut maintenance) = shared_with_maintenance(ws);
    let joined = maintenance.join_retirement().await.into_snapshot();
    assert_eq!(joined, observed);
}

#[test]
fn close_observation_real_tls_complete_write_does_not_imply_notify_flush() {
    let (client, mut server) = established();
    let (mut tls, state, _) = adapter(client);
    state.lock().unwrap().flush_blocked = true;
    let mut cx = Context::from_waker(Waker::noop());
    for _ in 0..128 {
        assert!(Pin::new(&mut tls).poll_shutdown(&mut cx).is_pending());
        if tls
            .closure_snapshot()
            .local_close_notify_written_at
            .is_some()
        {
            break;
        }
    }
    let written = tls.closure_snapshot();
    assert!(written.local_close_notify_written_at.is_some());
    assert!(written.local_close_notify_flushed_at.is_none());
    assert!(written.local_shutdown_at.is_none());
    assert!(feed_server(&mut server, take_wire(&state)).unwrap());
    state.lock().unwrap().flush_error = Some(io::Error::from_raw_os_error(10053));
    assert!(matches!(
        Pin::new(&mut tls).poll_shutdown(&mut cx),
        Poll::Ready(Err(_))
    ));
    let failure = tls.closure_snapshot().first_failure.unwrap();
    assert_eq!(failure.operation, TlsFailureOperation::Flush);
    assert_eq!(failure.raw_os_error, Some(10053));
    assert!(
        tls.closure_snapshot()
            .local_close_notify_flushed_at
            .is_none()
    );
    // A later synthetic BrokenPipe cannot replace the observed physical error.
    let _ = Pin::new(&mut tls).poll_shutdown(&mut cx);
    assert_eq!(tls.closure_snapshot().first_failure, Some(failure));
}

/// Genuine TLS verification over the existing memory carrier, after the
/// existing WS API has actually returned. No P phase or network is involved.
#[tokio::test]
async fn post_api_tls_integrity_error_is_original_retirement_failure() {
    let (client, mut server) = established();
    let (tls, state, _) = adapter(client);
    let mut ws = websocket(tls);
    let payload = b"accepted-memory-body";
    ws.write_all(payload).await.unwrap();
    ws.flush().await.unwrap();
    assert!(!feed_server(&mut server, take_wire(&state)).unwrap());
    let frame = server_plaintext(&mut server);
    assert_eq!(frame[0], 0x82);
    assert_eq!(usize::from(frame[1] & 0x7f), payload.len());
    let decoded: Vec<_> = frame[6..]
        .iter()
        .enumerate()
        .map(|(i, b)| b ^ frame[2 + (i & 3)])
        .collect();
    assert_eq!(decoded, payload);
    let mut echo = vec![0x82, u8::try_from(payload.len()).unwrap()];
    echo.extend_from_slice(payload);
    server.writer().write_all(&echo).unwrap();
    add_wire(&state, drain_server(&mut server), false);
    let mut received = vec![0; payload.len()];
    ws.read_exact(&mut received).await.unwrap();
    assert_eq!(received, payload);
    peer_ws_close(&mut server, &state);
    ws.shutdown().await.unwrap();
    let api_returned = std::time::Instant::now();
    let before = ws.closure_snapshot();
    assert!(before.protocol_closed_at.is_some() && before.local_shutdown_at.is_some());
    assert!(before.retired_at.is_none());
    let tls_before = before.tls.unwrap();
    assert!(tls_before.local_close_notify_flushed_at.is_some());
    assert!(tls_before.peer_close_notify_at.is_none() && tls_before.first_failure.is_none());
    let pending = state.lock().unwrap().read_after_shutdown_pending;
    assert!(
        pending > 0,
        "original post-shutdown memory read must have been Pending"
    );
    assert!(feed_server(&mut server, take_wire(&state)).unwrap());
    assert_eq!(server_plaintext(&mut server).len(), 8);
    println!(
        "FORMAL_TLS_API_RETURNED {{\"api_returned\":true,\"retirement_pending\":true,\"memory_read_pending_after_shutdown\":{pending},\"business_bytes_each_way\":{}}}",
        payload.len()
    );
    std::io::Write::flush(&mut std::io::stdout()).unwrap();
    // This record remains entirely in memory and must fail the existing AEAD
    // validation. No connection or external endpoint receives this input.
    server
        .writer()
        .write_all(b"memory-validation-case")
        .unwrap();
    let mut record = drain_server(&mut server);
    assert_ne!(record, [] as [u8; 0]);
    *record.last_mut().unwrap() ^= 1;
    println!(
        "FORMAL_TLS_MEMORY_INPUT {{\"record_bytes\":{},\"hex\":\"{}\"}}",
        record.len(),
        record.iter().fold(String::new(), |mut hex, byte| {
            use std::fmt::Write as _;
            write!(hex, "{byte:02x}").unwrap();
            hex
        })
    );
    std::io::Write::flush(&mut std::io::stdout()).unwrap();
    add_wire(&state, record, false);
    let (_, mut maintenance) = shared_with_maintenance(ws);
    let after = maintenance.join_retirement().await.into_snapshot();
    assert_eq!(after.protocol_closed_at, before.protocol_closed_at);
    assert_eq!(after.local_shutdown_at, before.local_shutdown_at);
    assert_eq!(after.local_close, before.local_close);
    assert_eq!(after.peer_close, before.peer_close);
    assert!(after.first_failure.is_none());
    assert_eq!(after.outcome, Some(WsRetirementOutcome::IoError));
    assert!(after.retired_at.is_some_and(|t| t >= api_returned));
    let tls_after = after.tls.unwrap();
    assert_eq!(tls_after.local_shutdown_at, tls_before.local_shutdown_at);
    assert_eq!(
        tls_after.local_close_notify_flushed_at,
        tls_before.local_close_notify_flushed_at
    );
    assert!(tls_after.peer_close_notify_at.is_none());
    let failure = tls_after.first_failure.unwrap();
    assert_eq!(failure.operation, TlsFailureOperation::ProcessPackets);
    assert_eq!(failure.kind, io::ErrorKind::InvalidData);
    assert_eq!(failure.source, TlsFailureSource::Tls);
    assert_eq!(failure.raw_os_error, None);
    assert_eq!(state.lock().unwrap().shutdowns, 1);
    assert_eq!(state.lock().unwrap().drops, 1);
    println!(
        "FORMAL_TLS_RETIREMENT {{\"api_success_preserved\":true,\"process_error\":\"InvalidData\",\"authenticated_peer_notify\":false,\"same_owner_dropped_once\":true}}"
    );
    println!("FORMAL_TLS_RETIREMENT_SNAPSHOT {after:?}");
}

#[path = "wss_close_boundary_tests.rs"]
mod close_boundary;
