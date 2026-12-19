// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

// Production-path regression using ScriptIo only; no sockets.
use super::*;

async fn poll_pending_shutdown(ws: &mut WsStream<ScriptIo>) {
    let mut closing = std::pin::pin!(ws.shutdown());
    assert_pending(closing.as_mut()).await;
}

#[tokio::test]
async fn local_close_request_keeps_replying_to_ping_until_peer_close_without_refreshing_d() {
    let first = b"pending-close-one".to_vec();
    let second = b"pending-close-two".to_vec();
    let (io, state) = scripted(vec![
        Input::Barrier,
        Input::Bytes(frame(WsRole::Server, 9, &first)),
        Input::Barrier,
        Input::Bytes(frame(WsRole::Server, 9, &second)),
        Input::Barrier,
        Input::Bytes(frame(WsRole::Server, 8, &1000_u16.to_be_bytes())),
    ]);
    let mut ws = stream(io, WsRole::Client);

    // Establish the real close intent/D and send/flush the local Close, while
    // the peer input is genuinely Pending at the initial memory barrier.
    poll_pending_shutdown(&mut ws).await;
    let original_d = ws.close_deadline.expect("real shutdown established D");
    let initial_flags = (ws.close_flags.requested, ws.close_flags.sent, ws.close_flags.received);
    let initial_d_shared = ws.deadlines.close_deadline();
    let initial_frames = decode_frames(&state.lock().unwrap().output);

    release_input(&state);
    poll_pending_shutdown(&mut ws).await;
    let d_after_first_ping = ws.close_deadline;
    let first_flags = (ws.close_flags.requested, ws.close_flags.sent, ws.close_flags.received);
    let first_frames = decode_frames(&state.lock().unwrap().output);
    let first_carrier_shutdowns = state.lock().unwrap().shutdowns;

    release_input(&state);
    poll_pending_shutdown(&mut ws).await;
    let d_after_second_ping = ws.close_deadline;
    let second_flags = (ws.close_flags.requested, ws.close_flags.sent, ws.close_flags.received);
    let second_frames = decode_frames(&state.lock().unwrap().output);
    let second_carrier_shutdowns = state.lock().unwrap().shutdowns;
    let second_d_shared = ws.deadlines.close_deadline();

    // Always complete the production close/join and drop IO before checking
    // the expected regression assertion. A RED is not an abandoned task.
    release_input(&state);
    ws.shutdown().await.unwrap();
    let joined = poll_fn(|cx| ws.poll_join_retirement(cx)).await;
    let final_frames = decode_frames(&state.lock().unwrap().output);
    let final_carrier_shutdowns = state.lock().unwrap().shutdowns;
    let dropped_at_join = state.lock().unwrap().dropped;
    drop(ws);

    assert_eq!(initial_flags, (true, true, false));
    assert_eq!(first_flags, (true, true, false));
    assert_eq!(second_flags, (true, true, false));
    assert_eq!(initial_d_shared, Some(original_d));
    assert_eq!(d_after_first_ping, Some(original_d));
    assert_eq!(d_after_second_ping, Some(original_d));
    assert_eq!(second_d_shared, Some(original_d));
    assert_eq!(first_carrier_shutdowns, 0);
    assert_eq!(second_carrier_shutdowns, 0);
    assert_eq!(initial_frames, vec![(8, 1000_u16.to_be_bytes().to_vec())]);
    assert!(joined.error.is_none());
    assert_eq!(joined.snapshot.outcome, Some(WsRetirementOutcome::PeerEof));
    assert!(joined.snapshot.protocol_closed_at.is_some());
    assert_eq!(final_carrier_shutdowns, 1);
    assert!(dropped_at_join && state.lock().unwrap().dropped);
    assert_eq!(final_frames.iter().filter(|(opcode, _)| *opcode == 8).count(), 1);

    // Expected RED on the unchanged source: there are zero Pongs because
    // close_requested is true although no peer Close was received yet.
    assert_eq!(
        first_frames,
        vec![(8, 1000_u16.to_be_bytes().to_vec()), (10, first.clone())]
    );
    assert_eq!(
        second_frames,
        vec![(8, 1000_u16.to_be_bytes().to_vec()), (10, first), (10, second)]
    );
    assert_eq!(final_frames, second_frames);
}

#[tokio::test]
async fn peer_close_then_coalesced_ping_does_not_enqueue_pong_or_hide_existing_wire_error() {
    // Current parser contract rejects extra wire bytes already buffered after
    // the decoded peer Close. This control preserves that existing behavior;
    // it does not assert that every possible post-Close packet must be an RFC
    // protocol error, and does not exercise a valid pre-peer-Close Ping.
    let mut input = frame(WsRole::Server, 8, &1000_u16.to_be_bytes());
    input.extend(frame(WsRole::Server, 9, b"after-peer-close"));
    let (io, state) = scripted(vec![Input::Bytes(input)]);
    let mut ws = stream(io, WsRole::Client);
    let result = ws.shutdown().await;
    let peer_close_seen = ws.close_flags.received;
    let joined = poll_fn(|cx| ws.poll_join_retirement(cx)).await;
    let output = decode_frames(&state.lock().unwrap().output);
    let carrier_shutdowns = state.lock().unwrap().shutdowns;
    drop(ws);

    assert!(peer_close_seen);
    assert_eq!(result.unwrap_err().kind(), io::ErrorKind::InvalidData);
    assert!(joined.snapshot.first_failure.is_some());
    assert!(joined.snapshot.protocol_closed_at.is_none());
    assert_eq!(carrier_shutdowns, 0);
    assert_eq!(output, vec![(8, 1000_u16.to_be_bytes().to_vec())]);
    assert!(state.lock().unwrap().dropped);
}
