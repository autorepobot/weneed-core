// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Approved ordinary-WSS boundary over genuine rustls records and scripted IO.
use super::*;

// Allow the TLS records to flush before deliberately crossing the close deadline.
const CLOSE_WINDOW: std::time::Duration = std::time::Duration::from_millis(250);

fn boundary_stream(tls: RawTlsAsyncStream<ProbeIo>) -> WsStream<RawTlsAsyncStream<ProbeIo>> {
    websocket(tls).with_wss_protocol_close(RawTlsAsyncStream::poll_wss_close_notify)
}

#[tokio::test]
async fn boundary_returned_native_not_connected_is_not_normalized_by_wss() {
    let (client, mut server) = established();
    let (tls, state, _) = adapter(client);
    peer_ws_close(&mut server, &state);
    state.lock().unwrap().shutdown_error = Some(io::Error::from_raw_os_error(10057));
    let mut ws = boundary_stream(tls);
    ws.shutdown().await.unwrap();
    let s = ws.closure_snapshot();
    assert!(s.protocol_closed_at.is_some());
    assert!(s.local_shutdown_at.is_none());
    assert_eq!(s.retirement_error.unwrap().raw_os_error, Some(10057));
    assert_eq!(
        s.tls.unwrap().first_failure.unwrap().raw_os_error,
        Some(10057)
    );
    assert_eq!(state.lock().unwrap().shutdowns, 1);
}

#[tokio::test]
async fn boundary_native_reset_is_real_retirement_error_after_protocol_completion() {
    let (client, mut server) = established();
    let (tls, state, _) = adapter(client);
    peer_ws_close(&mut server, &state);
    state.lock().unwrap().shutdown_error = Some(io::Error::from_raw_os_error(10054));
    let mut ws = boundary_stream(tls);
    ws.shutdown()
        .await
        .expect("completed WS/local TLS protocol must precede native retirement");
    let snapshot = ws.closure_snapshot();
    assert_eq!(
        snapshot.retirement_operation,
        Some(WsFailureOperation::CarrierShutdown)
    );
    assert!(snapshot.protocol_closed_at.is_some());
    assert!(snapshot.local_shutdown_at.is_none());
    assert!(snapshot.first_failure.is_none());
    assert_eq!(snapshot.outcome, Some(WsRetirementOutcome::IoError));
    assert_eq!(
        snapshot.retirement_error.as_ref().unwrap().raw_os_error,
        Some(10054)
    );
    let tls = snapshot.tls.unwrap();
    assert!(tls.local_close_notify_flushed_at.is_some());
    assert!(tls.local_shutdown_at.is_none() && tls.peer_close_notify_at.is_none());
    let failure = tls.first_failure.unwrap();
    assert_eq!(failure.operation, TlsFailureOperation::Shutdown);
    assert_eq!(failure.raw_os_error, Some(10054));
    assert!(feed_server(&mut server, take_wire(&state)).unwrap());
    ws.shutdown().await.unwrap();
    let (_, mut maintenance) = shared_with_maintenance(ws);
    let joined = maintenance.join_retirement().await;
    assert_eq!(joined.error.unwrap().raw_os_error(), Some(10054));
    assert_eq!(state.lock().unwrap().shutdowns, 1);
    assert_eq!(state.lock().unwrap().drops, 1);
}

fn with_options(
    tls: RawTlsAsyncStream<ProbeIo>,
    mut options: WsOptions,
    cancellation: CancellationToken,
    early: Vec<u8>,
) -> WsStream<RawTlsAsyncStream<ProbeIo>> {
    options.host = "raw.test".to_owned();
    WsStream::from_upgraded(
        tls,
        WsRole::Client,
        options,
        Vec::new(),
        early,
        cancellation,
    )
    .unwrap()
    .with_carrier_observer(|io| Some(io.closure_snapshot()))
    .with_wss_protocol_close(RawTlsAsyncStream::poll_wss_close_notify)
}

#[tokio::test]
async fn boundary_unscoped_raw_tls_retains_original_shutdown_failure() {
    let (client, _) = established();
    let (mut tls, state, _) = adapter(client);
    state.lock().unwrap().shutdown_error = Some(io::Error::from_raw_os_error(10054));
    assert_eq!(
        tls.shutdown().await.unwrap_err().raw_os_error(),
        Some(10054)
    );
    assert!(tls.closure_snapshot().local_shutdown_at.is_none());
}

#[tokio::test]
async fn boundary_observer_alone_does_not_change_legacy_ws_gate() {
    let (client, mut server) = established();
    let (tls, state, _) = adapter(client);
    peer_ws_close(&mut server, &state);
    state.lock().unwrap().shutdown_error = Some(io::Error::from_raw_os_error(10054));
    let mut ws = websocket(tls);
    assert_eq!(ws.shutdown().await.unwrap_err().raw_os_error(), Some(10054));
    assert!(ws.closure_snapshot().protocol_closed_at.is_none());
}

fn poll_until_notify_queued(ws: &mut WsStream<RawTlsAsyncStream<ProbeIo>>) {
    let mut cx = Context::from_waker(Waker::noop());
    for _ in 0..128 {
        assert!(Pin::new(&mut *ws).poll_shutdown(&mut cx).is_pending());
        if ws
            .closure_snapshot()
            .tls
            .unwrap()
            .local_close_notify_queued_at
            .is_some()
        {
            return;
        }
    }
    panic!("local notify was not queued at the controlled write gate");
}

#[tokio::test]
async fn boundary_notify_write_error_is_still_preprotocol_failure() {
    let (client, mut server) = established();
    let (tls, state, _) = adapter(client);
    peer_ws_close(&mut server, &state);
    state.lock().unwrap().write_allowance = 30;
    let mut ws = boundary_stream(tls);
    poll_until_notify_queued(&mut ws);
    state.lock().unwrap().write_error = Some(io::Error::from_raw_os_error(10053));
    assert_eq!(ws.shutdown().await.unwrap_err().raw_os_error(), Some(10053));
    let s = ws.closure_snapshot();
    assert!(s.protocol_closed_at.is_none() && s.retired_at.is_none());
    assert_eq!(
        s.tls.unwrap().first_failure.unwrap().operation,
        TlsFailureOperation::Write
    );
    assert_eq!(state.lock().unwrap().shutdowns, 0);
    assert_eq!(state.lock().unwrap().drops, 1);
}

#[tokio::test]
async fn boundary_notify_flush_error_is_still_preprotocol_failure() {
    let (client, mut server) = established();
    let (tls, state, _) = adapter(client);
    peer_ws_close(&mut server, &state);
    state.lock().unwrap().write_allowance = 30;
    let mut ws = boundary_stream(tls);
    poll_until_notify_queued(&mut ws);
    {
        let mut io = state.lock().unwrap();
        io.write_allowance = usize::MAX;
        io.flush_blocked = true;
    }
    let mut cx = Context::from_waker(Waker::noop());
    for _ in 0..128 {
        assert!(Pin::new(&mut ws).poll_shutdown(&mut cx).is_pending());
        if ws
            .closure_snapshot()
            .tls
            .unwrap()
            .local_close_notify_written_at
            .is_some()
        {
            break;
        }
    }
    let s = ws.closure_snapshot();
    assert!(s.tls.unwrap().local_close_notify_written_at.is_some());
    assert!(s.protocol_closed_at.is_none());
    state.lock().unwrap().flush_error = Some(io::Error::from_raw_os_error(10053));
    assert_eq!(ws.shutdown().await.unwrap_err().raw_os_error(), Some(10053));
    let s = ws.closure_snapshot();
    assert!(s.protocol_closed_at.is_none());
    assert_eq!(
        s.tls.unwrap().first_failure.unwrap().operation,
        TlsFailureOperation::Flush
    );
    assert_eq!(state.lock().unwrap().shutdowns, 0);
}

#[tokio::test]
async fn boundary_cancel_before_protocol_cannot_become_success() {
    let (client, _) = established();
    let (tls, state, _) = adapter(client);
    let cancel = CancellationToken::new();
    cancel.cancel();
    let mut ws = with_options(tls, WsOptions::default(), cancel, Vec::new());
    assert!(ws.shutdown().await.is_err());
    let s = ws.closure_snapshot();
    assert!(s.protocol_closed_at.is_none());
    assert_eq!(
        s.first_failure.unwrap().operation,
        WsFailureOperation::Cancelled
    );
    assert_eq!(state.lock().unwrap().shutdowns, 0);
}

#[tokio::test]
async fn boundary_cancel_during_native_pending_is_independent_retirement() {
    let (client, mut server) = established();
    let (tls, state, _) = adapter(client);
    peer_ws_close(&mut server, &state);
    state.lock().unwrap().shutdown_open = false;
    let cancel = CancellationToken::new();
    let mut ws = with_options(tls, WsOptions::default(), cancel.clone(), Vec::new());
    ws.shutdown().await.unwrap();
    let protocol = ws.closure_snapshot().protocol_closed_at;
    cancel.cancel();
    let (_, mut maintenance) = shared_with_maintenance(ws);
    let s = maintenance.join_retirement().await.into_snapshot();
    assert_eq!(s.protocol_closed_at, protocol);
    assert!(s.first_failure.is_none());
    assert_eq!(s.outcome, Some(WsRetirementOutcome::Cancelled));
    assert_eq!(s.retirement_operation, Some(WsFailureOperation::Cancelled));
    assert!(s.local_shutdown_at.is_none());
    assert_eq!(state.lock().unwrap().shutdowns, 0);
    assert_eq!(state.lock().unwrap().drops, 1);
}

#[tokio::test]
async fn boundary_native_pending_uses_original_deadline_without_rearming() {
    let (client, mut server) = established();
    let (tls, state, _) = adapter(client);
    peer_ws_close(&mut server, &state);
    state.lock().unwrap().shutdown_open = false;
    let options = WsOptions {
        close_timeout: CLOSE_WINDOW,
        ..WsOptions::default()
    };
    let mut ws = with_options(tls, options, CancellationToken::new(), Vec::new());
    ws.shutdown().await.unwrap();
    let protocol = ws.closure_snapshot().protocol_closed_at;
    tokio::time::sleep(CLOSE_WINDOW).await;
    let (_, mut maintenance) = shared_with_maintenance(ws);
    let s = maintenance.join_retirement().await.into_snapshot();
    assert_eq!(s.protocol_closed_at, protocol);
    assert_eq!(s.outcome, Some(WsRetirementOutcome::Deadline));
    assert_eq!(s.retirement_operation, Some(WsFailureOperation::Deadline));
    assert!(s.local_shutdown_at.is_none() && s.first_failure.is_none());
    assert_eq!(state.lock().unwrap().shutdowns, 0);
    assert_eq!(state.lock().unwrap().drops, 1);
}

#[tokio::test]
async fn boundary_accepted_application_bytes_drain_before_protocol_point() {
    let (client, mut server) = established();
    let (tls, state, _) = adapter(client);
    peer_ws_close(&mut server, &state);
    let mut ws = with_options(
        tls,
        WsOptions::default(),
        CancellationToken::new(),
        b"accepted-data".to_vec(),
    );
    let mut cx = Context::from_waker(Waker::noop());
    assert!(Pin::new(&mut ws).poll_shutdown(&mut cx).is_pending());
    assert!(ws.closure_snapshot().protocol_closed_at.is_none());
    let mut received = [0; 13];
    ws.read_exact(&mut received).await.unwrap();
    assert_eq!(&received, b"accepted-data");
    ws.shutdown().await.unwrap();
    assert!(ws.closure_snapshot().protocol_closed_at.is_some());
}

#[tokio::test]
async fn boundary_post_protocol_application_data_is_retained_as_error() {
    let (client, mut server) = established();
    let (tls, state, _) = adapter(client);
    peer_ws_close(&mut server, &state);
    state.lock().unwrap().shutdown_open = false;
    let mut ws = boundary_stream(tls);
    ws.shutdown().await.unwrap();
    assert!(feed_server(&mut server, take_wire(&state)).unwrap());
    server.writer().write_all(b"post-close-app").unwrap();
    add_wire(&state, drain_server(&mut server), false);
    state.lock().unwrap().shutdown_open = true;
    let (_, mut maintenance) = shared_with_maintenance(ws);
    let s = maintenance.join_retirement().await.into_snapshot();
    assert_eq!(s.outcome, Some(WsRetirementOutcome::PostCloseData));
    assert_eq!(s.post_close_bytes, 14);
    assert!(s.first_failure.is_none());
    assert!(s.retirement_error.is_some());
    assert!(s.tls.unwrap().peer_close_notify_at.is_none());
}

#[tokio::test]
async fn boundary_missing_notify_is_not_authenticated_peer_eof() {
    let (client, mut server) = established();
    let (tls, state, _) = adapter(client);
    peer_ws_close(&mut server, &state);
    state.lock().unwrap().shutdown_open = false;
    let mut ws = boundary_stream(tls);
    ws.shutdown().await.unwrap();
    {
        let mut io = state.lock().unwrap();
        io.shutdown_open = true;
        io.eof = true;
    }
    let (_, mut maintenance) = shared_with_maintenance(ws);
    let s = maintenance.join_retirement().await.into_snapshot();
    assert_eq!(s.outcome, Some(WsRetirementOutcome::IoError));
    assert_eq!(
        s.retirement_error.unwrap().source,
        crate::ws_transport::WsRetirementErrorSource::MissingCloseNotify
    );
    assert!(s.tls.unwrap().peer_close_notify_at.is_none());
    assert!(s.peer_eof_at.is_none());
}

#[tokio::test]
async fn boundary_post_protocol_key_update_does_not_reopen_output() {
    let (client, mut server) = established();
    let (tls, state, _) = adapter(client);
    peer_ws_close(&mut server, &state);
    state.lock().unwrap().shutdown_open = false;
    let mut ws = boundary_stream(tls);
    ws.shutdown().await.unwrap();
    assert!(feed_server(&mut server, take_wire(&state)).unwrap());
    server.refresh_traffic_keys().unwrap();
    server.send_close_notify();
    add_wire(&state, drain_server(&mut server), true);
    state.lock().unwrap().shutdown_open = true;
    let (_, mut maintenance) = shared_with_maintenance(ws);
    let s = maintenance.join_retirement().await.into_snapshot();
    assert_eq!(s.outcome, Some(WsRetirementOutcome::PeerEof));
    assert!(s.tls.unwrap().peer_close_notify_at.is_some());
    assert_eq!(take_wire(&state), [] as [u8; 0]);
}

struct CloseEdgeIo {
    tls: RawTlsAsyncStream<ProbeIo>,
    cancel: CancellationToken,
    expire: bool,
}
impl AsyncRead for CloseEdgeIo {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        out: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().tls).poll_read(cx, out)
    }
}
impl AsyncWrite for CloseEdgeIo {
    fn poll_write(self: Pin<&mut Self>, cx: &mut Context<'_>, b: &[u8]) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().tls).poll_write(cx, b)
    }
    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().tls).poll_flush(cx)
    }
    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().tls).poll_shutdown(cx)
    }
}
fn close_at_edge(io: &mut CloseEdgeIo, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
    let result = io.tls.poll_wss_close_notify(cx);
    if matches!(&result, Poll::Ready(Ok(()))) {
        if io.expire {
            std::thread::sleep(CLOSE_WINDOW + std::time::Duration::from_millis(20));
        } else {
            io.cancel.cancel();
        }
    }
    result
}
async fn edge_guard(expire: bool) {
    let (client, mut server) = established();
    let (tls, state, _) = adapter(client);
    peer_ws_close(&mut server, &state);
    let cancel = CancellationToken::new();
    let io = CloseEdgeIo {
        tls,
        cancel: cancel.clone(),
        expire,
    };
    let options = WsOptions {
        host: "raw.test".to_owned(),
        close_timeout: CLOSE_WINDOW,
        ..WsOptions::default()
    };
    let mut ws =
        WsStream::from_upgraded(io, WsRole::Client, options, Vec::new(), Vec::new(), cancel)
            .unwrap()
            .with_carrier_observer(|io| Some(io.tls.closure_snapshot()))
            .with_wss_protocol_close(close_at_edge);
    assert!(ws.shutdown().await.is_err());
    let s = ws.closure_snapshot();
    assert!(s.protocol_closed_at.is_none());
    assert!(s.tls.unwrap().local_close_notify_flushed_at.is_some());
    assert_eq!(
        s.first_failure.unwrap().operation,
        if expire {
            WsFailureOperation::Deadline
        } else {
            WsFailureOperation::Cancelled
        }
    );
    assert_eq!(state.lock().unwrap().shutdowns, 0);
    assert_eq!(state.lock().unwrap().drops, 1);
}
#[tokio::test]
async fn boundary_cancellation_at_notify_flush_still_precedes_protocol() {
    edge_guard(false).await;
}
#[tokio::test]
async fn boundary_deadline_crossed_inside_notify_poll_still_precedes_protocol() {
    edge_guard(true).await;
}

#[tokio::test]
async fn boundary_native_pending_does_not_invent_native_success_or_delay_protocol() {
    let (client, mut server) = established();
    let (tls, state, _) = adapter(client);
    peer_ws_close(&mut server, &state);
    state.lock().unwrap().shutdown_open = false;
    let mut ws = boundary_stream(tls);
    let mut cx = Context::from_waker(Waker::noop());
    let mut done = false;
    for _ in 0..256 {
        if let Poll::Ready(result) = Pin::new(&mut ws).poll_shutdown(&mut cx) {
            result.unwrap();
            done = true;
            break;
        }
    }
    assert!(
        done,
        "native Pending must be an independent retirement phase"
    );
    let protocol = ws.closure_snapshot().protocol_closed_at.unwrap();
    let snapshot = ws.closure_snapshot();
    assert!(snapshot.local_shutdown_at.is_none() && snapshot.retired_at.is_none());
    assert_eq!(state.lock().unwrap().shutdowns, 0);
    assert!(feed_server(&mut server, take_wire(&state)).unwrap());
    server.send_close_notify();
    add_wire(&state, drain_server(&mut server), true);
    state.lock().unwrap().shutdown_open = true;
    let (_, mut maintenance) = shared_with_maintenance(ws);
    let joined = maintenance.join_retirement().await.into_snapshot();
    assert_eq!(joined.protocol_closed_at, Some(protocol));
    assert!(joined.local_shutdown_at.is_some());
    assert_eq!(joined.outcome, Some(WsRetirementOutcome::PeerEof));
    assert!(joined.tls.unwrap().peer_close_notify_at.is_some());
    assert_eq!(state.lock().unwrap().shutdowns, 1);
    assert_eq!(state.lock().unwrap().drops, 1);
}
