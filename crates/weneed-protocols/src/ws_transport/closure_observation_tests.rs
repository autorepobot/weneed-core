// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! The same product owner under bounded, synchronized failure controls.
use super::*;

#[tokio::test]
async fn close_observation_distinguishes_queue_complete_write_and_flush() {
    let (io, state) = scripted(vec![Input::Bytes(frame(
        WsRole::Server,
        8,
        &1001_u16.to_be_bytes(),
    ))]);
    state.lock().unwrap().write_allowance = Some(1);
    let mut ws = stream(io, WsRole::Client);
    {
        let mut shutdown = std::pin::pin!(ws.shutdown());
        assert_pending(shutdown.as_mut()).await;
    }
    let partial = ws.closure_snapshot();
    let close = partial.local_close.unwrap();
    assert_eq!(close.code, Some(1000));
    assert!(close.written_at.is_none() && close.flushed_at.is_none());
    assert!(partial.protocol_closed_at.is_none());
    state.lock().unwrap().flush_blocked = true;
    allow_writes(&state, None);
    {
        let mut shutdown = std::pin::pin!(ws.shutdown());
        assert_pending(shutdown.as_mut()).await;
    }
    let written = ws.closure_snapshot();
    let close = written.local_close.unwrap();
    assert!(close.written_at.unwrap() >= close.queued_at);
    assert!(close.flushed_at.is_none());
    assert_eq!(written.peer_close.unwrap().code, Some(1001));
    assert!(written.local_shutdown_at.is_none());
    state.lock().unwrap().flush_blocked = false;
    ws.shutdown().await.unwrap();
    let snapshot = ws.closure_snapshot();
    let close = snapshot.local_close.unwrap();
    assert!(close.flushed_at.unwrap() >= close.written_at.unwrap());
    assert!(snapshot.local_shutdown_at.unwrap() >= close.flushed_at.unwrap());
    assert!(snapshot.protocol_closed_at.is_some());
    assert!(snapshot.first_failure.is_none());
    assert_eq!(snapshot.outcome, Some(WsRetirementOutcome::PeerEof));
    assert!(snapshot.tls.is_none());
}

#[tokio::test]
async fn close_observation_cancel_before_protocol_keeps_only_actual_events() {
    let (io, state) = scripted(vec![Input::Barrier]);
    let mut ws = stream(io, WsRole::Client);
    {
        let mut shutdown = std::pin::pin!(ws.shutdown());
        assert_pending(shutdown.as_mut()).await;
    }
    let before = ws.closure_snapshot();
    assert!(before.local_close.unwrap().flushed_at.is_some());
    ws.cancellation.cancel();
    assert!(ws.shutdown().await.is_err());
    let snapshot = poll_fn(|cx| ws.poll_join_retirement(cx))
        .await
        .into_snapshot();
    assert_eq!(snapshot.local_close, before.local_close);
    assert!(snapshot.peer_close.is_none());
    assert!(snapshot.protocol_closed_at.is_none());
    assert!(snapshot.local_shutdown_at.is_none());
    assert!(snapshot.retired_at.is_none() && snapshot.outcome.is_none());
    let failure = snapshot.first_failure.unwrap();
    assert_eq!(failure.operation, WsFailureOperation::Cancelled);
    assert_eq!(failure.error.source, WsRetirementErrorSource::Cancelled);
    assert!(state.lock().unwrap().dropped);
}

#[tokio::test]
async fn close_observation_reset_and_truncation_keep_pre_and_post_protocol_boundary() {
    for after_protocol in [false, true] {
        for truncated in [false, true] {
            let error = if truncated {
                io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    crate::raw_tls_async::RawTlsEof::TruncatedRecord,
                )
            } else {
                io::Error::from_raw_os_error(10054)
            };
            let source = if truncated {
                WsRetirementErrorSource::TruncatedRecord
            } else {
                WsRetirementErrorSource::Io
            };
            let mut input = Vec::new();
            if after_protocol {
                input.push(Input::Bytes(frame(
                    WsRole::Server,
                    8,
                    &1000_u16.to_be_bytes(),
                )));
                input.push(Input::Barrier);
            }
            input.push(Input::TypedDataError(Vec::new(), error));
            let (io, state) = scripted(input);
            state.lock().unwrap().eof_after_shutdown = false;
            let mut ws = stream(io, WsRole::Client);
            if after_protocol {
                ws.shutdown().await.unwrap();
                release_input(&state);
            } else {
                assert!(ws.read(&mut [0; 1]).await.is_err());
            }
            let snapshot = poll_fn(|cx| ws.poll_join_retirement(cx))
                .await
                .into_snapshot();
            let failure = if after_protocol {
                assert!(snapshot.first_failure.is_none());
                assert!(snapshot.protocol_closed_at.is_some());
                assert_eq!(snapshot.outcome, Some(WsRetirementOutcome::IoError));
                assert!(ws.fatal.is_none());
                snapshot.retirement_error.unwrap()
            } else {
                assert!(snapshot.protocol_closed_at.is_none());
                assert!(snapshot.retirement_error.is_none());
                assert!(snapshot.outcome.is_none());
                let failure = snapshot.first_failure.unwrap();
                assert_eq!(failure.operation, WsFailureOperation::Read);
                failure.error
            };
            assert_eq!(failure.source, source);
            assert_eq!(failure.raw_os_error, (!truncated).then_some(10054));
            assert!(snapshot.peer_eof_at.is_none());
            assert!(state.lock().unwrap().dropped);
        }
    }
}

#[tokio::test]
async fn close_observation_post_protocol_deadline_is_independent_of_first_failure() {
    let (io, state) = scripted(vec![
        Input::Bytes(frame(WsRole::Server, 8, &1000_u16.to_be_bytes())),
        Input::Barrier,
    ]);
    state.lock().unwrap().eof_after_shutdown = false;
    let mut ws = stream(io, WsRole::Client);
    ws.shutdown().await.unwrap();
    let before = ws.closure_snapshot();
    ws.close_deadline = Some(
        Instant::now()
            .checked_sub(Duration::from_millis(1))
            .unwrap(),
    );
    let snapshot = poll_fn(|cx| ws.poll_join_retirement(cx))
        .await
        .into_snapshot();
    assert_eq!(snapshot.local_close, before.local_close);
    assert_eq!(snapshot.peer_close, before.peer_close);
    assert_eq!(snapshot.protocol_closed_at, before.protocol_closed_at);
    assert!(snapshot.first_failure.is_none());
    assert_eq!(snapshot.outcome, Some(WsRetirementOutcome::Deadline));
    assert_eq!(
        snapshot.retirement_error.unwrap().kind,
        io::ErrorKind::TimedOut
    );
    assert!(ws.fatal.is_none() && snapshot.peer_eof_at.is_none());
}

#[tokio::test]
async fn unopened_datagram_carrier_needs_no_close_but_an_interrupted_upgrade_fails() {
    for started in [false, true] {
        let (io, state) = scripted(vec![Input::Barrier]);
        let mut lazy = WsClientIo::new(
            io, options(), Instant::now() + Duration::from_secs(30), CancellationToken::new(),
        );
        if started {
            let mut byte = [0];
            let mut first = std::pin::pin!(lazy.read(&mut byte));
            assert_pending(first.as_mut()).await;
        }
        let status = lazy.shutdown().await;
        assert_eq!(status.is_err(), started);
        for _ in 0..2 {
            let joined = poll_fn(|cx| lazy.poll_join_retirement(cx)).await;
            assert!(joined.snapshot.retired_at.is_none());
            assert!(joined.snapshot.protocol_closed_at.is_none());
            assert_eq!(matches!(joined.origin, WsRetirementOrigin::Unused), !started);
            if started {
                assert_eq!(joined.require_closed().expect_err("incomplete upgrade").kind(), io::ErrorKind::ConnectionAborted);
            } else {
                joined.require_closed().expect("unused owner");
            }
        }
        let observed = state.lock().expect("script");
        assert_eq!(observed.output.is_empty(), !started);
        assert!(observed.dropped);
    }
}

#[test]
fn empty_observations_are_not_close_receipts_for_established_streams() {
    let joined = WsRetirementJoin {
        snapshot: WsClosureSnapshot::default(),
        error: None,
        origin: crate::ws_transport::WsRetirementOrigin::Established,
    };
    assert_eq!(joined.require_closed().expect_err("no end").kind(), io::ErrorKind::UnexpectedEof);
}

#[tokio::test]
async fn close_observation_failed_lazy_upgrade_survives_join_without_close_events() {
    let (io, state) = scripted(vec![Input::TypedDataError(
        Vec::new(),
        io::Error::from_raw_os_error(10054),
    )]);
    let mut lazy = WsClientIo::new(
        io,
        options(),
        Instant::now() + Duration::from_secs(2),
        CancellationToken::new(),
    );
    let error = lazy.read(&mut [0; 1]).await.unwrap_err();
    assert_eq!(error.raw_os_error(), Some(10054));
    let before = lazy.closure_snapshot().unwrap();
    let snapshot = poll_fn(|cx| lazy.poll_join_retirement(cx))
        .await
        .into_snapshot();
    assert_eq!(snapshot, before);
    let failure = snapshot.first_failure.unwrap();
    assert_eq!(failure.operation, WsFailureOperation::Upgrade);
    assert_eq!(failure.error.raw_os_error, Some(10054));
    assert!(snapshot.local_close.is_none() && snapshot.peer_close.is_none());
    assert!(snapshot.local_shutdown_at.is_none() && snapshot.protocol_closed_at.is_none());
    assert!(snapshot.outcome.is_none());
    assert!(state.lock().unwrap().dropped);
}

#[tokio::test]
async fn close_observation_inprogress_lazy_cancel_is_recorded_without_upgrade_replay() {
    let (io, state) = scripted(vec![Input::Barrier]);
    let cancellation = CancellationToken::new();
    let mut lazy = WsClientIo::new(
        io,
        options(),
        Instant::now() + Duration::from_secs(2),
        cancellation.clone(),
    );
    {
        let mut bytes = [0; 1];
        let mut read = std::pin::pin!(lazy.read(&mut bytes));
        assert_pending(read.as_mut()).await;
    }
    let before = state.lock().unwrap().output.clone();
    assert_ne!(before, [] as [u8; 0]);
    cancellation.cancel();
    let snapshot = poll_fn(|cx| lazy.poll_join_retirement(cx))
        .await
        .into_snapshot();
    assert_eq!(
        snapshot.first_failure.unwrap().operation,
        WsFailureOperation::Cancelled
    );
    assert!(snapshot.local_close.is_none() && snapshot.peer_close.is_none());
    assert!(snapshot.protocol_closed_at.is_none() && snapshot.retired_at.is_none());
    assert_eq!(state.lock().unwrap().output, before);
    assert!(state.lock().unwrap().dropped);
}

#[test]
fn close_observation_messages_and_heap_accounting_are_bounded() {
    let error = io::Error::other("收尾边界".repeat(4096));
    let metadata = WsRetirementError::from_io(&error);
    assert!(metadata.message.len() <= 4096);
    assert!(metadata.message.is_char_boundary(metadata.message.len()));
    assert_eq!(metadata.message.capacity(), metadata.message.len());
    let snapshot = WsClosureSnapshot {
        first_failure: Some(WsClosureFailure {
            at: Instant::now(),
            operation: WsFailureOperation::Read,
            error: metadata.clone(),
        }),
        retirement_error: Some(metadata),
        ..WsClosureSnapshot::default()
    };
    let (len, capacity) = snapshot.heap_bytes();
    assert!(len <= 8192 && capacity <= 8192);
    assert_eq!(len, capacity);
    assert_eq!(WsClosureSnapshot::default().heap_bytes(), (0, 0));
    eprintln!(
        "WSS_OBSERVATION_MEMORY {{\"snapshot_inline_bytes\":{},\"tls_inline_bytes\":{},\"maximum_error_heap_bytes\":8192,\"sample_heap_bytes\":{capacity}}}",
        std::mem::size_of::<WsClosureSnapshot>(),
        std::mem::size_of::<TlsClosureSnapshot>(),
    );
}

#[tokio::test]
async fn rust_wss_coverage_local_close_primary_output_failures_keep_exact_progress() {
    for role in [WsRole::Client, WsRole::Server] {
        for (fault, prefix, flush_failure, write_zero) in [
            ("before_write", 0, false, false),
            ("partial_write", 1, false, false),
            ("write_zero", 1, false, true),
            ("flush", 0, true, false),
        ] {
            let (io, state) = scripted(vec![Input::Barrier]);
            let raw_code = (!write_zero).then_some(if flush_failure { 10053 } else { 10054 });
            let kind = raw_code.map_or(io::ErrorKind::WriteZero, |code| {
                io::Error::from_raw_os_error(code).kind()
            });
            {
                let mut script = state.lock().unwrap();
                if flush_failure {
                    script.flush_error = Some(io::Error::from_raw_os_error(10053));
                } else if write_zero {
                    script.zero_after = Some(prefix);
                } else {
                    script.fail_after = Some(prefix);
                    script.write_error = Some(io::Error::from_raw_os_error(10054));
                }
            }
            let mut ws = stream(io, role);
            let error = tokio::time::timeout(Duration::from_secs(1), ws.shutdown())
                .await
                .expect("a ready carrier failure must not wait for a peer or Close timeout")
                .unwrap_err();
            assert_eq!(error.kind(), kind);
            assert_eq!(error.raw_os_error(), raw_code);
            let original_message = error.to_string();
            let snapshot = ws.closure_snapshot();
            let close = snapshot.local_close.unwrap();
            assert_eq!(close.code, Some(1000));
            assert_eq!(close.written_at.is_some(), flush_failure);
            if let Some(written) = close.written_at {
                assert!(written >= close.queued_at);
            }
            assert!(close.flushed_at.is_none());
            let failure = snapshot.first_failure.as_ref().unwrap();
            assert_eq!(
                failure.operation,
                if flush_failure {
                    WsFailureOperation::FrameFlush
                } else {
                    WsFailureOperation::FrameWrite
                }
            );
            assert_eq!(failure.error.source, WsRetirementErrorSource::Io);
            assert_eq!(failure.error.kind, kind);
            assert_eq!(failure.error.raw_os_error, raw_code);
            assert!(snapshot.peer_close.is_none() && snapshot.tls.is_none());
            assert!(snapshot.protocol_closed_at.is_none() && snapshot.local_shutdown_at.is_none());
            assert!(snapshot.outcome.is_none() && snapshot.retired_at.is_none());
            assert!(snapshot.retirement_error.is_none() && snapshot.peer_eof_at.is_none());
            let before = {
                let script = state.lock().unwrap();
                assert!(script.dropped);
                assert_eq!(script.shutdowns, 0);
                assert_eq!(script.reads, 0);
                if flush_failure {
                    assert_eq!(
                        decode_frames(&script.output),
                        vec![(8, 1000_u16.to_be_bytes().to_vec())]
                    );
                } else {
                    assert_eq!(script.output, vec![0x88; prefix]);
                }
                (script.output.clone(), script.reads, script.writes)
            };
            for error in [
                ws.shutdown().await.unwrap_err(),
                ws.read(&mut [0; 1]).await.unwrap_err(),
            ] {
                assert_eq!(error.kind(), kind);
                // The original typed error is transferred only once; repeat
                // operations retain its kind/message and immutable snapshot.
                assert_eq!(error.to_string(), original_message);
            }
            let joined = poll_fn(|cx| ws.poll_join_retirement(cx)).await;
            assert!(
                joined.error.is_none(),
                "preprotocol failure is not a new retirement error"
            );
            assert_eq!(joined.snapshot, snapshot);
            assert_eq!(ws.closure_snapshot(), snapshot);
            let script = state.lock().unwrap();
            assert_eq!((script.output.clone(), script.reads, script.writes), before);
            eprintln!("WSS_RUST_COVERAGE role={role:?} fault={fault} pass=true");
        }
    }
}
