// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Same-stream terminal controls; all response and reset facts come from H2.
use super::*;

#[tokio::test]
async fn server_first_noerror_keeps_strict_tail_and_accepts_peer_request_stop() {
    bounded(async {
        for mode in [GrpcMode::Tun, GrpcMode::TunMulti] {
            let mut connection = Connection::new(SMALL_WINDOW).await;
            let (mut client, accepted) = connection.open(mode, StatusPolicy::Strict, None).await;
            let (mut recv, mut send) = accepted.raw();
            client.write_all(b"request-drained").await.unwrap();
            client.flush().await.unwrap();
            let frame = recv.data().await.unwrap().unwrap();
            recv.flow_control().release_capacity(frame.len()).unwrap();
            assert!(!frame.is_empty());
            let tail = encode_message(mode, &[Bytes::from_static(b"strict-tail")], WireLimits::default()).unwrap();
            send_raw(&mut send, tail, false).await.unwrap();
            send.send_trailers(trailers("0")).unwrap();
            let mut response = Vec::new();
            client.read_to_end(&mut response).await.unwrap();
            assert_eq!(response, b"strict-tail");
            assert_eq!(client.completion(), Some(ResponseCompletion::GrpcOk));
            send.send_reset(h2::Reason::NO_ERROR);
            assert_eq!(poll_fn(|cx| client.poll_reset(cx)).await.unwrap(), h2::Reason::NO_ERROR);
            let result = client.shutdown().await;
            assert!(result.is_ok(), "complete response and drained remote NO_ERROR must preserve RPC success: {result:?}");
            assert!(matches!(client.request_end(), Some(crate::GrpcRequestEnd::PeerStoppedAfterCompleteResponse { .. })));
            assert_eq!(client.send_snapshot().h2_discarded_data_bytes, 0);
            assert!(!matches!(client.request_end(), Some(crate::GrpcRequestEnd::LocalEndSubmitted { .. })));
            drop((client, recv, send));
            connection.close().await;
        }
    }).await;
}

async fn wait_reset(client: &mut GrpcStream) {
    // H2 intentionally ignores late resets in its Closed/END state; the new
    // frame-source fact remains observable even when poll_reset stays pending.
    while client.send.send_state().remote_reset.is_none() {
        tokio::task::yield_now().await;
    }
    assert_eq!(
        client.send.send_state().remote_reset.unwrap().reason,
        h2::Reason::NO_ERROR
    );
}

#[tokio::test]
async fn local_request_end_stays_an_actual_submission() {
    bounded(async {
        for mode in [GrpcMode::Tun, GrpcMode::TunMulti] {
            let mut connection = Connection::new(SMALL_WINDOW).await;
            let (mut client, accepted) = connection.open(mode, StatusPolicy::Strict, None).await;
            let (mut recv, mut send) = accepted.raw();
            client.write_all(b"upload").await.unwrap();
            client.shutdown().await.unwrap();
            let end = client.request_end();
            assert!(matches!(
                end,
                Some(crate::GrpcRequestEnd::LocalEndSubmitted { .. })
            ));
            while let Some(data) = recv.data().await {
                let data = data.unwrap();
                recv.flow_control().release_capacity(data.len()).unwrap();
            }
            send.send_trailers(trailers("0")).unwrap();
            client.read_to_end(&mut Vec::new()).await.unwrap();
            client.shutdown().await.unwrap();
            assert_eq!(
                client.request_end(),
                end,
                "idempotence must preserve the actual submission time"
            );
            drop((client, recv, send));
            connection.close().await;
        }
    })
    .await;
}

#[tokio::test]
async fn remote_noerror_cannot_discard_accepted_grpc_output() {
    bounded(async {
        let mut connection = Connection::new(SMALL_WINDOW).await;
        let (mut client, accepted) = connection
            .open(GrpcMode::Tun, StatusPolicy::Strict, None)
            .await;
        let (recv, mut send) = accepted.raw();
        client.write_all(b"accepted-but-not-flushed").await.unwrap();
        assert!(!client.output.is_empty());
        let owned = client.output.clone();
        send.send_trailers(trailers("0")).unwrap();
        client.read_to_end(&mut Vec::new()).await.unwrap();
        send.send_reset(h2::Reason::NO_ERROR);
        wait_reset(&mut client).await;
        let error = client.shutdown().await.unwrap_err();
        assert_eq!(
            typed_error(&error).category(),
            crate::GrpcFailureKind::PendingUpload
        );
        assert_eq!(
            client.output, owned,
            "failed flush must retain the accepted prefix"
        );
        assert_eq!(client.request_end(), None);
        drop((client, recv, send));
        connection.close().await;
    })
    .await;
}

#[tokio::test]
async fn reset_queue_clear_preserves_discard_history_after_flush_and_repeated_clear() {
    bounded(async {
        let mut connection = Connection::new(SMALL_WINDOW).await;
        let (mut client, accepted) = connection
            .open(GrpcMode::Tun, StatusPolicy::Strict, None)
            .await;
        let (mut recv, mut send) = accepted.raw();
        // Deliberately exercise H2's accepted queue independently of GrpcStream
        // output: no stream WINDOW_UPDATE admits the remainder.
        let accepted = usize::try_from(SMALL_WINDOW).unwrap() * 20;
        client
            .send
            .send_data(Bytes::from(vec![0x61; accepted]), false)
            .unwrap();
        let first = recv.data().await.unwrap().unwrap();
        assert_eq!(first.len(), usize::try_from(SMALL_WINDOW).unwrap());
        assert!(client.send.send_state().queued_data_bytes > 0);
        send.send_trailers(trailers("0")).unwrap();
        client.read_to_end(&mut Vec::new()).await.unwrap();
        send.send_reset(h2::Reason::NO_ERROR);
        wait_reset(&mut client).await;
        let after = client.send.send_state();
        assert_eq!(
            after.queued_data_bytes, 0,
            "the live queue really was cleared"
        );
        assert_eq!(after.discarded_data_bytes, accepted - first.len());
        let error = client.shutdown().await.unwrap_err();
        assert_eq!(
            typed_error(&error).category(),
            crate::GrpcFailureKind::PendingUpload
        );
        client.send.send_reset(h2::Reason::CANCEL);
        tokio::task::yield_now().await;
        assert_eq!(
            client.send.send_state().discarded_data_bytes,
            after.discarded_data_bytes
        );
        assert_eq!(client.request_end(), None);
        drop((client, recv, send));
        connection.close().await;
    })
    .await;
}

#[tokio::test]
async fn codec_copy_and_reclaim_are_not_a_successful_carrier_flush() {
    bounded(async {
        let mut connection = Connection::new(SMALL_WINDOW).await;
        let (mut client, accepted) = connection
            .open(GrpcMode::Tun, StatusPolicy::Strict, None)
            .await;
        let (recv, mut send) = accepted.raw();
        connection.gate.hold();
        client
            .send
            .send_data(Bytes::from_static(b"small-codec-data"), false)
            .unwrap();
        loop {
            let snapshot = client.send.send_state();
            if connection.gate.observed.load(Ordering::Acquire)
                && snapshot.queued_data_bytes == 0
                && snapshot.codec_pending_data_bytes != 0
            {
                break;
            }
            tokio::task::yield_now().await;
        }
        let before = client.send.send_state();
        assert_eq!(before.codec_pending_data_bytes, b"small-codec-data".len());
        send.send_trailers(trailers("0")).unwrap();
        client.read_to_end(&mut Vec::new()).await.unwrap();
        send.send_reset(h2::Reason::NO_ERROR);
        wait_reset(&mut client).await;
        let after = client.send.send_state();
        assert_eq!(after.queued_data_bytes, 0);
        assert_eq!(after.discarded_data_bytes, 0);
        assert_ne!(after.codec_pending_data_bytes, 0);
        let error = client.shutdown().await.unwrap_err();
        assert_eq!(
            typed_error(&error).category(),
            crate::GrpcFailureKind::PendingUpload
        );
        assert_eq!(client.request_end(), None);
        connection.gate.release();
        drop((client, recv, send));
        connection.close().await;
    })
    .await;
}

#[tokio::test]
async fn locally_submitted_end_cannot_hide_reset_discard_or_unflushed_codec_data() {
    bounded(async {
        for codec_only in [false, true] {
            eprintln!("LOCAL_END_DRAIN codec_only={codec_only} stage=start");
            let mut connection = Connection::new(SMALL_WINDOW).await;
            let (mut client, accepted) = connection
                .open(GrpcMode::Tun, StatusPolicy::Strict, None)
                .await;
            let (mut recv, mut send) = accepted.raw();
            if codec_only {
                connection.gate.hold();
                client.write_all(b"codec-before-end").await.unwrap();
            } else {
                client
                    .send
                    .send_data(Bytes::from(vec![0x71; 40_000]), false)
                    .unwrap();
            }
            // Poll once and cancel only the wait, retaining the submitted END
            // and every accepted DATA owner inside the actual GrpcStream.
            poll_fn(|cx| match Pin::new(&mut client).poll_shutdown(cx) {
                Poll::Pending => Poll::Ready(()),
                Poll::Ready(result) => {
                    panic!("shutdown finished before carrier/data drain: {result:?}")
                }
            })
            .await;
            eprintln!("LOCAL_END_DRAIN codec_only={codec_only} stage=submitted snapshot={:?}", client.send_snapshot());
            let submitted = client.request_end();
            assert!(matches!(
                submitted,
                Some(crate::GrpcRequestEnd::LocalEndSubmitted { .. })
            ));
            assert!(!client.write_done);
            let output_before = client.output.clone();
            let rejected = client
                .write_all(b"must-not-reopen-after-END")
                .await
                .unwrap_err();
            assert_eq!(rejected.kind(), io::ErrorKind::BrokenPipe);
            assert_eq!(client.output, output_before);
            eprintln!("LOCAL_END_DRAIN codec_only={codec_only} stage=write_rejected");
            if codec_only {
                while !connection.gate.observed.load(Ordering::Acquire)
                    || client.send.send_state().codec_pending_data_bytes == 0
                {
                    tokio::task::yield_now().await;
                }
            } else {
                assert!(!recv.data().await.unwrap().unwrap().is_empty());
            }
            eprintln!("LOCAL_END_DRAIN codec_only={codec_only} stage=carrier_pending snapshot={:?}", client.send_snapshot());
            send.send_trailers(trailers("0")).unwrap();
            client.read_to_end(&mut Vec::new()).await.unwrap();
            eprintln!("LOCAL_END_DRAIN codec_only={codec_only} stage=response_complete");
            eprintln!("LOCAL_END_DRAIN codec_only={codec_only} server_recv_end={} server_error={:?} client_driver_finished={} server_driver_finished={}", recv.is_end_stream(), send.send_error(), connection.client_task.as_ref().unwrap().is_finished(), connection.server_task.as_ref().unwrap().is_finished());
            assert!(!recv.is_end_stream(), "fixture must keep the real remote request open before sending reset");
            send.send_reset(h2::Reason::NO_ERROR);
            wait_reset(&mut client).await;
            eprintln!("LOCAL_END_DRAIN codec_only={codec_only} stage=reset_received snapshot={:?}", client.send_snapshot());
            let error = client.shutdown().await.unwrap_err();
            assert_eq!(
                typed_error(&error).category(),
                crate::GrpcFailureKind::PendingUpload
            );
            assert_eq!(
                client.request_end(),
                submitted,
                "real local END fact must survive the business failure"
            );
            assert!(!client.write_done);
            connection.gate.release();
            drop((client, recv, send));
            connection.close().await;
        }
    })
    .await;
}

#[tokio::test]
async fn carrier_flush_wakes_a_retained_local_end_owner_after_response_end() {
    bounded(async {
        let mut connection = Connection::new(SMALL_WINDOW).await;
        let (mut client, accepted) = connection
            .open(GrpcMode::Tun, StatusPolicy::Strict, None)
            .await;
        let (mut recv, mut send) = accepted.raw();
        connection.gate.hold();
        client.write_all(b"drain-then-complete").await.unwrap();
        poll_fn(|cx| match Pin::new(&mut client).poll_shutdown(cx) {
            Poll::Pending => Poll::Ready(()),
            Poll::Ready(result) => panic!("gated carrier unexpectedly drained: {result:?}"),
        })
        .await;
        let submitted = client.request_end();
        while client.send.send_state().codec_pending_data_bytes == 0 {
            tokio::task::yield_now().await;
        }
        send.send_trailers(trailers("0")).unwrap();
        client.read_to_end(&mut Vec::new()).await.unwrap();
        let (pending, observed) = oneshot::channel();
        let waiting = tokio::spawn(async move {
            observed_pending(client.shutdown(), pending).await.unwrap();
            client
        });
        observed.await.unwrap();
        connection.gate.release();
        let client = waiting.await.unwrap();
        assert_eq!(client.request_end(), submitted);
        assert!(client.write_done);
        assert_eq!(client.send_snapshot().h2_codec_pending_data_bytes, 0);
        assert_eq!(client.send_snapshot().h2_discarded_data_bytes, 0);
        let mut actual = Vec::new();
        while let Some(frame) = recv.data().await {
            let frame = frame.unwrap();
            actual.extend_from_slice(&frame);
            recv.flow_control().release_capacity(frame.len()).unwrap();
        }
        assert_eq!(
            actual,
            encode_chunk(b"drain-then-complete", WireLimits::default()).unwrap()
        );
        drop((client, recv, send));
        connection.close().await;
    })
    .await;
}

#[tokio::test]
async fn real_carrier_write_failure_wakes_retained_owner_and_preserves_io_kind() {
    bounded(async {
        let mut connection = Connection::new(SMALL_WINDOW).await;
        let (mut client, accepted) = connection.open(GrpcMode::Tun, StatusPolicy::Strict, None).await;
        let (recv, mut send) = accepted.raw();
        connection.gate.hold();
        client.write_all(b"must-drain-before-success").await.unwrap();
        poll_fn(|cx| match Pin::new(&mut client).poll_shutdown(cx) {
            Poll::Pending => Poll::Ready(()),
            Poll::Ready(result) => panic!("gated carrier unexpectedly drained: {result:?}"),
        }).await;
        let submitted = client.request_end();
        while client.send.send_state().codec_pending_data_bytes == 0 {
            tokio::task::yield_now().await;
        }
        send.send_trailers(trailers("0")).unwrap();
        client.read_to_end(&mut Vec::new()).await.unwrap();
        let (pending, observed) = oneshot::channel();
        let waiting = tokio::spawn(async move {
            let error = observed_pending(client.shutdown(), pending).await.unwrap_err();
            (client, error)
        });
        observed.await.unwrap();
        connection.gate.fail(io::ErrorKind::ConnectionAborted);
        let (client, error) = waiting.await.unwrap();
        assert_eq!(error.kind(), io::ErrorKind::ConnectionAborted);
        assert!(matches!(typed_error(&error), GrpcIoError::H2(source) if source.is_io() && source.get_io().unwrap().kind() == io::ErrorKind::ConnectionAborted));
        assert_eq!(client.request_end(), submitted);
        assert!(!client.write_done);
        assert_ne!(client.send_snapshot().h2_codec_pending_data_bytes, 0);
        drop((client, recv, send));
        connection.close().await;
    }).await;
}

#[tokio::test]
async fn noerror_cannot_exempt_truncated_messages_or_legacy_missing_status() {
    bounded(async {
        let mut connection = Connection::new(SMALL_WINDOW).await;
        let (mut client, accepted) = connection
            .open(GrpcMode::Tun, StatusPolicy::Strict, None)
            .await;
        let (recv, mut send) = accepted.raw();
        let mut frame = BytesMut::new();
        frame.extend_from_slice(&encode_chunk(b"owned-valid-tail", WireLimits::default()).unwrap());
        frame.extend_from_slice(&[0, 0, 0, 0, 5, 0x0a, 4, 0x61]);
        send_raw(&mut send, frame.freeze(), false).await.unwrap();
        send.send_trailers(trailers("0")).unwrap();
        let mut response = Vec::new();
        let error = client.read_to_end(&mut response).await.unwrap_err();
        assert_eq!(response, b"owned-valid-tail");
        assert_eq!(
            typed_error(&error).category(),
            crate::GrpcFailureKind::Message
        );
        send.send_reset(h2::Reason::NO_ERROR);
        wait_reset(&mut client).await;
        let error = client.shutdown().await.unwrap_err();
        assert_eq!(
            typed_error(&error).category(),
            crate::GrpcFailureKind::Message
        );
        assert_eq!(client.request_end(), None);
        drop((client, recv, send));
        connection.close().await;

        let mut connection = Connection::new(SMALL_WINDOW).await;
        let (mut client, accepted) = connection
            .open(GrpcMode::Tun, StatusPolicy::TunLegacyMissingStatus, None)
            .await;
        let (recv, mut send) = accepted.raw();
        send.send_data(Bytes::new(), true).unwrap();
        client.read_to_end(&mut Vec::new()).await.unwrap();
        assert_eq!(
            client.completion(),
            Some(ResponseCompletion::LegacyMissingStatus)
        );
        send.send_reset(h2::Reason::NO_ERROR);
        wait_reset(&mut client).await;
        assert!(client.shutdown().await.is_err());
        assert_eq!(client.request_end(), None);
        drop((client, recv, send));
        connection.close().await;
    })
    .await;
}

#[tokio::test]
async fn noerror_requires_complete_strict_status_and_real_end_ordering() {
    bounded(async {
        for code in [None, Some("7"), Some("garbage")] {
            let mut connection = Connection::new(SMALL_WINDOW).await;
            let (mut client, accepted) = connection
                .open(GrpcMode::Tun, StatusPolicy::Strict, None)
                .await;
            let (recv, mut send) = accepted.raw();
            send_raw(
                &mut send,
                encode_chunk(b"valid-tail", WireLimits::default()).unwrap(),
                false,
            )
            .await
            .unwrap();
            if let Some(code) = code {
                send.send_trailers(trailers(code)).unwrap();
            } else {
                send.send_data(Bytes::new(), true).unwrap();
            }
            let mut tail = Vec::new();
            let first = client.read_to_end(&mut tail).await.unwrap_err();
            send.send_reset(h2::Reason::NO_ERROR);
            assert_eq!(tail, b"valid-tail");
            let category = typed_error(&first).category();
            let second = client.shutdown().await.unwrap_err();
            assert_eq!(
                typed_error(&second).category(),
                category,
                "strict first error must win over the later reset"
            );
            assert_eq!(client.request_end(), None);
            drop((client, recv, send));
            connection.close().await;
        }

        let mut connection = Connection::new(SMALL_WINDOW).await;
        let (mut client, accepted) = connection
            .open(GrpcMode::Tun, StatusPolicy::Strict, None)
            .await;
        let (recv, mut send) = accepted.raw();
        send.send_reset(h2::Reason::NO_ERROR);
        let error = client.read_u8().await.unwrap_err();
        assert_eq!(
            typed_error(&error).category(),
            crate::GrpcFailureKind::Reset(0)
        );
        assert!(
            !client
                .send
                .send_state()
                .remote_reset
                .unwrap()
                .after_end_stream
        );
        assert!(client.shutdown().await.is_err());
        assert_eq!(client.request_end(), None);
        drop((client, recv, send));
        connection.close().await;
    })
    .await;
}

#[tokio::test]
async fn nonzero_reset_and_inactive_without_remote_evidence_remain_failures() {
    bounded(async {
        let mut connection = Connection::new(SMALL_WINDOW).await;
        let (mut client, accepted) = connection
            .open(GrpcMode::Tun, StatusPolicy::Strict, None)
            .await;
        let (recv, mut send) = accepted.raw();
        send.send_trailers(trailers("0")).unwrap();
        client.read_to_end(&mut Vec::new()).await.unwrap();
        send.send_reset(h2::Reason::CANCEL);
        assert_eq!(
            poll_fn(|cx| client.poll_reset(cx)).await.unwrap(),
            h2::Reason::CANCEL
        );
        let error = client.shutdown().await.unwrap_err();
        assert_eq!(
            typed_error(&error).category(),
            crate::GrpcFailureKind::Reset(8)
        );
        assert_eq!(client.request_end(), None);
        drop((client, recv, send));
        connection.close().await;

        let mut connection = Connection::new(SMALL_WINDOW).await;
        let (mut client, accepted) = connection
            .open(GrpcMode::Tun, StatusPolicy::Strict, None)
            .await;
        let (recv, mut send) = accepted.raw();
        // Direct H2 END makes GrpcStream's next END invalid, without a remote
        // reset. This is an API-state control, not a second successful END.
        client.send.send_data(Bytes::new(), true).unwrap();
        send.send_trailers(trailers("0")).unwrap();
        client.read_to_end(&mut Vec::new()).await.unwrap();
        assert_eq!(client.send.send_state().remote_reset, None);
        let error = client.shutdown().await.unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
        assert_eq!(
            typed_error(&error).category(),
            crate::GrpcFailureKind::LocalH2
        );
        assert_eq!(client.request_end(), None);
        drop((client, recv, send));
        connection.close().await;
    })
    .await;
}

#[tokio::test]
async fn later_real_noerror_cannot_replace_an_earlier_local_reset_source() {
    bounded(async {
        let mut connection = Connection::new(SMALL_WINDOW).await;
        let (mut client, accepted) = connection
            .open(GrpcMode::Tun, StatusPolicy::Strict, None)
            .await;
        let (recv, mut send) = accepted.raw();
        send.send_trailers(trailers("0")).unwrap();
        client.read_to_end(&mut Vec::new()).await.unwrap();
        // Hold only client writes: the peer can send a real NO_ERROR before
        // seeing our local reset, while the client's original source survives.
        connection.gate.hold();
        client.send.send_reset(h2::Reason::CANCEL);
        send.send_reset(h2::Reason::NO_ERROR);
        while client.send.send_state().remote_reset.is_none() {
            tokio::task::yield_now().await;
        }
        assert_eq!(
            client.send.send_state().remote_reset.unwrap().reason,
            h2::Reason::NO_ERROR
        );
        let source = client.send.send_error().unwrap();
        assert!(!source.is_remote());
        assert_eq!(source.reason(), Some(h2::Reason::CANCEL));
        let error = client.shutdown().await.unwrap_err();
        assert_eq!(
            typed_error(&error).category(),
            crate::GrpcFailureKind::Reset(8)
        );
        assert_eq!(client.request_end(), None);
        connection.gate.release();
        drop((client, recv, send));
        connection.close().await;
    })
    .await;
}

#[tokio::test]
async fn completed_response_cannot_override_cancellation_or_rpc_deadline() {
    bounded(async {
        for cancel in [true, false] {
            let mut connection = Connection::new(SMALL_WINDOW).await;
            let (mut client, accepted) = connection
                .open(GrpcMode::Tun, StatusPolicy::Strict, None)
                .await;
            let (recv, mut send) = accepted.raw();
            send.send_trailers(trailers("0")).unwrap();
            client.read_to_end(&mut Vec::new()).await.unwrap();
            send.send_reset(h2::Reason::NO_ERROR);
            wait_reset(&mut client).await;
            if cancel {
                client.deadline_handle().cancel();
            } else {
                client.rpc_deadline = Some(past_deadline());
            }
            let error = client.shutdown().await.unwrap_err();
            assert_eq!(
                typed_error(&error).category(),
                if cancel {
                    crate::GrpcFailureKind::Cancelled
                } else {
                    crate::GrpcFailureKind::RpcDeadline
                }
            );
            assert_eq!(client.request_end(), None);
            drop((client, recv, send));
            connection.close().await;
        }
    })
    .await;
}

#[tokio::test]
async fn peer_stopped_rpc_keeps_healthy_and_later_siblings_on_same_parent() {
    bounded(async {
        let mut connection = Connection::new(SMALL_WINDOW).await;
        let (mut first, accepted) = connection
            .open(GrpcMode::Tun, StatusPolicy::Strict, None)
            .await;
        let (first_recv, mut first_send) = accepted.raw();
        let (mut sibling, accepted) = connection
            .open(GrpcMode::TunMulti, StatusPolicy::Strict, None)
            .await;
        let mut sibling_server = accepted.stream(GrpcMode::TunMulti);
        first_send.send_trailers(trailers("0")).unwrap();
        first.read_to_end(&mut Vec::new()).await.unwrap();
        first_send.send_reset(h2::Reason::NO_ERROR);
        wait_reset(&mut first).await;
        first.shutdown().await.unwrap();
        drop((first, first_recv, first_send));
        sibling.shutdown().await.unwrap();
        sibling_server
            .write_all(b"healthy-during-reset")
            .await
            .unwrap();
        sibling_server.shutdown().await.unwrap();
        let mut response = Vec::new();
        sibling.read_to_end(&mut response).await.unwrap();
        assert_eq!(response, b"healthy-during-reset");
        drop((sibling, sibling_server));
        let (mut later, accepted) = connection
            .open(GrpcMode::Tun, StatusPolicy::Strict, None)
            .await;
        let mut later_server = accepted.stream(GrpcMode::Tun);
        later.shutdown().await.unwrap();
        later_server
            .write_all(b"healthy-after-reset")
            .await
            .unwrap();
        later_server.shutdown().await.unwrap();
        let mut response = Vec::new();
        later.read_to_end(&mut response).await.unwrap();
        assert_eq!(response, b"healthy-after-reset");
        drop((later, later_server));
        connection.close().await;
    })
    .await;
}

#[tokio::test]
async fn grpc_local_timer_detects_past_deadline_without_waiting_for_timer_driver_turn() {
    // Advance monotonic wall clock without parking the Tokio timer driver so
    // the timer wheel lags behind `Instant::now()`.
    std::thread::sleep(Duration::from_millis(5));
    let expired = past_deadline();
    let future = Instant::now() + Duration::from_secs(60);
    let mut timer = GrpcLocalTimer::default();
    let (past_hit, future_hit, cleared_hit) = poll_fn(|cx| {
        let p = timer.expired(Some(expired), cx);
        let f = timer.expired(Some(future), cx);
        let c = timer.expired(None, cx);
        std::task::Poll::Ready((p, f, c))
    })
    .await;
    assert!(
        past_hit,
        "GrpcLocalTimer must report already-elapsed deadlines even before a Tokio timer wheel turn"
    );
    assert!(!future_hit, "future deadline must not report expired");
    assert!(!cleared_hit, "cleared deadline must not report expired");
}
