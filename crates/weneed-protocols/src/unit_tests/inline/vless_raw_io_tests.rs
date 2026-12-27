// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::*;
use crate::vless_raw_codec::{
    request,
    tests::{destination, runtime},
};
use tokio::net::TcpListener;

#[path = "vision_uplink_budget_tests.rs"]
mod vision_uplink;

#[tokio::test]
async fn admission_lease_identity_survives_directional_split() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let socket = TcpStream::connect(listener.local_addr().unwrap())
        .await
        .unwrap();
    let (peer, _) = listener.accept().await.unwrap();
    let authority = crate::NetworkAuthority::default();
    let lease = authority
        .commit_candidate(authority.begin_candidate().unwrap())
        .unwrap();
    let lease_id = lease.id();
    let facts = Arc::new(RawSessionFacts::new());
    let counters = Arc::new(RawCounters::default());
    let admission = EstablishmentAdmission::new(authority, None, Some(lease), false);
    let owned = OwnedRawIo::new(RawIo::Plain(socket), Arc::clone(&facts), &counters)
        .unwrap()
        .with_establishment_admission(admission);
    let (reader, writer) = split_direct(owned, facts, Arc::clone(&counters));
    assert_eq!(reader.network_lease_id(), Some(lease_id));
    drop((reader, writer, peer));
    assert_eq!(counters.io.values().0, 0);
}

#[cfg(feature = "transport-ws")]
#[tokio::test]
async fn close_session_retains_cancelled_ws_before_protocol_close() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let socket = TcpStream::connect(listener.local_addr().unwrap())
        .await
        .unwrap();
    let (peer, _) = listener.accept().await.unwrap();
    let cancel = weneed_reality_server_flight::CancellationToken::new();
    let lazy = crate::ws_transport::WsClientIo::new(
        RawIo::Plain(socket),
        crate::ws_transport::WsOptions::default(),
        Instant::now() + Duration::from_secs(5),
        cancel.clone(),
    )
    .with_carrier_observer(RawIo::tls_closure_snapshot);
    let (shared, _maintenance) = crate::ws_transport::shared_with_maintenance(lazy);
    let facts = Arc::new(RawSessionFacts::new());
    let counters = Arc::new(RawCounters::default());
    let (_, response) = request(&runtime(), destination()).unwrap();
    let (reader, mut writer) = split(
        OwnedRawIo::new(RawIo::Ws(Box::new(shared)), Arc::clone(&facts), &counters).unwrap(),
        response,
        Arc::clone(&facts),
        Arc::clone(&counters),
        VlessRawSecurity::Plain,
    );
    cancel.cancel();
    writer.close_session().await.unwrap();
    let snapshot = facts.snapshot();
    let closure = snapshot
        .ws_closure
        .expect("failed preprotocol snapshot retained");
    assert!(closure.protocol_closed_at.is_none());
    assert!(closure.local_close.is_none());
    assert!(closure.peer_close.is_none());
    assert!(closure.tls.is_none());
    assert!(snapshot.tls_peer_close_notify_at.is_none());
    // A never-started lazy connection has no protocol/IO operation to
    // invent. Its absence of events must still survive record capture.
    assert!(
        snapshot.first_failure.is_none(),
        "observing close never rewrites business failure"
    );
    drop((reader, writer, peer));
    assert_eq!(counters.io.values().0, 0);
}

#[tokio::test]
async fn encryption_direct_metadata_is_monotonic_and_retained_on_owner_drop() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let socket = TcpStream::connect(listener.local_addr().unwrap())
        .await
        .unwrap();
    let (peer, _) = listener.accept().await.unwrap();
    let facts = Arc::new(RawSessionFacts::new());
    let counters = RawCounters::default();
    let control = EncryptionDirectControl::default();
    let mut owner = OwnedRawIo::new(RawIo::Plain(socket), facts.clone(), &counters).unwrap();
    owner.encryption_direct = Some(control.clone());
    control.request_read();
    control.request_write();
    observe_encryption_direct(&facts, &control);
    assert!(!facts.snapshot().encryption_direct_read_committed);
    assert!(!facts.snapshot().encryption_direct_write_committed);
    control.commit_read();
    control.raw_read_add(11);
    observe_encryption_direct(&facts, &control);
    let live = facts.snapshot();
    assert!(live.encryption_direct_read_committed);
    assert_eq!(live.encryption_direct_read_bytes, 11);
    assert_eq!(live.encryption_direct_write_accepted_bytes, 0);
    // A stale directional sample must not overwrite a newer facts sample.
    facts.update(|state| state.encryption_direct_read_bytes = 13);
    observe_encryption_direct(&facts, &control);
    assert_eq!(facts.snapshot().encryption_direct_read_bytes, 13);
    control.raw_read_add(8);
    control.commit_write();
    control.raw_write_accepted_add(23);
    drop(owner);
    let final_state = facts.snapshot();
    assert!(final_state.encryption_direct_read_committed);
    assert!(final_state.encryption_direct_write_committed);
    assert_eq!(final_state.encryption_direct_read_bytes, 19);
    assert_eq!(final_state.encryption_direct_write_accepted_bytes, 23);
    assert!(!final_state.reality_direct_read_committed);
    assert!(!final_state.reality_direct_write_committed);
    assert!(final_state.transport_dropped_at.is_some());
    assert_eq!(counters.io.values().0, 0);
    drop(peer);
}

async fn pair() -> (
    RawReader,
    RawWriter,
    TcpStream,
    Arc<RawSessionFacts>,
    Arc<RawCounters>,
) {
    pair_with_buffers(false).await
}
async fn pair_with_buffers(
    pressure: bool,
) -> (
    RawReader,
    RawWriter,
    TcpStream,
    Arc<RawSessionFacts>,
    Arc<RawCounters>,
) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let socket = TcpStream::connect(listener.local_addr().unwrap())
        .await
        .unwrap();
    let (peer, _) = listener.accept().await.unwrap();
    if pressure {
        socket2::SockRef::from(&socket)
            .set_send_buffer_size(4096)
            .unwrap();
        socket2::SockRef::from(&peer)
            .set_recv_buffer_size(4096)
            .unwrap();
    }
    let facts = Arc::new(RawSessionFacts::new());
    let counters = Arc::new(RawCounters::default());
    let (_, response) = request(&runtime(), destination()).unwrap();
    let (reader, writer) = split(
        OwnedRawIo::new(RawIo::Plain(socket), Arc::clone(&facts), &counters).unwrap(),
        response,
        Arc::clone(&facts),
        Arc::clone(&counters),
        VlessRawSecurity::Plain,
    );
    (reader, writer, peer, facts, counters)
}

async fn trojan_pair_with_buffers(
    request_header: Vec<u8>,
    pressure: bool,
) -> (
    RawReader,
    RawWriter,
    TcpStream,
    Arc<RawSessionFacts>,
    Arc<RawCounters>,
) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let socket = TcpStream::connect(listener.local_addr().unwrap())
        .await
        .unwrap();
    let (peer, _) = listener.accept().await.unwrap();
    if pressure {
        socket2::SockRef::from(&socket)
            .set_send_buffer_size(4096)
            .unwrap();
        socket2::SockRef::from(&peer)
            .set_recv_buffer_size(4096)
            .unwrap();
    }
    let facts = Arc::new(RawSessionFacts::new());
    let counters = Arc::new(RawCounters::default());
    let (reader, writer) = split_trojan(
        OwnedRawIo::new(RawIo::Plain(socket), Arc::clone(&facts), &counters).unwrap(),
        request_header,
        Arc::clone(&facts),
        Arc::clone(&counters),
    );
    (reader, writer, peer, facts, counters)
}

#[tokio::test]
async fn trojan_first_write_combines_header_and_payload() {
    let header = b"trojan-request".to_vec();
    let mut expected = header.clone();
    expected.extend_from_slice(b"payload");
    let (reader, mut writer, mut peer, facts, counters) =
        trojan_pair_with_buffers(header.clone(), false).await;
    assert_eq!(
        writer.first_payload_wait(),
        Some(Duration::from_millis(100))
    );
    assert_eq!(writer.write(b"payload").await.unwrap(), 7);
    let mut received = vec![0; expected.len()];
    peer.read_exact(&mut received).await.unwrap();
    assert_eq!(received, expected);
    let snapshot = facts.snapshot();
    assert_eq!(snapshot.request_header_accepted_bytes, header.len());
    assert_eq!(snapshot.request_header_uncertain_bytes, None);
    assert_eq!(snapshot.payload_write_accepted_bytes, 7);
    assert_eq!(snapshot.payload_write_uncertain_bytes, None);
    assert!(snapshot.request_submitted_at.is_some());
    assert!(snapshot.first_payload_write_at.is_some());
    assert_eq!(writer.first_payload_wait(), None);
    drop((reader, writer, peer));
    assert_eq!(counters.io.values().0, 0);
}

#[tokio::test]
async fn trojan_empty_write_sends_header_once_without_payload_facts() {
    let header = b"header-only".to_vec();
    let (reader, mut writer, mut peer, facts, counters) =
        trojan_pair_with_buffers(header.clone(), false).await;
    assert_eq!(writer.write(&[]).await.unwrap(), 0);
    let mut received_header = vec![0; header.len()];
    peer.read_exact(&mut received_header).await.unwrap();
    assert_eq!(received_header, header);
    let submitted_at = facts.snapshot().request_submitted_at;
    assert!(submitted_at.is_some());
    assert_eq!(facts.snapshot().payload_write_accepted_bytes, 0);
    assert!(facts.snapshot().first_payload_write_at.is_none());
    assert_eq!(writer.first_payload_wait(), None);

    assert_eq!(writer.write(b"next").await.unwrap(), 4);
    let mut body = [0; 4];
    peer.read_exact(&mut body).await.unwrap();
    assert_eq!(&body, b"next");
    assert_eq!(facts.snapshot().request_header_accepted_bytes, header.len());
    assert_eq!(facts.snapshot().request_submitted_at, submitted_at);
    drop((reader, writer, peer));
    assert_eq!(counters.io.values().0, 0);
}

#[tokio::test]
async fn trojan_finish_upload_submits_pending_header_before_shutdown() {
    let header = b"eof-header".to_vec();
    let (reader, mut writer, mut peer, facts, counters) =
        trojan_pair_with_buffers(header.clone(), false).await;
    assert!(matches!(
        writer.finish_upload().await.unwrap(),
        VlessRawUploadEnd::TlsCloseNotifyFlushed { .. }
    ));
    let mut received = Vec::new();
    peer.read_to_end(&mut received).await.unwrap();
    assert_eq!(received, header);
    let snapshot = facts.snapshot();
    assert_eq!(snapshot.request_header_accepted_bytes, header.len());
    assert_eq!(snapshot.payload_write_accepted_bytes, 0);
    assert!(snapshot.request_submitted_at.is_some());
    assert!(snapshot.write_shutdown_at.is_some());
    writer.close_session().await.unwrap();
    drop((reader, writer, peer));
    assert_eq!(counters.io.values().0, 0);
}

#[tokio::test]
async fn trojan_short_header_write_drop_cancels_without_replay() {
    let header = vec![0xa5; 8 * 1024 * 1024];
    let header_len = header.len();
    let (stream, mut peer) = tokio::io::duplex(1024);
    let facts = Arc::new(RawSessionFacts::new());
    let counters = Arc::new(RawCounters::default());
    let (reader, mut writer) = split_trojan(
        OwnedRawIo::new(RawIo::TestStream(stream), Arc::clone(&facts), &counters).unwrap(),
        header,
        Arc::clone(&facts),
        Arc::clone(&counters),
    );
    let mut waiting = Box::pin(writer.write(b"x"));
    let result = tokio::time::timeout(Duration::from_millis(250), &mut waiting).await;
    assert!(
        result.is_err(),
        "the pressured header write must be pending"
    );
    let snapshot = facts.snapshot();
    let accepted = snapshot.request_header_accepted_bytes;
    assert!(accepted > 0 && accepted < header_len);
    assert_eq!(snapshot.payload_write_accepted_bytes, 0);
    assert_eq!(
        snapshot.request_header_uncertain_bytes,
        Some(header_len - accepted)
    );
    assert_eq!(snapshot.payload_write_uncertain_bytes, Some(1));
    assert!(snapshot.request_submitted_at.is_none());
    drop(waiting);
    assert!(facts.cancellation.is_cancelled());
    assert!(facts.snapshot().write_wait_abandoned_at.is_some());
    assert_eq!(
        writer.write(b"replay").await.unwrap_err().kind(),
        io::ErrorKind::Interrupted
    );
    writer.close_session().await.unwrap();
    drop(reader);
    drop(writer);
    let mut received = Vec::new();
    tokio::time::timeout(Duration::from_secs(5), peer.read_to_end(&mut received))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(received.len(), accepted);
    assert!(received.iter().all(|byte| *byte == 0xa5));
    drop(peer);
    assert_eq!(counters.io.values().0, 0);
}

#[tokio::test]
async fn plain_upload_shutdown_keeps_response_direction_and_single_io_owner() {
    let (mut reader, mut writer, mut peer, facts, counters) = pair().await;
    let peer = tokio::spawn(async move {
        let mut body = Vec::new();
        peer.read_to_end(&mut body).await.unwrap();
        assert_eq!(body, b"request");
        peer.write_all(&[0, 0, b'o', b'k']).await.unwrap();
        peer.shutdown().await.unwrap();
        true
    });
    assert_eq!(writer.write(b"request").await.unwrap(), 7);
    assert!(matches!(
        writer.finish_upload().await.unwrap(),
        VlessRawUploadEnd::TcpWriteShutdown { .. }
    ));
    let mut body = [0; 8];
    let n = reader.read(&mut body).await.unwrap();
    assert_eq!(&body[..n], b"ok");
    assert_eq!(reader.read(&mut body).await.unwrap(), 0);
    writer.close_session().await.unwrap();
    assert_eq!(counters.io.values().0, 1);
    drop(reader);
    drop(writer);
    assert!(peer.await.unwrap());
    assert_eq!(counters.io.values().0, 0);
    assert!(facts.snapshot().transport_dropped_at.is_some());
    assert!(facts.snapshot().response_validated_at.is_some());
}

#[tokio::test]
async fn dropped_pending_response_read_retains_prefix_without_replay() {
    let (mut reader, mut writer, mut peer, facts, counters) = pair().await;
    peer.write_all(&[0]).await.unwrap();
    let mut body = [0; 8];
    {
        let waiting = reader.read(&mut body);
        tokio::pin!(waiting);
        tokio::time::timeout(
            Duration::from_secs(3),
            poll_fn(|cx| {
                assert!(waiting.as_mut().poll(cx).is_pending());
                if facts.snapshot().response_header_bytes == 1 && counters.reads.values().0 == 1
                {
                    Poll::Ready(())
                } else {
                    Poll::Pending
                }
            }),
        )
        .await
        .unwrap();
    }
    assert_eq!(counters.reads.values().0, 0);
    peer.write_all(&[0, b'b', b'o', b'd', b'y']).await.unwrap();
    let n = reader.read(&mut body).await.unwrap();
    assert_eq!(&body[..n], b"body");
    assert_eq!(facts.snapshot().response_header_bytes, 2);
    writer.close_session().await.unwrap();
    drop(reader);
    drop(writer);
    drop(peer);
    assert_eq!(counters.io.values().0, 0);
}

#[cfg(feature = "transport-xhttp")]
#[test]
fn framed_response_owners_are_dedicated_h1_legs_and_split_h2_uploads() {
    use weneed_xhttp::xhttp_client_request::XhttpClientMode;
    for mode in [
        XhttpClientMode::StreamOne,
        XhttpClientMode::StreamUp,
        XhttpClientMode::PacketUp,
    ] {
        for terminal in [false, true] {
            for dedicated in [false, true] {
                for h2 in [true, false] {
                    let mut metadata = XhttpSessionMetadata::new(mode, "", None);
                    metadata.dedicated_h1 = dedicated;
                    metadata.prepare_framed_response(terminal, h2);
                    assert_eq!(
                        metadata.framed_response.is_some(),
                        terminal && (dedicated || h2 && mode == XhttpClientMode::StreamUp),
                        "unexpected response owner for {mode:?}"
                    );
                    assert!(metadata.retirement_deadline().is_none());
                }
            }
        }
    }
}

#[cfg(feature = "transport-xhttp")]
mod response_cancellation {
    use super::*;
    use crate::native_socks_relay::{
        SocksRelayContext, relay_streaming_directions_with_policy_dyn,
    };
    use crate::native_socks_transport::NativeFrontendReport;
    use crate::socks_raw_async_session::{
        AsyncRawSocksSessionReport, AsyncRawSocksSessionTermination,
    };
    use crate::{SocksRelayDirection, SocksRelayOperation, SocksSessionError};

    struct CancelOnRead {
        reader: RawReader,
        prior_error: Option<io::Error>,
    }

    impl NativeSocksRead for CancelOnRead {
        async fn read(&mut self, output: &mut [u8]) -> io::Result<usize> {
            // The relay has already polled its cancellation arm. Deliver
            // cancellation before the raw reader checks the response header.
            self.reader.facts.cancellation.cancel();
            if let Some(error) = self.prior_error.take() {
                return Err(error);
            }
            self.reader.read(output).await
        }
    }

    async fn exercise(prior_error: Option<io::Error>) {
        let expected_error = prior_error.as_ref().map(io::Error::kind);
        let (mut reader, mut writer, _peer, facts, _) = pair().await;
        let admitted_at = Instant::now();
        reader.set_response_deadline(admitted_at + Duration::from_secs(5));
        let mut reader = CancelOnRead {
            reader,
            prior_error,
        };
        let mut report = AsyncRawSocksSessionReport::new_report();
        let mut upload = tokio::io::empty();
        let mut download = tokio::io::sink();
        let relay = relay_streaming_directions_with_policy_dyn(
            &mut upload,
            &mut download,
            &mut reader,
            &mut writer,
            &[],
            SocksRelayContext {
                admitted_at,
                cancellation: &facts.cancellation,
                observer: &(),
                policy: None,
            },
            &mut report,
        );
        let result = tokio::time::timeout(Duration::from_secs(2), Box::pin(relay))
            .await
            .expect("response cancellation must not wait for the header deadline");
        assert!(facts.cancellation.is_cancelled());
        assert!(report.upload_end.is_some());
        if let Some(kind) = expected_error {
            assert_eq!(
                result,
                Err(SocksSessionError::RelayIo {
                    direction: SocksRelayDirection::Downlink,
                    operation: SocksRelayOperation::Read,
                    kind,
                })
            );
            assert!(report.timings.cancellation_observed.is_none());
        } else {
            let first = facts.snapshot().first_failure.unwrap();
            assert_eq!(first.phase, VlessRawPhase::ResponseHeader);
            assert_eq!(first.kind, VlessRawFailureKind::Cancelled);
            assert_eq!(result, Ok(AsyncRawSocksSessionTermination::Cancelled));
            assert!(report.timings.cancellation_observed.is_some());
        }
    }

    #[tokio::test]
    async fn cancellation_inside_response_poll_terminates_the_relay_as_cancelled() {
        exercise(None).await;
    }

    #[tokio::test]
    async fn late_cancel_does_not_relabel_prior_response_errors() {
        for error in [
            io::Error::from(io::ErrorKind::ConnectionReset),
            io::Error::new(
                io::ErrorKind::ConnectionAborted,
                "outbound ResponseHeader: Cancelled",
            ),
            io::Error::new(
                io::ErrorKind::TimedOut,
                VlessRawFailure::new(VlessRawPhase::ResponseHeader, VlessRawFailureKind::Deadline),
            ),
            io::Error::new(
                io::ErrorKind::ConnectionAborted,
                VlessRawFailure::new(VlessRawPhase::Read, VlessRawFailureKind::Cancelled),
            ),
            io::Error::new(
                io::ErrorKind::ConnectionReset,
                VlessRawFailure::new(VlessRawPhase::ResponseHeader, VlessRawFailureKind::Cancelled),
            ),
        ] {
            exercise(Some(error)).await;
        }
    }
}

#[tokio::test]
async fn bad_version_fails_before_waiting_for_an_addons_length() {
    let (mut reader, mut writer, mut peer, facts, counters) = pair().await;
    peer.write_all(&[1]).await.unwrap();
    let mut body = [0; 8];
    let error = tokio::time::timeout(Duration::from_secs(3), reader.read(&mut body))
        .await
        .unwrap()
        .unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::InvalidData);
    assert_eq!(
        facts.snapshot().first_failure.unwrap().kind,
        VlessRawFailureKind::VlessVersion(1)
    );
    writer.close_session().await.unwrap();
    drop(reader);
    drop(writer);
    drop(peer);
    assert_eq!(counters.io.values().0, 0);
}

async fn pressured_write(keep_waiting: bool) {
    let (reader, mut writer, mut peer, facts, counters) = pair_with_buffers(true).await;
    let bytes = vec![0x51; 64 * 1024];
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    let mut submitted = tokio::time::timeout_at(deadline, writer.write(&bytes))
        .await
        .unwrap()
        .unwrap();
    assert!(submitted > 0);
    loop {
        assert!(
            submitted < 8 * 1024 * 1024,
            "fixture did not establish bounded backpressure"
        );
        let mut waiting = Box::pin(writer.write(&bytes));
        let result = tokio::time::timeout_at(
            deadline,
            poll_fn(|cx| match waiting.as_mut().poll(cx) {
                Poll::Ready(result) => Poll::Ready(Some(result)),
                Poll::Pending => {
                    assert!(counters.writes.values().0 > 0);
                    Poll::Ready(None)
                }
            }),
        )
        .await
        .unwrap();
        if let Some(result) = result {
            submitted += result.unwrap();
            drop(waiting);
            continue;
        }
        if keep_waiting {
            let drain = tokio::spawn(async move {
                let mut received = Vec::new();
                peer.read_to_end(&mut received).await.unwrap();
                received
            });
            submitted += tokio::time::timeout_at(deadline, &mut waiting)
                .await
                .unwrap()
                .unwrap();
            drop(waiting);
            assert!(!facts.cancellation.is_cancelled());
            assert!(facts.snapshot().write_wait_abandoned_at.is_none());
            writer.finish_upload().await.unwrap();
            writer.close_session().await.unwrap();
            drop(reader);
            drop(writer);
            let received = tokio::time::timeout_at(deadline, drain)
                .await
                .unwrap()
                .unwrap();
            assert_eq!(received.len(), submitted);
            assert!(received.iter().all(|b| *b == 0x51));
        } else {
            drop(waiting);
            assert!(facts.cancellation.is_cancelled());
            assert!(facts.snapshot().write_wait_abandoned_at.is_some());
            assert!(facts.snapshot().payload_write_uncertain_bytes.is_some());
            assert_eq!(
                writer
                    .write(b"must-not-be-replayed")
                    .await
                    .unwrap_err()
                    .kind(),
                io::ErrorKind::Interrupted
            );
            writer.close_session().await.unwrap();
            drop(reader);
            drop(writer);
            let mut received = Vec::new();
            tokio::time::timeout_at(deadline, peer.read_to_end(&mut received))
                .await
                .unwrap()
                .unwrap();
            assert_eq!(received.len(), submitted);
            assert!(received.iter().all(|b| *b == 0x51));
        }
        assert_eq!(
            facts.snapshot().payload_write_accepted_bytes,
            submitted as u64
        );
        assert_eq!(counters.writes.values().0, 0);
        assert_eq!(counters.io.values().0, 0);
        assert!(facts.snapshot().transport_dropped_at.is_some());
        break;
    }
}
#[tokio::test]
async fn held_pending_write_resumes_original_operation_without_duplicate_bytes() {
    pressured_write(true).await;
}
#[tokio::test]
async fn dropping_pending_write_cancels_session_and_forbids_replay() {
    pressured_write(false).await;
}

// A deterministic close-admission gate before a real TCP shutdown. This
// proves the owner's pending/deadline contract, not OS shutdown congestion.
async fn closing_gate() -> (
    RawReader,
    RawWriter,
    TcpStream,
    Arc<RawSessionFacts>,
    Arc<RawCounters>,
    tokio::sync::oneshot::Sender<()>,
) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let socket = TcpStream::connect(listener.local_addr().unwrap())
        .await
        .unwrap();
    let (peer, _) = listener.accept().await.unwrap();
    let (send, ready) = tokio::sync::oneshot::channel();
    let facts = Arc::new(RawSessionFacts::new());
    let counters = Arc::new(RawCounters::default());
    let (_, response) = request(&runtime(), destination()).unwrap();
    let (reader, writer) = split(
        OwnedRawIo::new(
            RawIo::ShutdownGate {
                socket,
                ready: Some(ready),
            },
            Arc::clone(&facts),
            &counters,
        )
        .unwrap(),
        response,
        Arc::clone(&facts),
        Arc::clone(&counters),
        VlessRawSecurity::Plain,
    );
    (reader, writer, peer, facts, counters, send)
}
#[tokio::test]
async fn held_shutdown_wait_then_repeated_close_preserves_original_completion() {
    let (reader, mut writer, mut peer, facts, counters, send) = closing_gate().await;
    let mut waiting = Box::pin(writer.finish_upload());
    poll_fn(|cx| {
        assert!(waiting.as_mut().poll(cx).is_pending());
        Poll::Ready(())
    })
    .await;
    assert_eq!(counters.shutdowns.values().0, 1);
    assert!(facts.snapshot().write_shutdown_at.is_none());
    send.send(()).unwrap();
    let finished = waiting.await.unwrap();
    let mut byte = [0];
    assert_eq!(peer.read(&mut byte).await.unwrap(), 0);
    assert_eq!(writer.finish_upload().await.unwrap(), finished);
    writer.close_session().await.unwrap();
    drop(reader);
    drop(writer);
    assert_eq!(counters.shutdowns.values().0, 0);
    assert_eq!(counters.io.values().0, 0);
}
#[tokio::test(start_paused = true)]
async fn dropped_shutdown_wait_cannot_refresh_original_five_second_deadline() {
    let (reader, mut writer, peer, facts, counters, _send) = closing_gate().await;
    let started = tokio::time::Instant::now();
    {
        let mut waiting = Box::pin(writer.finish_upload());
        poll_fn(|cx| {
            assert!(waiting.as_mut().poll(cx).is_pending());
            Poll::Ready(())
        })
        .await;
        assert_eq!(counters.shutdowns.values().0, 1);
    }
    assert_eq!(counters.shutdowns.values().0, 0);
    tokio::time::sleep(Duration::from_secs(3)).await;
    let result = tokio::time::timeout_at(
        started + Duration::from_secs(6),
        writer.finish_upload(),
    )
    .await
    .expect("shutdown deadline was refreshed");
    assert_eq!(result.unwrap_err().kind(), io::ErrorKind::TimedOut);
    assert!(started.elapsed() >= Duration::from_millis(4900));
    assert_eq!(
        facts.snapshot().first_failure.unwrap().kind,
        VlessRawFailureKind::Deadline
    );
    writer.close_session().await.unwrap();
    drop(reader);
    drop(writer);
    drop(peer);
    assert_eq!(counters.shutdowns.values().0, 0);
    assert_eq!(counters.io.values().0, 0);
}

#[tokio::test]
async fn owned_raw_io_accepts_authenticated_non_vision_reality_ktls_and_rejects_invalid_states() {
    use weneed_reality_wire::RealityCertificateVerification;
    use weneed_transport_core::PhysicalRealityClientConnection;
    use weneed_stream_transport::reality_async::RustlsAsyncStream;
    use weneed_stream_transport::reality_async::direct_tests::make_test_reality_ktls_state;

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let authority = crate::NetworkAuthority::default();
    let facts = Arc::new(RawSessionFacts::new());
    let counters = Arc::new(RawCounters::default());

    // 1. Authenticated non-Vision kTLS wrapped in RawIo::Network(RawIo::Reality(...)) succeeds with direct=None.
    let socket = TcpStream::connect(listener.local_addr().unwrap())
        .await
        .unwrap();
    let (_peer1, _) = listener.accept().await.unwrap();
    let lease1 = authority
        .commit_candidate(authority.begin_candidate().unwrap())
        .unwrap();
    let ktls_stream = RustlsAsyncStream::<PhysicalRealityClientConnection, TcpStream>::from_test_ktls_state(
        socket,
        make_test_reality_ktls_state(Some(RealityCertificateVerification::RealityAuthenticated)),
        false,
    );
    let raw_io = RawIo::with_tcp_socket(RawIo::Reality(Box::new(ktls_stream)), lease1, None);
    let owned = OwnedRawIo::new(raw_io, Arc::clone(&facts), &counters)
        .expect("authenticated non-Vision Reality kTLS must pass OwnedRawIo::new()");
    assert!(owned.direct.is_none());
    drop(owned);
    assert_eq!(counters.io.values().0, 0);

    // 2. Vision kTLS wrapped in RawIo::Network(RawIo::Reality(...)) is rejected.
    let socket2 = TcpStream::connect(listener.local_addr().unwrap())
        .await
        .unwrap();
    let (_peer2, _) = listener.accept().await.unwrap();
    let lease2 = authority
        .commit_candidate(authority.begin_candidate().unwrap())
        .unwrap();
    let vision_stream = RustlsAsyncStream::<PhysicalRealityClientConnection, TcpStream>::from_test_ktls_state(
        socket2,
        make_test_reality_ktls_state(Some(RealityCertificateVerification::RealityAuthenticated)),
        true,
    );
    let err = OwnedRawIo::new(
        RawIo::with_tcp_socket(RawIo::Reality(Box::new(vision_stream)), lease2, None),
        Arc::clone(&facts),
        &counters,
    )
    .err()
    .expect("Vision Reality kTLS must be rejected by OwnedRawIo::new()");
    assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);

    // 3. Unauthenticated kTLS metadata is rejected.
    let socket3 = TcpStream::connect(listener.local_addr().unwrap())
        .await
        .unwrap();
    let (_peer3, _) = listener.accept().await.unwrap();
    let lease3 = authority
        .commit_candidate(authority.begin_candidate().unwrap())
        .unwrap();
    let unauth_stream = RustlsAsyncStream::<PhysicalRealityClientConnection, TcpStream>::from_test_ktls_state(
        socket3,
        make_test_reality_ktls_state(None),
        false,
    );
    let err = OwnedRawIo::new(
        RawIo::with_tcp_socket(RawIo::Reality(Box::new(unauth_stream)), lease3, None),
        Arc::clone(&facts),
        &counters,
    )
    .err()
    .expect("unauthenticated Reality kTLS must be rejected by OwnedRawIo::new()");
    assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
    assert_eq!(counters.io.values().0, 0);
}

#[tokio::test]
async fn owned_raw_io_anti_dpi_reality_enforces_direct_control_contract() {
    use weneed_platform_net::anti_dpi::{AntiDpiTcpConfig, AntiDpiTcpStream, TcpSpoofBindContext};
    use weneed_reality_wire::RealityCertificateVerification;
    use weneed_transport_core::PhysicalRealityClientConnection;
    use weneed_stream_transport::reality_async::RustlsAsyncStream;
    use weneed_stream_transport::reality_async::direct_tests::make_test_reality_ktls_state;

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let authority = crate::NetworkAuthority::default();
    let facts = Arc::new(RawSessionFacts::new());
    let counters = Arc::new(RawCounters::default());
    let make_anti_dpi = |sock| {
        AntiDpiTcpStream::new(
            sock,
            AntiDpiTcpConfig {
                fragment: None,
                tls_spoof: None,
                is_direct: false,
                spoof_bind: TcpSpoofBindContext::default(),
            },
        )
    };

    // 1. Authenticated non-Vision kTLS on AntiDpiReality succeeds with direct=None.
    let sock1 = TcpStream::connect(listener.local_addr().unwrap())
        .await
        .unwrap();
    let (_peer1, _) = listener.accept().await.unwrap();
    let lease1 = authority
        .commit_candidate(authority.begin_candidate().unwrap())
        .unwrap();
    let stream1 =
        RustlsAsyncStream::<PhysicalRealityClientConnection, AntiDpiTcpStream>::from_test_ktls_state(
            make_anti_dpi(sock1),
            make_test_reality_ktls_state(Some(
                RealityCertificateVerification::RealityAuthenticated,
            )),
            false,
        );
    let owned = OwnedRawIo::new(
        RawIo::with_tcp_socket(RawIo::AntiDpiReality(Box::new(stream1)), lease1, None),
        Arc::clone(&facts),
        &counters,
    )
    .expect("authenticated non-Vision AntiDpiReality kTLS must pass OwnedRawIo::new()");
    assert!(owned.direct.is_none());
    drop(owned);

    // 2. Vision kTLS on AntiDpiReality is rejected.
    let sock2 = TcpStream::connect(listener.local_addr().unwrap())
        .await
        .unwrap();
    let (_peer2, _) = listener.accept().await.unwrap();
    let lease2 = authority
        .commit_candidate(authority.begin_candidate().unwrap())
        .unwrap();
    let stream2 =
        RustlsAsyncStream::<PhysicalRealityClientConnection, AntiDpiTcpStream>::from_test_ktls_state(
            make_anti_dpi(sock2),
            make_test_reality_ktls_state(Some(
                RealityCertificateVerification::RealityAuthenticated,
            )),
            true,
        );
    let err = OwnedRawIo::new(
        RawIo::with_tcp_socket(RawIo::AntiDpiReality(Box::new(stream2)), lease2, None),
        Arc::clone(&facts),
        &counters,
    )
    .err()
    .expect("Vision AntiDpiReality kTLS must be rejected");
    assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);

    // 3. Unauthenticated kTLS on AntiDpiReality is rejected.
    let sock3 = TcpStream::connect(listener.local_addr().unwrap())
        .await
        .unwrap();
    let (_peer3, _) = listener.accept().await.unwrap();
    let lease3 = authority
        .commit_candidate(authority.begin_candidate().unwrap())
        .unwrap();
    let stream3 =
        RustlsAsyncStream::<PhysicalRealityClientConnection, AntiDpiTcpStream>::from_test_ktls_state(
            make_anti_dpi(sock3),
            make_test_reality_ktls_state(None),
            false,
        );
    let err = OwnedRawIo::new(
        RawIo::with_tcp_socket(RawIo::AntiDpiReality(Box::new(stream3)), lease3, None),
        Arc::clone(&facts),
        &counters,
    )
    .err()
    .expect("unauthenticated AntiDpiReality kTLS must be rejected");
    assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
    assert_eq!(counters.io.values().0, 0);
}

#[tokio::test]
async fn raw_io_write_vectored_forwards_all_slices_in_single_write() {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind loopback listener");
    let socket = TcpStream::connect(listener.local_addr().expect("listener addr"))
        .await
        .expect("connect loopback");
    let (mut peer, _) = listener.accept().await.expect("accept loopback");
    let mut raw = RawIo::Plain(socket);
    assert!(tokio::io::AsyncWrite::is_write_vectored(&raw));
    let header = [0x11_u8; 9];
    let payload = vec![0x22_u8; 16_375];
    let slices = [io::IoSlice::new(&header), io::IoSlice::new(&payload)];
    let written = std::future::poll_fn(|cx| {
        Pin::new(&mut raw).poll_write_vectored(cx, &slices)
    })
    .await
    .expect("vectored write");
    assert_eq!(written, 16_384);
    raw.flush().await.expect("flush raw io");
    let mut received = vec![0_u8; 16_384];
    peer.read_exact(&mut received).await.expect("read coalesced bytes");
    assert_eq!(&received[..9], &header);
    assert_eq!(&received[9..], &payload[..]);
}
