// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Real H2 codec + original server handshake/envelope/router/registry controls.
//! Duplex is only the local IO fixture; no reduced HTTP/2 settings or inbox.
use super::*;
use crate::xhttp_h2_connection::XhttpH2ConnectionService;
use crate::xhttp_h2_packet_backpressure::*;
use crate::xhttp_session_registry::XhttpH2LegacyApplicationBinding;
use std::future::{Future, poll_fn};
use std::io::Read;
use std::pin::Pin;
use std::sync::Arc;
use std::task::Poll;
use std::time::Duration;
use tokio::task::JoinHandle;

const SESSION: &str = "h2-retaining-original-inbox";
const BYTES: usize = 4096;
// Fixture failure watchdog only. Never passed into product request authority.
const WATCHDOG: Duration = Duration::from_secs(15);

struct Wire {
    client: Option<h2::client::SendRequest<Bytes>>,
    driver: JoinHandle<Result<(), h2::Error>>,
    server: JoinHandle<Result<crate::XhttpH2ConnectionReport, crate::XhttpH2ConnectionError>>,
    endpoint: CancellationToken,
    physical: CancellationToken,
    disconnect: CancellationToken,
    registry: crate::XhttpSessionRegistry,
    observer: Arc<H2PacketBackpressureObserver>,
}

fn native_packet_xhttp_plan() -> weneed_config_adapter::XhttpPlan {
    let core = weneed_config_adapter::parse_native_config_json(
        r#"{
            "general": {"schema": {"major": 1, "minor": 0}},
            "inbound": [{
                "tag": "server",
                "protocol": "vless",
                "listen": {"address": "127.0.0.1", "port": 443},
                "settings": {"users": [{"uuid": "00112233-4455-6677-8899-aabbccddeeff"}]},
                "transport": {
                    "type": "xhttp",
                    "settings": {
                        "path": "/xhttp/",
                        "mode": "packet-up",
                        "limits": {"maxEachPostBytes": 4096, "maxBufferedPosts": 8, "maxSessionBufferedBytes": 32768}
                    }
                },
                "security": {"type": "none"}
            }],
            "outbound": [{"tag": "direct", "protocol": "direct"}],
            "route": {"final": "direct"}
        }"#,
    )
    .unwrap();
    core.inbounds()[0]
        .stream()
        .unwrap()
        .xhttp()
        .unwrap()
        .clone()
}

impl Wire {
    async fn new() -> Self {
        let plan = native_packet_xhttp_plan();
        let endpoint = CancellationToken::new();
        let physical = CancellationToken::new();
        let service = XhttpH2ConnectionService::spawn(&plan, endpoint.clone()).unwrap();
        assert_eq!(service.policy(), crate::XhttpH2ConnectionPolicy::default());
        let registry = service.application_registry();
        let observer = service.packet_backpressure_observer();
        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        let physical_scope = physical.clone();
        let server = tokio::spawn(async move {
            service
                .serve_with_connection_cancellation(
                    server_io,
                    |_request| async {
                        Err::<(), _>("unexpected legacy stream in POST-only control")
                    },
                    physical_scope,
                    crate::XhttpH2ConnectionPolicy::default().cancellation_poll_interval(),
                    None,
                )
                .await
        });
        let (client, connection) = h2::client::handshake(client_io).await.unwrap();
        let disconnect = CancellationToken::new();
        let disconnect_driver = disconnect.clone();
        let driver = tokio::spawn(async move {
            tokio::select! { biased;
                () = disconnect_driver.cancelled() => Ok(()),
                result = connection => result,
            }
        });
        Self {
            client: Some(client),
            driver,
            server,
            endpoint,
            physical,
            disconnect,
            registry,
            observer,
        }
    }

    async fn post(
        &mut self,
        session: &str,
        sequence: u64,
        value: u8,
    ) -> (h2::client::ResponseFuture, h2::SendStream<Bytes>) {
        let client = self.client.as_mut().unwrap();
        poll_fn(|cx| client.poll_ready(cx)).await.unwrap();
        let request = Request::builder()
            .method("POST")
            .uri(format!(
                "https://example.com/xhttp/{session}/{sequence}?x_padding={}",
                "X".repeat(100)
            ))
            .header(http::header::CONTENT_LENGTH, BYTES.to_string())
            .body(())
            .unwrap();
        let (response, mut send) = client.send_request(request, false).unwrap();
        send.send_data(Bytes::from(vec![value; BYTES]), true)
            .unwrap();
        (response, send)
    }

    async fn ok(&mut self, session: &str, sequence: u64, value: u8) {
        let (response, send) = self.post(session, sequence, value).await;
        let response = response.await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        drop(response);
        drop(send);
    }

    async fn fill(&mut self) -> XhttpH2LegacyApplicationBinding {
        let binding = self.registry.claim_legacy_application(SESSION).unwrap();
        for sequence in 0..8 {
            self.ok(SESSION, sequence, sequence.to_le_bytes()[0]).await;
        }
        binding
    }

    async fn waiting(&self) -> H2PacketBackpressureSnapshot {
        until(|| self.observer.snapshot().waiting.live_waiters == 1).await;
        let snapshot = self.observer.snapshot();
        assert_eq!(snapshot.waiting.waits_started, 1);
        assert_eq!(snapshot.waiting.live_payload_bytes, BYTES);
        assert!(snapshot.waiting.live_payload_capacity_bytes >= BYTES);
        assert_eq!(snapshot.waiting.waits_admitted, 0);
        assert!(snapshot.packet_budget_rejections > 0);
        assert_eq!(snapshot.byte_budget_rejections, 0);
        snapshot
    }

    async fn finish(mut self) -> (crate::XhttpH2ConnectionReport, H2PacketBackpressureSnapshot) {
        self.registry.close_all();
        self.physical.cancel();
        drop(self.client.take());
        let server_end = self.server.await.unwrap();
        let report = match server_end {
            Ok(report) => report,
            Err(error) => {
                assert!(
                    self.disconnect.is_cancelled(),
                    "unexpected original H2 connection error: {error:?}"
                );
                eprintln!("C55_H2_IO_CUT_SOURCE|original={error:?}");
                error
                    .report()
                    .expect("IO-cut error must retain original request accounting")
                    .clone()
            }
        };
        self.endpoint.cancel();
        let client_end = self.driver.await.unwrap();
        let snapshot = self.observer.snapshot();
        assert!(
            snapshot.is_drained(),
            "retained payload owner did not drain: {snapshot:?}"
        );
        assert_eq!(report.accepted_requests(), report.completed_requests());
        assert_eq!(report.requests_aborted(), 0);
        assert_eq!(report.request_panics(), 0);
        assert_eq!(report.drain_timeouts(), 0);
        eprintln!(
            "C55_H2_RETAINING|server={report:?}|client_end={client_end:?}|snapshot={snapshot:?}|server_window=1048576|client_default_window=65535|inbox=8x4096|driver_joined=true|server_joined=true"
        );
        (report, snapshot)
    }
}

async fn until(mut ready: impl FnMut() -> bool) {
    while !ready() {
        tokio::task::yield_now().await;
    }
}

async fn assert_no_ack(response: &mut h2::client::ResponseFuture) {
    poll_fn(|cx| {
        assert!(
            Pin::new(&mut *response).poll(cx).is_pending(),
            "full inbox must not ACK before admission"
        );
        Poll::Ready(())
    })
    .await;
}

fn read_original(binding: &mut XhttpH2LegacyApplicationBinding) {
    // All eight response ACKs already prove these exact packets are admitted.
    let mut bytes = vec![0; 8 * BYTES];
    binding.upload.read_exact(&mut bytes).unwrap();
    for sequence in 0..8 {
        assert!(
            bytes[sequence * BYTES..(sequence + 1) * BYTES]
                .iter()
                .all(|byte| *byte == sequence.to_le_bytes()[0])
        );
    }
}

#[tokio::test(flavor = "current_thread")]
async fn h2_original_full_inbox_waits_without_ack_then_consume_wakes_same_request() {
    tokio::time::timeout(WATCHDOG, async {
        let mut wire = Wire::new().await;
        let mut binding = wire.fill().await;
        let (mut ninth, send) = wire.post(SESSION, 8, 8).await;
        let original_id = ninth.stream_id();
        wire.waiting().await;
        assert_no_ack(&mut ninth).await;
        // Full-inbox duplicate/conflict precedence remains enforced.
        let (duplicate, duplicate_send) = wire.post(SESSION, 0, 0).await;
        let duplicate = duplicate.await.unwrap();
        assert_eq!(duplicate.status(), StatusCode::CONFLICT);
        drop(duplicate);
        drop(duplicate_send);
        let (conflict, conflict_send) = wire.post(SESSION, 0, 99).await;
        let conflict = conflict.await.unwrap();
        assert_eq!(conflict.status(), StatusCode::CONFLICT);
        drop(conflict);
        drop(conflict_send);
        assert_eq!(wire.observer.snapshot().waiting.live_waiters, 1);
        assert_no_ack(&mut ninth).await;
        read_original(&mut binding);
        assert_eq!(ninth.stream_id(), original_id);
        let admitted = ninth.await.unwrap();
        assert_eq!(admitted.status(), StatusCode::OK);
        let mut tail = [0; BYTES];
        binding.upload.read_exact(&mut tail).unwrap();
        assert_eq!(tail, [8; BYTES]);
        drop(admitted);
        drop(send);
        drop(binding);
        let (report, snapshot) = wire.finish().await;
        assert_eq!(snapshot.waiting.waits_admitted, 1);
        assert_eq!(snapshot.waiting.waits_failed_or_dropped, 0);
        assert_eq!(
            report.packet_budget_rejections(),
            0,
            "capacity wait is not an HTTP rejection"
        );
        assert_eq!(
            report.packet_admission_rejections(),
            1,
            "only original conflict rejects"
        );
        assert!(matches!(
            report
                .first_packet_admission_rejection()
                .unwrap()
                .packet_error,
            Some(crate::PacketUpServerError::Inbox(
                weneed_transport_core::PacketInboxError::DuplicatePayloadConflict
            ))
        ));
    })
    .await
    .expect("fixture watchdog: ordinary capacity recovery did not finish");
}

#[tokio::test(flavor = "current_thread")]
async fn h2_waiting_request_rst_drops_only_its_vec_and_same_connection_sibling_survives() {
    tokio::time::timeout(WATCHDOG, async {
        let mut wire = Wire::new().await;
        let mut binding = wire.fill().await;
        let (mut ninth, mut send) = wire.post(SESSION, 8, 8).await;
        wire.waiting().await;
        assert_no_ack(&mut ninth).await;
        send.send_reset(h2::Reason::CANCEL);
        until(|| {
            wire.observer.snapshot().request_resets == 1 && wire.observer.snapshot().is_drained()
        })
        .await;
        let failed = ninth.await.unwrap_err();
        assert_eq!(failed.reason(), Some(h2::Reason::CANCEL));
        drop(send);
        assert!(!wire.endpoint.is_cancelled());
        assert!(!wire.physical.is_cancelled());
        let mut sibling = wire
            .registry
            .claim_legacy_application("h2-live-sibling")
            .unwrap();
        wire.ok("h2-live-sibling", 0, 17).await;
        let mut sibling_bytes = [0; BYTES];
        sibling.upload.read_exact(&mut sibling_bytes).unwrap();
        assert_eq!(sibling_bytes, [17; BYTES]);
        // Request reset must not close or insert into the original session.
        read_original(&mut binding);
        wire.ok(SESSION, 8, 18).await;
        let mut replacement = [0; BYTES];
        binding.upload.read_exact(&mut replacement).unwrap();
        assert_eq!(replacement, [18; BYTES]);
        drop(binding);
        drop(sibling);
        let (report, snapshot) = wire.finish().await;
        assert_eq!(snapshot.waiting.waits_failed_or_dropped, 1);
        assert_eq!(snapshot.waiting.waits_admitted, 0);
        assert_eq!(snapshot.request_resets, 1);
        assert_eq!(report.route_failures(), 1);
        assert_eq!(report.packet_budget_rejections(), 0);
    })
    .await
    .expect("fixture watchdog: RST/sibling control did not finish");
}

#[derive(Clone, Copy, Debug)]
enum ScopeEnd {
    Endpoint,
    Connection,
    Session,
}

async fn scope_end(kind: ScopeEnd) {
    let mut wire = Wire::new().await;
    let mut binding = wire.fill().await;
    let (mut ninth, send) = wire.post(SESSION, 8, 8).await;
    wire.waiting().await;
    assert_no_ack(&mut ninth).await;
    // Consume accepted application bytes before closing; hold admission from
    // being repolled by remaining in this one current-thread owner turn.
    read_original(&mut binding);
    match kind {
        ScopeEnd::Endpoint => wire.endpoint.cancel(),
        ScopeEnd::Connection => wire.physical.cancel(),
        ScopeEnd::Session => wire.registry.close_all(),
    }
    until(|| wire.observer.snapshot().is_drained()).await;
    let terminal = ninth.await;
    match kind {
        ScopeEnd::Session => {
            let response = terminal.unwrap();
            assert_eq!(response.status(), StatusCode::INTERNAL_SERVER_ERROR);
        }
        ScopeEnd::Endpoint | ScopeEnd::Connection => {
            assert!(terminal.is_err());
        }
    }
    drop(send);
    drop(binding);
    let (report, snapshot) = wire.finish().await;
    assert_eq!(
        snapshot.waiting.waits_admitted, 0,
        "capacity release cannot override ended original authority"
    );
    assert_eq!(snapshot.waiting.waits_failed_or_dropped, 1);
    match kind {
        ScopeEnd::Endpoint => assert_eq!(snapshot.endpoint_cancels, 1),
        ScopeEnd::Connection => assert_eq!(snapshot.connection_cancels, 1),
        ScopeEnd::Session => assert_eq!(report.packet_admission_rejections(), 1),
    }
}

#[tokio::test(flavor = "current_thread")]
async fn h2_original_endpoint_cancel_wins_coready_capacity_release() {
    tokio::time::timeout(WATCHDOG, scope_end(ScopeEnd::Endpoint))
        .await
        .expect("endpoint scope watchdog");
}
#[tokio::test(flavor = "current_thread")]
async fn h2_original_physical_connection_cancel_wins_coready_capacity_release() {
    tokio::time::timeout(WATCHDOG, scope_end(ScopeEnd::Connection))
        .await
        .expect("physical scope watchdog");
}
#[tokio::test(flavor = "current_thread")]
async fn h2_original_session_close_wakes_waiter_without_admitting_released_capacity() {
    tokio::time::timeout(WATCHDOG, scope_end(ScopeEnd::Session))
        .await
        .expect("session scope watchdog");
}

#[tokio::test(flavor = "current_thread")]
async fn h2_actual_io_disconnect_ends_waiter_without_canceling_endpoint_or_session() {
    tokio::time::timeout(WATCHDOG, async {
        let mut wire = Wire::new().await;
        let mut binding = wire.fill().await;
        let (mut ninth, send) = wire.post(SESSION, 8, 8).await;
        wire.waiting().await;
        assert_no_ack(&mut ninth).await;
        // Drop the held ORIGINAL h2 connection future/duplex endpoint. The task
        // returns normally and remains explicitly joined, never abort/detach.
        wire.disconnect.cancel();
        until(|| wire.observer.snapshot().is_drained()).await;
        assert!(ninth.await.is_err());
        assert!(!wire.endpoint.is_cancelled());
        assert!(!wire.physical.is_cancelled());
        read_original(&mut binding);
        drop(send);
        drop(binding);
        let (report, snapshot) = wire.finish().await;
        assert_eq!(snapshot.waiting.waits_admitted, 0);
        assert_eq!(snapshot.waiting.waits_failed_or_dropped, 1);
        assert_eq!(snapshot.request_connection_errors, 1);
        assert_eq!(report.route_failures(), 1);
    })
    .await
    .expect("physical IO loss watchdog");
}

#[tokio::test(flavor = "current_thread")]
async fn h2_retained_future_drop_releases_original_vec_without_closing_session() {
    let plan = native_packet_xhttp_plan();
    let endpoint = CancellationToken::new();
    let router = XhttpH2ApplicationRouter::spawn(&plan, endpoint.clone()).unwrap();
    let registry = router.application.registry().clone();
    let mut binding = registry.claim_legacy_application(SESSION).unwrap();
    for sequence in 0_u8..8 {
        let response = router
            .application
            .admit_packet_up(
                ExtractedMetadata {
                    session_id: SESSION.to_owned(),
                    sequence: sequence.to_string(),
                },
                vec![sequence; BYTES],
                HeaderMap::new(),
                None,
            )
            .await;
        assert_eq!(response.into_parts().0, StatusCode::OK);
    }
    let lifetime = H2PacketAdmissionLifetime::new(endpoint.clone(), None);
    let observer = H2PacketBackpressureObserver::default();
    let mut payload = Vec::with_capacity(8192);
    payload.resize(BYTES, 8);
    let capacity = payload.capacity();
    let mut future = Box::pin(router.application.admit_packet_up_h2(
        ExtractedMetadata {
            session_id: SESSION.to_owned(),
            sequence: "8".to_owned(),
        },
        payload,
        HeaderMap::new(),
        H2PacketAdmissionContext {
            lifetime: &lifetime,
            observation: &observer,
        },
        None,
    ));
    poll_fn(|cx| {
        assert!(future.as_mut().poll(cx).is_pending());
        Poll::Ready(())
    })
    .await;
    assert_eq!(
        observer.snapshot().waiting.live_payload_capacity_bytes,
        capacity
    );
    drop(future);
    assert!(observer.snapshot().is_drained());
    assert_eq!(observer.snapshot().waiting.waits_failed_or_dropped, 1);
    assert!(!endpoint.is_cancelled());
    assert!(!lifetime.is_finished());
    read_original(&mut binding);
    let response = router
        .application
        .admit_packet_up_h2(
            ExtractedMetadata {
                session_id: SESSION.to_owned(),
                sequence: "8".to_owned(),
            },
            vec![18; BYTES],
            HeaderMap::new(),
            H2PacketAdmissionContext {
                lifetime: &lifetime,
                observation: &observer,
            },
            None,
        )
        .await;
    assert_eq!(response.into_parts().0, StatusCode::OK);
    let mut actual = [0; BYTES];
    binding.upload.read_exact(&mut actual).unwrap();
    assert_eq!(actual, [18; BYTES]);
    registry.close_all();
    endpoint.cancel();
    drop(binding);
}
