// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::collections::BTreeMap;
use std::future::pending;
use std::num::NonZeroU32;
use std::sync::Arc;
use std::time::Duration;

use bytes::{Buf as _, Bytes};
use http::header::CONTENT_LENGTH;
use http::{HeaderValue, Method, Request, Response, StatusCode};
use tokio::io::{AsyncRead, AsyncReadExt as _, AsyncWriteExt as _, duplex};
use tokio::sync::{mpsc, oneshot};
use tokio::task::JoinHandle;
use tokio::time::{sleep, timeout};
use weneed_config_adapter::{XhttpPlan, parse_native_config_json};

use super::*;

mod auth_close;
mod receive_window;

const TEST_TIMEOUT: Duration = Duration::from_secs(5);
const CLIENT_CONNECTION_PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
const EMPTY_SETTINGS_FRAME: &[u8] = &[0, 0, 0, 4, 0, 0, 0, 0, 0];

struct H2Harness {
    sender: h2::client::SendRequest<Bytes>,
    client: JoinHandle<Result<(), h2::Error>>,
    server: JoinHandle<Result<XhttpH2ConnectionReport, XhttpH2ConnectionError>>,
    cancellation: CancellationToken,
}

impl H2Harness {
    async fn spawn<L, LF, LE>(plan: &XhttpPlan, legacy: L) -> Self
    where
        L: Fn(XhttpH2LegacyRequest) -> LF + Send + Sync + 'static,
        LF: Future<Output = Result<(), LE>> + Send + 'static,
        LE: fmt::Display + Send + 'static,
    {
        let cancellation = CancellationToken::new();
        let policy = XhttpH2ConnectionPolicy::new(
            NonZeroU32::new(16).unwrap(),
            Duration::from_secs(1),
            Duration::from_secs(1),
            Duration::from_millis(500),
            Duration::from_millis(1),
        )
        .unwrap();
        let service =
            XhttpH2ConnectionService::spawn_with_policy(plan, cancellation.clone(), policy)
                .unwrap();
        let (client_io, server_io) = duplex(512 * 1024);
        let server = tokio::spawn(async move { service.serve(server_io, legacy).await });
        let (sender, connection) = h2::client::handshake(client_io).await.unwrap();
        let client = tokio::spawn(connection);
        Self {
            sender,
            client,
            server,
            cancellation,
        }
    }

    async fn exchange(
        &mut self,
        mut request: Request<()>,
        body: Bytes,
    ) -> Result<Response<h2::RecvStream>, h2::Error> {
        if !body.is_empty() && !request.headers().contains_key(CONTENT_LENGTH) {
            request.headers_mut().insert(
                CONTENT_LENGTH,
                HeaderValue::from_str(&body.len().to_string()).unwrap(),
            );
        }
        let end_stream = body.is_empty();
        let mut ready = timeout(TEST_TIMEOUT, self.sender.clone().ready())
            .await
            .expect("H2 request readiness timed out")?;
        let (response, stream) = ready.send_request(request, end_stream)?;
        if !end_stream {
            send_body(stream, body).await?;
        }
        timeout(TEST_TIMEOUT, response)
            .await
            .expect("H2 response timed out")
    }

    async fn stop(self) -> XhttpH2ConnectionReport {
        self.cancellation.cancel();
        let result = timeout(TEST_TIMEOUT, self.server)
            .await
            .expect("H2 server stop timed out")
            .expect("H2 server task panicked");
        let _ = timeout(TEST_TIMEOUT, self.client).await;
        report_from(result)
    }
}

fn native_inbound_xhttp_json(settings: &str) -> String {
    format!(
        r#"{{
            "general": {{"schema": {{"major": 1, "minor": 0}}}},
            "inbound": [{{
                "tag": "server",
                "protocol": "vless",
                "listen": {{"address": "127.0.0.1", "port": 443}},
                "settings": {{"users": [{{"uuid": "00112233-4455-6677-8899-aabbccddeeff"}}]}},
                "transport": {{"type": "xhttp", "settings": {settings}}},
                "security": {{"type": "none"}}
            }}],
            "outbound": [{{"tag": "direct", "protocol": "direct"}}],
            "route": {{"final": "direct"}}
        }}"#
    )
}

fn native_inbound_xhttp(settings: &str) -> XhttpPlan {
    let core = parse_native_config_json(&native_inbound_xhttp_json(settings)).unwrap();
    core.inbounds()[0].stream().unwrap().xhttp().unwrap().clone()
}

fn plan() -> XhttpPlan {
    native_inbound_xhttp(
        r#"{
            "path":"/xhttp/", "mode":"packet-up",
            "placement":{"uplinkData":{"in":"body"}},
            "limits":{"maxEachPostBytes":131072,"maxBufferedPosts":4}
        }"#,
    )
}

#[test]
fn config_validation_is_runtime_free_and_preserves_typed_failures() {
    assert!(tokio::runtime::Handle::try_current().is_err());
    XhttpH2ConnectionService::validate_config(&plan()).unwrap();

    // Native JSON rejects malformed padding headers and negative post sizes at parse time.
    assert!(
        parse_native_config_json(&native_inbound_xhttp_json(
            r#"{
                "path":"/xhttp/", "mode":"packet-up",
                "padding":{
                    "obfsMode":true,
                    "placement":"queryInHeader",
                    "header":"bad header"
                }
            }"#,
        ))
        .is_err()
    );
    assert!(
        parse_native_config_json(&native_inbound_xhttp_json(
            r#"{
                "path":"/xhttp/", "mode":"packet-up",
                "limits":{"maxEachPostBytes":-1}
            }"#,
        ))
        .is_err()
    );

    let invalid_router = native_inbound_xhttp(
        r#"{
            "path":"/xhttp/", "mode":"packet-up",
            "limits":{"maxBufferedPosts":8193}
        }"#,
    );
    assert!(matches!(
        XhttpH2ConnectionService::validate_config(&invalid_router),
        Err(XhttpH2ConnectionServiceBuildError::Envelope(
            XhttpH2RequestEnvelopeBuildError::Router(
                crate::XhttpH2ApplicationRouterBuildError::PacketLimits(
                    weneed_transport_core::PacketLimitsError::QueueExceedsDedupLimit
                )
            )
        ))
    ));
}

#[test]
fn invalid_config_short_circuits_before_registry_spawn() {
    assert!(tokio::runtime::Handle::try_current().is_err());
    let invalid_router = native_inbound_xhttp(
        r#"{
            "path":"/xhttp/", "mode":"packet-up",
            "limits":{"maxBufferedPosts":8193}
        }"#,
    );

    assert!(matches!(
        XhttpH2ConnectionService::spawn_with_policy(
            &invalid_router,
            CancellationToken::new(),
            XhttpH2ConnectionPolicy::default(),
        ),
        Err(XhttpH2ConnectionServiceBuildError::Envelope(
            XhttpH2RequestEnvelopeBuildError::Router(
                crate::XhttpH2ApplicationRouterBuildError::PacketLimits(
                    weneed_transport_core::PacketLimitsError::QueueExceedsDedupLimit
                )
            )
        ))
    ));
}

fn padded_uri(path: &str) -> String {
    format!("{path}?x_padding={}", "X".repeat(100))
}

fn request(method: Method, path: &str) -> Request<()> {
    Request::builder()
        .method(method)
        .uri(padded_uri(path))
        .body(())
        .unwrap()
}

async fn collect_recv_stream(body: &mut h2::RecvStream) -> Result<Vec<u8>, String> {
    let mut output = Vec::new();
    while let Some(next) = body.data().await {
        let bytes = next.map_err(|error| error.to_string())?;
        let length = bytes.len();
        body.flow_control()
            .release_capacity(length)
            .map_err(|error| error.to_string())?;
        output.extend_from_slice(&bytes);
    }
    Ok(output)
}

async fn send_body(mut stream: h2::SendStream<Bytes>, mut body: Bytes) -> Result<(), h2::Error> {
    while body.has_remaining() {
        stream.reserve_capacity(body.remaining());
        let capacity = std::future::poll_fn(|cx| stream.poll_capacity(cx))
            .await
            .ok_or_else(|| h2::Error::from(Reason::STREAM_CLOSED))??;
        let length = capacity.min(body.remaining());
        let chunk = body.split_to(length);
        let end_stream = body.is_empty();
        stream.send_data(chunk, end_stream)?;
    }
    Ok(())
}

fn report_from(
    result: Result<XhttpH2ConnectionReport, XhttpH2ConnectionError>,
) -> XhttpH2ConnectionReport {
    match result {
        Ok(report) => report,
        Err(XhttpH2ConnectionError::Connection { report, .. }) => *report,
        Err(error) => panic!("unexpected H2 connection failure: {error}"),
    }
}

async fn read_raw_frame<R>(reader: &mut R) -> (u8, u8, u32, Vec<u8>)
where
    R: AsyncRead + Unpin,
{
    let mut header = [0_u8; 9];
    timeout(TEST_TIMEOUT, reader.read_exact(&mut header))
        .await
        .expect("H2 frame header timed out")
        .expect("H2 frame header read failed");
    let length =
        usize::from(header[0]) << 16 | usize::from(header[1]) << 8 | usize::from(header[2]);
    let mut payload = vec![0_u8; length];
    timeout(TEST_TIMEOUT, reader.read_exact(&mut payload))
        .await
        .expect("H2 frame payload timed out")
        .expect("H2 frame payload read failed");
    let stream_id = u32::from_be_bytes([header[5], header[6], header[7], header[8]]) & 0x7fff_ffff;
    (header[3], header[4], stream_id, payload)
}

fn decode_settings(payload: &[u8]) -> BTreeMap<u16, u32> {
    assert_eq!(payload.len() % 6, 0);
    let (chunks, _) = payload.as_chunks::<6>();
    chunks
        .iter()
        .map(|&[k0, k1, v0, v1, v2, v3]| {
            (
                u16::from_be_bytes([k0, k1]),
                u32::from_be_bytes([v0, v1, v2, v3]),
            )
        })
        .collect()
}

async fn advertised_server_settings(plan: XhttpPlan) -> (BTreeMap<u16, u32>, u32) {
    let cancellation = CancellationToken::new();
    let service = XhttpH2ConnectionService::spawn(&plan, cancellation.clone()).unwrap();
    let (mut client_io, server_io) = duplex(64 * 1024);
    let server = tokio::spawn(async move {
        service
            .serve(server_io, |_legacy| async { Ok::<(), String>(()) })
            .await
    });

    client_io
        .write_all(CLIENT_CONNECTION_PREFACE)
        .await
        .unwrap();
    client_io.write_all(EMPTY_SETTINGS_FRAME).await.unwrap();
    client_io.flush().await.unwrap();

    let mut settings = None;
    let mut connection_window_increment = None;
    for _ in 0..4 {
        let (kind, flags, stream_id, payload) = read_raw_frame(&mut client_io).await;
        match (kind, flags & 1, stream_id) {
            (4, 0, 0) => settings = Some(decode_settings(&payload)),
            (8, _, 0) => {
                assert_eq!(payload.len(), 4);
                connection_window_increment = Some(
                    u32::from_be_bytes([payload[0], payload[1], payload[2], payload[3]])
                        & 0x7fff_ffff,
                );
            }
            _ => {}
        }
        if settings.is_some() && connection_window_increment.is_some() {
            break;
        }
    }

    cancellation.cancel();
    drop(client_io);
    let _ = timeout(TEST_TIMEOUT, server).await;
    (
        settings.expect("server did not advertise H2 SETTINGS"),
        connection_window_increment.expect("server did not enlarge the H2 connection window"),
    )
}

#[tokio::test(flavor = "current_thread")]
async fn legacy_owner_receives_the_unread_request_and_prepared_headers() {
    let (events, mut event_receiver) = mpsc::unbounded_channel();
    let mut h2 = H2Harness::spawn(&plan(), move |legacy| {
        let events = events.clone();
        async move {
            let (_, mut request, mut respond, response_headers) = legacy.into_parts();
            let body = collect_recv_stream(request.body_mut()).await?;
            let method = request.method().clone();
            let uri = request.uri().clone();
            let mut response = Response::builder()
                .status(StatusCode::NO_CONTENT)
                .body(())
                .unwrap();
            response.headers_mut().clone_from(&response_headers);
            respond
                .send_response(response, true)
                .map_err(|error| error.to_string())?;
            events
                .send((method, uri, body, response_headers))
                .map_err(|_| "legacy event receiver closed".to_owned())
        }
    })
    .await;

    let response = h2
        .exchange(
            request(Method::GET, "/xhttp/legacy"),
            Bytes::from_static(b"legacy-body"),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::NO_CONTENT);
    let (method, uri, body, response_headers) = timeout(TEST_TIMEOUT, event_receiver.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(method, Method::GET);
    assert_eq!(uri.path(), "/xhttp/legacy");
    assert_eq!(body, b"legacy-body");
    assert!(response_headers.contains_key("x-padding"));

    let report = h2.stop().await;
    assert_eq!(report.accepted_requests(), 1);
    assert_eq!(report.completed_requests(), 1);
    assert_eq!(report.legacy_requests(), 1);
    assert_eq!(report.handled_requests(), 0);
}

#[tokio::test(flavor = "current_thread")]
async fn legacy_failure_is_request_local() {
    let mut h2 = H2Harness::spawn(&plan(), |legacy| async move {
        let (_, request, mut respond, _) = legacy.into_parts();
        if request.uri().path().ends_with("/fail") {
            return Err("injected Legacy failure");
        }
        let response = Response::builder()
            .status(StatusCode::NO_CONTENT)
            .body(())
            .unwrap();
        respond
            .send_response(response, true)
            .map_err(|_| "sending Legacy response")?;
        Ok(())
    })
    .await;

    let failed = Request::builder()
        .method(Method::GET)
        .uri(padded_uri("/xhttp/fail"))
        .body(())
        .unwrap();
    assert!(h2.exchange(failed, Bytes::new()).await.is_err());

    let response = h2
        .exchange(request(Method::GET, "/xhttp/success"), Bytes::new())
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::NO_CONTENT);
    let report = h2.stop().await;
    assert_eq!(report.accepted_requests(), 2);
    assert_eq!(report.legacy_requests(), 2);
    assert_eq!(report.legacy_failures(), 1);
    assert!(
        report
            .last_request_failure()
            .is_some_and(|error| error.contains("injected Legacy failure"))
    );
}

#[tokio::test(flavor = "current_thread")]
async fn cancellation_interrupts_a_stalled_handshake() {
    let cancellation = CancellationToken::new();
    let service = XhttpH2ConnectionService::spawn(&plan(), cancellation.clone()).unwrap();
    let (_client, server) = duplex(1024);
    let task = tokio::spawn(async move {
        service
            .serve(server, |_legacy| async { Ok::<(), String>(()) })
            .await
    });
    sleep(Duration::from_millis(20)).await;
    cancellation.cancel();
    let error = timeout(TEST_TIMEOUT, task)
        .await
        .unwrap()
        .unwrap()
        .unwrap_err();
    assert!(matches!(
        error,
        XhttpH2ConnectionError::CancelledDuringHandshake
    ));
}

#[tokio::test(flavor = "current_thread")]
async fn reality_connection_cancellation_interrupts_a_stalled_handshake() {
    let global_cancellation = CancellationToken::new();
    let connection_cancellation = CancellationToken::new();
    let service = XhttpH2ConnectionService::spawn(&plan(), global_cancellation.clone()).unwrap();
    let (_client, server) = duplex(1024);
    let worker_cancellation = connection_cancellation.clone();
    let task = tokio::spawn(async move {
        service
            .serve_with_connection_cancellation(
                server,
                |_legacy| async { Ok::<(), String>(()) },
                worker_cancellation,
                Duration::from_millis(1),
                None,
            )
            .await
    });
    sleep(Duration::from_millis(20)).await;
    connection_cancellation.cancel();
    let error = timeout(TEST_TIMEOUT, task)
        .await
        .unwrap()
        .unwrap()
        .unwrap_err();
    assert!(matches!(
        error,
        XhttpH2ConnectionError::CancelledDuringHandshake
    ));
    assert!(!global_cancellation.is_cancelled());
}

#[tokio::test(flavor = "current_thread")]
async fn reality_connection_cancellation_gracefully_stops_only_that_parent() {
    let global_cancellation = CancellationToken::new();
    let connection_cancellation = CancellationToken::new();
    let service = XhttpH2ConnectionService::spawn(&plan(), global_cancellation.clone()).unwrap();
    let (client_io, server_io) = duplex(1024);
    let server_connection_cancellation = connection_cancellation.clone();
    let server = tokio::spawn(async move {
        service
            .serve_with_connection_cancellation(
                server_io,
                |_legacy| async { Ok::<(), String>(()) },
                server_connection_cancellation,
                Duration::from_millis(1),
                None,
            )
            .await
    });
    let (_sender, client_connection) = h2::client::handshake(client_io).await.unwrap();
    let client = tokio::spawn(client_connection);
    sleep(Duration::from_millis(20)).await;
    connection_cancellation.cancel();

    let report = timeout(TEST_TIMEOUT, server)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(report.graceful_shutdowns(), 1);
    assert!(!global_cancellation.is_cancelled());
    let _ = timeout(TEST_TIMEOUT, client).await;
}

#[tokio::test(flavor = "current_thread")]
async fn first_settings_deadline_rejects_a_prefaced_but_silent_peer() {
    let cancellation = CancellationToken::new();
    let policy = XhttpH2ConnectionPolicy::new(
        NonZeroU32::new(16).unwrap(),
        Duration::from_secs(1),
        Duration::from_millis(20),
        Duration::from_millis(100),
        Duration::from_millis(1),
    )
    .unwrap();
    let service =
        XhttpH2ConnectionService::spawn_with_policy(&plan(), cancellation, policy).unwrap();
    let (mut client, server) = duplex(1024);
    let task = tokio::spawn(async move {
        service
            .serve(server, |_legacy| async { Ok::<(), String>(()) })
            .await
    });
    client.write_all(CLIENT_CONNECTION_PREFACE).await.unwrap();
    client.flush().await.unwrap();

    let error = timeout(TEST_TIMEOUT, task)
        .await
        .unwrap()
        .unwrap()
        .unwrap_err();
    assert!(matches!(
        error,
        XhttpH2ConnectionError::FirstSettingsTimedOut
    ));
}

#[tokio::test(flavor = "current_thread")]
async fn first_settings_deadline_requires_the_complete_frame() {
    let cancellation = CancellationToken::new();
    let policy = XhttpH2ConnectionPolicy::new(
        NonZeroU32::new(16).unwrap(),
        Duration::from_secs(1),
        Duration::from_millis(20),
        Duration::from_millis(100),
        Duration::from_millis(1),
    )
    .unwrap();
    let service =
        XhttpH2ConnectionService::spawn_with_policy(&plan(), cancellation, policy).unwrap();
    let (mut client, server) = duplex(1024);
    let task = tokio::spawn(async move {
        service
            .serve(server, |_legacy| async { Ok::<(), String>(()) })
            .await
    });
    client.write_all(CLIENT_CONNECTION_PREFACE).await.unwrap();
    client
        .write_all(&[0, 0, 6, 4, 0, 0, 0, 0, 0])
        .await
        .unwrap();
    client.flush().await.unwrap();

    let error = timeout(TEST_TIMEOUT, task)
        .await
        .unwrap()
        .unwrap()
        .unwrap_err();
    assert!(matches!(
        error,
        XhttpH2ConnectionError::FirstSettingsTimedOut
    ));
}

#[tokio::test(flavor = "current_thread")]
async fn complete_first_settings_does_not_expire_an_idle_parent() {
    let cancellation = CancellationToken::new();
    let policy = XhttpH2ConnectionPolicy::new(
        NonZeroU32::new(16).unwrap(),
        Duration::from_secs(1),
        Duration::from_millis(20),
        Duration::from_millis(100),
        Duration::from_millis(1),
    )
    .unwrap();
    let service =
        XhttpH2ConnectionService::spawn_with_policy(&plan(), cancellation.clone(), policy).unwrap();
    let (mut client, server) = duplex(1024);
    let task = tokio::spawn(async move {
        service
            .serve(server, |_legacy| async { Ok::<(), String>(()) })
            .await
    });
    client.write_all(CLIENT_CONNECTION_PREFACE).await.unwrap();
    client.write_all(EMPTY_SETTINGS_FRAME).await.unwrap();
    client.flush().await.unwrap();
    sleep(Duration::from_millis(50)).await;
    assert!(!task.is_finished());

    cancellation.cancel();
    let report = timeout(TEST_TIMEOUT, task).await.unwrap().unwrap().unwrap();
    assert_eq!(report.accepted_requests(), 0);
}

#[tokio::test(flavor = "current_thread")]
async fn shutdown_deadline_aborts_only_connection_local_legacy_work() {
    let (entered, entered_receiver) = oneshot::channel();
    let entered = Arc::new(std::sync::Mutex::new(Some(entered)));
    let h2 = H2Harness::spawn(&plan(), move |_legacy| {
        if let Some(entered) = entered.lock().unwrap().take() {
            let _ = entered.send(());
        }
        pending::<Result<(), String>>()
    })
    .await;

    let mut ready = h2.sender.clone().ready().await.unwrap();
    let (_response, _stream) = ready
        .send_request(request(Method::GET, "/xhttp/legacy"), true)
        .unwrap();
    timeout(TEST_TIMEOUT, entered_receiver)
        .await
        .unwrap()
        .unwrap();
    let report = h2.stop().await;
    assert_eq!(report.drain_timeouts(), 1);
    assert_eq!(report.requests_aborted(), 1);
}

#[tokio::test(flavor = "current_thread")]
async fn advertised_h2_limits_match_defaults_and_honor_server_header_bytes() {
    let (defaults, default_window_increment) = advertised_server_settings(plan()).await;
    assert_eq!(defaults.get(&1), Some(&4_096));
    assert_eq!(defaults.get(&3), Some(&250));
    assert_eq!(defaults.get(&4), Some(&(1 << 20)));
    assert_eq!(defaults.get(&5), Some(&(1 << 20)));
    assert_eq!(defaults.get(&6), Some(&16_384));
    assert_eq!(defaults.get(&8), Some(&1));
    assert_eq!(
        default_window_increment,
        DEFAULT_H2_CONNECTION_RECEIVE_WINDOW_SIZE - 65_535
    );

    let configured = native_inbound_xhttp(
        r#"{
            "path":"/xhttp/", "mode":"packet-up",
            "limits":{"maxHeaderBytes":16384}
        }"#,
    );
    let (configured, configured_window_increment) = advertised_server_settings(configured).await;
    assert_eq!(configured.get(&6), Some(&24_576));
    assert_eq!(configured_window_increment, default_window_increment);
}

#[test]
fn policy_rejects_zero_execution_timeouts() {
    let non_zero = Duration::from_millis(1);
    let streams = NonZeroU32::new(1).unwrap();
    let defaults = XhttpH2ConnectionPolicy::default();
    assert_eq!(defaults.max_concurrent_streams(), 250);
    assert_eq!(defaults.handshake_timeout(), Duration::from_secs(10));
    assert_eq!(defaults.first_settings_timeout(), Duration::from_secs(2));
    assert_eq!(
        XhttpH2ConnectionPolicy::new(streams, Duration::ZERO, non_zero, non_zero, non_zero),
        Err(XhttpH2ConnectionPolicyError::ZeroHandshakeTimeout)
    );
    assert_eq!(
        XhttpH2ConnectionPolicy::new(streams, non_zero, Duration::ZERO, non_zero, non_zero),
        Err(XhttpH2ConnectionPolicyError::ZeroFirstSettingsTimeout)
    );
    assert_eq!(
        XhttpH2ConnectionPolicy::new(streams, non_zero, non_zero, Duration::ZERO, non_zero),
        Err(XhttpH2ConnectionPolicyError::ZeroShutdownTimeout)
    );
    assert_eq!(
        XhttpH2ConnectionPolicy::new(streams, non_zero, non_zero, non_zero, Duration::ZERO),
        Err(XhttpH2ConnectionPolicyError::ZeroCancellationPollInterval)
    );
}

#[tokio::test(flavor = "current_thread")]
async fn mtls_rotation_sends_h2_goaway_and_drains_cleanly() {
    use std::sync::atomic::{AtomicU64, Ordering};
    use weneed_tls_certs::tls_client_auth::{ClientCertificateAdmission, ClientPrincipalIdentity};

    let cancellation = CancellationToken::new();
    let policy = XhttpH2ConnectionPolicy::new(
        NonZeroU32::new(16).unwrap(),
        Duration::from_secs(1),
        Duration::from_secs(1),
        Duration::from_millis(500),
        Duration::from_millis(1),
    )
    .unwrap();
    let service =
        XhttpH2ConnectionService::spawn_with_policy(&plan(), cancellation.clone(), policy).unwrap();
    let (client_io, server_io) = duplex(64 * 1024);

    let auth_gen = Arc::new(AtomicU64::new(1));
    let (watch_tx, _watch_rx) = tokio::sync::watch::channel(1u64);
    let admission = ClientCertificateAdmission::from_watch_for_test(
        1,
        Arc::clone(&auth_gen),
        watch_tx.clone(),
        true,
        None,
        None,
        Some(ClientPrincipalIdentity {
            leaf_sha256: [0x42; 32],
            scope_id: 7,
        }),
    );

    let (inflight_started_tx, inflight_started_rx) = oneshot::channel();
    let (release_inflight_tx, release_inflight_rx) = oneshot::channel();
    let inflight_started = Arc::new(std::sync::Mutex::new(Some(inflight_started_tx)));
    let release_inflight = Arc::new(std::sync::Mutex::new(Some(release_inflight_rx)));

    let server = tokio::spawn(async move {
        service
            .serve_with_connection_cancellation_endpoint_and_mtls(
                server_io,
                move |legacy| {
                    let started = inflight_started.lock().unwrap().take();
                    let release = release_inflight.lock().unwrap().take();
                    async move {
                        if let Some(tx) = started {
                            let _ = tx.send(());
                        }
                        if let Some(rx) = release {
                            let _ = rx.await;
                        }
                        let (_, _req, mut respond, _) = legacy.into_parts();
                        let mut send = respond
                            .send_response(
                                Response::builder().status(StatusCode::OK).body(()).unwrap(),
                                false,
                            )
                            .map_err(|e| e.to_string())?;
                        send.send_data(Bytes::from_static(b"drained-ok"), true)
                            .map_err(|e| e.to_string())?;
                        Ok::<(), String>(())
                    }
                },
                (CancellationToken::new(), Duration::from_millis(1)),
                None,
                Some(admission),
            )
            .await
    });

    let (sender, connection) = h2::client::handshake(client_io).await.unwrap();
    let client_driver = tokio::spawn(connection);

    // Launch one in-flight request before rotation.
    let mut ready = sender.clone().ready().await.unwrap();
    let (resp_fut, _send_stream) = ready
        .send_request(request(Method::GET, "/xhttp/legacy"), true)
        .unwrap();
    timeout(TEST_TIMEOUT, inflight_started_rx)
        .await
        .unwrap()
        .unwrap();

    // Rotate serverClientAuthGen 1 -> 2 while request is in-flight: server must emit GOAWAY,
    // allow the in-flight request to drain cleanly, and close the connection once drained.
    auth_gen.store(2, Ordering::Release);
    let _ = watch_tx.send(2);
    sleep(Duration::from_millis(25)).await;

    // Release in-flight request and confirm it completes cleanly with 200 OK.
    let _ = release_inflight_tx.send(());
    let resp = timeout(TEST_TIMEOUT, resp_fut).await.unwrap().unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let mut recv_body = resp.into_body();
    let body = collect_recv_stream(&mut recv_body).await.unwrap();
    assert_eq!(body.as_slice(), b"drained-ok");

    // Server must terminate the connection promptly after the GOAWAY drain completes (without
    // needing outer cancellation!).
    let report = timeout(TEST_TIMEOUT, server).await.unwrap().unwrap().unwrap();
    assert_eq!(report.accepted_requests(), 1);
    let _ = timeout(TEST_TIMEOUT, client_driver).await;
}

#[tokio::test(flavor = "current_thread")]
async fn mtls_ntp_expiry_triggers_h2_goaway_on_idle_connection() {
    use std::sync::atomic::AtomicU64;
    use weneed_platform_net::NtpClock;
    use weneed_tls_certs::tls_client_auth::{ClientCertificateAdmission, ClientPrincipalIdentity};

    let cancellation = CancellationToken::new();
    let policy = XhttpH2ConnectionPolicy::new(
        NonZeroU32::new(16).unwrap(),
        Duration::from_secs(1),
        Duration::from_secs(1),
        Duration::from_millis(500),
        Duration::from_millis(1),
    )
    .unwrap();
    let service =
        XhttpH2ConnectionService::spawn_with_policy(&plan(), cancellation.clone(), policy).unwrap();
    let (client_io, server_io) = duplex(64 * 1024);

    let clock = Arc::new(NtpClock::new(true));
    let now_secs = u64::try_from(clock.now_unix_ms() / 1000).unwrap();
    let auth_gen = Arc::new(AtomicU64::new(1));
    let (watch_tx, _watch_rx) = tokio::sync::watch::channel(1u64);
    let admission = ClientCertificateAdmission::from_watch_for_test(
        1,
        Arc::clone(&auth_gen),
        watch_tx,
        true,
        Some(now_secs + 60),
        Some(Arc::clone(&clock)),
        Some(ClientPrincipalIdentity {
            leaf_sha256: [0x55; 32],
            scope_id: 9,
        }),
    );

    let server = tokio::spawn(async move {
        service
            .serve_with_connection_cancellation_endpoint_and_mtls(
                server_io,
                |_legacy| async { Ok::<(), String>(()) },
                (CancellationToken::new(), Duration::from_millis(1)),
                None,
                Some(admission),
            )
            .await
    });

    let (_sender, connection) = h2::client::handshake(client_io).await.unwrap();
    let client_driver = tokio::spawn(connection);
    sleep(Duration::from_millis(20)).await;
    assert!(!server.is_finished());

    // Advance NTP clock +120s past cert notAfter -> idle H2 server must immediately GOAWAY & exit.
    let sync_ms = i64::try_from(now_secs).unwrap() * 1000;
    clock.apply_sample(120_000, sync_ms, 5);
    let report = timeout(TEST_TIMEOUT, server).await.unwrap().unwrap().unwrap();
    assert_eq!(report.accepted_requests(), 0);
    let _ = timeout(TEST_TIMEOUT, client_driver).await;
}

#[tokio::test(flavor = "current_thread")]
async fn mtls_explicit_revocation_aborts_inflight_h2_stream_immediately() {
    use std::sync::atomic::{AtomicU64, Ordering};
    use weneed_tls_certs::tls_client_auth::{ClientCertificateAdmission, ClientPrincipalIdentity};

    let cancellation = CancellationToken::new();
    let policy = XhttpH2ConnectionPolicy::new(
        NonZeroU32::new(16).unwrap(),
        Duration::from_secs(1),
        Duration::from_secs(1),
        Duration::from_millis(500),
        Duration::from_millis(1),
    )
    .unwrap();
    let service =
        XhttpH2ConnectionService::spawn_with_policy(&plan(), cancellation.clone(), policy).unwrap();
    let (client_io, server_io) = duplex(64 * 1024);

    let auth_gen = Arc::new(AtomicU64::new(1));
    let (watch_tx, _watch_rx) = tokio::sync::watch::channel(1u64);
    let admission = ClientCertificateAdmission::from_watch_for_test(
        1,
        Arc::clone(&auth_gen),
        watch_tx.clone(),
        false,
        None,
        None,
        Some(ClientPrincipalIdentity {
            leaf_sha256: [0x66; 32],
            scope_id: 11,
        }),
    );

    let (started_tx, started_rx) = oneshot::channel();
    let started = Arc::new(std::sync::Mutex::new(Some(started_tx)));

    let server = tokio::spawn(async move {
        service
            .serve_with_connection_cancellation_endpoint_and_mtls(
                server_io,
                move |_legacy| {
                    if let Some(tx) = started.lock().unwrap().take() {
                        let _ = tx.send(());
                    }
                    pending::<Result<(), String>>()
                },
                (CancellationToken::new(), Duration::from_millis(1)),
                None,
                Some(admission),
            )
            .await
    });

    let (sender, connection) = h2::client::handshake(client_io).await.unwrap();
    let client_driver = tokio::spawn(connection);

    let mut ready = sender.clone().ready().await.unwrap();
    let (resp_fut, _send_stream) = ready
        .send_request(request(Method::GET, "/xhttp/legacy"), true)
        .unwrap();
    timeout(TEST_TIMEOUT, started_rx).await.unwrap().unwrap();

    // Revoke client cert (still_verified = false): server must immediately abort in-flight request!
    auth_gen.store(2, Ordering::Release);
    let _ = watch_tx.send(2);

    let err = timeout(TEST_TIMEOUT, resp_fut).await.unwrap().unwrap_err();
    assert!(err.is_reset() || err.is_go_away() || err.is_io(), "expected reset/goaway on revocation, got: {err:?}");
    let report = timeout(TEST_TIMEOUT, server).await.unwrap().unwrap().unwrap();
    assert_eq!(report.requests_aborted(), 1);
    let _ = timeout(TEST_TIMEOUT, client_driver).await;
}
