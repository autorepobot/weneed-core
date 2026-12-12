// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::future::poll_fn;
use std::io::Read as _;
use std::time::Duration;

use bytes::{Buf as _, Bytes};
use http::header::{CACHE_CONTROL, CONTENT_LENGTH, COOKIE};
use http::{HeaderMap, HeaderValue, Method, Request, Response, StatusCode, Uri};
use tokio::io::duplex;
use tokio::sync::mpsc;
use tokio::time::timeout;
use weneed_config_adapter::parse_native_config_json;
use weneed_transport_core::PacketUpAccept;

use super::*;

const TEST_TIMEOUT: Duration = Duration::from_secs(5);
const OUTER_HEADER: &str = "x-test-outer-envelope";

enum RouterEvent {
    Legacy {
        kind: XhttpH2LegacyKind,
        method: Method,
        uri: Uri,
        body: Vec<u8>,
        response_headers: Box<HeaderMap>,
    },
    Handled(Box<XhttpH2HandledRequest>),
    Error(String),
}

struct H2Harness {
    router: XhttpH2ApplicationRouter,
    sender: h2::client::SendRequest<Bytes>,
    events: mpsc::UnboundedReceiver<RouterEvent>,
    cancellation: CancellationToken,
}

impl H2Harness {
    async fn spawn(plan: &XhttpPlan) -> Self {
        let cancellation = CancellationToken::new();
        let router = XhttpH2ApplicationRouter::spawn(plan, cancellation.clone()).unwrap();
        let server_router = router.clone();
        let (client_io, server_io) = duplex(512 * 1024);
        let (sender, client_connection) = h2::client::handshake(client_io).await.unwrap();
        tokio::spawn(async move {
            let _ = client_connection.await;
        });

        let (events, event_receiver) = mpsc::unbounded_channel();
        tokio::spawn(async move {
            let mut connection = h2::server::handshake(server_io).await.unwrap();
            while let Some(accepted) = connection.accept().await {
                let Ok((request, respond)) = accepted else {
                    break;
                };
                let router = server_router.clone();
                let events = events.clone();
                tokio::spawn(async move {
                    let response_headers = outer_response_headers();
                    match router
                        .route_validated_h2(request, respond, response_headers)
                        .await
                    {
                        Ok(XhttpH2ApplicationRoute::Legacy(legacy)) => {
                            let (kind, mut request, mut respond, response_headers) =
                                legacy.into_parts();
                            match collect_recv_stream(request.body_mut()).await {
                                Ok(body) => {
                                    let method = request.method().clone();
                                    let uri = request.uri().clone();
                                    let mut response = Response::builder()
                                        .status(StatusCode::NO_CONTENT)
                                        .body(())
                                        .unwrap();
                                    response.headers_mut().clone_from(&response_headers);
                                    if let Err(error) = respond.send_response(response, true) {
                                        let _ = events.send(RouterEvent::Error(error.to_string()));
                                        return;
                                    }
                                    let _ = events.send(RouterEvent::Legacy {
                                        kind,
                                        method,
                                        uri,
                                        body,
                                        response_headers: Box::new(response_headers),
                                    });
                                }
                                Err(error) => {
                                    let _ = events.send(RouterEvent::Error(error));
                                }
                            }
                        }
                        Ok(XhttpH2ApplicationRoute::Handled(handled)) => {
                            let _ = events.send(RouterEvent::Handled(Box::new(handled)));
                        }
                        Err(error) => {
                            let _ = events.send(RouterEvent::Error(error.to_string()));
                        }
                    }
                });
            }
        });

        Self {
            router,
            sender,
            events: event_receiver,
            cancellation,
        }
    }

    async fn exchange(
        &mut self,
        mut request: Request<()>,
        body: Bytes,
    ) -> Response<h2::RecvStream> {
        self.exchange_inner(&mut request, body, false).await
    }

    async fn exchange_allowing_body_reset(
        &mut self,
        mut request: Request<()>,
        body: Bytes,
    ) -> Response<h2::RecvStream> {
        self.exchange_inner(&mut request, body, true).await
    }

    async fn exchange_inner(
        &mut self,
        request: &mut Request<()>,
        body: Bytes,
        allow_body_reset: bool,
    ) -> Response<h2::RecvStream> {
        if !body.is_empty() && !request.headers().contains_key(CONTENT_LENGTH) {
            request.headers_mut().insert(
                CONTENT_LENGTH,
                HeaderValue::from_str(&body.len().to_string()).unwrap(),
            );
        }
        let end_stream = body.is_empty();
        let mut ready = timeout(TEST_TIMEOUT, self.sender.clone().ready())
            .await
            .expect("H2 request readiness timed out")
            .unwrap();
        let (response, stream) = ready
            .send_request(std::mem::take(request), end_stream)
            .unwrap();
        if !end_stream {
            let sent = send_body(stream, body).await;
            if !allow_body_reset {
                sent.unwrap();
            }
        }
        timeout(TEST_TIMEOUT, response)
            .await
            .expect("H2 response timed out")
            .unwrap()
    }

    async fn next_event(&mut self) -> RouterEvent {
        timeout(TEST_TIMEOUT, self.events.recv())
            .await
            .expect("router event timed out")
            .expect("router event channel closed")
    }
}

impl Drop for H2Harness {
    fn drop(&mut self) {
        self.cancellation.cancel();
    }
}

fn outer_response_headers() -> HeaderMap {
    let mut headers = HeaderMap::new();
    headers.insert(OUTER_HEADER, HeaderValue::from_static("preserved"));
    headers.insert(CACHE_CONTROL, HeaderValue::from_static("max-age=3600"));
    headers
}

fn request(method: Method, uri: &'static str) -> Request<()> {
    Request::builder().method(method).uri(uri).body(()).unwrap()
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

fn packet_plan(extra: &str) -> XhttpPlan {
    native_inbound_xhttp(&format!(
        r#"{{
            "path": "/xhttp/",
            "mode": "packet-up",
            "placement": {{"uplinkData": {{"in": "body"}}}},
            "limits": {{"maxEachPostBytes": 131072, "maxBufferedPosts": 4}}
            {extra}
        }}"#
    ))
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

async fn send_body(mut stream: h2::SendStream<Bytes>, mut body: Bytes) -> Result<(), String> {
    while body.has_remaining() {
        stream.reserve_capacity(body.remaining());
        let capacity = poll_fn(|context| stream.poll_capacity(context))
            .await
            .ok_or_else(|| "H2 upload stream closed before capacity became available".to_owned())?
            .map_err(|error| error.to_string())?;
        if capacity == 0 {
            return Err("H2 upload stream closed without capacity".to_owned());
        }
        let chunk = body.split_to(capacity.min(body.remaining()));
        let end_stream = body.is_empty();
        stream
            .send_data(chunk, end_stream)
            .map_err(|error| error.to_string())?;
    }
    Ok(())
}

fn handled(event: RouterEvent) -> XhttpH2HandledRequest {
    match event {
        RouterEvent::Handled(handled) => *handled,
        RouterEvent::Legacy { .. } => panic!("expected handled request, got Legacy"),
        RouterEvent::Error(error) => panic!("router failed: {error}"),
    }
}

#[test]
fn request_plan_uses_server_defaults_and_rejects_invalid_limits() {
    let plan = native_inbound_xhttp(r#"{"path":"/xhttp/","mode":"packet-up"}"#);
    let (request_plan, _) = XhttpApplicationRequestPlan::from_config(&plan).unwrap();
    assert_eq!(
        request_plan.max_payload_bytes,
        DEFAULT_MAX_EACH_PACKET_BYTES
    );

    assert!(
        parse_native_config_json(&native_inbound_xhttp_json(
            r#"{"path":"/xhttp/","mode":"packet-up","limits":{"maxEachPostBytes":-1}}"#
        ))
        .is_err()
    );
    assert!(
        parse_native_config_json(&native_inbound_xhttp_json(
            r#"{"path":"/xhttp/","mode":"packet-up","limits":{"maxBufferedPosts":-1}}"#
        ))
        .is_err()
    );

    let plan = native_inbound_xhttp(
        r#"{"path":"/xhttp/","mode":"packet-up","limits":{"maxBufferedPosts":8193}}"#,
    );
    assert!(matches!(
        XhttpApplicationRequestPlan::from_config(&plan),
        Err(XhttpApplicationRequestPlanError::PacketLimits(
            PacketLimitsError::QueueExceedsDedupLimit
        ))
    ));
}

#[test]
fn metadata_extraction_matches_path_query_header_and_cookie_placement() {
    let path_plan = native_inbound_xhttp(r#"{"path":"/xhttp","mode":"packet-up"}"#);
    let (path_plan, _) = XhttpApplicationRequestPlan::from_config(&path_plan).unwrap();
    let metadata = path_plan
        .extract_metadata(&Uri::from_static("/xhttp/session/7"), &HeaderMap::new())
        .unwrap();
    assert_eq!(metadata.session_id, "session");
    assert_eq!(metadata.sequence, "7");

    let query_plan = native_inbound_xhttp(
        r#"{
            "path":"/xhttp/", "mode":"packet-up",
            "placement":{
                "session":{"in":"query","key":"sid"},
                "seq":{"in":"query","key":"n"}
            }
        }"#,
    );
    let (query_plan, _) = XhttpApplicationRequestPlan::from_config(&query_plan).unwrap();
    let metadata = query_plan
        .extract_metadata(&Uri::from_static("/xhttp/?sid=a%2Fb&n=9"), &HeaderMap::new())
        .unwrap();
    assert_eq!(metadata.session_id, "a/b");
    assert_eq!(metadata.sequence, "9");
    assert_eq!(
        query_plan
            .extract_metadata(
                &Uri::from_static("/xhttp/?sid=a%2Fb&sid=ignored&n=9"),
                &HeaderMap::new(),
            )
            .unwrap_err(),
        MetadataExtractionError::Malformed
    );

    let header_plan = native_inbound_xhttp(
        r#"{
            "path":"/xhttp/", "mode":"packet-up",
            "placement":{
                "session":{"in":"header","key":"X-Test-Session"},
                "seq":{"in":"header","key":"X-Test-Seq"}
            }
        }"#,
    );
    let (header_plan, _) = XhttpApplicationRequestPlan::from_config(&header_plan).unwrap();
    let mut headers = HeaderMap::new();
    headers.insert("x-test-session", HeaderValue::from_static("header-session"));
    headers.insert("x-test-seq", HeaderValue::from_static("11"));
    let metadata = header_plan
        .extract_metadata(&Uri::from_static("/xhttp/"), &headers)
        .unwrap();
    assert_eq!(metadata.session_id, "header-session");
    assert_eq!(metadata.sequence, "11");

    let cookie_plan = native_inbound_xhttp(
        r#"{
            "path":"/xhttp/", "mode":"packet-up",
            "placement":{
                "session":{"in":"cookie","key":"sid"},
                "seq":{"in":"cookie","key":"n"}
            }
        }"#,
    );
    let (cookie_plan, _) = XhttpApplicationRequestPlan::from_config(&cookie_plan).unwrap();
    let mut headers = HeaderMap::new();
    headers.insert(COOKIE, HeaderValue::from_static("sid=cookie-session; n=13"));
    let metadata = cookie_plan
        .extract_metadata(&Uri::from_static("/xhttp/"), &headers)
        .unwrap();
    assert_eq!(metadata.session_id, "cookie-session");
    assert_eq!(metadata.sequence, "13");

    assert!(matches!(
        path_plan.extract_metadata(&Uri::from_static("/other/session/7"), &HeaderMap::new()),
        Err(MetadataExtractionError::PathMismatch)
    ));
    assert!(matches!(
        path_plan.extract_metadata(&"/xhttp/%ZZ/7".parse().unwrap(), &HeaderMap::new()),
        Err(MetadataExtractionError::Malformed)
    ));
}

#[test]
fn cookie_parsing_matches_go_value_validation_and_default_limit() {
    let mut headers = HeaderMap::new();
    headers.insert(
        COOKIE,
        HeaderValue::from_static(r#"sid=bad\value; sid=good; spaced= value ; quoted="wrapped""#),
    );
    let cookies = ParsedCookies::from_headers(&headers);
    assert_eq!(cookies.first("sid"), Some(&b"good"[..]));
    assert_eq!(cookies.first("spaced"), Some(&b" value"[..]));
    assert_eq!(cookies.first("quoted"), Some(&b"wrapped"[..]));

    let mut too_many = "x=1;".repeat(DEFAULT_COOKIE_MAX_NUM);
    too_many.push_str("sid=ignored");
    headers.insert(COOKIE, HeaderValue::from_str(&too_many).unwrap());
    assert!(ParsedCookies::from_headers(&headers).first("sid").is_none());
}

#[test]
fn cookie_pair_without_equals_has_go_compatible_empty_value() {
    let mut headers = HeaderMap::new();
    headers.insert(
        COOKIE,
        HeaderValue::from_static("x_data_0; x_data_1=QUJD; invalid name; =missing-name"),
    );

    let cookies = ParsedCookies::from_headers(&headers);
    assert_eq!(cookies.first("x_data_0"), Some(&b""[..]));
    assert_eq!(cookies.first("x_data_1"), Some(&b"QUJD"[..]));
    assert!(cookies.first("invalid name").is_none());
    assert!(cookies.first("").is_none());
}

#[test]
fn indexed_cookie_payload_continues_after_no_equals_empty_chunk() {
    let mut headers = HeaderMap::new();
    headers.insert(
        COOKIE,
        HeaderValue::from_static("x_data_0; x_data_1=QUJD; x_data_2=RA"),
    );

    assert_eq!(
        collect_indexed_cookies(&headers, "x_data", 64).unwrap(),
        b"QUJDRA"
    );
}

#[test]
fn raw_url_base64_is_bounded_and_matches_go_non_strict_decode() {
    assert_eq!(decode_raw_url_base64(b"aGVsbG8", 5).unwrap(), b"hello");
    assert_eq!(decode_raw_url_base64(b"AB", 1).unwrap(), [0]);
    assert_eq!(
        decode_raw_url_base64(b"aGVsbG8", 4),
        Err(PacketPayloadError::TooLarge)
    );
    assert_eq!(
        decode_raw_url_base64(b"a", 8),
        Err(PacketPayloadError::Malformed)
    );
    assert_eq!(
        decode_raw_url_base64(b"aGVsbG8=", 8),
        Err(PacketPayloadError::Malformed)
    );
}

#[tokio::test(flavor = "current_thread")]
async fn legacy_route_preserves_unread_body_responder_and_outer_headers() {
    let plan = native_inbound_xhttp(r#"{"path":"/xhttp/","mode":"auto"}"#);
    let mut h2 = H2Harness::spawn(&plan).await;
    let response = h2
        .exchange(
            request(Method::POST, "/xhttp/"),
            Bytes::from_static(b"legacy-body"),
        )
        .await;
    assert_eq!(response.status(), StatusCode::NO_CONTENT);
    assert_eq!(response.headers()[OUTER_HEADER], "preserved");
    assert_eq!(response.headers()[CACHE_CONTROL], "max-age=3600");

    match h2.next_event().await {
        RouterEvent::Legacy {
            kind,
            method,
            uri,
            body,
            response_headers,
        } => {
            assert_eq!(kind, XhttpH2LegacyKind::StreamOne);
            assert_eq!(method, Method::POST);
            assert_eq!(uri, Uri::from_static("/xhttp/"));
            assert_eq!(body, b"legacy-body");
            assert_eq!(response_headers[OUTER_HEADER], "preserved");
        }
        RouterEvent::Handled(_) => panic!("legacy request was consumed"),
        RouterEvent::Error(error) => panic!("router failed: {error}"),
    }
}

#[tokio::test(flavor = "current_thread")]
async fn legacy_route_classifies_stream_halves_without_reparsing_downstream() {
    let plan = native_inbound_xhttp(r#"{"path":"/xhttp/","mode":"auto"}"#);
    let mut h2 = H2Harness::spawn(&plan).await;

    let response = h2
        .exchange(
            request(Method::POST, "/xhttp/session"),
            Bytes::from_static(b"upload"),
        )
        .await;
    assert_eq!(response.status(), StatusCode::NO_CONTENT);
    match h2.next_event().await {
        RouterEvent::Legacy {
            kind,
            method,
            uri,
            body,
            ..
        } => {
            assert_eq!(
                kind,
                XhttpH2LegacyKind::StreamUp {
                    session_id: "session".into(),
                }
            );
            assert_eq!(method, Method::POST);
            assert_eq!(uri, Uri::from_static("/xhttp/session"));
            assert_eq!(body, b"upload");
        }
        RouterEvent::Handled(_) => panic!("stream-up request was consumed"),
        RouterEvent::Error(error) => panic!("router failed: {error}"),
    }

    let response = h2
        .exchange(request(Method::GET, "/xhttp/session"), Bytes::new())
        .await;
    assert_eq!(response.status(), StatusCode::NO_CONTENT);
    match h2.next_event().await {
        RouterEvent::Legacy {
            kind,
            method,
            uri,
            body,
            ..
        } => {
            assert_eq!(
                kind,
                XhttpH2LegacyKind::StreamDown {
                    session_id: "session".into(),
                }
            );
            assert_eq!(method, Method::GET);
            assert_eq!(uri, Uri::from_static("/xhttp/session"));
            assert_eq!(body, [] as [u8; 0]);
        }
        RouterEvent::Handled(_) => panic!("stream-down request was consumed"),
        RouterEvent::Error(error) => panic!("router failed: {error}"),
    }

    let response = h2
        .exchange(request(Method::POST, "/xhttp/"), Bytes::new())
        .await;
    assert_eq!(response.status(), StatusCode::NO_CONTENT);
    match h2.next_event().await {
        RouterEvent::Legacy { kind, .. } => {
            assert_eq!(kind, XhttpH2LegacyKind::StreamOne);
        }
        RouterEvent::Handled(_) => panic!("stream-one request was consumed"),
        RouterEvent::Error(error) => panic!("router failed: {error}"),
    }

    let response = h2
        .exchange(request(Method::GET, "/xhttp/"), Bytes::new())
        .await;
    assert_eq!(response.status(), StatusCode::METHOD_NOT_ALLOWED);
    assert_eq!(
        handled(h2.next_event().await).outcome(),
        XhttpH2RequestOutcome::Rejected(StatusCode::METHOD_NOT_ALLOWED)
    );
}

#[tokio::test(flavor = "current_thread")]
async fn packet_up_auto_releases_h2_flow_control_and_delivers_ordered_payload() {
    let plan = native_inbound_xhttp(
        r#"{
            "path":"/xhttp/", "mode":"packet-up",
            "placement":{"uplinkData":{"in":"auto","key":"X-Data"}},
            "limits":{"maxEachPostBytes":131072,"maxBufferedPosts":4}
        }"#,
    );
    let mut h2 = H2Harness::spawn(&plan).await;

    let second_body = Bytes::from(vec![b'b'; 70_000]);
    let mut second = request(Method::POST, "/xhttp/session/1");
    second
        .headers_mut()
        .insert("x-data-0", HeaderValue::from_static("aGVhZA"));
    second
        .headers_mut()
        .insert(COOKIE, HeaderValue::from_static("X-Data_0=Y29va2ll"));
    let response = h2.exchange(second, second_body.clone()).await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(response.headers()[CACHE_CONTROL], "no-store");
    assert_eq!(response.headers()[OUTER_HEADER], "preserved");
    let packet_event = handled(h2.next_event().await);
    assert_eq!(
        packet_event.outcome(),
        XhttpH2RequestOutcome::PacketUp(PacketUpAccept::New)
    );

    let mut binding = h2
        .router
        .application_registry()
        .claim_legacy_application("session")
        .unwrap();

    let expected_length = b"first".len() + b"head".len() + b"cookie".len() + second_body.len();
    let reader = tokio::task::spawn_blocking(move || {
        let mut output = vec![0_u8; expected_length];
        binding.upload.read_exact(&mut output).unwrap();
        (binding, output)
    });

    let response = h2
        .exchange(
            request(Method::POST, "/xhttp/session/0"),
            Bytes::from_static(b"first"),
        )
        .await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        handled(h2.next_event().await).outcome(),
        XhttpH2RequestOutcome::PacketUp(PacketUpAccept::New)
    );

    let (binding, output) = timeout(TEST_TIMEOUT, reader)
        .await
        .expect("ordered packet reader timed out")
        .unwrap();
    assert_eq!(&output[..5], b"first");
    assert_eq!(&output[5..9], b"head");
    assert_eq!(&output[9..15], b"cookie");
    assert!(output[15..].iter().all(|byte| *byte == b'b'));
    binding.lease.cancel();
}

#[tokio::test(flavor = "current_thread")]
async fn duplicate_and_conflict_packets_are_rejected_with_conflict() {
    let plan = packet_plan("");
    let mut h2 = H2Harness::spawn(&plan).await;

    let response = h2
        .exchange(
            request(Method::POST, "/xhttp/session/0"),
            Bytes::from_static(b"same"),
        )
        .await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        handled(h2.next_event().await).outcome(),
        XhttpH2RequestOutcome::PacketUp(PacketUpAccept::New)
    );

    for payload in [Bytes::from_static(b"same"), Bytes::from_static(b"different")] {
        let response = h2
            .exchange(request(Method::POST, "/xhttp/session/0"), payload)
            .await;
        assert_eq!(response.status(), StatusCode::CONFLICT);
        assert_eq!(
            handled(h2.next_event().await).outcome(),
            XhttpH2RequestOutcome::Rejected(StatusCode::CONFLICT)
        );
    }
}

#[tokio::test(flavor = "current_thread")]
async fn oversized_packet_is_not_admitted_and_the_h2_parent_remains_usable() {
    let plan = native_inbound_xhttp(
        r#"{
            "path":"/xhttp/", "mode":"packet-up",
            "placement":{"uplinkData":{"in":"body"}},
            "limits":{"maxEachPostBytes":8,"maxBufferedPosts":2}
        }"#,
    );
    let mut h2 = H2Harness::spawn(&plan).await;
    let response = h2
        .exchange_allowing_body_reset(
            request(Method::POST, "/xhttp/session/0"),
            Bytes::from_static(b"123456789"),
        )
        .await;
    assert_eq!(response.status(), StatusCode::PAYLOAD_TOO_LARGE);
    assert_eq!(
        handled(h2.next_event().await).outcome(),
        XhttpH2RequestOutcome::Rejected(StatusCode::PAYLOAD_TOO_LARGE)
    );

    let response = h2
        .exchange(
            request(Method::POST, "/xhttp/session/0"),
            Bytes::from_static(b"12345678"),
        )
        .await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        handled(h2.next_event().await).outcome(),
        XhttpH2RequestOutcome::PacketUp(PacketUpAccept::New)
    );
}

#[tokio::test(flavor = "current_thread")]
async fn malformed_header_payload_does_not_consume_the_sequence() {
    let plan = native_inbound_xhttp(
        r#"{
            "path":"/xhttp/", "mode":"packet-up",
            "placement":{"uplinkData":{"in":"header","key":"X-Data"}},
            "limits":{"maxEachPostBytes":32,"maxBufferedPosts":2}
        }"#,
    );
    let mut h2 = H2Harness::spawn(&plan).await;

    let mut malformed = request(Method::POST, "/xhttp/session/0");
    malformed
        .headers_mut()
        .insert("x-data-0", HeaderValue::from_static("%"));
    let response = h2.exchange(malformed, Bytes::new()).await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    assert_eq!(
        handled(h2.next_event().await).outcome(),
        XhttpH2RequestOutcome::Rejected(StatusCode::BAD_REQUEST)
    );

    let mut valid = request(Method::POST, "/xhttp/session/0");
    valid
        .headers_mut()
        .insert("x-data-0", HeaderValue::from_static("b2s"));
    let response = h2.exchange(valid, Bytes::new()).await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        handled(h2.next_event().await).outcome(),
        XhttpH2RequestOutcome::PacketUp(PacketUpAccept::New)
    );
}

#[tokio::test(flavor = "current_thread")]
async fn auto_rejects_non_header_key_in_native_config_and_accepts_body() {
    assert!(
        parse_native_config_json(&native_inbound_xhttp_json(
            r#"{
                "path":"/xhttp/", "mode":"packet-up",
                "placement":{"uplinkData":{"in":"auto","key":"not a header"}},
                "limits":{"maxEachPostBytes":32,"maxBufferedPosts":2}
            }"#
        ))
        .is_err()
    );
    let plan = native_inbound_xhttp(
        r#"{
            "path":"/xhttp/", "mode":"packet-up",
            "placement":{"uplinkData":{"in":"auto","key":"X-Data"}},
            "limits":{"maxEachPostBytes":32,"maxBufferedPosts":2}
        }"#,
    );
    let mut h2 = H2Harness::spawn(&plan).await;
    let response = h2
        .exchange(
            request(Method::POST, "/xhttp/session/0"),
            Bytes::from_static(b"body"),
        )
        .await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        handled(h2.next_event().await).outcome(),
        XhttpH2RequestOutcome::PacketUp(PacketUpAccept::New)
    );
}

#[tokio::test(flavor = "current_thread")]
async fn mode_path_and_session_rejections_are_handled_without_state_creation() {
    let plan = native_inbound_xhttp(r#"{"path":"/xhttp/","mode":"stream-up"}"#);
    let mut h2 = H2Harness::spawn(&plan).await;
    let response = h2
        .exchange_allowing_body_reset(
            request(Method::POST, "/xhttp/session/0"),
            Bytes::from_static(b"data"),
        )
        .await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    assert_eq!(
        handled(h2.next_event().await).outcome(),
        XhttpH2RequestOutcome::Rejected(StatusCode::BAD_REQUEST)
    );

    let plan = packet_plan("");
    let mut h2 = H2Harness::spawn(&plan).await;
    let response = h2
        .exchange(request(Method::GET, "/wrong/"), Bytes::new())
        .await;
    assert_eq!(response.status(), StatusCode::NOT_FOUND);
    assert_eq!(
        handled(h2.next_event().await).outcome(),
        XhttpH2RequestOutcome::Rejected(StatusCode::NOT_FOUND)
    );

    let response = h2
        .exchange(request(Method::GET, "/xhttp/"), Bytes::new())
        .await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    assert_eq!(
        handled(h2.next_event().await).outcome(),
        XhttpH2RequestOutcome::Rejected(StatusCode::BAD_REQUEST)
    );
}
