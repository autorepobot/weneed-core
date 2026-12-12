// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::collections::VecDeque;
use std::future::poll_fn;
use std::sync::Mutex;
use std::time::Duration;

use bytes::{Buf as _, Bytes};
use http::header::{CONTENT_LENGTH, COOKIE, ORIGIN};
use http::{HeaderMap, HeaderValue, Method, Request, Response, StatusCode, Uri};
use tokio::io::duplex;
use tokio::sync::mpsc;
use tokio::time::timeout;
use weneed_config_adapter::parse_native_config_json;

use super::*;

const TEST_TIMEOUT: Duration = Duration::from_secs(5);

enum EnvelopeEvent {
    Legacy {
        method: Method,
        uri: Uri,
        body: Vec<u8>,
        response_headers: Box<HeaderMap>,
        stream_up_padding_eligible: bool,
    },
    Handled(Box<crate::XhttpH2HandledRequest>),
    Error(String),
}

struct H2Harness {
    sender: h2::client::SendRequest<Bytes>,
    events: mpsc::UnboundedReceiver<EnvelopeEvent>,
    cancellation: CancellationToken,
}

impl H2Harness {
    async fn spawn(plan: &XhttpPlan, entropy: Arc<dyn XhttpPaddingEntropy>) -> Self {
        let cancellation = CancellationToken::new();
        let envelope =
            XhttpH2RequestEnvelope::spawn_with_entropy(plan, cancellation.clone(), entropy)
                .unwrap();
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
                let envelope = envelope.clone();
                let events = events.clone();
                tokio::spawn(async move {
                    match envelope.route_h2(request, respond).await {
                        Ok(XhttpH2ApplicationRoute::Legacy(legacy)) => {
                            let stream_up_padding_eligible =
                                legacy.context().stream_up_padding_eligible();
                            let (_, mut request, mut respond, response_headers) =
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
                                        let _ =
                                            events.send(EnvelopeEvent::Error(error.to_string()));
                                        return;
                                    }
                                    let _ = events.send(EnvelopeEvent::Legacy {
                                        method,
                                        uri,
                                        body,
                                        response_headers: Box::new(response_headers),
                                        stream_up_padding_eligible,
                                    });
                                }
                                Err(error) => {
                                    let _ = events.send(EnvelopeEvent::Error(error));
                                }
                            }
                        }
                        Ok(XhttpH2ApplicationRoute::Handled(handled)) => {
                            let _ = events.send(EnvelopeEvent::Handled(Box::new(handled)));
                        }
                        Err(error) => {
                            let _ = events.send(EnvelopeEvent::Error(error.to_string()));
                        }
                    }
                });
            }
        });

        Self {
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
            .send_request(request, end_stream)
            .expect("H2 request send failed");
        if !end_stream {
            send_body(stream, body).await.unwrap();
        }
        timeout(TEST_TIMEOUT, response)
            .await
            .expect("H2 response timed out")
            .unwrap()
    }

    async fn next_event(&mut self) -> EnvelopeEvent {
        timeout(TEST_TIMEOUT, self.events.recv())
            .await
            .expect("envelope event timed out")
            .expect("envelope event channel closed")
    }
}

impl Drop for H2Harness {
    fn drop(&mut self) {
        self.cancellation.cancel();
    }
}

#[derive(Debug)]
struct ScriptedEntropy {
    words: Mutex<VecDeque<u32>>,
    fallback_word: u32,
    fill_byte: u8,
    fail: bool,
}

impl ScriptedEntropy {
    fn constant(word: u32, fill_byte: u8) -> Arc<Self> {
        Arc::new(Self {
            words: Mutex::new(VecDeque::from([word])),
            fallback_word: word,
            fill_byte,
            fail: false,
        })
    }

    fn unavailable() -> Arc<Self> {
        Arc::new(Self {
            words: Mutex::new(VecDeque::new()),
            fallback_word: 0,
            fill_byte: 0,
            fail: true,
        })
    }
}

impl XhttpPaddingEntropy for ScriptedEntropy {
    fn fill(&self, destination: &mut [u8]) -> Result<(), PaddingGenerationError> {
        if self.fail {
            return Err(PaddingGenerationError::Unavailable);
        }
        if destination.len() == 4 {
            let word = self
                .words
                .lock()
                .unwrap()
                .pop_front()
                .unwrap_or(self.fallback_word);
            destination.copy_from_slice(&word.to_ne_bytes());
        } else {
            destination.fill(self.fill_byte);
        }
        Ok(())
    }
}

fn native_inbound_xhttp_json(extra: &str) -> String {
    format!(
        r#"{{
            "general": {{"schema": {{"major": 1, "minor": 0}}}},
            "inbound": [{{
                "tag": "server",
                "protocol": "vless",
                "listen": {{"address": "127.0.0.1", "port": 443}},
                "settings": {{"users": [{{"uuid": "00112233-4455-6677-8899-aabbccddeeff"}}]}},
                "transport": {{
                    "type": "xhttp",
                    "settings": {{
                        "path": "/xhttp/",
                        "mode": "packet-up",
                        "placement": {{"uplinkData": {{"in": "body"}}}},
                        "limits": {{"maxEachPostBytes": 131072, "maxBufferedPosts": 4}}
                        {extra}
                    }}
                }},
                "security": {{"type": "none"}}
            }}],
            "outbound": [{{"tag": "direct", "protocol": "direct"}}],
            "route": {{"final": "direct"}}
        }}"#
    )
}

fn plan(extra: &str) -> XhttpPlan {
    let core = parse_native_config_json(&native_inbound_xhttp_json(extra)).unwrap();
    core.inbounds()[0].stream().unwrap().xhttp().unwrap().clone()
}

fn padded_uri(path: &str, length: usize) -> String {
    format!("{path}?x_padding={}", "X".repeat(length))
}

fn handled(event: EnvelopeEvent) -> crate::XhttpH2HandledRequest {
    match event {
        EnvelopeEvent::Handled(handled) => *handled,
        EnvelopeEvent::Legacy { .. } => panic!("expected handled request, got Legacy"),
        EnvelopeEvent::Error(error) => panic!("envelope failed: {error}"),
    }
}

#[tokio::test]
async fn host_and_path_fail_before_cors_or_response_padding() {
    let plan = plan(",\n\"host\": \"allowed.example\"");
    let entropy = ScriptedEntropy::constant(900, 0);
    let mut harness = H2Harness::spawn(&plan, entropy).await;

    let request = Request::builder()
        .method(Method::GET)
        .uri(padded_uri("https://wrong.example/xhttp/session", 100))
        .header(ORIGIN, "https://browser.example")
        .body(())
        .unwrap();
    let response = harness.exchange(request, Bytes::new()).await;
    assert_eq!(response.status(), StatusCode::NOT_FOUND);
    assert!(
        response
            .headers()
            .get(ACCESS_CONTROL_ALLOW_ORIGIN)
            .is_none()
    );
    assert!(
        response
            .headers()
            .get(DEFAULT_RESPONSE_PADDING_HEADER)
            .is_none()
    );
    assert_eq!(
        handled(harness.next_event().await).outcome(),
        XhttpH2RequestOutcome::Rejected(StatusCode::NOT_FOUND)
    );

    let request = Request::builder()
        .method(Method::GET)
        .uri(padded_uri("https://allowed.example/wrong/session", 100))
        .header(ORIGIN, "https://browser.example")
        .body(())
        .unwrap();
    let response = harness.exchange(request, Bytes::new()).await;
    assert_eq!(response.status(), StatusCode::NOT_FOUND);
    assert!(
        response
            .headers()
            .get(ACCESS_CONTROL_ALLOW_ORIGIN)
            .is_none()
    );
    assert!(
        response
            .headers()
            .get(DEFAULT_RESPONSE_PADDING_HEADER)
            .is_none()
    );
}

#[tokio::test]
async fn options_gets_cors_credentials_and_response_padding_before_ok() {
    let plan = plan(
        ",\n\"padding\": {\"bytes\": 4, \"obfsMode\": true, \"placement\": \"cookie\", \"key\": \"pad\"}",
    );
    let entropy = ScriptedEntropy::constant(900, 0);
    let mut harness = H2Harness::spawn(&plan, entropy).await;
    let request = Request::builder()
        .method(Method::OPTIONS)
        .uri("/xhttp/")
        .header(ORIGIN, "https://browser.example")
        .header(ACCESS_CONTROL_REQUEST_METHOD, "POST")
        .header(ACCESS_CONTROL_REQUEST_HEADERS, "x-one, x-two")
        .body(())
        .unwrap();
    let response = harness.exchange(request, Bytes::new()).await;

    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        response.headers().get(ACCESS_CONTROL_ALLOW_ORIGIN).unwrap(),
        "https://browser.example"
    );
    assert_eq!(
        response
            .headers()
            .get(ACCESS_CONTROL_ALLOW_CREDENTIALS)
            .unwrap(),
        "true"
    );
    assert_eq!(
        response
            .headers()
            .get(ACCESS_CONTROL_ALLOW_METHODS)
            .unwrap(),
        "POST"
    );
    assert_eq!(
        response
            .headers()
            .get(ACCESS_CONTROL_ALLOW_HEADERS)
            .unwrap(),
        "x-one, x-two"
    );
    assert_eq!(
        response.headers().get(SET_COOKIE).unwrap(),
        "pad=XXXX; Path=/"
    );
    assert_eq!(
        handled(harness.next_event().await).outcome(),
        XhttpH2RequestOutcome::Preflight
    );
}

#[tokio::test]
async fn valid_referer_padding_preserves_legacy_request_and_unread_body() {
    let plan = plan("");
    let entropy = ScriptedEntropy::constant(900, 0);
    let mut harness = H2Harness::spawn(&plan, entropy).await;
    let request = Request::builder()
        .method(Method::GET)
        .uri("/xhttp/session")
        .header(
            REFERER,
            format!("https://front.example/page?x_padding={}", "X".repeat(100)),
        )
        .body(())
        .unwrap();
    let response = harness
        .exchange(request, Bytes::from_static(b"legacy-body"))
        .await;

    assert_eq!(response.status(), StatusCode::NO_CONTENT);
    assert_eq!(
        response
            .headers()
            .get(DEFAULT_RESPONSE_PADDING_HEADER)
            .unwrap()
            .as_bytes()
            .len(),
        100
    );
    match harness.next_event().await {
        EnvelopeEvent::Legacy {
            method,
            uri,
            body,
            response_headers,
            stream_up_padding_eligible,
        } => {
            assert_eq!(method, Method::GET);
            assert_eq!(uri.path(), "/xhttp/session");
            assert_eq!(body, b"legacy-body");
            assert_eq!(
                response_headers
                    .get(DEFAULT_RESPONSE_PADDING_HEADER)
                    .unwrap()
                    .as_bytes()
                    .len(),
                100
            );
            assert!(stream_up_padding_eligible);
        }
        EnvelopeEvent::Handled(_) => panic!("expected untouched Legacy request"),
        EnvelopeEvent::Error(error) => panic!("envelope failed: {error}"),
    }
}

#[tokio::test]
async fn empty_referer_uses_uri_padding_like_go_header_get() {
    let plan = plan("");
    let entropy = ScriptedEntropy::constant(900, 0);
    let mut harness = H2Harness::spawn(&plan, entropy).await;
    let request = Request::builder()
        .method(Method::GET)
        .uri(padded_uri("/xhttp/session", 100))
        .header(REFERER, "")
        .body(())
        .unwrap();
    let response = harness.exchange(request, Bytes::new()).await;

    assert_eq!(response.status(), StatusCode::NO_CONTENT);
    assert!(matches!(
        harness.next_event().await,
        EnvelopeEvent::Legacy {
            stream_up_padding_eligible: false,
            ..
        }
    ));
}

#[tokio::test]
async fn malformed_nonempty_referer_does_not_fall_back_like_go() {
    let plan = plan("");
    let entropy = ScriptedEntropy::constant(900, 0);
    let mut harness = H2Harness::spawn(&plan, entropy).await;
    let request = Request::builder()
        .method(Method::GET)
        .uri(padded_uri("/xhttp/session", 100))
        .header(REFERER, "https://front.example/%ZZ")
        .body(())
        .unwrap();
    let response = harness.exchange(request, Bytes::new()).await;

    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    assert_eq!(
        handled(harness.next_event().await).outcome(),
        XhttpH2RequestOutcome::Rejected(StatusCode::BAD_REQUEST)
    );
}

#[tokio::test]
async fn obfs_padding_uses_cookie_then_header_then_uri() {
    let plan = plan(
        ",\n\"padding\": {\"bytes\": 4, \"obfsMode\": true, \"placement\": \"queryInHeader\", \"key\": \"pad\", \"header\": \"X-Pad\"}",
    );
    let entropy = ScriptedEntropy::constant(900, 0);
    let mut harness = H2Harness::spawn(&plan, entropy).await;

    let request = Request::builder()
        .method(Method::GET)
        .uri("/xhttp/session?pad=bad")
        .header(COOKIE, "pad=XXXX")
        .header("x-pad", "?pad=bad")
        .body(())
        .unwrap();
    let response = harness.exchange(request, Bytes::new()).await;
    assert_eq!(response.status(), StatusCode::NO_CONTENT);
    assert_eq!(response.headers().get("x-pad").unwrap(), "?pad=XXXX");
    assert!(matches!(
        harness.next_event().await,
        EnvelopeEvent::Legacy {
            stream_up_padding_eligible: true,
            ..
        }
    ));

    let request = Request::builder()
        .method(Method::GET)
        .uri("/xhttp/session?pad=bad")
        .header("x-pad", "https://front.example/?pad=%58%58%58%58")
        .body(())
        .unwrap();
    let response = harness.exchange(request, Bytes::new()).await;
    assert_eq!(response.status(), StatusCode::NO_CONTENT);
    assert!(matches!(
        harness.next_event().await,
        EnvelopeEvent::Legacy { .. }
    ));

    let request = Request::builder()
        .method(Method::GET)
        .uri("/xhttp/session?pad=%58%58%58%58")
        .body(())
        .unwrap();
    let response = harness.exchange(request, Bytes::new()).await;
    assert_eq!(response.status(), StatusCode::NO_CONTENT);
    assert!(matches!(
        harness.next_event().await,
        EnvelopeEvent::Legacy { .. }
    ));
}

#[tokio::test]
async fn host_validation_is_ascii_case_insensitive_and_ignores_request_port() {
    let plan = plan(",\n\"host\": \"Allowed.Example\"");
    let entropy = ScriptedEntropy::constant(900, 0);
    let mut harness = H2Harness::spawn(&plan, entropy).await;
    let request = Request::builder()
        .method(Method::GET)
        .uri(padded_uri("https://allowed.example:443/xhttp/session", 100))
        .body(())
        .unwrap();
    let response = harness.exchange(request, Bytes::new()).await;

    assert_eq!(response.status(), StatusCode::NO_CONTENT);
    assert!(matches!(
        harness.next_event().await,
        EnvelopeEvent::Legacy { .. }
    ));
}

#[tokio::test]
async fn invalid_padding_is_rejected_after_cors_and_response_padding() {
    let plan = plan("");
    let entropy = ScriptedEntropy::constant(900, 0);
    let mut harness = H2Harness::spawn(&plan, entropy).await;
    let request = Request::builder()
        .method(Method::GET)
        .uri(padded_uri("/xhttp/session", 99))
        .header(ORIGIN, "https://browser.example")
        .body(())
        .unwrap();
    let response = harness.exchange(request, Bytes::new()).await;

    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    assert_eq!(
        response.headers().get(ACCESS_CONTROL_ALLOW_ORIGIN).unwrap(),
        "https://browser.example"
    );
    assert_eq!(
        response
            .headers()
            .get(DEFAULT_RESPONSE_PADDING_HEADER)
            .unwrap()
            .as_bytes()
            .len(),
        100
    );
    assert_eq!(
        handled(harness.next_event().await).outcome(),
        XhttpH2RequestOutcome::Rejected(StatusCode::BAD_REQUEST)
    );
}

#[tokio::test]
async fn packet_up_passes_outer_validation_and_emits_response_padding() {
    let plan = plan("");
    let entropy = ScriptedEntropy::constant(900, 0);
    let mut harness = H2Harness::spawn(&plan, entropy).await;
    let request = Request::builder()
        .method(Method::POST)
        .uri(padded_uri("/xhttp/session/0", 100))
        .body(())
        .unwrap();
    let response = harness
        .exchange(request, Bytes::from_static(b"packet"))
        .await;

    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        response
            .headers()
            .get(DEFAULT_RESPONSE_PADDING_HEADER)
            .unwrap()
            .as_bytes()
            .len(),
        100
    );
    assert!(matches!(
        handled(harness.next_event().await).outcome(),
        XhttpH2RequestOutcome::PacketUp(_)
    ));
}

#[tokio::test]
async fn response_entropy_failure_returns_bounded_internal_error() {
    let plan = plan("");
    let entropy = ScriptedEntropy::unavailable();
    let mut harness = H2Harness::spawn(&plan, entropy).await;
    let request = Request::builder()
        .method(Method::GET)
        .uri(padded_uri("/xhttp/session", 100))
        .body(())
        .unwrap();
    let response = harness.exchange(request, Bytes::new()).await;
    assert_eq!(response.status(), StatusCode::INTERNAL_SERVER_ERROR);
    assert_eq!(
        handled(harness.next_event().await).outcome(),
        XhttpH2RequestOutcome::Rejected(StatusCode::INTERNAL_SERVER_ERROR)
    );
}

#[test]
fn right_open_sampling_never_produces_upper_bound() {
    let entropy = ScriptedEntropy::constant(899, 0);
    assert_eq!(
        PaddingRange {
            from: 100,
            to: 1_000
        }
        .sample(entropy.as_ref())
        .unwrap(),
        999
    );
    let entropy = ScriptedEntropy::constant(900, 0);
    assert_eq!(
        PaddingRange {
            from: 100,
            to: 1_000
        }
        .sample(entropy.as_ref())
        .unwrap(),
        100
    );
}

#[test]
fn hpack_length_and_tokenish_generation_match_wire_semantics() {
    assert_eq!(hpack_huffman_encoded_len(b"www.example.com"), Some(12));
    assert_eq!(hpack_huffman_encoded_len(b"XXXXXXXX"), Some(8));

    let entropy = ScriptedEntropy::constant(900, 0);
    let generated = generate_padding(PaddingMethod::Tokenish, 64, entropy.as_ref()).unwrap();
    assert!(generated.bytes().all(|byte| byte.is_ascii_alphanumeric()));
    assert!(
        hpack_huffman_encoded_len(generated.as_bytes())
            .unwrap()
            .abs_diff(64)
            <= TOKENISH_VALIDATION_TOLERANCE
    );
}

#[test]
fn obfs_query_in_header_requires_a_valid_header_name() {
    let json = native_inbound_xhttp_json(
        ",\n\"padding\": {\"obfsMode\": true, \"placement\": \"queryInHeader\", \"header\": \"bad header\"}",
    );
    assert!(parse_native_config_json(&json).is_err());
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
