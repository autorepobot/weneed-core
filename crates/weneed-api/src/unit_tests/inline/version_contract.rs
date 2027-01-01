// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Exercise the public management wires, with no access to proxy transports.
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use http::{Request, StatusCode};
use serde_json::Value;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::timeout;

use super::{
    ApiServerOwner, CancellationToken, PreparedApiServer, enter_api_handoff, load_core_config_json,
    test_state,
};

#[path = "capability_contract.rs"]
mod capabilities;

#[cfg(any(unix, windows))]
#[path = "management_tcp.rs"]
mod management_tcp;

const BOUND: Duration = Duration::from_secs(30);
const RPC: &str = "/weneed.api.v1.ManagementService/GetVersion";
const HTTP: &str = "/api/v1/version";
const AUTH: &str = "version-loopback-fixture";

fn prepare(address: SocketAddr, allow_grpc: bool) -> PreparedApiServer {
    let bridge = Arc::clone(&test_state(true, None, &[]).bridge);
    prepare_with_bridge(address, allow_grpc, bridge)
}

fn prepare_with_bridge(
    address: SocketAddr,
    allow_grpc: bool,
    bridge: Arc<crate::api_runtime::ApiControlBridge>,
) -> PreparedApiServer {
    let mut protocols = vec!["weneedHttp", "clashCompat"];
    if allow_grpc {
        protocols.push("grpc");
    }
    let cfg = serde_json::json!({"general":{
        "schema":{"major":1,"minor":0},
        "api":{"enabled":true, "secret":AUTH, "readOnly":true, "protocols":protocols,
            "listen":{"address":address.ip(),"port":address.port()}}
    }});
    let plan = load_core_config_json(&cfg.to_string()).expect("management listener");
    PreparedApiServer::prepare(&plan, bridge).expect("prepare API")
}

fn start(allow_grpc: bool) -> (ApiServerOwner, SocketAddr) {
    let (address, owner) =
        super::start_prepared_on_free_port(|address| prepare(address, allow_grpc));
    (owner, address)
}

fn reconfigure(owner: &ApiServerOwner, address: SocketAddr) -> ApiServerOwner {
    let transfer = enter_api_handoff(Some(&owner.handoff_handle()));
    let next = prepare(address, true)
        .start(CancellationToken::new())
        .expect("reuse listener");
    drop(transfer.commit());
    next
}

async fn http(address: SocketAddr, method: &str, path: &str, authorized: bool) -> (u16, Vec<u8>) {
    let mut stream = TcpStream::connect(address)
        .await
        .expect("HTTP/1 connection");
    let authorization = if authorized {
        format!("Authorization: Bearer {AUTH}\r\n")
    } else {
        String::new()
    };
    let request = format!(
        "{method} {path} HTTP/1.1\r\nHost: {address}\r\n{authorization}Connection: close\r\n\r\n"
    );
    stream.write_all(request.as_bytes()).await.expect("request");
    let mut bytes = Vec::new();
    stream
        .read_to_end(&mut bytes)
        .await
        .expect("complete response");
    let end = bytes
        .windows(4)
        .position(|block| block == b"\r\n\r\n")
        .expect("headers");
    let header = std::str::from_utf8(&bytes[..end]).expect("HTTP head");
    let status = header
        .split_ascii_whitespace()
        .nth(1)
        .expect("status")
        .parse()
        .expect("status code");
    (status, bytes[end + 4..].to_vec())
}

struct ResultBody {
    status: StatusCode,
    code: Option<String>,
    payload: Vec<u8>,
}

async fn exchange(
    address: SocketAddr,
    path: &str,
    auth: bool,
    frame: Option<&'static [u8]>,
) -> ResultBody {
    let stream = TcpStream::connect(address).await.expect("H2 connection");
    let (client, connection) = h2::client::handshake(stream).await.expect("handshake");
    let driver = tokio::spawn(connection);
    let reply = request(client, "http", address, path, auth, frame).await;
    driver.await.expect("driver join").expect("driver close");
    reply
}

async fn request(
    client: h2::client::SendRequest<Bytes>,
    scheme: &str,
    address: SocketAddr,
    path: &str,
    auth: bool,
    frame: Option<&'static [u8]>,
) -> ResultBody {
    let mut client = client.ready().await.expect("H2 request capacity");
    let uri = format!("{scheme}://{address}{path}");
    let mut builder = if path.starts_with("/weneed.api.v1.ManagementService/") {
        Request::post(uri)
            .header("content-type", "application/grpc+proto")
            .header("te", "trailers")
    } else {
        Request::get(uri)
    };
    if auth {
        builder = builder.header("authorization", format!("Bearer {AUTH}"));
    }
    let (response, mut upload) = client
        .send_request(builder.body(()).expect("head"), frame.is_none())
        .expect("dispatch");
    if let Some(data) = frame {
        upload
            .send_data(Bytes::from_static(data), true)
            .expect("body");
    }
    let response = response.await.expect("response");
    let status = response.status();
    let initial = response.headers().get("grpc-status").cloned();
    let mut body = response.into_body();
    let mut payload = Vec::new();
    while let Some(chunk) = body.data().await {
        let chunk = chunk.expect("complete response DATA");
        body.flow_control()
            .release_capacity(chunk.len())
            .expect("return credit");
        payload.extend_from_slice(&chunk);
    }
    let trailers = body.trailers().await.expect("trailers");
    let code = initial
        .or_else(|| trailers?.get("grpc-status").cloned())
        .map(|v| v.to_str().expect("gRPC status").to_owned());
    drop((body, upload, client));
    ResultBody {
        status,
        code,
        payload,
    }
}

fn append(out: &mut Vec<u8>, tag: u8, bytes: &[u8]) {
    out.push((tag << 3) | 2);
    let mut len = bytes.len();
    while len >= 128 {
        out.push(u8::try_from(len & 127).expect("length group") | 128);
        len >>= 7;
    }
    out.push(u8::try_from(len).expect("length"));
    out.extend_from_slice(bytes);
}

fn expect_wire(version: &Value) -> Vec<u8> {
    assert_eq!(version.as_object().expect("version").len(), 5);
    assert_eq!(version["name"], "weneed-core");
    assert_eq!(version["version"], env!("CARGO_PKG_VERSION"));
    assert_eq!(version["apiVersion"], "v1");
    assert_eq!(version["configSchemaVersion"], "1.0");
    let mut message = Vec::new();
    for (number, name) in [
        (1, "name"),
        (2, "version"),
        (3, "apiVersion"),
        (4, "configSchemaVersion"),
    ] {
        append(
            &mut message,
            number,
            version[name].as_str().expect("version string").as_bytes(),
        );
    }
    let build = version["build"].as_object().expect("build");
    let mut details = Vec::new();
    for field in build.keys() {
        assert!(matches!(field.as_str(), "revision" | "target"), "{field}");
    }
    if let Some(text) = build.get("revision") {
        let revision = text.as_str().expect("revision");
        assert_eq!(revision.len(), 64);
        assert!(revision.bytes().all(|v| v.is_ascii_hexdigit()));
        append(&mut details, 1, revision.as_bytes());
    }
    let target = build["target"].as_str().expect("target");
    assert!(
        target.contains('-')
            && target
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b))
    );
    append(&mut details, 2, target.as_bytes());
    append(&mut message, 5, &details);
    let mut wire = vec![0];
    wire.extend_from_slice(
        &u32::try_from(message.len())
            .expect("frame length")
            .to_be_bytes(),
    );
    wire.extend_from_slice(&message);
    wire
}

#[tokio::test]
async fn http_version_is_stable_across_listener_handoff() {
    let (owner, address) = start(true);
    let (before, after, grpc) = timeout(BOUND, async {
        let (status, first) = http(address, "GET", HTTP, true).await;
        assert_eq!(status, 200);
        assert_eq!(http(address, "HEAD", HTTP, true).await, (200, Vec::new()));
        let next = reconfigure(&owner, address);
        assert!(owner.shutdown());
        let response = exchange(address, HTTP, true, None).await;
        assert_eq!(response.status, StatusCode::OK);
        let grpc = exchange(address, RPC, true, Some(&[0; 5])).await;
        assert_eq!(grpc.code.as_deref(), Some("0"));
        assert!(next.shutdown());
        (first, response.payload, grpc.payload)
    })
    .await
    .expect("HTTP exchange deadline");
    assert_eq!(before, after);
    let version: Value = serde_json::from_slice(&before).expect("version JSON");
    assert!(version.get("schema").is_none(), "{version}");
    assert_eq!(grpc, expect_wire(&version));
}

#[tokio::test]
async fn grpc_version_has_typed_fields_and_the_same_http_values() {
    let (owner, address) = start(true);
    let (reply, document) = timeout(BOUND, async {
        let response = exchange(address, RPC, true, Some(&[0; 5])).await;
        let (_, document) = http(address, "GET", HTTP, true).await;
        (response, document)
    })
    .await
    .expect("unary exchange deadline");
    assert!(owner.shutdown());
    assert_eq!(reply.status, StatusCode::OK);
    assert_eq!(reply.code.as_deref(), Some("0"));
    let values: Value = serde_json::from_slice(&document).expect("version");
    assert_eq!(reply.payload, expect_wire(&values));
}

#[tokio::test]
async fn version_respects_protocol_selection_credential_checks_and_frame_limits() {
    let (owner, address) = start(true);
    let version = timeout(BOUND, async {
        assert_eq!(http(address, "GET", HTTP, false).await.0, 401);
        assert_eq!(
            exchange(address, HTTP, false, None).await.status,
            StatusCode::UNAUTHORIZED
        );
        let denied = exchange(address, RPC, false, None).await;
        assert_eq!(denied.code.as_deref(), Some("16"));
        assert_eq!(denied.payload, Vec::<u8>::new());
        let (status, body) = http(address, "GET", "/version", true).await;
        assert_eq!(status, 200);
        let legacy: Value = serde_json::from_slice(&body).expect("compatibility reply");
        assert_eq!(
            legacy,
            serde_json::json!({"version":env!("CARGO_PKG_VERSION"),"premium":true,"meta":true})
        );
        for invalid in [&[0, 0, 0, 0, 0, 0][..], &[0, 0, 0, 0, 1, 0]] {
            let answer = exchange(address, RPC, true, Some(invalid)).await;
            assert_eq!(answer.code.as_deref(), Some("3"));
            assert_eq!(answer.payload, Vec::<u8>::new());
        }
        let future = exchange(address, RPC, true, Some(&[0, 0, 0, 0, 2, 8, 1])).await;
        assert_eq!(future.code.as_deref(), Some("0"));
        let (code, document) = http(address, "GET", HTTP, true).await;
        assert_eq!(code, 200);
        assert_eq!(
            future.payload,
            expect_wire(&serde_json::from_slice(&document).expect("JSON"))
        );
        document
    })
    .await
    .expect("rejection deadline");
    assert!(owner.shutdown());
    let (http_only, address) = start(false);
    timeout(BOUND, async {
        // Without gRPC this listener does not accept prior-knowledge H2.
        // Observe its HTTP/1 rejection before sending any H2 stream frames.
        let mut stream = TcpStream::connect(address)
            .await
            .expect("HTTP-only listener");
        stream
            .write_all(b"PRI * HTTP/2.0\r\n\r\n")
            .await
            .expect("H2 preface head");
        let mut reply = String::new();
        stream
            .read_to_string(&mut reply)
            .await
            .expect("complete HTTP/1 refusal");
        assert!(reply.starts_with("HTTP/1.1 505 "), "{reply}");
        assert!(!reply.contains("grpc-status"));
        let (code, payload) = http(address, "GET", HTTP, true).await;
        assert_eq!(code, 200);
        assert_eq!(payload, version);
    })
    .await
    .expect("disabled transport");
    assert!(http_only.shutdown());
}
