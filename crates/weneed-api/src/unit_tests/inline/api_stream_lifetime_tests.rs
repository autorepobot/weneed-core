// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Exercise real H2 flow control and cancellation without a wall-clock race.

use std::net::{Ipv4Addr, SocketAddr, TcpListener};
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use h2::client::SendRequest;
use http::{Request, StatusCode};
use tokio::net::TcpStream;
use tokio::time::timeout;

use super::{CancellationToken, EventBus, PreparedApiServer, load_core_config_json, test_state};
use crate::api_runtime::ApiServerOwner;

const BOUND: Duration = Duration::from_secs(30);
const AUTH: &str = "Bearer event-lifetime-test";

fn start() -> (ApiServerOwner, SocketAddr, Arc<EventBus>) {
    let socket = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("reserve management port");
    let addr = socket.local_addr().expect("local address");
    let config = serde_json::json!({"general":{
        "schema":{"major":1,"minor":0},
        "lifecycle":{"shutdownDrainSecs":0},
        "api":{"enabled":true,"readOnly":true,"secret":"event-lifetime-test",
               "protocols":["weneedHttp","grpc"],"listen":{"address":addr.ip(),"port":addr.port()}}
    }});
    let plan = load_core_config_json(&config.to_string()).expect("management config");
    let bridge = Arc::clone(&test_state(true, None, &[]).bridge);
    let bus = Arc::clone(&bridge.event_bus);
    let ready = PreparedApiServer::prepare(&plan, bridge).expect("prepare listener");
    drop(socket);
    let owner = ready
        .start(CancellationToken::new())
        .expect("start listener");
    (owner, addr, bus)
}

async fn rejected_head(sender: &mut SendRequest<Bytes>, addr: SocketAddr) {
    for (origin, expected) in [
        (None, StatusCode::UNAUTHORIZED),
        (Some("https://forbidden.invalid"), StatusCode::FORBIDDEN),
    ] {
        let mut request = Request::head(format!("http://{addr}/api/v1/outbounds"));
        if let Some(origin) = origin {
            request = request.header("origin", origin);
        }
        let (response, _) = sender
            .send_request(request.body(()).expect("HEAD"), true)
            .expect("send HEAD");
        let response = response.await.expect("headers without data");
        assert_eq!(response.status(), expected);
        assert!(response.into_body().data().await.is_none());
    }
}

async fn wait_for_release(bus: &Arc<EventBus>, before: usize) {
    let result = timeout(BOUND, async {
        while Arc::strong_count(bus) > before {
            tokio::task::yield_now().await;
        }
    })
    .await;
    assert!(
        result.is_ok(),
        "subscription retained, refs {}",
        Arc::strong_count(bus)
    );
    assert_eq!(Arc::strong_count(bus), before);
}

async fn verify_bounded_replay(body: &mut h2::RecvStream, first: &[u8]) {
    let mut received = first.to_vec();
    let marker = b"slowConsumer";
    let mut returned = first.len();
    // One partially sent event may precede the gap. An unbounded sender would
    // drain the entire ring into the stream and fail to report the lost events.
    while !received
        .windows(marker.len())
        .any(|window| window == marker)
    {
        assert!(
            received.len() < 1024,
            "expected a gap immediately after the in-flight event"
        );
        body.flow_control()
            .release_capacity(returned)
            .expect("resume");
        let next = body
            .data()
            .await
            .expect("partial event")
            .expect("frame data");
        returned = next.len();
        received.extend_from_slice(&next);
    }
}

async fn exercise(sender: &mut SendRequest<Bytes>, addr: SocketAddr, bus: &Arc<EventBus>) {
    rejected_head(sender, addr).await;
    for grpc in [false, true] {
        for stalled in [false, true] {
            let before = Arc::strong_count(bus);
            let req = if grpc {
                Request::post(format!(
                    "http://{addr}/weneed.api.v1.ManagementService/StreamEvents"
                ))
                .header("content-type", "application/grpc+proto")
                .header("te", "trailers")
            } else {
                Request::get(format!("http://{addr}/api/v1/events"))
            }
            .header("authorization", AUTH)
            .body(())
            .expect("event request");
            let (response, mut stream) = sender.send_request(req, !grpc).expect("open events");
            if grpc {
                stream
                    .send_data(Bytes::from_static(&[0; 5]), true)
                    .expect("empty cursor");
            }
            let response = response.await.expect("event headers");
            assert_eq!(response.status(), StatusCode::OK);
            assert_eq!(
                Arc::strong_count(bus),
                before + 1,
                "subscription before headers"
            );
            let mut body = response.into_body();
            if stalled {
                bus.publish("sample", "{}".into());
                let first = body
                    .data()
                    .await
                    .expect("event prefix")
                    .expect("flow credit");
                assert_eq!(first.len(), 1, "initial window is one byte");
                // Do not release any receive credit. Subsequent events must stay on
                // the bounded event ring rather than filling the H2 send queue.
                for _ in 0..(crate::event_bus::EVENT_RING_CAPACITY * 2) {
                    bus.publish("sample", "{}".into());
                }
                verify_bounded_replay(&mut body, &first).await;
            }
            stream.send_reset(h2::Reason::CANCEL);
            wait_for_release(bus, before).await;
        }
    }
}

#[tokio::test]
async fn idle_or_stalled_event_reset_releases_without_another_publish() {
    let (owner, addr, bus) = start();
    let io = TcpStream::connect(addr).await.expect("connect local H2");
    let (mut sender, connection) = h2::client::Builder::new()
        .initial_window_size(1)
        .handshake(io)
        .await
        .expect("H2 handshake");
    let driver = tokio::spawn(connection);
    timeout(BOUND * 2, exercise(&mut sender, addr, &bus))
        .await
        .expect("event exercise deadline");
    drop(sender);
    timeout(BOUND, driver)
        .await
        .expect("client exit deadline")
        .expect("client join")
        .expect("client exit");
    assert!(owner.shutdown());
}
