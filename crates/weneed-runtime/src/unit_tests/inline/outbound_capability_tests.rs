// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! The two management transports must expose the same configured capabilities.

use std::net::Ipv4Addr;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use serde_json::{Value, json};
use tokio::net::TcpStream;
use weneed_config_adapter::parse_native_config_json;
use weneed_routing_core::FirstAddress;

use super::{grpc_frame, h2_grpc_call, pb_string};
use crate::{
    AllowAllSocketPolicy, ConfiguredCoreInstanceBuilder, CoreHostPolicy, PlatformNetwork,
    PlatformNetworkCoverage, SocksHandshakePolicy, SocksListenerPolicy, SocksSessionPolicy,
};

const SECRET: &str = "local-test-catalog";
const LIST: &str = "/weneed.api.v1.ManagementService/ListOutbounds";
const GET: &str = "/weneed.api.v1.ManagementService/GetOutbound";

fn config(api_port: u16, port: u16) -> Value {
    let peer = json!({"address":"127.0.0.1","port":port});
    let tls = json!({"type":"tls","settings":{"serverName":"server.example"}});
    json!({
        "general": {"schema":{"major":1,"minor":0},"api":{
            "enabled":true,"secret":SECRET,"protocols":["weneedHttp","grpc","clashCompat"],
            "listen":{"address":"127.0.0.1","port":api_port,"readOnly":true}
        }},
        "inbound":[{"tag":"in","protocol":"socks","listen":{"address":"127.0.0.1","port":port}}],
        "outbound":[
            {"tag":"at","protocol":"anytls","server":peer,"security":tls,"settings":{"password":"test-only-credential"}},
            {"tag":"off","protocol":"anytls","server":peer,"security":tls,"settings":{"password":"test-only-credential","udpRelay":false}},
            {"tag":"quic","protocol":"tuic","server":peer,"security":tls,"settings":{"uuid":"11111111-1111-4111-8111-111111111111","udpRelay":false}},
            {"tag":"old","protocol":"socks","server":peer,"settings":{"version":"4a"}},
            {"tag":"pick","group":"selector","settings":{"members":["at"]}},
            {"tag":"direct","protocol":"direct"}
        ],
        "route":{"final":"direct"}
    })
}

async fn http_get(
    sender: &mut h2::client::SendRequest<Bytes>,
    path: &str,
    auth: bool,
) -> (u16, Value) {
    let mut request = http::Request::builder().uri(format!("http://127.0.0.1{path}"));
    if auth {
        request = request.header(http::header::AUTHORIZATION, format!("Bearer {SECRET}"));
    }
    let (fut, _) = sender
        .send_request(request.body(()).expect("valid HTTP request"), true)
        .expect("send HTTP/2 GET");
    let response = fut.await.expect("HTTP/2 response");
    let status = response.status().as_u16();
    let mut body = response.into_body();
    let mut result = Vec::new();
    while let Some(next) = body.data().await {
        let part = next.expect("complete response body");
        body.flow_control()
            .release_capacity(part.len())
            .expect("response credits");
        result.extend_from_slice(&part);
    }
    let json = serde_json::from_slice(&result).expect("native JSON response");
    (status, json)
}

fn expected_entry(row: &Value) -> Vec<u8> {
    let mut data = Vec::new();
    for (number, key) in [
        (1, "tag"),
        (2, "protocol"),
        (3, "group"),
        (4, "endpoint"),
        (5, "version"),
    ] {
        if let Some(value) = row[key].as_str() {
            data.extend_from_slice(&pb_string(number, value));
        }
    }
    for (id, key) in [
        (6u8, "supportsTcp"),
        (7, "supportsUdp"),
        (8, "supportsIcmp"),
    ] {
        if row[key] == true {
            data.extend_from_slice(&[id << 3, 1]);
        }
    }
    data
}

async fn verify_catalog(sender: &mut h2::client::SendRequest<Bytes>) {
    let path = "/api/v1/outbounds";
    assert_eq!(http_get(sender, path, false).await.0, 401);
    assert_eq!(
        h2_grpc_call(sender, LIST, None, &[]).await.1.as_deref(),
        Some("16")
    );
    let (status, list) = http_get(sender, path, true).await;
    assert_eq!(status, 200);
    assert_eq!(
        list,
        json!({"outbounds":[
            {"tag":"at","protocol":"anytls","supportsTcp":true,"supportsUdp":true,"supportsIcmp":false},
            {"tag":"off","protocol":"anytls","supportsTcp":true,"supportsUdp":false,"supportsIcmp":false},
            {"tag":"quic","protocol":"tuic","supportsTcp":true,"supportsUdp":false,"supportsIcmp":false},
            {"tag":"old","protocol":"socks","version":"4a","supportsTcp":true,"supportsUdp":false,"supportsIcmp":false},
            {"tag":"pick","group":"selector","supportsTcp":true,"supportsUdp":true,"supportsIcmp":false},
            {"tag":"direct","protocol":"direct","supportsTcp":true,"supportsUdp":true,"supportsIcmp":true}
        ]})
    );
    let mut expected = Vec::new();
    for row in list["outbounds"].as_array().expect("outbound array") {
        let data = expected_entry(row);
        expected.extend_from_slice(&[10, u8::try_from(data.len()).expect("short fixture")]);
        expected.extend_from_slice(&data);
    }
    let (_, code, payload) = h2_grpc_call(sender, LIST, Some(SECRET), &[]).await;
    assert_eq!(code.as_deref(), Some("0"));
    assert_eq!(payload, grpc_frame(&expected));
    let (status, row) = http_get(sender, "/api/v1/outbounds/%6Fld", true).await;
    assert_eq!(status, 200);
    assert_eq!(row, list["outbounds"][3]);
    let (_, code, payload) = h2_grpc_call(sender, GET, Some(SECRET), &pb_string(1, "old")).await;
    assert_eq!(code.as_deref(), Some("0"));
    assert_eq!(payload, grpc_frame(&expected_entry(&row)));
    assert_eq!(
        http_get(sender, "/api/v1/outbounds/absent", true).await.0,
        404
    );
    assert_eq!(
        h2_grpc_call(sender, GET, Some(SECRET), &pb_string(1, "absent"))
            .await
            .1
            .as_deref(),
        Some("5")
    );
    assert_eq!(http_get(sender, "/api/v1/outbounds/%FF", true).await.0, 400);
    assert_eq!(
        h2_grpc_call(sender, GET, Some(SECRET), &[])
            .await
            .1
            .as_deref(),
        Some("3")
    );
    for fixed in [vec![13, 0, 0, 0, 0], vec![9, 0, 0, 0, 0, 0, 0, 0, 0]] {
        let mut malformed = pb_string(1, "old");
        malformed.extend_from_slice(&fixed);
        let (_, code, _) = h2_grpc_call(sender, GET, Some(SECRET), &malformed).await;
        assert_eq!(code.as_deref(), Some("3"));
    }
    let (status, groups) = http_get(sender, "/api/v1/groups", true).await;
    assert_eq!(status, 200);
    assert_eq!(groups["groups"][0]["supportsUdp"], true);
    let (status, proxies) = http_get(sender, "/proxies", true).await;
    assert_eq!(status, 200);
    for tag in ["at", "off", "quic", "old", "pick", "direct"] {
        let expected = matches!(tag, "at" | "pick" | "direct");
        assert_eq!(proxies["proxies"][tag]["udp"], expected, "{tag}");
    }
}

#[test]
fn native_outbound_capabilities_share_http_grpc_and_group_projection() {
    let port = crate::test_ports::free_v4_tcp_port();
    let in_port = crate::test_ports::free_v4_tcp_port();
    let plan = parse_native_config_json(&config(port, in_port).to_string()).expect("valid catalog");
    let poll = Duration::from_millis(10);
    let handshake =
        SocksHandshakePolicy::new(Duration::from_secs(2), poll).expect("handshake policy");
    let session =
        SocksSessionPolicy::new(handshake, Duration::from_secs(3), poll).expect("session policy");
    let listener = SocksListenerPolicy::new(8, 8, poll, Duration::from_secs(4), session)
        .expect("listener policy");
    let policy =
        CoreHostPolicy::new(8, listener, poll, poll, Duration::from_secs(8)).expect("host policy");
    let platform = PlatformNetwork::new(
        Arc::new(AllowAllSocketPolicy),
        PlatformNetworkCoverage::all(),
    );
    let core = ConfiguredCoreInstanceBuilder::new(plan, FirstAddress, platform, policy)
        .prepare()
        .expect("prepare core")
        .start()
        .expect("start core");
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("test runtime");
    runtime.block_on(async {
        tokio::time::timeout(Duration::from_secs(30), async {
            let stream = TcpStream::connect((Ipv4Addr::LOCALHOST, port))
                .await
                .expect("local API");
            let (mut sender, connection) =
                h2::client::handshake(stream).await.expect("H2 connection");
            let driver = tokio::spawn(connection);
            verify_catalog(&mut sender).await;
            drop(sender);
            driver
                .await
                .expect("join H2 driver")
                .expect("close H2 connection");
        })
        .await
        .expect("bounded management roundtrip");
    });
    let report = core.shutdown().expect("stop catalog core");
    assert!(report.is_clean(), "{:?}", report.cleanup_failures());
}
