// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Real loopback connections through both native HTTP dispatch entry points.
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

use super::{load_core_config_json_at, test_policy};
use crate::{
    AllowAllSocketPolicy, ConfiguredCoreInstanceBuilder, CoreControl, CoreInstance,
    CoreStartFailure, PlatformNetwork, PlatformNetworkCoverage, StatsRuntimeSnapshot,
};

const BOUND: Duration = Duration::from_secs(60);

fn start(protocol: &str) -> CoreInstance {
    for attempt in 1..=8 {
        let reservation =
            std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("reserve loopback port");
        let addr = reservation.local_addr().expect("reserved address");
        let settings = if protocol == "mixed" {
            serde_json::json!({"versions":["5"],"udpRelay":false})
        } else {
            serde_json::json!({"udpRelay":false})
        };
        let config = serde_json::json!({
            "general":{"schema":{"major":1,"minor":0},"connectionPolicy":{"uplinkOnlySecs":90},"stats":{
                "enabled":true,"connections":true,"inbound":true,"outbound":true
            }},
            "inbound":[{"tag":"forward","protocol":protocol,"listen":{"address":"127.0.0.1","port":addr.port()},"settings":settings}],
            "outbound":[{"tag":"fallback","protocol":"direct"},{"tag":"selected","protocol":"direct"}],
            "route":{"rules":[{"when":{"httpAttrs":{":method":"^POST$","x-select":"^first$"}},
                "action":{"type":"route","outbound":"selected"}}],"final":"fallback"}
        });
        let plan = load_core_config_json_at(&config.to_string(), std::path::Path::new("."))
            .expect("HTTP forwarding fixture");
        let platform = PlatformNetwork::new(
            Arc::new(AllowAllSocketPolicy),
            PlatformNetworkCoverage::all(),
        );
        let prepared = ConfiguredCoreInstanceBuilder::new(
            plan,
            weneed_routing_core::FirstAddress,
            platform,
            test_policy(),
        )
        .prepare()
        .expect("prepare local forwarder");
        drop(reservation);
        match prepared.start() {
            Ok(instance) => return instance,
            Err(error)
                if attempt < 8
                    && matches!(
                        error.failure(),
                        CoreStartFailure::NativeRawSocks {
                            kind: std::io::ErrorKind::AddrInUse
                        }
                    )
                    && error.report().cleanup_failures().is_empty()
                    && !error.report().cleanup_failures_truncated()
                    && !error.report().shutdown_bound_exceeded() => {}
            Err(error) => panic!("start {protocol} at {addr}: {error:?}"),
        }
    }
    panic!("no available loopback address for {protocol}")
}

async fn expect_bytes(peer: &mut TcpStream, expected: &[u8]) {
    let mut bytes = vec![0; expected.len()];
    peer.read_exact(&mut bytes)
        .await
        .expect("complete forwarded bytes");
    assert_eq!(bytes, expected);
}

async fn head(peer: &mut TcpStream) -> String {
    let mut bytes = Vec::new();
    while !bytes.ends_with(b"\r\n\r\n") {
        assert!(bytes.len() < 4096, "unexpectedly long head");
        bytes.push(peer.read_u8().await.expect("complete HTTP head"));
    }
    String::from_utf8(bytes).expect("fixture head")
}

async fn active(control: &CoreControl, up: u64, down: u64) {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(20);
    loop {
        let state = control.stats_snapshot();
        if let [entry] = state.active_connections.as_slice()
            && (entry.uplink_bytes, entry.downlink_bytes) == (up, down)
        {
            assert_eq!(entry.inbound_tag.as_deref(), Some("forward"));
            assert_eq!(entry.outbound_tag.as_deref(), Some("selected"));
            return;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "live HTTP bytes did not reach ({up},{down}): {state:?}"
        );
        tokio::task::yield_now().await;
    }
}

// Client EOF can precede the carrier close and the final accounting update.
async fn committed(control: &CoreControl, up: u64, down: u64) -> StatsRuntimeSnapshot {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(20);
    loop {
        let stats = control.stats_snapshot();
        if stats.active_connections.is_empty()
            && let Some(total) = stats.inbound.get("forward")
            && total.uplink_bytes >= up
            && total.downlink_bytes >= down
        {
            assert_eq!((total.uplink_bytes, total.downlink_bytes), (up, down));
            return stats;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "incomplete HTTP accounting, expected ({up},{down}): {stats:?}"
        );
        tokio::task::yield_now().await;
    }
}

async fn pipelined(port: SocketAddr, control: &CoreControl) {
    let origin = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("bind origin");
    let target = origin.local_addr().expect("origin address");
    let mut client = TcpStream::connect(port).await.expect("HTTP proxy");
    let first = format!(
        "POST http://{target}/first HTTP/1.1\r\nHost: {target}\r\nX-Select: first\r\nExpect: 100-continue\r\nTransfer-Encoding: chunked\r\n\r\n"
    );
    client
        .write_all(first.as_bytes())
        .await
        .expect("head before upload");
    let (mut upstream, _) = origin.accept().await.expect("selected origin");
    let sent = head(&mut upstream).await;
    assert!(sent.starts_with("POST /first HTTP/1.1\r\n"), "{sent}");
    assert!(sent.contains("expect: 100-continue\r\n"), "{sent}");
    let information = b"HTTP/1.1 103 Early Hints\r\n\r\nHTTP/1.1 100 Continue\r\n\r\n";
    upstream.write_all(information).await.expect("early heads");
    expect_bytes(&mut client, information).await;
    client
        .write_all(b"3\r\nabc\r\n")
        .await
        .expect("first chunk");
    expect_bytes(&mut upstream, b"3\r\nabc\r\n").await;
    active(control, 3, 0).await;
    let next = format!(
        "3\r\ndef\r\n0\r\nX-End: yes\r\n\r\nGET http://{target}/next HTTP/1.1\r\nHost: {target}\r\n\r\n"
    );
    client
        .write_all(next.as_bytes())
        .await
        .expect("last chunk and pipelined request");
    expect_bytes(&mut upstream, b"3\r\ndef\r\n0\r\n\r\n").await;
    assert_eq!(
        upstream.read(&mut [0; 1]).await.expect("first half-close"),
        0
    );
    upstream
        .write_all(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\none\r\n")
        .await
        .expect("response prefix");
    let answer = head(&mut client).await;
    assert_eq!(
        answer,
        "HTTP/1.1 200 OK\r\nConnection: keep-alive\r\nTransfer-Encoding: chunked\r\n\r\n"
    );
    expect_bytes(&mut client, b"3\r\none\r\n").await;
    active(control, 6, 3).await;
    upstream
        .write_all(b"3\r\ntwo\r\n0\r\nX-End: yes\r\n\r\n")
        .await
        .expect("response end");
    expect_bytes(&mut client, b"3\r\ntwo\r\n0\r\n\r\n").await;
    drop(upstream);

    let (mut other, _) = origin
        .accept()
        .await
        .expect("next exchange on a fresh origin connection");
    let second = head(&mut other).await;
    assert!(second.starts_with("GET /next HTTP/1.1\r\n"), "{second}");
    other
        .write_all(b"HTTP/1.1 205 Reset Content\r\nTransfer-Encoding: chunked\r\n\r\n0\r\nX-Reset: yes\r\n\r\n")
        .await
        .expect("empty reset");
    let reset = head(&mut client).await;
    assert_eq!(
        reset,
        "HTTP/1.1 205 Reset Content\r\nConnection: keep-alive\r\nContent-Length: 0\r\n\r\n"
    );
    drop(other);
    let refuse = format!(
        "POST http://{target}/refuse HTTP/1.1\r\nHost: {target}\r\nExpect: 100-continue\r\nContent-Length: 4\r\n\r\n"
    );
    client
        .write_all(refuse.as_bytes())
        .await
        .expect("expectation");
    let (mut denied, _) = origin.accept().await.expect("third exchange");
    let third = head(&mut denied).await;
    assert!(third.starts_with("POST /refuse HTTP/1.1\r\n"));
    denied
        .write_all(b"HTTP/1.1 417 Expectation Failed\r\nContent-Length: 2\r\n\r\nno")
        .await
        .expect("reject before 100");
    let rejection = head(&mut client).await;
    assert_eq!(
        rejection,
        "HTTP/1.1 417 Expectation Failed\r\nConnection: close\r\nContent-Length: 2\r\n\r\n"
    );
    expect_bytes(&mut client, b"no").await;
    assert_eq!(
        denied.read(&mut [0; 1]).await.expect("no rejected upload"),
        0
    );
    assert_eq!(
        client
            .read(&mut [0; 1])
            .await
            .expect("no reuse after rejection"),
        0
    );
    drop((client, denied, origin));
    let stats = committed(
        control,
        (sent.len() + second.len() + third.len()) as u64 + 6,
        (information.len() + answer.len() + reset.len() + rejection.len()) as u64 + 8,
    )
    .await;
    let selected = stats.outbound.get("selected").expect("first HTTP route");
    let fallback = stats
        .outbound
        .get("fallback")
        .expect("two remaining routes");
    let inbound = stats.inbound.get("forward").expect("HTTP inbound bytes");
    assert_eq!(selected.uplink_bytes, sent.len() as u64 + 6);
    assert_eq!(
        selected.downlink_bytes,
        (information.len() + answer.len()) as u64 + 6
    );
    assert_eq!(fallback.uplink_bytes, (second.len() + third.len()) as u64);
    assert_eq!(
        fallback.downlink_bytes,
        (reset.len() + rejection.len()) as u64 + 2
    );
    assert_eq!(
        inbound.uplink_bytes,
        selected.uplink_bytes + fallback.uplink_bytes
    );
    assert_eq!(
        inbound.downlink_bytes,
        selected.downlink_bytes + fallback.downlink_bytes
    );
}

async fn remaining_upload(port: SocketAddr, control: &CoreControl) {
    let origin = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("bind origin");
    let target = origin.local_addr().expect("origin address");
    let mut client = TcpStream::connect(port).await.expect("HTTP proxy");
    let request = format!(
        "POST http://{target}/continue HTTP/1.1\r\nHost: {target}\r\nContent-Length: 4\r\n\r\nda"
    );
    client
        .write_all(request.as_bytes())
        .await
        .expect("request prefix");
    let (mut upstream, _) = origin.accept().await.expect("local origin");
    let sent = head(&mut upstream).await;
    assert!(sent.starts_with("POST /continue HTTP/1.1\r\n"), "{sent}");
    expect_bytes(&mut upstream, b"da").await;
    upstream
        .write_all(b"HTTP/1.1 200 OK\r\n\r\nok")
        .await
        .expect("early reply");
    upstream.shutdown().await.expect("end response");
    let mut answer = Vec::new();
    client
        .read_to_end(&mut answer)
        .await
        .expect("complete response");
    assert_eq!(answer, b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\nok");
    client
        .write_all(b"ta")
        .await
        .expect("upload after response EOF");
    expect_bytes(&mut upstream, b"ta").await;
    assert_eq!(upstream.read(&mut [0; 1]).await.expect("upload end"), 0);
    drop((client, upstream, origin));
    let stats = committed(control, sent.len() as u64 + 4, answer.len() as u64).await;
    let route = stats.outbound.get("fallback").expect("default route");
    assert_eq!(route.uplink_bytes, sent.len() as u64 + 4);
    assert_eq!(route.downlink_bytes, answer.len() as u64);
}

fn run_loopback(protocol: &str, scenario: impl AsyncFnOnce(SocketAddr, &CoreControl)) {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("client runtime");
    let instance = start(protocol);
    let control = instance.control();
    let address = *instance.listener_addrs().first().expect("proxy address");
    let result =
        runtime.block_on(async { tokio::time::timeout(BOUND, scenario(address, &control)).await });
    let failure = result.err().map(|_| control.stats_snapshot());
    let report = instance.shutdown().expect("join HTTP proxy");
    if let Some(snapshot) = failure {
        panic!("stalled {protocol} exchange: {snapshot:?}, shutdown: {report:?}");
    }
    assert!(report.is_clean(), "{report:?}");
    assert_eq!(control.stats_collector().active_connection_count(), 0);
}

#[test]
fn forwarding_reuses_only_the_client_and_preserves_per_request_route_and_bytes() {
    for protocol in ["http", "mixed"] {
        run_loopback(protocol, pipelined);
    }
}

#[test]
fn client_can_finish_a_real_upload_after_response_eof() {
    run_loopback("http", remaining_upload);
}
