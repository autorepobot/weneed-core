// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Observe the QUIC close code during a native, authenticated XHTTP download.
use super::*;
use bytes::Buf as _;
use std::net::{Ipv4Addr, UdpSocket};
use weneed_h3_transport::client::H3ClientConnection;
use weneed_h3_transport::endpoint::H3EndpointOwner;
use weneed_h3_transport::error::H3Error;
use weneed_h3_transport::quinn::ConnectionError;
use weneed_h3_transport::task_runtime::{LiveCounts, Snapshot, TrackedRuntime};
use weneed_xhttp::xhttp_client_request::materialize_stream_template_with_version;

pub(super) fn add_listener(
    mut config: serde_json::Value,
    auth: Authentication,
    tcp: SocketAddr,
) -> (serde_json::Value, Option<UdpSocket>) {
    let Authentication::Mixed(limit) = auth else {
        return (config, None);
    };
    let udp = crate::test_ports::reserve_v4_udp();
    let port = udp.local_addr().expect("UDP listener").port();
    let inbound = &mut config["inbound"][0];
    inbound["listen"] = json!([
        {"address":"127.0.0.1","port":tcp.port(),"networks":["tcp"]},
        {"address":"127.0.0.1","port":port,"networks":["udp"]}
    ]);
    inbound["settings"]["udpRelay"] = json!(false);
    inbound["security"]["settings"]["alpn"] = json!(["h2", "http/1.1", "h3"]);
    inbound["transport"]["settings"]["httpVersions"] = json!(["h1", "h2", "h3"]);
    inbound["transport"]["settings"]["limits"] = json!({"maxRequestsPerConnection":limit});
    (config, Some(udp))
}

#[derive(Clone, Copy)]
enum Retirement<'a> {
    Immediate,
    AfterRotation(&'a str),
    Deadline(&'a str),
}

async fn fresh_download(client: &Client, endpoint: &H3EndpointOwner, counts: &Arc<LiveCounts>) {
    let parent = H3ClientConnection::connect(
        endpoint,
        client.h3_address.expect("H3 listener"),
        NAME,
        counts,
    )
    .await
    .expect("fresh verified connection after the retiring parent");
    let mut random = SystemPacketRequestRandom::new();
    let session = client
        .upload
        .generate_session_id(&mut random)
        .expect("new session");
    let request = materialize_stream_template_with_version(
        &client.download,
        &session,
        &mut random,
        Version::HTTP_3,
    )
    .expect("new GET template");
    let mut sender = parent.send_request_handle();
    let mut get = sender.send_request(request).await.expect("new GET");
    get.finish().await.expect("new request end");
    let mut target = inflight::pair(client, &session).await;
    target
        .write_all(b"fresh")
        .await
        .expect("new target response");
    target.shutdown().await.expect("new target end");
    assert_eq!(
        get.recv_response().await.expect("new headers").status(),
        StatusCode::OK
    );
    let body = weneed_h3_transport::client::recv_full_body(&mut get)
        .await
        .expect("new GET body");
    assert_eq!(body, b"\x00\x00fresh");
    drop((get, sender));
    parent
        .close()
        .await
        .expect("fresh connection closed cleanly");
}

async fn exercise(core: &CoreInstance, client: &Client, dir: &Path, retirement: Retirement<'_>) {
    let counts = Arc::new(LiveCounts::default());
    let runtime = Arc::new(TrackedRuntime::new(Arc::clone(&counts.tasks)));
    let mut config = client.config.clone();
    config.resumption = rustls::client::Resumption::disabled();
    let tls = weneed_h3_transport::tls::client_config_from_tls(config).expect("client credentials");
    let endpoint = H3EndpointOwner::client((Ipv4Addr::LOCALHOST, 0).into(), tls, &counts, &runtime)
        .expect("client endpoint");
    let parent = H3ClientConnection::connect(
        &endpoint,
        client.h3_address.expect("H3 listener"),
        NAME,
        &counts,
    )
    .await
    .expect("verified H3 connection");
    let mut random = SystemPacketRequestRandom::new();
    let session = client
        .upload
        .generate_session_id(&mut random)
        .expect("session");
    let request = materialize_stream_template_with_version(
        &client.download,
        &session,
        &mut random,
        Version::HTTP_3,
    )
    .expect("GET template");
    let mut sender = parent.send_request_handle();
    let mut get = sender.send_request(request).await.expect("send GET");
    get.finish().await.expect("request end");
    let mut target = inflight::pair(client, &session).await;
    target
        .write_all(b"ready")
        .await
        .expect("start active response");
    assert_eq!(
        get.recv_response().await.expect("GET response").status(),
        StatusCode::OK
    );
    let mut prefix = Vec::new();
    while prefix.len() < 7 {
        let mut chunk = get
            .recv_data()
            .await
            .expect("GET data")
            .expect("active body");
        prefix.extend_from_slice(&chunk.copy_to_bytes(chunk.remaining()));
    }
    assert_eq!(prefix, b"\x00\x00ready");
    assert_eq!(sender.first_rejected_request(), None);
    if let Retirement::AfterRotation(trust) | Retirement::Deadline(trust) = retirement {
        advance_generation(core, dir, trust).await;
        while sender.first_rejected_request().is_none() {
            assert_eq!(
                parent.close_reason(),
                None,
                "ordinary rotation must drain the active GET"
            );
            tokio::task::yield_now().await;
        }
    }
    let deadline = matches!(retirement, Retirement::Deadline(_));
    let (bound, expected) = if deadline {
        // Keep the request and QUIC parent active throughout the first half
        // of the real drain. No second trust update or peer close occurs.
        let delay = Duration::from_secs(4);
        let mut ticks = tokio::time::interval_at(tokio::time::Instant::now() + delay, delay);
        for value in 1_u8..=4 {
            ticks.tick().await;
            target
                .write_all(&[value])
                .await
                .expect("trusted response progress");
            let mut chunk = get
                .recv_data()
                .await
                .expect("GET continuation")
                .expect("active GET");
            assert_eq!(chunk.copy_to_bytes(chunk.remaining()).as_ref(), &[value]);
        }
        (Duration::from_secs(30), 0x102)
    } else {
        let replacement = pem("CERTIFICATE", issuer("replacement").der());
        advance_generation(core, dir, &replacement).await;
        (Duration::from_secs(15), 0x10c)
    };
    let reason = tokio::time::timeout(bound, parent.connection().closed())
        .await
        .expect("the selected H3 retirement must complete within its own bound");
    assert!(
        matches!(&reason, ConnectionError::ApplicationClosed(close)
        if close.error_code.into_inner() == expected),
        "expected H3 retirement code {expected}: {reason:?}"
    );
    drop((get, sender));
    let result = parent.close().await;
    assert!(
        matches!(result, Err(H3Error::H3Connection(_))),
        "driver terminal: {result:?}"
    );
    if deadline {
        assert_eq!(core.status().state(), crate::CoreLifecycleState::Running);
        fresh_download(client, &endpoint, &counts).await;
    }
    endpoint.close_and_drain().await.expect("join endpoint");
    assert_eq!(counts.snapshot(), Snapshot::ZERO);
}

#[test]
fn direct_withdrawal_reaps_the_active_h3_request_without_failing_the_listener() {
    with_listener(
        "vless",
        Authentication::Mixed(2),
        async |core, client, dir, _| {
            exercise(core, client, dir, Retirement::Immediate).await;
        },
    );
}

#[test]
fn later_withdrawal_interrupts_h3_while_receiving_the_next_request() {
    with_listener(
        "vless",
        Authentication::Mixed(2),
        async |core, client, dir, next| {
            exercise(core, client, dir, Retirement::AfterRotation(next)).await;
        },
    );
}

#[test]
fn later_withdrawal_interrupts_h3_with_all_request_capacity_occupied() {
    with_listener(
        "vless",
        Authentication::Mixed(1),
        async |core, client, dir, next| {
            exercise(core, client, dir, Retirement::AfterRotation(next)).await;
        },
    );
}

#[test]
#[ignore = "The dedicated lifecycle run exercises the full 30-second native H3 drain"]
fn trusted_h3_drain_deadline_with_an_active_request() {
    let ((), report) = with_report(
        "vless",
        Authentication::Mixed(2),
        async |core, client, dir, next| {
            exercise(core, client, dir, Retirement::Deadline(next)).await;
        },
    );
    let Some(crate::VlessServerCoreReport::XhttpH3 {
        transport: Some(transport),
        terminal_error,
        ..
    }) = report.native_vless_server()
    else {
        panic!("missing H3 owner report")
    };
    assert_eq!(terminal_error, &None);
    assert_eq!(transport.accepted_connections(), 2);
    assert_eq!(transport.failed_connections(), 1);
    assert_eq!(transport.failed_requests(), 0);
    assert_eq!(transport.live_sessions(), 0);
    assert_eq!(transport.transport(), Snapshot::ZERO);
}
