// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! The initiator may submit FIN before the responder finishes its own half.
//! Observe the real peer signal without using the advisory datagram as proof.
use super::super::super::address::{encode_udp_request, expect_setup_ready};
use super::super::super::quic::{datagram::pair_with_spawner, routes::Table};
use super::super::quic_loopback::raw_client;
use super::*;
use weneed_nowhere_wire::quic_frames::{FlowId, QuicStreamInitiator};
use weneed_nowhere_wire::wire::SetupResult;

#[derive(Debug, Clone, Copy, Eq, PartialEq)]
enum Peer {
    Respond,
    StopParent,
    Silent,
}

async fn delayed_reverse_fin(peer: Peer) {
    let cert = generate_test_cert(false);
    let clock = Arc::new(NtpClock::new(false));
    let bound = bind_nonblocking_udp();
    let address = bound.local_addr;
    let mut config = quic_test_config(&[address.port()], &cert, MorphSpec::OFF, None);
    if peer == Peer::Silent {
        config["inbound"][0]["settings"]["quic"] = serde_json::json!({"maxIdleTimeoutSecs":4});
    }
    let (portal, services, _) = build_portal_and_services(&config, BOUND, &clock);
    let (endpoint, _, _) =
        super::super::super::prepare_nowhere_quic_endpoint(&portal, vec![bound], &services, 8)
            .expect("local endpoint");
    let server = async {
        endpoint
            .accept()
            .await
            .expect("incoming")
            .await
            .expect("local parent")
    };
    let ((client_ep, client, frame), server) = tokio::join!(raw_client(&cert, address), server);
    if peer == Peer::Silent {
        assert_eq!(client.idle_timeout(), Some(Duration::from_secs(4)));
        // Keep transport activity independent from this unacknowledged FIN.
        server.set_keep_alive_interval(Some(Duration::from_secs(1)));
    }
    let (mut send, mut recv) = client.open_bi().await.expect("initiator");
    let id = FlowId::from_quic_stream_id(u64::from(send.id()), QuicStreamInitiator::Client)
        .expect("flow id");
    let request = [frame.as_bytes().as_slice(), encode_udp_request().as_slice()].concat();
    send.write_all(&request).await.expect("request");
    let (mut response, mut upload) = server.accept_bi().await.expect("responder");
    let mut input = vec![0; request.len()];
    upload.read_exact(&mut input).await.expect("request bytes");
    assert_eq!(input, request);
    response
        .write_all(&[SetupResult::Ready.encode()])
        .await
        .expect("ready");
    expect_setup_ready(&mut recv).await.expect("ready observed");
    let table = Table::new(65_536, true, false, 1200);
    let stop = CancellationToken::new();
    let mut task = None;
    let permit = Arc::new(());
    let live = Arc::downgrade(&permit);
    let (reader, mut writer) = pair_with_spawner(
        table.reserve(id).expect("request owner"),
        &client,
        recv,
        send,
        &stop,
        |work| task = Some(tokio::spawn(work)),
        permit,
    )
    .expect("UDP pair");
    // Local close confirms FIN submission. The peer deliberately sends
    // its FIN only after the caller has already received that receipt.
    writer.close().await.expect("local FIN submitted");
    drop((reader, writer));
    assert!(live.upgrade().is_none());
    drop(table.reserve(id).expect("old route already released"));
    assert_eq!(upload.read(&mut [0; 1]).await.expect("initiator FIN"), None);
    let stopped = response.stopped();
    match peer {
        Peer::StopParent => stop.cancel(),
        Peer::Respond => response.finish().expect("responder FIN"),
        Peer::Silent => {}
    }
    let terminal = stopped.await.expect("peer signal");
    task.expect("control task").await.expect("control joined");
    assert!(client.close_reason().is_none());
    assert!(server.close_reason().is_none());
    let interrupt = peer != Peer::Respond;
    println!(
        "CONTROL_END upload_fin=true response_stop={terminal:?} joined=true interrupt={interrupt} peer={peer:?} parent_open=true flow_released=true"
    );
    client.close(0u32.into(), b"");
    client_ep.wait_idle().await;
    endpoint.wait_idle().await;
    assert_eq!(
        terminal,
        interrupt.then(|| 0u32.into()),
        "only an interrupted receive should send STOP_SENDING"
    );
}

#[tokio::test]
async fn dropping_a_closed_udp_pair_does_not_stop_the_response() {
    tokio::time::timeout(BOUND, Box::pin(delayed_reverse_fin(Peer::Respond)))
        .await
        .expect("control FIN deadline");
}

#[tokio::test]
async fn parent_shutdown_releases_an_unanswered_control_stream() {
    tokio::time::timeout(BOUND, Box::pin(delayed_reverse_fin(Peer::StopParent)))
        .await
        .expect("control interruption deadline");
}

#[tokio::test]
async fn an_active_parent_cannot_extend_a_silent_control_stream_deadline() {
    tokio::time::timeout(BOUND, Box::pin(delayed_reverse_fin(Peer::Silent)))
        .await
        .expect("silent control deadline");
}

async fn peer_interruptions() {
    let cert = generate_test_cert(false);
    let clock = Arc::new(NtpClock::new(false));
    let bound = bind_nonblocking_udp();
    let address = bound.local_addr;
    let config = quic_test_config(&[address.port()], &cert, MorphSpec::OFF, None);
    let (portal, services, _) = build_portal_and_services(&config, BOUND, &clock);
    let (observer, mut receipts) = observe(&services);
    let (accept, stop, joined) = spawn_with_reports(
        portal,
        vec![bound],
        Arc::clone(&services),
        Some(observer.clone()),
    );
    let (client_ep, client, frame) = raw_client(&cert, address).await;
    let (mut auth, mut auth_response) = client.open_bi().await.expect("authentication");
    auth.write_all(frame.as_bytes())
        .await
        .expect("authentication frame");
    auth.finish().expect("auth FIN");
    let reply = auth_response.read_to_end(1).await.expect("auth response");
    assert!(
        reply.is_empty(),
        "unexpected authentication data: {reply:?}"
    );
    for code in [0u32, 7] {
        let (mut send, mut receive_half) = client.open_bi().await.expect("fresh association");
        send.write_all(&encode_udp_request())
            .await
            .expect("UDP request");
        expect_setup_ready(&mut receive_half).await.expect("ready");
        receive_half.stop(code.into()).expect("peer stop");
        let result = next(&mut receipts).await;
        assert_eq!(result.report.result, Ok(End::Cancelled));
        drop(send);
    }
    let (mut send, mut receive_half) = client.open_bi().await.expect("reset association");
    send.write_all(&encode_udp_request())
        .await
        .expect("UDP request");
    expect_setup_ready(&mut receive_half).await.expect("ready");
    send.reset(9u32.into()).expect("transport reset");
    let receipt = next(&mut receipts).await;
    assert!(matches!(
        receipt.report.result,
        Err(crate::socks_raw_async_session::RawSessionFailure::Frontend(
            crate::socks_async_session::AsyncSocksSessionError::Session(
                crate::SocksSessionError::RelayIo {
                    kind: ErrorKind::ConnectionReset,
                    ..
                }
            )
        ))
    ));
    client.close(0u32.into(), b"");
    client_ep.wait_idle().await;
    accept.cancel();
    stop.cancel();
    joined.await.expect("server joined");
    observer.assert_joined(3);
    assert!(services.registry.is_empty());
    assert_eq!(services.registry.draining_ingress(), 0);
    assert_eq!(services.resource_budgets.streams.occupied(), 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn peer_stops_remain_cancellations_and_a_reset_remains_an_error() {
    tokio::time::timeout(BOUND, Box::pin(peer_interruptions()))
        .await
        .expect("UDP control deadline");
}
