// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! An idle connection can still own a peer's receive budget. A local
//! shutdown with a drain window must let QUIC transmit its close first.
use std::io::{Read, Write};
use std::net::SocketAddr;
use std::time::{Duration, Instant};

use super::{
    BOUND, HttpPeer, application, clean_shutdown, json, proxy_pair, reserve_tcp, reserve_udp,
    secure, socks_inbound, start,
};
use crate::CoreInstance;

fn wait_for_idle(core: &CoreInstance) {
    let control = core.control();
    let end = Instant::now() + BOUND;
    while control.has_active_sessions() {
        let left = end.saturating_duration_since(Instant::now());
        assert!(
            !left.is_zero(),
            "application still held: {:?}",
            control.native_raw_socks_snapshot()
        );
        std::thread::park_timeout(left.min(Duration::from_millis(10)));
    }
}

fn pair(protocol: &str, account: &serde_json::Value) -> (CoreInstance, CoreInstance, SocketAddr) {
    let (port, reservation) = reserve_udp();
    let (socks_port, listener) = reserve_tcp();
    let address = listener.local_addr().expect("SOCKS endpoint");
    let (mut server, mut client) = proxy_pair(protocol, port, account);
    if protocol == "hysteria2" {
        server["inbound"][0]["settings"]["users"][0]["name"] = json!("sample");
    }
    secure(&mut server, &mut client, true);
    // This is longer than both the host drain and the observation window.
    // Idle expiry at the peer cannot explain an observed release.
    for node in [&mut server["inbound"][0], &mut client["outbound"][0]] {
        node["settings"]["quic"] = json!({"maxIdleTimeoutSecs":120});
    }
    client["outbound"][0]["security"]["settings"]["fingerprint"] = json!("rustls");
    let schema = json!({"major": 1, "minor": 0});
    server["general"] = json!({"schema":schema,"lifecycle":{"shutdownDrainSecs":0}});
    server["outbound"] = json!([{"tag":"local","protocol":"direct"}]);
    server["route"] = json!({"final":"local"});
    client["general"] = json!({"schema":schema,"lifecycle":{"shutdownDrainSecs":10}});
    client["inbound"] = json!([socks_inbound("app", socks_port, None)]);
    client["route"] = json!({"final":"pilot"});
    let upstream = start(&server, reservation);
    let downstream = start(&client, listener);
    (upstream, downstream, address)
}

fn check_close(protocol: &str, account: &serde_json::Value) {
    let (upstream, downstream, address) = pair(protocol, account);
    let peer = HttpPeer::start();
    application(address, peer.port).expect("request over a QUIC parent");
    let observed = peer
        .worker
        .finish()
        .expect("HTTP worker")
        .expect("HTTP request");
    assert_eq!(observed, ["/application"]);
    wait_for_idle(&downstream);
    verify_live(&upstream, &downstream);
    verify_stop(protocol, upstream, downstream);
}

fn verify_live(upstream: &CoreInstance, downstream: &CoreInstance) {
    let live = downstream
        .control()
        .native_raw_socks_snapshot()
        .and_then(|snapshot| snapshot.quic)
        .expect("client QUIC telemetry");
    assert_eq!(live.connections_established, 1, "{live:?}");
    assert_eq!(live.streams_opened, 1, "{live:?}");
    let server = upstream.control();
    assert!(server.quic_memory_snapshot().used_bytes > 0);
}

fn verify_stop(protocol: &str, upstream: CoreInstance, downstream: CoreInstance) {
    let server = upstream.control();
    let report = downstream.shutdown().expect("client stop");
    let metrics = report
        .native_raw_socks()
        .and_then(|stop| stop.snapshot.quic)
        .expect("shutdown counters");
    let deadline = Instant::now() + BOUND;
    let after = loop {
        let usage = server.quic_memory_snapshot().used_bytes;
        let remaining = deadline.saturating_duration_since(Instant::now());
        if usage == 0 || remaining.is_zero() {
            break usage;
        }
        std::thread::park_timeout(remaining.min(Duration::from_millis(20)));
    };
    clean_shutdown(upstream);
    eprintln!("QUIC_IDLE {protocol} server_bytes={after} counters={metrics:?}");
    assert!(report.is_clean(), "{report:?}");
    assert_eq!(
        after, 0,
        "{protocol}: peer still holds the reservation: {metrics:?}"
    );
    assert_eq!(metrics.path_revocations, 0, "{metrics:?}");
    // The driver may consume its short post-close grace even after the
    // receiver has released its reservation. No other forced exit is valid.
    assert!(metrics.pool_grace_expirations <= 1, "{metrics:?}");
    assert!(
        metrics.forced_drains <= metrics.pool_grace_expirations,
        "{metrics:?}"
    );
    assert!(metrics.clean(), "{metrics:?}");
    assert_eq!(metrics.connections, 0, "{metrics:?}");
    assert_eq!(metrics.task_failures, 0, "{metrics:?}");
    assert_eq!(
        metrics.sockets_opened, metrics.sockets_closed,
        "{metrics:?}"
    );
}

#[cfg(feature = "transport-tuic")]
#[test]
fn tuic_closes_an_idle_parent_before_the_path_is_revoked() {
    check_close("tuic", &json!({"uuid":super::UUID, "password":"test-only"}));
}

#[cfg(feature = "transport-hysteria2")]
#[test]
fn hysteria_closes_an_idle_parent_before_the_path_is_revoked() {
    check_close("hysteria2", &json!({"password":"test-only"}));
}

fn reply_during_drain(protocol: &str, user: &serde_json::Value) {
    let (upstream, downstream, address) = pair(protocol, user);
    let (port, listener) = reserve_tcp();
    listener.set_nonblocking(true).expect("bounded target");
    std::thread::scope(|scope| {
        let application = scope.spawn(|| application(address, port));
        let end = Instant::now() + BOUND;
        let mut peer = loop {
            match listener.accept() {
                Ok((socket, _)) => break socket,
                Err(e)
                    if matches!(
                        e.kind(),
                        std::io::ErrorKind::WouldBlock | std::io::ErrorKind::Interrupted
                    ) && Instant::now() < end =>
                {
                    std::thread::park_timeout(Duration::from_millis(5));
                }
                Err(e) => panic!("no proxied request: {e}"),
            }
        };
        peer.set_nonblocking(false).expect("blocking responder");
        peer.set_read_timeout(Some(BOUND)).expect("request bound");
        peer.set_write_timeout(Some(BOUND)).expect("response bound");
        let request = b"GET /application HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n";
        let mut seen = vec![0; request.len()];
        peer.read_exact(&mut seen).expect("read request");
        assert_eq!(seen, request);
        verify_live(&upstream, &downstream);
        let control = downstream.control();
        control.stop_accepting_listeners();
        assert!(control.has_active_sessions());
        control.request_shutdown();
        peer.write_all(
            b"HTTP/1.1 200 OK\r\nContent-Length: 9\r\nConnection: close\r\n\r\nforwarded",
        )
        .expect("response after shutdown request");
        drop(peer);
        application
            .join()
            .expect("request task")
            .expect("in-flight response");
    });
    verify_stop(protocol, upstream, downstream);
}

#[cfg(feature = "transport-tuic")]
#[test]
fn tuic_finishes_the_last_response_before_releasing_its_parent() {
    reply_during_drain("tuic", &json!({"uuid":super::UUID, "password":"test-only"}));
}
#[cfg(feature = "transport-hysteria2")]
#[test]
fn hysteria_finishes_the_last_response_before_releasing_its_parent() {
    reply_during_drain("hysteria2", &json!({"password":"test-only"}));
}
