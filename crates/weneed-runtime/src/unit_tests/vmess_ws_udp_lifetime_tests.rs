// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! End-to-end ownership of an authenticated `VMess` datagram association.

use super::{EchoUdpServer, TEST_UUID, free_v4_port};
use crate::loopback::{BOUND, core_policy};
use crate::{ConfiguredCoreInstanceBuilder, CoreInstance, PlatformNetwork};
use serde_json::{Value, json};
use std::net::{Ipv4Addr, UdpSocket};
use std::time::{Duration, Instant};
use weneed_config_adapter::parse_native_config_json;
use weneed_routing_core::FirstAddress;

fn start(config: &Value) -> CoreInstance {
    let plan = parse_native_config_json(&config.to_string()).expect("VMess loopback configuration");
    ConfiguredCoreInstanceBuilder::new(
        plan,
        FirstAddress,
        PlatformNetwork::default(),
        core_policy()
            .with_session_record_capacity(8)
            .expect("test summaries"),
    )
    .prepare()
    .expect("prepare loopback core")
    .start()
    .expect("start loopback core")
}

fn stop(core: CoreInstance, expected_errors: usize) {
    let result = core.shutdown().expect("join loopback owner");
    assert!(result.is_clean(), "{:?}", result.cleanup_failures());
    let report = result.native_raw_socks().expect("native owner report");
    assert_eq!(
        report.snapshot.session_errors, expected_errors,
        "{:?}",
        report.snapshot
    );
    assert!(report.resource_cleanup_clean);
}

#[derive(Debug, Clone, Copy, Eq, PartialEq)]
enum Release {
    Idle,
    Drain,
    Abort,
}

fn exchange(encoding: &str, release: Release) {
    let mut echo = EchoUdpServer::start();
    let server_port = free_v4_port();
    let front_port = crate::test_ports::free_v4_udp_port();
    let transport = json!({"type":"ws","settings":{"path":"/association"}});
    let general = json!({"schema":{"major":1,"minor":0},"lifecycle":{"shutdownDrainSecs":if release == Release::Drain {20} else {0}}});
    let srv = start(&json!({
        "general":general,
        "inbound":[{"tag":"in","protocol":"vmess","listen":{"address":"127.0.0.1","port":server_port},
            "settings":{"users":[{"uuid":TEST_UUID}]},"transport":transport}],
        "outbound":[{"protocol":"direct","tag":"direct"}],"route":{"final":"direct"}
    }));
    let cli = start(&json!({
        "general":general,
        "inbound":[{"tag":"local","protocol":"direct",
            "listen":{"address":"127.0.0.1","port":front_port,"networks":["udp"]},
            "settings":{"overrideAddress":"127.0.0.1","overridePort":echo.port(),
                "udpTimeoutSecs":if release == Release::Abort {600} else {3}}}],
        "outbound":[{"tag":"relay","protocol":"vmess","server":{"address":"127.0.0.1","port":server_port},
            "settings":{"uuid":TEST_UUID,"cipher":"aes-128-gcm","udpEncoding":encoding},"transport":transport}],
        "route":{"final":"relay"}
    }));
    let app = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind local application");
    app.connect((Ipv4Addr::LOCALHOST, front_port))
        .expect("connect relay");
    app.set_read_timeout(Some(BOUND))
        .expect("bound application exchange");
    let data = b"vmess-datagram";
    assert_eq!(app.send(data).expect("submit packet"), data.len());
    let mut received = [0; 64];
    let n = app.recv(&mut received).expect("receive datagram");
    assert_eq!(&received[..n], data);
    echo.stop_and_join().expect("join reply fixture");
    let control = srv.control();
    let cli_control = cli.control();
    let mut client = Some(cli);
    if release != Release::Idle {
        stop(client.take().expect("live relay"), 0);
    }
    let deadline = Instant::now() + BOUND;
    let end = loop {
        let server = control.native_raw_socks_snapshot().expect("server status");
        let outgoing = cli_control.native_raw_socks_snapshot();
        if server.reports_completed == 1
            && server.active == 0
            && server.tasks_joined == 1
            && outgoing.is_none_or(|s| s.raw_io == 0)
        {
            break server;
        }
        let remaining = deadline.saturating_duration_since(Instant::now());
        assert!(
            !remaining.is_zero(),
            "association did not retire: {encoding}, {release:?}, server={server:?}, client={outgoing:?}"
        );
        std::thread::park_timeout(remaining.min(Duration::from_millis(10)));
    };
    let record = control
        .take_native_raw_socks_session()
        .expect("terminal record");
    let expected_errors = usize::from(release == Release::Abort);
    assert_eq!(
        end.session_errors, expected_errors,
        "{encoding} {release:?} {:?} {end:?}",
        record.report.result
    );
    assert_eq!(end.tasks_aborted, 0, "{end:?}");
    assert_eq!(end.task_panics, 0, "{end:?}");
    if release == Release::Abort {
        // Revoking the network scope interrupts the transport without a WS Close.
        // The peer must classify the interrupted read and release the association.
        assert!(
            matches!(
                record.report.result,
                Err(crate::RawSessionFailure::Frontend(
                    crate::AsyncSocksSessionError::Session(crate::SocksSessionError::RelayIo {
                        direction: crate::SocksRelayDirection::Uplink,
                        operation: crate::SocksRelayOperation::Read,
                        kind: std::io::ErrorKind::UnexpectedEof
                            | std::io::ErrorKind::ConnectionReset
                            | std::io::ErrorKind::ConnectionAborted
                    })
                ))
            ),
            "unexpected abort: {:?}",
            record.report.result
        );
        assert_eq!(end.directions_closed, 0);
    } else {
        assert_eq!(
            record.report.result,
            Ok(crate::AsyncRawSocksSessionTermination::DirectionsClosed)
        );
        assert_eq!(end.directions_closed, 1);
    }
    assert_eq!(end.close_errors, 0, "{encoding} {release:?} {end:?}");
    if let Some(cli) = client {
        stop(cli, 0);
    }
    stop(srv, expected_errors);
}

#[test]
fn websocket_idle_retires_the_remote_datagram_owner() {
    exchange("native", Release::Idle);
}

#[test]
fn draining_the_client_retires_the_remote_datagram_owner() {
    exchange("native", Release::Drain);
}

#[test]
fn draining_the_client_retires_the_packet_addr_owner() {
    exchange("packetAddr", Release::Drain);
}

#[test]
fn immediate_shutdown_of_native_udp_releases_the_peer() {
    exchange("native", Release::Abort);
}

#[test]
fn immediate_shutdown_of_packet_addr_releases_the_peer() {
    exchange("packetAddr", Release::Abort);
}
