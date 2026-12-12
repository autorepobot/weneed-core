// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Registration: real SOCKS -> client Core -> multiplexed gRPC -> server Core
//! -> configured domain route -> TCP target. Exact bytes and independent SHA256
//! receipts distinguish business, request `END_STREAM`, RPC completion and parent
//! lifetime. This file never grants qualification before a recorded test run.

use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, Shutdown, SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use serde_json::{Value, json};
use weneed_config_adapter::parse_native_config_json;
use weneed_routing_core::{DomainName, FirstAddress, ResolveError, ResolveQuery, Resolver};

use crate::*;

#[path = "fixtures.rs"]
mod fixtures;
use fixtures::*;

#[path = "network_prepare.rs"]
mod network_prepare;

#[path = "security.rs"]
mod security;

#[path = "coexistence.rs"]
mod coexistence;

#[path = "keepalive_config.rs"]
mod keepalive_config;

fn roundtrip(multi: bool) {
    let Pair { client, server } = Pair::plain(multi);
    for salt in [17, 43] {
        let target = Target::after_upload_eof(payload(70_003, salt), payload(79_111, salt + 1));
        exchange(client.listener_addrs()[0], target.address, salt);
        target.join();
    }
    let state = wait_client(&client.control(), 2).grpc.unwrap();
    assert_eq!(
        state.h2_connections_created, 1,
        "sequential RPCs must reuse the physical parent: {state:?}"
    );
    assert_eq!(
        state.physical_connections, 1,
        "RPC EOF must not retire the reusable parent: {state:?}"
    );
    assert_eq!(state.active_streams, 0, "{state:?}");
    finish_client(client, 2, 0);
    finish_server(server, 2, 2);
}

#[test]
fn grpc_core_tun_exact_domain_business_finish_upload_reverse_and_parent_reuse() {
    roundtrip(false);
}

#[test]
fn grpc_core_tun_multi_exact_domain_business_finish_upload_reverse_and_parent_reuse() {
    roundtrip(true);
}

#[test]
fn grpc_core_one_session_cancel_preserves_healthy_sibling_and_parent_recovery() {
    let Pair { client, server } = Pair::plain(false);
    let (accepted, received) = std::sync::mpsc::sync_channel(1);
    let cancelled_target = Target::script(move |mut socket| {
        let mut byte = [0];
        socket.read_exact(&mut byte).unwrap();
        assert_eq!(byte, [b'c']);
        accepted.send(()).unwrap();
        match socket.read(&mut byte) {
            Ok(0) => {}
            Err(error)
                if matches!(
                    error.kind(),
                    std::io::ErrorKind::ConnectionReset | std::io::ErrorKind::ConnectionAborted
                ) => {}
            other => panic!("cancelled target did not end: {other:?}"),
        }
    });
    let mut cancelled = socks_connect(client.listener_addrs()[0], cancelled_target.address, b"c");
    received.recv_timeout(BOUND).unwrap();
    let salt = 61;
    let healthy_target = Target::after_upload_eof(payload(70_003, salt), payload(79_111, salt + 1));
    let mut healthy = socks_connect(
        client.listener_addrs()[0],
        healthy_target.address,
        &payload(1, salt),
    );
    let deadline = Instant::now() + BOUND;
    loop {
        let state = client
            .control()
            .native_raw_socks_snapshot()
            .unwrap()
            .grpc
            .unwrap();
        if state.active_streams == 2 {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "both streams did not become active: {state:?}"
        );
        thread::sleep(Duration::from_millis(5));
    }
    assert!(client.control().cancel_native_raw_session(1));
    let mut byte = [0];
    match cancelled.read(&mut byte) {
        Ok(0) => {}
        Err(error)
            if matches!(
                error.kind(),
                std::io::ErrorKind::ConnectionReset | std::io::ErrorKind::ConnectionAborted
            ) => {}
        other => panic!("cancelled frontend retained: {other:?}"),
    }
    drop(cancelled);
    cancelled_target.join();
    healthy.write_all(&payload(70_003, salt)[1..]).unwrap();
    healthy.shutdown(Shutdown::Write).unwrap();
    let expected = payload(79_111, salt + 1);
    let mut actual = vec![0; expected.len()];
    healthy.read_exact(&mut actual).unwrap();
    assert_eq!(actual, expected);
    expect_eof(&mut healthy);
    healthy_target.join();
    eprintln!(
        "GRPC_HEALTHY_SIBLING upload_sha256={} download_sha256={}",
        sha256(&payload(70_003, salt)),
        sha256(&actual)
    );
    let recovery = Target::after_upload_eof(payload(70_003, 83), payload(79_111, 84));
    exchange(client.listener_addrs()[0], recovery.address, 83);
    recovery.join();
    let state = wait_client(&client.control(), 3).grpc.unwrap();
    assert_eq!(
        state.h2_connections_created, 1,
        "single-stream cancel killed its shared parent: {state:?}"
    );
    assert!(state.active_streams_peak >= 2, "{state:?}");
    finish_client(client, 3, 1);
    finish_server(server, 3, 2);
}

#[test]
fn grpc_core_prepare_rejects_execution_mode_and_tun_multi_legacy_without_effects() {
    let listener = reservation();
    let address = listener.local_addr().unwrap();
    let peer = reservation();
    let value = client_value(address, peer.local_addr().unwrap(), false);
    let plan = parse_native_config_json(&value.to_string()).unwrap();
    let result = CoreInstanceBuilder::new(plan, NoLocalDns, FirstAddress, platform(), policy())
        .with_socks_execution_mode(CoreSocksExecutionMode::NativeVlessRawServerExperimental)
        .prepare();
    assert!(matches!(
        result,
        Err(CorePrepareError::NativeVlessExecutionModeConflict)
    ));
    let value = client_value(address, peer.local_addr().unwrap(), true);
    let plan = parse_native_config_json(&value.to_string()).unwrap();
    let policy = policy().with_grpc(GrpcCorePolicy {
        response: GrpcResponsePolicy::TunLegacyMissingStatus,
        ..GrpcCorePolicy::strict()
    });
    let result =
        CoreInstanceBuilder::new(plan, NoLocalDns, FirstAddress, platform(), policy).prepare();
    assert!(matches!(
        result,
        Err(CorePrepareError::GrpcConfiguration(_))
    ));
    assert!(listener.local_addr().is_ok());
    drop(listener);
    assert!(TcpListener::bind(address).is_ok());
}

#[test]
fn grpc_core_drop_without_sessions_joins_both_listener_owners_and_rebinds() {
    let Pair { client, server } = Pair::plain(false);
    let client_address = client.listener_addrs()[0];
    let server_address = server.listener_addrs()[0];
    let client_control = client.control();
    let server_control = server.control();
    drop(client);
    drop(server);
    let client_report = client_control.wait().unwrap();
    let server_report = server_control.wait().unwrap();
    assert!(
        client_report.cleanup_failures().is_empty(),
        "{client_report:?}"
    );
    assert!(
        server_report.cleanup_failures().is_empty(),
        "{server_report:?}"
    );
    assert_eq!(client_report.terminal_state(), CoreLifecycleState::Stopped);
    assert_eq!(server_report.terminal_state(), CoreLifecycleState::Stopped);
    assert!(TcpListener::bind(client_address).is_ok());
    assert!(TcpListener::bind(server_address).is_ok());
}
