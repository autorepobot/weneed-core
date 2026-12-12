// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Actual JSON/builder/SOCKS acceptance for mixed outbound selection.
//! Each successful target requires exact upload EOF before sending its reply.
use super::*;
use std::sync::atomic::AtomicUsize;

#[path = "mixed_routing.rs"]
mod routing;

#[path = "mixed_dns.rs"]
mod dns;

const DIRECT_DOMAIN: &str = "direct.mixed.invalid";
const RAW_DOMAIN: &str = "raw.mixed.invalid";
const REALITY_DOMAIN: &str = "reality.mixed.invalid";
const BLOCKED_DOMAIN: &str = "blocked.mixed.invalid";

struct BusinessDns {
    calls: Arc<AtomicUsize>,
}

impl Resolver for BusinessDns {
    fn lookup(&self, name: &DomainName, _: ResolveQuery) -> Result<Vec<IpAddr>, ResolveError> {
        assert_eq!(
            name.as_str(),
            DIRECT_DOMAIN,
            "proxy target name resolved locally"
        );
        self.calls.fetch_add(1, Ordering::AcqRel);
        Ok(vec![IpAddr::V4(Ipv4Addr::LOCALHOST)])
    }
}

fn raw_server_value(address: SocketAddr) -> Value {
    let mut value = server_value(address);
    value["inbound"][0]["transport"] = json!({"type": "tcp"});
    value["dns"]["resolvers"][0]["settings"]["entries"][RAW_DOMAIN] = json!("127.0.0.1");
    value["dns"]["resolvers"][0]["settings"]["entries"][REALITY_DOMAIN] = json!("127.0.0.1");
    value["route"]["rules"][0]["when"]["domain"] = json!([RAW_DOMAIN, REALITY_DOMAIN]);
    value
}

fn raw_outbound(tag: &str, address: SocketAddr) -> Value {
    json!({
        "tag": tag,
        "protocol": "vless",
        "server": {"address": address.ip().to_string(), "port": address.port()},
        "settings": {"uuid": UUID},
        "transport": {"type": "tcp"}
    })
}

fn mixed_value(address: SocketAddr, raw: SocketAddr, grpc: Option<SocketAddr>) -> Value {
    let mut outbounds = vec![
        json!({"tag": "direct", "protocol": "direct"}),
        raw_outbound("raw", raw),
    ];
    let mut rules = vec![
        json!({"when": {"domain": [DIRECT_DOMAIN]}, "action": {"type": "route", "outbound": "direct"}}),
        // The earlier matching rule must win even though this later rule overlaps.
        json!({"when": {"domain": [DIRECT_DOMAIN, BLOCKED_DOMAIN]}, "action": {"type": "reject"}}),
        json!({"when": {"domain": [RAW_DOMAIN]}, "action": {"type": "route", "outbound": "raw"}}),
        json!({"when": {"dstIp": ["127.0.0.1/32"]}, "action": {"type": "route", "outbound": "direct"}}),
    ];
    if let Some(grpc) = grpc {
        outbounds.push(client_value(address, grpc, false)["outbound"][0].clone());
        rules.push(json!({"when": {"domain": [TARGET_DOMAIN]}, "action": {"type": "route", "outbound": "grpc"}}));
    }
    rules.push(json!({"action": {"type": "reject"}}));
    json!({
        "general": {"schema": {"major": 1, "minor": 0}, "lifecycle": {"shutdownDrainSecs": 0}},
        "inbound": [{
            "tag": "local",
            "protocol": "socks",
            "listen": {"address": "127.0.0.1", "port": address.port()},
            "settings": {"versions": ["5"], "udpRelay": false}
        }],
        "outbound": outbounds,
        "route": {"rules": rules}
    })
}

fn raw_server(value: &Value, listener: TcpListener) -> CoreInstance {
    let prepared = ConfiguredCoreInstanceBuilder::new(
        parse_native_config_json(&value.to_string()).unwrap(),
        FirstAddress,
        platform(),
        policy(),
    )
    .with_socks_execution_mode(CoreSocksExecutionMode::NativeVlessRawServerExperimental)
    .prepare()
    .unwrap();
    drop(listener);
    prepared.start().unwrap()
}

fn connect_mixed(address: SocketAddr, host: &str, port: u16, expected_reply: u8) -> TcpStream {
    let mut socket = TcpStream::connect_timeout(&address, BOUND).unwrap();
    bounded(&socket);
    socket.write_all(&[5, 1, 0]).unwrap();
    let mut method = [0; 2];
    socket.read_exact(&mut method).unwrap();
    assert_eq!(method, [5, 0]);
    let mut request = vec![5, 1, 0];
    if let Ok(IpAddr::V4(ip)) = host.parse::<IpAddr>() {
        request.push(1);
        request.extend_from_slice(&ip.octets());
    } else {
        request.extend_from_slice(&[3, u8::try_from(host.len()).unwrap()]);
        request.extend_from_slice(host.as_bytes());
    }
    request.extend_from_slice(&port.to_be_bytes());
    socket.write_all(&request).unwrap();
    let mut header = [0; 4];
    socket.read_exact(&mut header).unwrap();
    assert_eq!(
        &header[..3],
        &[5, expected_reply, 0],
        "SOCKS host={host}: {header:?}"
    );
    let tail = match header[3] {
        1 => 6,
        4 => 18,
        other => panic!("unexpected SOCKS reply address {other}"),
    };
    socket.read_exact(&mut vec![0; tail]).unwrap();
    socket
}

fn mixed_exchange(address: SocketAddr, host: &str, salt: usize) {
    let upload = payload(19_019, salt);
    let download = payload(23_023, salt + 1);
    let target = Target::after_upload_eof(upload.clone(), download.clone());
    let mut socket = connect_mixed(address, host, target.address.port(), 0);
    socket.write_all(&upload).unwrap();
    socket.shutdown(Shutdown::Write).unwrap();
    let mut actual = Vec::new();
    socket.read_to_end(&mut actual).unwrap();
    assert_eq!(
        actual, download,
        "exact reverse payload after upload EOF, host={host}"
    );
    target.join();
    eprintln!(
        "MIXED_BUSINESS host={host} upload={} upload_sha256={} download={} download_sha256={}",
        upload.len(),
        sha256(&upload),
        actual.len(),
        sha256(&actual)
    );
}

fn blocked(address: SocketAddr, host: &str) {
    let mut socket = connect_mixed(address, host, 9, 2);
    let mut byte = [0];
    match socket.read(&mut byte) {
        Ok(0) => {}
        Err(error)
            if matches!(
                error.kind(),
                std::io::ErrorKind::ConnectionReset | std::io::ErrorKind::ConnectionAborted
            ) => {}
        other => panic!("blocked route retained business IO: {other:?}"),
    }
}

fn finish_mixed(
    core: CoreInstance,
    successful: usize,
    blocked: usize,
) -> Vec<CoreNativeRawSocksSessionRecord> {
    let control = core.control();
    wait_client(&control, successful + blocked);
    let release_probe = ListenerReleaseProbe::capture(core.listener_addrs()[0]);
    let report = core.shutdown().unwrap();
    assert!(report.cleanup_failures().is_empty(), "{report:?}");
    assert!(!report.shutdown_bound_exceeded(), "{report:?}");
    let raw = report.native_raw_socks().unwrap();
    assert!(raw.resource_cleanup_clean, "{raw:?}");
    let state = raw.snapshot;
    assert_eq!(
        (
            state.active,
            state.handshakes,
            state.sockets,
            state.raw_io,
            state.reserved_active,
            state.reserved_handshakes,
            state.worker_threads,
            state.task_panics,
            state.tasks_aborted
        ),
        (0, 0, 0, 0, 0, 0, 0, 0, 0)
    );
    assert_eq!(state.tasks_started, state.tasks_joined);
    assert_eq!(state.directions_closed, successful);
    assert_eq!(state.blocked, blocked);
    assert_eq!(raw.dispatcher.established(), successful);
    assert_eq!(raw.dispatcher.blocked(), blocked);
    if let Some(grpc) = state.grpc {
        assert_eq!(
            (
                grpc.physical_connections,
                grpc.active_streams,
                grpc.pending_admission,
                grpc.pending_stream_reservations
            ),
            (0, 0, 0, 0)
        );
        assert_eq!(grpc.parent_tasks_started, grpc.parent_tasks_joined);
    }
    let records = control.drain_native_raw_socks_sessions();
    assert_eq!(records.len(), successful + blocked);
    for record in &records {
        assert!(
            matches!(
                record.report.result,
                Ok(AsyncRawSocksSessionTermination::DirectionsClosed
                    | AsyncRawSocksSessionTermination::Blocked)
            ),
            "{record:?}"
        );
        assert!(record.report.close_error.is_none(), "{record:?}");
        assert!(record.report.io.first_failure.is_none(), "{record:?}");
    }
    release_probe.assert_released("mixed client");
    eprintln!(
        "MIXED_TERMINAL snapshot={state:?} dispatcher={:?} records={records:?}",
        raw.dispatcher
    );
    records
}

fn finish_raw_server(core: CoreInstance, expected: usize) {
    let control = core.control();
    let release_probe = ListenerReleaseProbe::capture(core.listener_addrs()[0]);
    let report = core.shutdown().unwrap();
    assert!(report.cleanup_failures().is_empty(), "{report:?}");
    let state = control.native_vless_server_snapshot().unwrap();
    assert!(
        !state.listener_alive && !state.owner_alive && !state.runtime_alive,
        "{state:?}"
    );
    assert_eq!(state.accepted, expected, "{state:?}");
    assert_eq!(
        (
            state.active,
            state.handshakes,
            state.session_tasks,
            state.raw_io,
            state.worker_threads,
            state.tasks_aborted
        ),
        (0, 0, 0, 0, 0, 0)
    );
    assert_eq!(state.tasks_started, state.tasks_joined);
    release_probe.assert_released("raw server");
    eprintln!("MIXED_RAW_SERVER accepted={expected} snapshot={state:?}");
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "one actual Core owns all mixed outbound paths until their exact terminal reports are checked"
)]
fn mixed_core_direct_raw_reality_grpc_blackhole_order_default_and_half_close() {
    let raw_listener = reservation();
    let raw_address = raw_listener.local_addr().unwrap();
    let reality_listener = reservation();
    let reality_address = reality_listener.local_addr().unwrap();
    let grpc_listener = reservation();
    let grpc_address = grpc_listener.local_addr().unwrap();
    let client_listener = reservation();
    let client_address = client_listener.local_addr().unwrap();
    let assets = Assets::new(Outer::Reality);
    let cell = Cell::new(Outer::Reality, 0);
    let mut value = mixed_value(client_address, raw_address, Some(grpc_address));
    let mut reality = raw_outbound("reality", reality_address);
    assets.stream(&mut reality, cell, false);
    value["outbound"].as_array_mut().unwrap().push(reality);
    value["route"]["rules"].as_array_mut().unwrap().insert(
        0,
        json!({"when": {"domain": [REALITY_DOMAIN]}, "action": {"type": "route", "outbound": "reality"}}),
    );
    let calls = Arc::new(AtomicUsize::new(0));
    // Preparation precedes every server start. The missing assembly capability
    // therefore produces a stable RED without touching a business endpoint.
    let prepared = CoreInstanceBuilder::new(
        parse_native_config_json(&value.to_string()).unwrap(),
        BusinessDns {
            calls: calls.clone(),
        },
        FirstAddress,
        platform(),
        policy(),
    )
    .with_vless_client(core_security())
    .prepare()
    .expect("mixed Direct/RAW/REALITY/gRPC/Blackhole Core must prepare");
    assert_eq!(calls.load(Ordering::Acquire), 0);
    let raw = raw_server(&raw_server_value(raw_address), raw_listener);
    let mut reality_value = raw_server_value(reality_address);
    assets.stream(&mut reality_value["inbound"][0], cell, true);
    let reality = raw_server(&reality_value, reality_listener);
    let grpc = start_server(&server_value(grpc_address), grpc_listener);
    drop(client_listener);
    let client = prepared.start().unwrap();
    mixed_exchange(client_address, DIRECT_DOMAIN, 3);
    mixed_exchange(client_address, "127.0.0.1", 7);
    mixed_exchange(client_address, RAW_DOMAIN, 11);
    mixed_exchange(client_address, REALITY_DOMAIN, 13);
    mixed_exchange(client_address, TARGET_DOMAIN, 17);
    mixed_exchange(client_address, TARGET_DOMAIN, 19);
    blocked(client_address, BLOCKED_DOMAIN);
    blocked(client_address, "default.mixed.invalid");
    assert_eq!(
        calls.load(Ordering::Acquire),
        1,
        "AsIs only Direct domain requires local target resolution"
    );
    let state = wait_client(&client.control(), 8).grpc.unwrap();
    assert_eq!(
        state.h2_connections_created, 1,
        "same Core must retain the fixed gRPC parent"
    );
    assert_eq!(state.streams_opened, 2);
    let records = finish_mixed(client, 6, 2);
    assert_eq!(
        records
            .iter()
            .filter(|r| matches!(
                r.report.upload_end,
                Some(VlessRawUploadEnd::GrpcRequestEndStream { .. })
            ))
            .count(),
        2,
        "gRPC EOF/trailers observation"
    );
    assert_eq!(
        records
            .iter()
            .filter(|r| r.report.io.security == Some(VlessRawSecurity::Reality)
                && r.report.io.authenticated_at.is_some())
            .count(),
        1,
        "REALITY authenticated before business"
    );
    finish_raw_server(raw, 1);
    finish_raw_server(reality, 1);
    finish_server(grpc, 2, 2);
}

#[test]
fn mixed_core_without_grpc_direct_raw_blackhole_has_real_entry_and_half_close() {
    let raw_listener = reservation();
    let raw_address = raw_listener.local_addr().unwrap();
    let client_listener = reservation();
    let client_address = client_listener.local_addr().unwrap();
    let value = mixed_value(client_address, raw_address, None);
    let calls = Arc::new(AtomicUsize::new(0));
    let prepared = CoreInstanceBuilder::new(
        parse_native_config_json(&value.to_string()).unwrap(),
        BusinessDns {
            calls: calls.clone(),
        },
        FirstAddress,
        platform(),
        policy(),
    )
    .with_socks_execution_mode(CoreSocksExecutionMode::NativeVlessRawExperimental)
    .prepare()
    .expect("Direct/RAW/Blackhole assembly must not depend on a gRPC outbound");
    assert_eq!(calls.load(Ordering::Acquire), 0);
    let raw = raw_server(&raw_server_value(raw_address), raw_listener);
    drop(client_listener);
    let client = prepared.start().unwrap();
    mixed_exchange(client_address, DIRECT_DOMAIN, 23);
    mixed_exchange(client_address, RAW_DOMAIN, 29);
    blocked(client_address, "default.mixed.invalid");
    assert_eq!(calls.load(Ordering::Acquire), 1);
    assert!(wait_client(&client.control(), 3).grpc.is_none());
    finish_mixed(client, 2, 1);
    finish_raw_server(raw, 1);
}
