// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Targeted coexistence/lifecycle regressions, not a rerun of the WS matrix.
//! Intended registration beneath `grpc_core_tests::enabled` with all features.
//! Exercises the real `request_stop_vless_inbound(index)` ownership boundary.
#![cfg(feature = "transport-ws")]

use super::*;
use std::path::PathBuf;
use std::sync::atomic::AtomicUsize;
use std::time::{SystemTime, UNIX_EPOCH};

const WSS_NAME: &str = "coexist.grpc-core.example.test";

fn group_policy() -> CoreHostPolicy {
    let poll = Duration::from_millis(10);
    let handshake = SocksHandshakePolicy::new(Duration::from_secs(8), poll).unwrap();
    let session = SocksSessionPolicy::new(handshake, Duration::from_secs(30), poll).unwrap();
    let listener = SocksListenerPolicy::new(16, 16, poll, BOUND, session).unwrap();
    CoreHostPolicy::new(3, listener, poll, poll, BOUND)
        .unwrap()
        .with_grpc(GrpcCorePolicy {
            max_connections: 1,
            max_streams_per_connection: 8,
            idle_retention: Duration::from_secs(30),
            ..GrpcCorePolicy::strict()
        })
}

struct Certificates {
    directory: PathBuf,
    certificate: String,
    key: String,
}
impl Certificates {
    fn new() -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let directory = std::env::temp_dir().join(format!(
            "grpc-coexist-{}-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir(&directory).unwrap();
        let generated = rcgen::generate_simple_self_signed(vec![WSS_NAME.to_owned()]).unwrap();
        let certificate = directory.join("certificate.pem");
        let key = directory.join("key.pem");
        std::fs::write(&certificate, pem("CERTIFICATE", generated.cert.der())).unwrap();
        std::fs::write(
            &key,
            pem("PRIVATE KEY", &generated.signing_key.serialize_der()),
        )
        .unwrap();
        Self {
            directory,
            certificate: certificate.to_string_lossy().into_owned(),
            key: key.to_string_lossy().into_owned(),
        }
    }
}
impl Drop for Certificates {
    fn drop(&mut self) {
        if thread::panicking() {
            eprintln!(
                "coexistence failure materials retained at {}",
                self.directory.display()
            );
            return;
        }
        for path in [&self.certificate, &self.key] {
            assert_eq!(
                std::path::Path::new(path).parent(),
                Some(self.directory.as_path())
            );
            let _ = std::fs::remove_file(path);
        }
        let _ = std::fs::remove_dir(&self.directory);
    }
}
fn pem(label: &str, input: &[u8]) -> String {
    let table = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for chunk in input.chunks(3) {
        let a = chunk[0];
        let b = chunk.get(1).copied().unwrap_or(0);
        let c = chunk.get(2).copied().unwrap_or(0);
        out.push(char::from(table[usize::from(a >> 2)]));
        out.push(char::from(table[usize::from((a & 3) << 4 | b >> 4)]));
        if chunk.len() > 1 {
            out.push(char::from(table[usize::from((b & 15) << 2 | c >> 6)]));
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(char::from(table[usize::from(c & 63)]));
        } else {
            out.push('=');
        }
    }
    format!("-----BEGIN {label}-----\n{out}\n-----END {label}-----\n")
}

fn cancelled_target(prefix: Vec<u8>) -> (Target, std::sync::mpsc::Receiver<()>) {
    let (accepted, observed) = std::sync::mpsc::sync_channel(1);
    let target = Target::script(move |mut socket| {
        let mut actual = vec![0; prefix.len()];
        socket.read_exact(&mut actual).unwrap();
        assert_eq!(actual, prefix);
        accepted.send(()).unwrap();
        let mut byte = [0];
        match socket.read(&mut byte) {
            Ok(0) => {}
            Err(error)
                if matches!(
                    error.kind(),
                    std::io::ErrorKind::ConnectionReset | std::io::ErrorKind::ConnectionAborted
                ) => {}
            other => panic!("cancelled application connection did not close: {other:?}"),
        }
    });
    (target, observed)
}

fn transaction_target(salt: usize) -> Target {
    Target::script(move |mut socket| {
        let mut actual = vec![0; 70_003];
        socket.read_exact(&mut actual).unwrap();
        assert_eq!(actual, payload(70_003, salt));
        let response = payload(79_111, salt + 1);
        socket.write_all(&response).unwrap();
        expect_eof(&mut socket);
        eprintln!(
            "GRPC_COEXIST_TARGET upload_len={} upload_sha256={} download_len={} download_sha256={}",
            actual.len(),
            sha256(&actual),
            response.len(),
            sha256(&response)
        );
    })
}
fn held(client: SocketAddr, target: SocketAddr, salt: usize) -> TcpStream {
    socks_connect(client, target, &payload(70_003, salt)[..57])
}
fn complete(mut socket: TcpStream, salt: usize) {
    let upload = payload(70_003, salt);
    socket.write_all(&upload[57..]).unwrap();
    let mut response = vec![0; 79_111];
    socket.read_exact(&mut response).unwrap();
    assert_eq!(response, payload(79_111, salt + 1));
    socket.shutdown(Shutdown::Write).unwrap();
    expect_eof(&mut socket);
    eprintln!(
        "GRPC_COEXIST_CLIENT upload_len={} upload_sha256={} download_len={} download_sha256={}",
        upload.len(),
        sha256(&upload),
        response.len(),
        sha256(&response)
    );
}

fn group_config(addresses: [SocketAddr; 3], certificates: &Certificates) -> Value {
    let mut value = server_value(addresses[0]);
    let grpc = value["inbound"][0].clone();
    let mut ws = grpc.clone();
    ws["tag"] = json!("coexist-wss");
    ws["listen"]["port"] = json!(addresses[1].port());
    ws["transport"] = json!({"type":"ws","settings":{"path":"/coexist"}});
    ws["security"] = json!({
        "type": "tls",
        "settings": {
            "minVersion": "1.3",
            "maxVersion": "1.3",
            "alpn": ["http/1.1"],
            "certificates": [{"certFile": certificates.certificate, "keyFile": certificates.key}]
        }
    });
    let mut raw = grpc.clone();
    raw["tag"] = json!("coexist-raw");
    raw["listen"]["port"] = json!(addresses[2].port());
    raw["transport"] = json!({"type":"tcp"});
    raw.as_object_mut().unwrap().remove("security");
    value["inbound"] = json!([grpc, ws, raw]);
    value
}

fn wait_server(
    control: &CoreControl,
    ready: impl Fn(&[(usize, RawServerAsyncSnapshot)]) -> bool,
) -> Box<[(usize, RawServerAsyncSnapshot)]> {
    let end = Instant::now() + BOUND;
    loop {
        let state = control.native_vless_server_snapshots();
        if ready(&state) {
            return state;
        }
        assert!(
            Instant::now() < end,
            "indexed server convergence: {state:?}"
        );
        thread::sleep(Duration::from_millis(5));
    }
}
fn assert_server_zero(control: &CoreControl) {
    for (index, s) in &control.native_vless_server_snapshots() {
        assert!(
            !s.listener_alive && !s.owner_alive && !s.runtime_alive,
            "inbound {index}: {s:?}"
        );
        assert_eq!(
            (
                s.active,
                s.handshakes,
                s.raw_io,
                s.session_tasks,
                s.reserved_active,
                s.reserved_handshakes,
                s.bridge_active,
                s.bridge_queued,
                s.bridge_inflight,
                s.bridge_worker_alive
            ),
            (0, 0, 0, 0, 0, 0, 0, 0, 0, 0)
        );
        assert_eq!(s.tasks_started, s.tasks_finished);
        assert_eq!(s.tasks_started, s.tasks_joined);
        assert_eq!((s.task_panics, s.tasks_aborted, s.worker_panics), (0, 0, 0));
    }
}
fn close_client(
    core: CoreInstance,
    expected: usize,
    release_probe: ListenerReleaseProbe,
) -> (Vec<CoreNativeRawSocksSessionRecord>, GrpcClientSnapshot) {
    let control = core.control();
    let report = core.shutdown().unwrap();
    assert!(report.cleanup_failures().is_empty(), "{report:?}");
    assert!(!report.shutdown_bound_exceeded());
    let raw = report.native_raw_socks().unwrap();
    assert!(raw.resource_cleanup_clean, "{raw:?}");
    assert_eq!(
        (
            raw.snapshot.active,
            raw.snapshot.raw_io,
            raw.snapshot.reserved_active,
            raw.snapshot.reserved_handshakes,
            raw.snapshot.worker_threads,
            raw.snapshot.task_panics,
            raw.snapshot.tasks_aborted
        ),
        (0, 0, 0, 0, 0, 0, 0)
    );
    assert_eq!(raw.snapshot.tasks_started, raw.snapshot.tasks_joined);
    let grpc = raw.snapshot.grpc.unwrap();
    assert_eq!(
        (
            grpc.physical_connections,
            grpc.active_streams,
            grpc.pending_admission,
            grpc.pending_stream_reservations,
            grpc.buffered_wire_and_data_bytes,
            grpc.parent_task_panics
        ),
        (0, 0, 0, 0, 0, 0)
    );
    assert_eq!(grpc.parent_tasks_started, grpc.parent_tasks_joined);
    let records = control.drain_native_raw_socks_sessions();
    assert_eq!(records.len(), expected);
    release_probe.assert_released("coexistence client");
    (records, grpc)
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "Keep RPC cancellation, indexed listener stopping, and whole-Core cleanup as one ordered ownership audit"
)]
fn grpc_core_coexistence_rpc_inbound_and_core_cancellation_keep_their_actual_scopes() {
    let certificates = Certificates::new();
    let reservations = (0..3).map(|_| reservation()).collect::<Vec<_>>();
    let addresses = std::array::from_fn(|i| reservations[i].local_addr().unwrap());
    let server_plan =
        parse_native_config_json(&group_config(addresses, &certificates).to_string()).unwrap();
    let prepared =
        ConfiguredCoreInstanceBuilder::new(server_plan, FirstAddress, platform(), group_policy())
            .with_socks_execution_mode(CoreSocksExecutionMode::NativeVlessRawServerExperimental)
            .prepare()
            .unwrap();
    drop(reservations);
    let server = prepared.start().unwrap();
    let server_control = server.control();
    let (g_cancel, g_cancel_ready) = cancelled_target(b"c".to_vec());
    let g = transaction_target(191);
    let ws = transaction_target(193);
    let raw = transaction_target(195);
    let recovery = transaction_target(197);
    let (ws_cancel, ws_cancel_ready) = cancelled_target(b"stop-ws".to_vec());
    let (raw_cancel, raw_cancel_ready) = cancelled_target(b"stop-raw".to_vec());
    let listener = reservation();
    let mut value = client_value(listener.local_addr().unwrap(), addresses[0], false);
    let grpc = value["outbound"][0].clone();
    let mut wss = grpc.clone();
    wss["tag"] = json!("wss");
    wss["server"]["port"] = json!(addresses[1].port());
    wss["transport"] = json!({"type":"ws","settings":{"path":"/coexist"}});
    wss["security"] = json!({
        "type": "tls",
        "settings": {
            "serverName": WSS_NAME,
            "alpn": ["http/1.1"],
            "trust": {"caCertFiles": [certificates.certificate]}
        }
    });
    let mut raw_out = grpc.clone();
    raw_out["tag"] = json!("raw");
    raw_out["server"]["port"] = json!(addresses[2].port());
    raw_out["transport"] = json!({"type":"tcp"});
    raw_out.as_object_mut().unwrap().remove("security");
    value["outbound"] = json!([grpc,wss,raw_out]);
    value["route"]["rules"] = json!([
        {"when":{"dstPort":[g_cancel.address.port(),g.address.port(),recovery.address.port()]},"action":{"type":"route","outbound":"grpc"}},
        {"when":{"dstPort":[ws.address.port(),ws_cancel.address.port()]},"action":{"type":"route","outbound":"wss"}},
        {"when":{"dstPort":[raw.address.port(),raw_cancel.address.port()]},"action":{"type":"route","outbound":"raw"}},
        {"action":{"type":"reject"}}
    ]);
    let plan = parse_native_config_json(&value.to_string()).unwrap();
    let prepared =
        CoreInstanceBuilder::new(plan, NoLocalDns, FirstAddress, platform(), group_policy())
            .prepare()
            .unwrap();
    drop(listener);
    let client = prepared.start().unwrap();
    let client_address = client.listener_addrs()[0];
    let control = client.control();
    assert!(
        !control.request_stop_vless_inbound(0),
        "a SOCKS inbound is not a VLESS server owner"
    );
    assert!(!server_control.request_stop_vless_inbound(usize::MAX));
    let mut cancelled = socks_connect(client_address, g_cancel.address, b"c");
    g_cancel_ready.recv_timeout(BOUND).unwrap();
    let held_g = held(client_address, g.address, 191);
    let held_ws = held(client_address, ws.address, 193);
    let held_raw = held(client_address, raw.address, 195);
    let end = Instant::now() + BOUND;
    loop {
        let state = control.native_raw_socks_snapshot().unwrap();
        if state.grpc.unwrap().active_streams == 2 && state.active >= 4 {
            break;
        }
        assert!(
            Instant::now() < end,
            "simultaneous transports not established: {state:?}"
        );
        thread::sleep(Duration::from_millis(5));
    }
    assert!(control.cancel_native_raw_session(1));
    let mut byte = [0];
    match cancelled.read(&mut byte) {
        Ok(0) => {}
        Err(error)
            if matches!(
                error.kind(),
                std::io::ErrorKind::ConnectionReset | std::io::ErrorKind::ConnectionAborted
            ) => {}
        other => panic!("single RPC did not cancel: {other:?}"),
    }
    drop(cancelled);
    g_cancel.join();
    complete(held_g, 191);
    g.join();
    complete(held(client_address, recovery.address, 197), 197);
    recovery.join();
    let grpc_before = control.native_raw_socks_snapshot().unwrap().grpc.unwrap();
    assert_eq!(grpc_before.h2_connections_created, 1);
    assert_eq!(grpc_before.streams_opened, 3);
    assert!(grpc_before.active_streams_peak >= 2);
    // This calls the real listener cancellation API. WS/RAW sockets remain
    // open, with their original application prefixes still in progress.
    assert!(server_control.request_stop_vless_inbound(0));
    assert!(server_control.request_stop_vless_inbound(0));
    wait_server(&server_control, |s| {
        s.len() == 3
            && !s[0].1.listener_alive
            && !s[0].1.owner_alive
            && s[0].1.raw_io == 0
            && s[0].1.session_tasks == 0
            && s[1].1.listener_alive
            && s[2].1.listener_alive
    });
    assert_eq!(server.status().state(), CoreLifecycleState::Running);
    assert!(!server.status().shutdown_requested());
    assert!(TcpListener::bind(addresses[0]).is_ok());
    complete(held_ws, 193);
    ws.join();
    complete(held_raw, 195);
    raw.join();
    let pending_ws = socks_connect(client_address, ws_cancel.address, b"stop-ws");
    ws_cancel_ready.recv_timeout(BOUND).unwrap();
    let pending_raw = socks_connect(client_address, raw_cancel.address, b"stop-raw");
    raw_cancel_ready.recv_timeout(BOUND).unwrap();
    let client_release_probe = ListenerReleaseProbe::capture(client.listener_addrs()[0]);
    control.request_shutdown();
    let (records, grpc) = close_client(client, 7, client_release_probe);
    drop((pending_ws, pending_raw));
    ws_cancel.join();
    raw_cancel.join();
    assert_eq!(
        records
            .iter()
            .filter(|r| r.report.result == Ok(AsyncRawSocksSessionTermination::Cancelled))
            .count(),
        3,
        "{records:?}"
    );
    for record in records.iter().filter(|r| matches!(r.id, 2..=5)) {
        assert_eq!(
            record.report.result,
            Ok(AsyncRawSocksSessionTermination::DirectionsClosed),
            "{record:?}"
        );
        assert!(record.report.close_error.is_none());
        assert!(record.report.io.first_failure.is_none());
    }
    let grpcs = records
        .iter()
        .filter(|r| matches!(r.id, 2 | 5))
        .collect::<Vec<_>>();
    assert_eq!(
        grpcs[0].report.io.grpc_parent_generation,
        grpcs[1].report.io.grpc_parent_generation
    );
    for r in grpcs {
        assert_eq!(
            r.report.io.grpc_response_completion,
            Some(GrpcResponseCompletion::GrpcStatusOk)
        );
    }
    let wss = records.iter().find(|r| r.id == 3).unwrap();
    assert_eq!(wss.report.io.security, Some(VlessRawSecurity::Tls));
    assert_eq!(wss.report.io.negotiated_tls_version, Some(0x0304));
    assert_eq!(
        wss.report.io.negotiated_alpn_escaped.as_deref(),
        Some("http/1.1")
    );
    assert_eq!(grpc.h2_connections_created, 1);
    assert!(server_control.request_stop_vless_inbound(1));
    assert!(server_control.request_stop_vless_inbound(2));
    wait_server(&server_control, |s| {
        s.len() == 3
            && s.iter().all(|(_, s)| {
                !s.listener_alive && !s.owner_alive && !s.runtime_alive && s.raw_io == 0
            })
    });
    assert_eq!(
        server.status().state(),
        CoreLifecycleState::Running,
        "explicitly stopping all listeners must not become an unexpected Core failure"
    );
    assert!(!server.status().shutdown_requested());
    let report = server.shutdown().unwrap();
    assert!(report.cleanup_failures().is_empty(), "{report:?}");
    assert!(report.runtime_failure().is_none());
    assert_server_zero(&server_control);
    let Some(VlessServerCoreReport::Group(group)) = report.native_vless_server() else {
        panic!("indexed reports missing");
    };
    assert_eq!(group.len(), 3);
    for (index, item) in group.iter().enumerate() {
        assert_eq!(item.inbound_index, index);
        assert!(!item.failed);
        assert!(item.report.is_some());
    }
    let Some(VlessServerCoreReport::Grpc(g)) = group[0].report.as_deref() else {
        panic!("gRPC report missing");
    };
    assert_eq!(g.requests_received, 3);
    assert_eq!(g.parents_accepted, 1);
    assert_eq!(g.parent_tasks_started, g.parent_tasks_joined);
    assert_eq!(g.parents_active, 0);
    for address in addresses {
        assert!(TcpListener::bind(address).is_ok());
    }
    assert!(!server_control.request_stop_vless_inbound(0));
    eprintln!(
        "GRPC_COEXISTENCE_SCOPE grpc={grpc:?} indexed_reports={} single_rpc_cancel=true single_grpc_inbound_stop=true other_existing_routes_completed=true full_core_cancel=true",
        group.len()
    );
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "Retain both no-publication preparation failure and partial-start rollback observations together"
)]
fn grpc_core_security_prepare_failure_and_occupied_start_roll_back_without_listener_effects() {
    let requested = reservation();
    let address = requested.local_addr().unwrap();
    let mut value = server_value(address);
    let absent = std::env::temp_dir().join(format!(
        "grpc-absent-{}-{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    value["inbound"][0]["security"] = json!({
        "type": "tls",
        "settings": {
            "alpn": ["h2"],
            "certificates": [{"certFile": absent.join("certificate.pem"), "keyFile": absent.join("key.pem")}]
        }
    });
    let plan = parse_native_config_json(&value.to_string()).unwrap();
    let result = ConfiguredCoreInstanceBuilder::new(plan, FirstAddress, platform(), group_policy())
        .with_socks_execution_mode(CoreSocksExecutionMode::NativeVlessRawServerExperimental)
        .prepare();
    assert!(
        matches!(
            result,
            Err(CorePrepareError::NativeVlessServer(
                CoreVlessServerPrepareError::TlsConfig(RawTlsConfigError::MaterialRead)
            ))
        ),
        "actual static TLS prepare failure: {:?}",
        result.as_ref().err()
    );
    assert_eq!(requested.local_addr().unwrap(), address);
    drop(requested);
    assert!(TcpListener::bind(address).is_ok());
    let free = reservation();
    let first = free.local_addr().unwrap();
    let occupied = reservation();
    let second = occupied.local_addr().unwrap();
    let mut value = server_value(first);
    // Exercise the new gRPC listener's original IO category. The legacy RAW
    // PlainBind path normalizes its public category and cannot
    // be used as evidence that GrpcBind preserves the actual socket error.
    let expected_bind_error = TcpListener::bind(second).unwrap_err();
    let expected_kind = expected_bind_error.kind();
    let expected_raw_os_error = expected_bind_error.raw_os_error();
    let mut occupied_grpc = value["inbound"][0].clone();
    occupied_grpc["tag"] = json!("occupied-grpc");
    occupied_grpc["listen"]["port"] = json!(second.port());
    value["inbound"]
        .as_array_mut()
        .unwrap()
        .push(occupied_grpc);
    let plan = parse_native_config_json(&value.to_string()).unwrap();
    let prepared =
        ConfiguredCoreInstanceBuilder::new(plan, FirstAddress, platform(), group_policy())
            .with_socks_execution_mode(CoreSocksExecutionMode::NativeVlessRawServerExperimental)
            .prepare()
            .unwrap();
    let control = prepared.control();
    drop(free);
    let failure = match prepared.start() {
        Err(error) => error,
        Ok(core) => {
            drop(core);
            panic!("occupied listener unexpectedly started");
        }
    };
    eprintln!(
        "GRPC_OCCUPIED_START actual_failure={:?} expected_socket_kind={expected_kind:?} expected_raw_os_error={expected_raw_os_error:?} rollback_state={:?} cleanup_failures={:?}",
        failure.failure(),
        failure.report().terminal_state(),
        failure.report().cleanup_failures()
    );
    assert!(
        matches!(
            failure.failure(),
            CoreStartFailure::NativeVlessServer { kind } if kind == expected_kind
        ),
        "actual startup failure={:?}; independently observed occupied-socket error={expected_bind_error:?}; rollback={:?}; cleanup={:?}",
        failure.failure(),
        failure.report().terminal_state(),
        failure.report().cleanup_failures()
    );
    assert_eq!(
        failure.report().terminal_state(),
        CoreLifecycleState::StartFailedRolledBack
    );
    assert_eq!(failure.report().cleanup_failures(), []);
    assert_eq!(
        control.wait().unwrap().terminal_state(),
        CoreLifecycleState::StartFailedRolledBack
    );
    assert!(TcpListener::bind(first).is_ok());
    assert_eq!(occupied.local_addr().unwrap(), second);
    drop(occupied);
    assert!(TcpListener::bind(second).is_ok());
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "The original active Drop, same-server recovery, and later service stop form one lifecycle observation"
)]
fn grpc_core_drop_with_active_rpc_reclaims_parent_then_server_stop_reclaims_idle_parent() {
    let Pair { client, server } = Pair::plain(false);
    let client_address = client.listener_addrs()[0];
    let server_address = server.listener_addrs()[0];
    let control = client.control();
    let (target, ready) = cancelled_target(b"drop-active".to_vec());
    let application = socks_connect(client_address, target.address, b"drop-active");
    ready.recv_timeout(BOUND).unwrap();
    assert_eq!(
        control
            .native_raw_socks_snapshot()
            .unwrap()
            .grpc
            .unwrap()
            .active_streams,
        1
    );
    drop(client);
    let report = control.wait().unwrap();
    assert_eq!(report.cleanup_failures(), []);
    let raw = report.native_raw_socks().unwrap();
    assert!(raw.resource_cleanup_clean);
    let grpc = raw.snapshot.grpc.unwrap();
    assert_eq!(
        (
            grpc.active_streams,
            grpc.physical_connections,
            grpc.pending_stream_reservations,
            grpc.buffered_wire_and_data_bytes
        ),
        (0, 0, 0, 0)
    );
    assert_eq!(grpc.parent_tasks_started, grpc.parent_tasks_joined);
    let records = control.drain_native_raw_socks_sessions();
    assert_eq!(records.len(), 1);
    assert_eq!(
        records[0].report.result,
        Ok(AsyncRawSocksSessionTermination::Cancelled)
    );
    drop(application);
    target.join();
    assert!(TcpListener::bind(client_address).is_ok());
    assert_eq!(server.status().state(), CoreLifecycleState::Running);
    let listener = reservation();
    let value = client_value(listener.local_addr().unwrap(), server_address, false);
    let client = start_client(&value, listener);
    let target = Target::after_upload_eof(payload(70_003, 211), payload(79_111, 212));
    exchange(client.listener_addrs()[0], target.address, 211);
    target.join();
    wait_client(&client.control(), 1);
    let server_control = server.control();
    server_control.request_shutdown();
    let server_report = server.shutdown().unwrap();
    assert_eq!(server_report.cleanup_failures(), []);
    assert_server_zero(&server_control);
    let Some(VlessServerCoreReport::Grpc(g)) = server_report.native_vless_server() else {
        panic!("gRPC report missing");
    };
    assert_eq!(g.parents_accepted, 2);
    assert_eq!(g.requests_received, 2);
    assert_eq!(g.parents_active, 0);
    assert_eq!(g.parent_tasks_started, g.parent_tasks_joined);
    assert!(TcpListener::bind(server_address).is_ok());
    let records = finish_client(client, 1, 0);
    assert_eq!(
        records[0].report.io.grpc_response_completion,
        Some(GrpcResponseCompletion::GrpcStatusOk)
    );
}
