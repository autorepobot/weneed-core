// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Narrow integration control for a ticket cache shared by RPCs on one H2
//! parent. The cryptographic expiry/replay rules retain their existing tests.
//! Intended registration beneath `grpc_core_tests::enabled::security`.
use super::*;
use std::sync::atomic::AtomicUsize;

fn counted_exchange_target(connections: Arc<AtomicUsize>, salt: usize) -> Target {
    Target::script(move |mut socket| {
        connections.fetch_add(1, Ordering::AcqRel);
        let expected = payload(70_003, salt);
        let mut upload = Vec::new();
        (&mut socket)
            .take(u64::try_from(expected.len() + 1).unwrap())
            .read_to_end(&mut upload)
            .unwrap();
        assert_eq!(upload, expected);
        let download = payload(79_111, salt + 1);
        socket.write_all(&download).unwrap();
        socket.shutdown(Shutdown::Write).unwrap();
        eprintln!(
            "GRPC_TICKET_TARGET upload_len={} upload_sha256={} download_len={} download_sha256={}",
            upload.len(),
            sha256(&upload),
            download.len(),
            sha256(&download)
        );
    })
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "Keep the live pre-expiry RPC, later ticket replacement, and unchanged H2 parent in one ordered observation"
)]
fn grpc_core_expired_ticket_rebuilds_one_rtt_on_same_parent_without_changing_live_rpc() {
    let cell = Cell {
        outer: Outer::None,
        appearance: Some("xorpub"),
        rtt: "0rtt",
        key: Key::X25519,
        vision: false,
    };
    let assets = Assets::new(Outer::None);
    let server_listener = reservation();
    let client_listener = reservation();
    let (client_value, mut server_value) = values(
        cell,
        true,
        &assets,
        client_listener.local_addr().unwrap(),
        server_listener.local_addr().unwrap(),
    );
    // This is the existing official decryption lifetime range. No injected
    // epoch, changed cipher parameter, or new test-only crypto API is used.
    server_value["inbound"][0]["settings"]["decryption"]["ticketSecs"] =
        json!({"min": 2, "max": 2});
    let server = start_server(&server_value, server_listener);
    let server_control = server.control();
    let client = start_secure_client(&client_value, client_listener, Outer::None);
    let client_control = client.control();
    let address = client.listener_addrs()[0];
    let connections = Arc::new(AtomicUsize::new(0));
    for salt in [223, 227] {
        let target = counted_exchange_target(Arc::clone(&connections), salt);
        exchange(address, target.address, salt);
        target.join();
    }
    wait_client(&client_control, 2);

    let (ready, observed) = std::sync::mpsc::sync_channel(1);
    let counted = Arc::clone(&connections);
    let target = Target::script(move |mut socket| {
        counted.fetch_add(1, Ordering::AcqRel);
        let mut first = vec![0; 4096];
        socket.read_exact(&mut first).unwrap();
        assert_eq!(first, payload(4096, 229));
        let acknowledgement = payload(3072, 230);
        socket.write_all(&acknowledgement).unwrap();
        ready.send(()).unwrap();
        let mut later = Vec::new();
        (&mut socket).take(19_332).read_to_end(&mut later).unwrap();
        assert_eq!(later, payload(19_331, 231));
        let response = payload(23_347, 232);
        socket.write_all(&response).unwrap();
        socket.shutdown(Shutdown::Write).unwrap();
        eprintln!(
            "GRPC_TICKET_LIVE_TARGET before_up_len={} before_up_sha256={} before_down_len={} before_down_sha256={} later_up_len={} later_up_sha256={} later_down_len={} later_down_sha256={}",
            first.len(),
            sha256(&first),
            acknowledgement.len(),
            sha256(&acknowledgement),
            later.len(),
            sha256(&later),
            response.len(),
            sha256(&response)
        );
    });
    let mut live = socks_connect(address, target.address, &payload(4096, 229));
    let mut before = vec![0; 3072];
    live.read_exact(&mut before).unwrap();
    assert_eq!(before, payload(3072, 230));
    observed.recv_timeout(BOUND).unwrap();
    let before_expiry = client_control
        .native_raw_socks_snapshot()
        .unwrap()
        .grpc
        .unwrap();
    assert_eq!(
        (
            before_expiry.h2_connections_created,
            before_expiry.physical_connections,
            before_expiry.active_streams
        ),
        (1, 1, 1)
    );
    let waited = Instant::now();
    // Same 2.2-second real monotonic wait used by the qualified WS expiry
    // control; lifetime is fixed at two seconds rather than randomly sampled.
    thread::sleep(Duration::from_millis(2200));

    let fresh = counted_exchange_target(Arc::clone(&connections), 233);
    exchange(address, fresh.address, 233);
    fresh.join();
    let after_expiry = wait_client(&client_control, 3).grpc.unwrap();
    assert_eq!(
        (
            after_expiry.h2_connections_created,
            after_expiry.physical_connections,
            after_expiry.streams_opened,
            after_expiry.active_streams
        ),
        (1, 1, 4, 1),
        "new RPC must reuse the parent while the original RPC remains active: {after_expiry:?}"
    );
    assert!(after_expiry.active_streams_peak >= 2, "{after_expiry:?}");
    live.write_all(&payload(19_331, 231)).unwrap();
    live.shutdown(Shutdown::Write).unwrap();
    let mut response = vec![0; 23_347];
    live.read_exact(&mut response).unwrap();
    assert_eq!(response, payload(23_347, 232));
    expect_eof(&mut live);
    drop(live);
    target.join();
    assert_eq!(
        connections.load(Ordering::Acquire),
        4,
        "exact accepted application target connections"
    );
    let records = finish_client(client, 4, 0);
    let expected = [
        VlessRawEncryptionHandshake::OneRtt,
        VlessRawEncryptionHandshake::ZeroRtt,
        VlessRawEncryptionHandshake::ZeroRtt,
        VlessRawEncryptionHandshake::OneRtt,
    ];
    for (index, mode) in expected.iter().enumerate() {
        let record = records
            .iter()
            .find(|record| record.id == index + 1)
            .unwrap();
        assert_eq!(
            record.report.io.encryption_handshake_mode,
            Some(*mode),
            "{record:?}"
        );
        assert_eq!(
            record.report.io.grpc_response_completion,
            Some(GrpcResponseCompletion::GrpcStatusOk),
            "{record:?}"
        );
        assert!(record.report.io.first_failure.is_none(), "{record:?}");
        assert_eq!(
            record.report.io.grpc_parent_generation,
            records[0].report.io.grpc_parent_generation
        );
    }
    let state = finish_server(server, 4, 4);
    assert_eq!(
        (
            state.encryption_one_rtt_handshakes,
            state.encryption_zero_rtt_handshakes
        ),
        (2, 2),
        "server observations must record the actual four completed Encryption handshakes"
    );
    assert_eq!(
        (
            state.accepted,
            state.sessions_started,
            state.sessions_completed,
            state.handshake_failures
        ),
        (4, 4, 4, 0)
    );
    let report = server_control.wait().unwrap();
    let Some(VlessServerCoreReport::Grpc(grpc)) = report.native_vless_server() else {
        panic!("actual gRPC report missing");
    };
    assert_eq!(
        (
            grpc.parents_accepted,
            grpc.requests_received,
            grpc.request_end_streams_received,
            grpc.response_trailers_queued
        ),
        (1, 4, 4, 4)
    );
    eprintln!(
        "GRPC_TICKET_EXPIRY fixed_lifetime_secs=2 actual_elapsed_after_wait_start_us={} target_connections=4 h2_parents=1 handshake_modes={expected:?} original_rpc_continued_after_expiry=true new_rpc_rebuilt_one_rtt=true",
        waited.elapsed().as_micros()
    );
}
