// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! P2-03 regression: the accepted socket's Core establishment budget also
//! bounds REALITY `ClientHello` capture. The original Flight policy's longer
//! deadline cannot retain the sole parent admission slot after that budget.
use super::*;

const ESTABLISHMENT: Duration = Duration::from_millis(250);
const OBSERVATION_BOUND: Duration = Duration::from_millis(800);

fn short_server_policy() -> CoreHostPolicy {
    let poll = Duration::from_millis(5);
    let handshake = SocksHandshakePolicy::new(Duration::from_millis(100), poll).unwrap();
    let session = SocksSessionPolicy::new(handshake, ESTABLISHMENT, poll).unwrap();
    let listener = SocksListenerPolicy::new(1, 1, poll, Duration::from_secs(3), session).unwrap();
    CoreHostPolicy::new(1, listener, poll, poll, Duration::from_secs(5))
        .unwrap()
        .with_grpc(GrpcCorePolicy {
            max_connections: 1,
            max_streams_per_connection: 1,
            ..GrpcCorePolicy::strict()
        })
}

#[test]
fn grpc_core_reality_partial_clienthello_respects_original_core_budget_and_releases_capacity() {
    let assets = Assets::new(Outer::Reality);
    let server_listener = reservation();
    let client_listener = reservation();
    let (client_value, server_value) = values(
        Cell::new(Outer::Reality, 0),
        false,
        &assets,
        client_listener.local_addr().unwrap(),
        server_listener.local_addr().unwrap(),
    );
    let plan = parse_native_config_json(&server_value.to_string()).unwrap();
    let prepared =
        ConfiguredCoreInstanceBuilder::new(plan, FirstAddress, platform(), short_server_policy())
            .with_socks_execution_mode(CoreSocksExecutionMode::NativeVlessRawServerExperimental)
            .prepare()
            .unwrap();
    drop(server_listener);
    let server = prepared.start().unwrap();
    let server_address = server.listener_addrs()[0];
    let control = server.control();
    let mut stalled = TcpStream::connect_timeout(&server_address, BOUND).unwrap();
    bounded(&stalled);
    // TLS record declares 256 payload bytes, but its ClientHello remains
    // partial. An alert/rejection path cannot satisfy this Pending witness.
    stalled
        .write_all(&[0x16, 0x03, 0x01, 0x01, 0x00, 0x01, 0x00])
        .unwrap();
    let admitted_by = Instant::now() + Duration::from_millis(150);
    loop {
        let snapshot = control.native_vless_server_snapshot().unwrap();
        if snapshot.raw_io > 0 && snapshot.raw_reads_pending > 0 {
            break;
        }
        assert!(
            Instant::now() < admitted_by,
            "partial ClientHello did not reach real Pending: {snapshot:?}"
        );
        thread::sleep(Duration::from_millis(2));
    }
    stalled.set_read_timeout(Some(OBSERVATION_BOUND)).unwrap();
    let began = Instant::now();
    let mut byte = [0];
    let observed = stalled.read(&mut byte);
    let elapsed = began.elapsed();
    let timely_closed = match &observed {
        Ok(0) => true,
        Err(error) => matches!(
            error.kind(),
            std::io::ErrorKind::ConnectionReset
                | std::io::ErrorKind::ConnectionAborted
                | std::io::ErrorKind::UnexpectedEof
        ),
        Ok(_) => false,
    };
    let boundary = control.native_vless_server_snapshot().unwrap();
    eprintln!(
        "GRPC_REALITY_ESTABLISHMENT_BOUNDARY budget_ms={} observation_bound_ms={} actual_wait_us={} read={observed:?} timely_closed={timely_closed} raw_io={} raw_reads_pending={} handshake_failures={}",
        ESTABLISHMENT.as_millis(),
        OBSERVATION_BOUND.as_millis(),
        elapsed.as_micros(),
        boundary.raw_io,
        boundary.raw_reads_pending,
        boundary.handshake_failures
    );

    // Reclaim the apparatus socket in both versions before making the
    // regression assertion. A late original implementation must record its
    // failure without stranding a parent or withholding later cleanup.
    let _ = stalled.shutdown(Shutdown::Both);
    drop(stalled);
    let client = start_secure_client(&client_value, client_listener, Outer::Reality);
    let target = Target::after_upload_eof(payload(70_003, 173), payload(79_111, 174));
    exchange(client.listener_addrs()[0], target.address, 173);
    target.join();
    let records = finish_client(client, 1, 0);
    assert_eq!(
        records[0].report.io.grpc_response_completion,
        Some(GrpcResponseCompletion::GrpcStatusOk)
    );
    assert_eq!(
        records[0].report.io.security,
        Some(VlessRawSecurity::Reality)
    );
    let terminal = finish_server(server, 1, 1);
    let report = control.wait().unwrap();
    let Some(VlessServerCoreReport::Grpc(grpc)) = report.native_vless_server() else {
        panic!("missing actual gRPC server report");
    };
    assert_eq!(
        grpc.parents_accepted, 2,
        "the partial socket and later healthy parent must both be observed: {grpc:?}"
    );
    assert_eq!(
        grpc.parents_peak, 1,
        "the single parent capacity must remain enforced: {grpc:?}"
    );
    assert_eq!(grpc.parent_handshakes_active, 0);
    assert_eq!(terminal.raw_io, 0);
    assert!(TcpListener::bind(server_address).is_ok());
    assert!(
        timely_closed && elapsed < OBSERVATION_BOUND,
        "Core accepted_at+250ms budget was bypassed by the original REALITY Flight policy: actual_wait={elapsed:?}, read={observed:?}, before_cleanup={boundary:?}"
    );
}
