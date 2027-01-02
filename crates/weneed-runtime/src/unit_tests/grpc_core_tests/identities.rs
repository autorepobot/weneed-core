// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! One Core owns three endpoints to the same socket address. The first valid
//! RPC remains active when a different authentication configuration must fail.
//! A third endpoint then completes business, including the explicit ML-DSA
//! legacy branch. No valid parent may satisfy a bad identity's authentication.
use super::*;

#[derive(Clone, Copy, Debug)]
enum Fault {
    TlsName,
    RealityKey,
    RealityShortId,
    RealityName,
    MldsaVerify,
}

fn verify_key(seed: &[u8; 32]) -> String {
    let template =
        weneed_reality_server::RealityCertificateTemplate::generate_with_mldsa65_seed(
            seed,
        )
        .unwrap();
    base64(template.mldsa65_verify_key().unwrap(), true)
}

fn domain_request(socket: &mut TcpStream, target: SocketAddr, pipeline: &[u8]) {
    socket.write_all(&[5, 1, 0]).unwrap();
    let mut method = [0; 2];
    socket.read_exact(&mut method).unwrap();
    assert_eq!(method, [5, 0]);
    let mut request = vec![5, 1, 0, 3, u8::try_from(TARGET_DOMAIN.len()).unwrap()];
    request.extend_from_slice(TARGET_DOMAIN.as_bytes());
    request.extend_from_slice(&target.port().to_be_bytes());
    request.extend_from_slice(pipeline);
    socket.write_all(&request).unwrap();
}

fn rejected_socks(address: SocketAddr, target: SocketAddr) {
    let mut socket = TcpStream::connect_timeout(&address, BOUND).unwrap();
    bounded(&socket);
    domain_request(&mut socket, target, b"not-authorized-business");
    let mut header = [0; 4];
    socket.read_exact(&mut header).unwrap();
    assert_eq!((header[0], header[2]), (5, 0));
    assert_ne!(header[1], 0, "bad security identity produced SOCKS success");
}

fn audit_client(core: CoreInstance, fault: Fault) {
    let control = core.control();
    wait_client(&control, 3);
    let address = core.listener_addrs()[0];
    let report = core.shutdown().unwrap();
    assert!(report.cleanup_failures().is_empty(), "{report:?}");
    assert!(!report.shutdown_bound_exceeded(), "{report:?}");
    let raw = report.native_raw_socks().unwrap();
    assert!(raw.resource_cleanup_clean, "{raw:?}");
    assert_eq!(
        (
            raw.snapshot.active,
            raw.snapshot.raw_io,
            raw.snapshot.task_panics
        ),
        (0, 0, 0)
    );
    assert_eq!(raw.snapshot.tasks_started, raw.snapshot.tasks_joined);
    let grpc = raw.snapshot.grpc.unwrap();
    assert_eq!(
        grpc.streams_opened, 2,
        "bad authentication must not create an RPC: {grpc:?}"
    );
    assert_eq!(
        (
            grpc.active_streams,
            grpc.physical_connections,
            grpc.pending_admission
        ),
        (0, 0, 0)
    );
    assert_eq!(grpc.parent_tasks_started, grpc.parent_tasks_joined);
    let records = control.drain_native_raw_socks_sessions();
    assert_eq!(records.len(), 3);
    let bad = records.iter().find(|record| record.id == 2).unwrap();
    assert!(bad.report.result.is_err(), "{bad:?}");
    let failure = bad
        .report
        .io
        .first_failure
        .expect("typed authentication source");
    assert_eq!(failure.phase, VlessRawPhase::Authentication, "{bad:?}");
    match fault {
        Fault::TlsName => assert_eq!(failure.kind, VlessRawFailureKind::TlsCertificate, "{bad:?}"),
        Fault::RealityKey | Fault::RealityShortId | Fault::RealityName | Fault::MldsaVerify => {
            assert!(
                matches!(
                    failure.kind,
                    VlessRawFailureKind::Authentication
                        | VlessRawFailureKind::RealityConnection
                        | VlessRawFailureKind::WebPkiFallback
                        | VlessRawFailureKind::TlsCertificate
                ),
                "{bad:?}"
            );
        }
    }
    assert_eq!(bad.report.io.request_header_accepted_bytes, 0, "{bad:?}");
    assert_eq!(bad.report.io.payload_write_accepted_bytes, 0, "{bad:?}");
    assert!(bad.report.io.response_validated_at.is_none(), "{bad:?}");
    for good in records.iter().filter(|record| record.id != 2) {
        assert_eq!(
            good.report.result,
            Ok(AsyncRawSocksSessionTermination::DirectionsClosed),
            "{good:?}"
        );
        assert!(good.report.io.first_failure.is_none(), "{good:?}");
        assert!(
            matches!(
                good.report.upload_end,
                Some(VlessRawUploadEnd::GrpcRequestEndStream { .. })
            ),
            "{good:?}"
        );
    }
    assert!(TcpListener::bind(address).is_ok());
    eprintln!("GRPC_IDENTITY_CLIENT fault={fault:?} grpc={grpc:?} records={records:?}");
}

const HELD_PREFIX: usize = 57;

fn open_verified_flow(client: SocketAddr, listener: TcpListener) -> (Target, TcpStream) {
    let upload = payload(70_003, 131);
    let prefix = upload[..HELD_PREFIX].to_vec();
    let (ready, delivered) = std::sync::mpsc::sync_channel(1);
    let target = Target::script_on(listener, move |mut socket| {
        let mut received = vec![0; HELD_PREFIX];
        socket.read_exact(&mut received).expect("read verified prefix");
        assert_eq!(&received, &upload[..HELD_PREFIX]);
        // The first stream is intentionally idle during two independent exchanges:
        // the rejected identity and the successful recovery.
        socket.set_read_timeout(Some(BOUND * 2)).expect("held stream read limit");
        ready.send(()).expect("confirm the verified stream");
        Target::reply_after_eof(socket, &upload, &payload(79_111, 132), received);
    });
    let stream = socks_connect(client, target.address, &prefix);
    delivered.recv_timeout(BOUND).expect("verified bytes reached the target");
    (target, stream)
}

fn run(fault: Fault) {
    run_with_browser(fault, None);
}

#[allow(
    clippy::too_many_lines,
    reason = "One identity fixture owns both Core lifetimes, authentication assertions and cleanup receipts"
)]
fn run_with_browser(fault: Fault, fingerprint: Option<&str>) {
    let outer = if matches!(fault, Fault::TlsName) {
        Outer::Tls
    } else {
        Outer::Reality
    };
    let cell = Cell::new(outer, 0);
    let assets = if matches!(fault, Fault::MldsaVerify) {
        Assets::large_reality()
    } else {
        Assets::new(outer)
    };
    let server_listener = reservation();
    let client_listener = reservation();
    let (mut client_value, mut server_value) = values(
        cell,
        false,
        &assets,
        client_listener.local_addr().unwrap(),
        server_listener.local_addr().unwrap(),
    );
    if let Some(fingerprint) = fingerprint {
        client_value["outbound"][0]["security"]["settings"]["fingerprint"] =
            json!(fingerprint);
    }
    if matches!(fault, Fault::MldsaVerify) {
        server_value["inbound"][0]["security"]["settings"]["mldsa65Seed"] =
            json!(base64(&MLDSA_SEED, true));
        client_value["outbound"][0]["security"]["settings"]["mldsa65Verify"] =
            json!(verify_key(&MLDSA_SEED));
    }
    // Reserve distinct ports for routing without starting either accept timer.
    let live_listener = reservation();
    let live_address = live_listener.local_addr().expect("verified target");
    let recovery_listener = reservation();
    let recovery_address = recovery_listener.local_addr().expect("recovery target");
    let trap = reservation();
    trap.set_nonblocking(true).unwrap();
    let mut verified = client_value["outbound"][0].clone();
    verified["tag"] = json!("verified");
    let mut bad = verified.clone();
    bad["tag"] = json!("bad-identity");
    match fault {
        Fault::TlsName | Fault::RealityName => {
            bad["security"]["settings"]["serverName"] = json!("wrong.grpc-core.invalid");
        }
        Fault::RealityKey => {
            bad["security"]["settings"]["publicKey"] = json!(base64(
                &weneed_vless_encryption::x25519_public_key(&[0x37; 32]).unwrap(),
                true
            ));
        }
        Fault::RealityShortId => {
            bad["security"]["settings"]["shortId"] = json!("8877665544332211");
        }
        Fault::MldsaVerify => {
            bad["security"]["settings"]["mldsa65Verify"] = json!(verify_key(&[0x36; 32]));
        }
    }
    let mut last = verified.clone();
    last["tag"] = json!("recovery");
    if let Some(fingerprint) = fingerprint {
        last["security"]["settings"]["fingerprint"] = json!(if fingerprint == "firefox" {
            "safari"
        } else {
            "firefox"
        });
    }
    if matches!(fault, Fault::MldsaVerify) {
        last["security"]["settings"]
            .as_object_mut()
            .unwrap()
            .remove("mldsa65Verify");
    }
    client_value["outbound"] = json!([verified,bad,last]);
    client_value["route"]["rules"] = json!([
        {"when":{"dstPort":[live_address.port()]},"action":{"type":"route","outbound":"verified"}},
        {"when":{"dstPort":[trap.local_addr().unwrap().port()]},"action":{"type":"route","outbound":"bad-identity"}},
        {"when":{"dstPort":[recovery_address.port()]},"action":{"type":"route","outbound":"recovery"}},
        {"action":{"type":"reject"}}
    ]);
    let server = start_server(&server_value, server_listener);
    let client = start_secure_client(&client_value, client_listener, outer);
    eprintln!("GRPC_IDENTITY_PHASE fault={fault:?} phase=verified_rpc_start");
    let (live, mut held) = open_verified_flow(client.listener_addrs()[0], live_listener);
    eprintln!("GRPC_IDENTITY_PHASE fault={fault:?} phase=verified_rpc_ready_then_bad_identity");
    rejected_socks(client.listener_addrs()[0], trap.local_addr().unwrap());
    assert!(
        matches!(trap.accept(),Err(error) if error.kind()==std::io::ErrorKind::WouldBlock),
        "failed identity dialed the business trap"
    );
    eprintln!("GRPC_IDENTITY_PHASE fault={fault:?} phase=bad_rejected_then_recovery_or_legacy");
    let recovery = Target::on_reserved(recovery_listener, payload(70_003, 137), payload(79_111, 138));
    exchange(client.listener_addrs()[0], recovery.address, 137);
    recovery.join();
    held.write_all(&payload(70_003, 131)[HELD_PREFIX..]).expect("resume verified upload");
    held.shutdown(Shutdown::Write).unwrap();
    let mut received = vec![0; 79_111];
    held.read_exact(&mut received).unwrap();
    assert_eq!(received, payload(79_111, 132));
    expect_eof(&mut held);
    live.join();
    assert!(matches!(trap.accept(),Err(error) if error.kind()==std::io::ErrorKind::WouldBlock));
    audit_client(client, fault);
    finish_server(server, 2, 2);
    eprintln!(
        "GRPC_IDENTITY_CELL fault={fault:?} same_core=true same_physical_destination=true bad_during_verified_rpc=true business_trap_connections=0 legacy_mldsa_branch={}",
        matches!(fault, Fault::MldsaVerify)
    );
}

#[test]
fn grpc_browser_profiles_separate_identity_profile_pools_and_recover_from_bad_key_shortid_mldsa() {
    for fingerprint in ["chrome", "firefox", "safari"] {
        for fault in [Fault::RealityKey, Fault::RealityShortId, Fault::MldsaVerify] {
            run_with_browser(fault, Some(fingerprint));
        }
    }
}

#[test]
fn grpc_core_tls_wrong_identity_cannot_borrow_verified_parent_and_recovers() {
    run(Fault::TlsName);
}
#[test]
fn grpc_core_reality_wrong_key_cannot_borrow_authenticated_parent_and_recovers() {
    run(Fault::RealityKey);
}
#[test]
fn grpc_core_reality_wrong_name_cannot_borrow_authenticated_parent_and_recovers() {
    run(Fault::RealityName);
}
#[test]
fn grpc_core_mldsa_correct_wrong_and_legacy_are_separate_authenticated_parents() {
    run(Fault::MldsaVerify);
}
