// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Whole-connection WS close while the local SOCKS upload remains open.
//! Execution evidence is recorded by the main runner, independently of source.

use super::*;
use crate::ws_transport::WsRole;
use std::panic::{AssertUnwindSafe, catch_unwind, resume_unwind};

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "Keep the natural terminal observation distinct from the mandatory failure-path fixture reclamation"
)]
fn ws_core_peer_close_releases_client_without_frontend_upload_eof() {
    let case = CASES[0];
    let certificates = Certificates::new("ws-peer-close-open-upload");
    let server = start_server(case, &certificates, false);
    let server_address = server.listener_addrs()[0];
    let server_control = server.control();
    let client = start_client(case, server_address, &certificates);
    let client_address = client.listener_addrs()[0];
    let client_control = client.control();
    let upload = payload(70_003, 17);
    let download = payload(79_111, 29);
    let target = TargetPeer::spawn_target_eof(1, upload.clone(), download.clone());
    let target_address = target.address;
    let mut application = None;

    // Catch only to reclaim this apparatus before propagating any assertion.
    // The success predicate below is captured BEFORE FIN, drop or Core stop.
    let observed = catch_unwind(AssertUnwindSafe(|| {
        application = Some(socks_connect(
            client_address,
            target_address.port(),
            &upload[..57],
        ));
        let socket = application.as_mut().unwrap();
        socket.write_all(&upload[57..]).unwrap();
        let mut received = vec![0; download.len()];
        socket.read_exact(&mut received).unwrap();
        assert_eq!(received, download);
        let mut tail = Vec::new();
        socket.read_to_end(&mut tail).unwrap();
        assert!(
            tail.is_empty(),
            "unexpected bytes followed the complete reply"
        );
        eprintln!(
            "WS_CLIENT_OPEN_UPLOAD_BUSINESS upload_len={} upload_sha256={} download_len={} download_sha256={} frontend_download_eof=true frontend_upload_eof_sent=false",
            upload.len(),
            sha256(&upload),
            received.len(),
            sha256(&received)
        );

        // This apparatus bound includes the product's original Close budget.
        // Poll cadence never authorizes success; only the actual owner facts do.
        let deadline = Instant::now() + BOUND;
        let natural = loop {
            let snapshot = client_control.native_raw_socks_snapshot().unwrap();
            let server_snapshot = server_control.native_vless_server_snapshot().unwrap();
            if snapshot.reports_completed == 1
                && snapshot.tasks_joined == 1
                && snapshot.active == 0
                && snapshot.raw_io == 0
                && snapshot.frontend_tasks == 0
                && snapshot.registry_entries == 0
                // The live listener holds at most one pair for its next
                // accept; this is separate from an admitted session lease.
                && snapshot.listener_alive
                && snapshot.reserved_active <= 1
                && snapshot.reserved_handshakes <= 1
                && server_snapshot.sessions_completed == 1
                && server_snapshot.session_tasks == 0
                && server_snapshot.raw_io == 0
            {
                break true;
            }
            if Instant::now() >= deadline {
                break false;
            }
            thread::sleep(Duration::from_millis(5));
        };
        let snapshot = client_control.native_raw_socks_snapshot().unwrap();
        let records = client_control.drain_native_raw_socks_sessions();
        eprintln!(
            "WS_CLIENT_OPEN_UPLOAD_BOUNDARY natural_terminal={natural} frontend_upload_eof_sent=false frontend_still_owned=true snapshot={snapshot:?} records={records:?} server={:?}",
            server_control.native_vless_server_snapshot()
        );
        (natural, records)
    }));

    // No failure below can strand the original frontend or either Core.
    // This cleanup is deliberately excluded from the natural terminal proof.
    let frontend_was_owned = application.is_some();
    drop(application.take());
    let client_cleanup = client.shutdown();
    let server_cleanup = server.shutdown();
    let target_cleanup = catch_unwind(AssertUnwindSafe(|| target.join()));
    let rebound = (
        TcpListener::bind(client_address).is_ok(),
        TcpListener::bind(server_address).is_ok(),
        TcpListener::bind(target_address).is_ok(),
    );
    eprintln!(
        "WS_CLIENT_OPEN_UPLOAD_FIXTURE_RECLAIM frontend_was_owned={frontend_was_owned} frontend_dropped=true client_shutdown_ok={} server_shutdown_ok={} target_joined={} listener_rebinds={rebound:?}",
        client_cleanup.is_ok(),
        server_cleanup.is_ok(),
        target_cleanup.is_ok()
    );
    let client_report = client_cleanup.unwrap();
    let server_report = server_cleanup.unwrap();
    assert!(
        client_report.cleanup_failures().is_empty(),
        "{client_report:?}"
    );
    assert!(
        server_report.cleanup_failures().is_empty(),
        "{server_report:?}"
    );
    assert!(
        client_report
            .native_raw_socks()
            .unwrap()
            .resource_cleanup_clean
    );
    let stopped_client = client_report.native_raw_socks().unwrap().snapshot;
    assert_eq!(
        (
            stopped_client.reserved_active,
            stopped_client.reserved_handshakes,
            stopped_client.active,
            stopped_client.raw_io,
            stopped_client.frontend_tasks,
            stopped_client.registry_entries
        ),
        (0, 0, 0, 0, 0, 0),
        "Core shutdown must release the listener's next-accept reservations too: {stopped_client:?}"
    );
    assert_eq!(rebound, (true, true, true));
    if let Err(failure) = target_cleanup {
        resume_unwind(failure);
    }
    let (natural, records) = match observed {
        Ok(value) => value,
        Err(failure) => resume_unwind(failure),
    };
    assert!(
        natural,
        "client session remained owned after WS Close with frontend upload open"
    );
    assert_eq!(records.len(), 1);
    let report = &records[0].report;
    assert!(report.result.is_ok(), "{report:?}");
    assert_eq!(
        report.upload_eof, None,
        "local read stop is not actual SOCKS EOF"
    );
    assert!(matches!(
        report.upload_end,
        Some(VlessRawUploadEnd::WebSocketConnectionClosed { .. })
    ));
    assert_eq!(report.timings.cancellation_observed, None);
    assert_eq!(report.close_error, None);
    assert_eq!(report.io.first_failure, None);
    assert_clean_ws_closure(
        report
            .io
            .ws_closure
            .as_ref()
            .expect("actual WS closure facts"),
        case,
        WsRole::Client,
    );
    assert_ws_tls_eof_facts(&report.io, case);
    let snapshot = server_control.native_vless_server_snapshot().unwrap();
    assert_eq!(snapshot.ws_protocol_closes, 1, "{snapshot:?}");
    assert_eq!(snapshot.ws_retirements_peer_eof, 1, "{snapshot:?}");
    assert_eq!(snapshot.ws_retirement_errors, 0, "{snapshot:?}");
    assert_eq!(snapshot.ws_retirements_forced, 0, "{snapshot:?}");
    assert_eq!(snapshot.ws_retirement_test_observations.len(), 1);
    assert_clean_ws_closure(
        &snapshot.ws_retirement_test_observations[0],
        case,
        WsRole::Server,
    );
}
