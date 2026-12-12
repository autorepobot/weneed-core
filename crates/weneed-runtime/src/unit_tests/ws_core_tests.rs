// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Formal public Core acceptance for feature `transport-ws`.
//!
//! Registration, before execution: the six positive cells below exercise the
//! default config-selected shared WS engine, exact bidirectional data and
//! SHA-256, application-domain routing on both Cores, configured server DNS,
//! WS whole-connection shutdown, joined owners and listener rebind. The 0-RTT
//! cells reuse one Core/cache for two sessions and assert actual resumption.
//! Ordinary payloads are deliberately non-TLS Vision negative controls.
//! Four actual inner TLS controls verify TLS1.3 Direct and TLS1.2 negatives;
//! two separate TLS-shaped controls cover record-boundary transitions without
//! claiming a cryptographic inner handshake. External Xray process controls are
//! ignored by default and require explicit execution with the fixed peer.
//!
//! Added tests are not evidence of a pass until the main execution records an
//! actual run. Existing raw/XHTTP half-close results are outside this module.

use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, Shutdown, SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use serde_json::{Value, json};
use weneed_config_adapter::parse_native_config_json;
use weneed_routing_core::{DomainName, FirstAddress, ResolveError, ResolveQuery, Resolver};

use crate::*;

#[path = "ws_core_tests/close_controls.rs"]
mod close_controls;
#[path = "ws_core_tests/crypto_controls.rs"]
mod crypto_controls;
#[path = "ws_core_tests/fixtures.rs"]
mod fixtures;
#[path = "ws_core_tests/inner_tls.rs"]
mod inner_tls;
#[path = "ws_core_tests/network_prepare.rs"]
mod network_prepare;

#[path = "ws_core_tests/mixed_core.rs"]
mod mixed_core;
#[path = "ws_core_tests/xray_peer.rs"]
mod xray_peer;
#[path = "ws_core_tests/proxy_domain.rs"]
mod proxy_domain;
#[cfg(feature = "tun-tcp")]
#[path = "ws_core_tests/tun_scoped.rs"]
mod tun_scoped;
#[path = "ws_core_tests/wss_controls.rs"]
mod wss_controls;

use fixtures::*;

fn run_core_cell(case: Case) {
    let certificates = Certificates::new(case.name);
    let server = start_server(case, &certificates, false);
    let client = start_client(case, server.listener_addrs()[0], &certificates);
    let target = TargetPeer::spawn(case.sessions(), payload(70_003, 17), payload(79_111, 29));
    for sequence in 0..case.sessions() {
        exchange(client.listener_addrs()[0], target.address, case, sequence);
    }
    target.join();
    let records = finish_client(client, case);
    assert_client_direct(&records, false);
    let snapshot = finish_server(server, case, case.sessions());
    if case.vision {
        assert_eq!(
            snapshot.encryption_direct_read_committed, 0,
            "non-TLS input is not a Direct proof"
        );
        assert_eq!(
            snapshot.encryption_direct_write_committed, 0,
            "non-TLS input is not a Direct proof"
        );
        assert_eq!(snapshot.encryption_direct_raw_read_bytes, 0);
        assert_eq!(snapshot.encryption_direct_raw_write_accepted_bytes, 0);
    }
}

#[test]
fn ws_core_none_domain_routing_bidirectional_cleanup() {
    run_core_cell(CASES[0]);
}

#[test]
fn wss_core_none_domain_routing_bidirectional_cleanup() {
    run_core_cell(CASES[1]);
}

#[test]
fn wss_browser_profiles_formal_core_tls13_http1_bidirectional_and_cleanup() {
    let case = CASES[1];
    for fingerprint in ["chrome", "firefox", "safari"] {
        let certificates = Certificates::new("wss-browser-profile");
        let server = start_server(case, &certificates, false);
        let reservation = crate::test_ports::reserve_v4_tcp().unwrap();
        let mut value = client_value(
            case,
            reservation.local_addr().unwrap(),
            server.listener_addrs()[0],
            &certificates,
            false,
        );
        value["outbound"][0]["security"]["settings"]["fingerprint"] = json!(fingerprint);
        drop(reservation);
        let client = start_client_value(&value);
        let target = TargetPeer::spawn(case.sessions(), payload(70_003, 17), payload(79_111, 29));
        exchange(client.listener_addrs()[0], target.address, case, 0);
        target.join();
        let records = finish_client(client, case);
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].report.io.negotiated_tls_version, Some(0x0304));
        assert_eq!(
            records[0].report.io.negotiated_alpn_escaped.as_deref(),
            Some("http/1.1")
        );
        finish_server(server, case, case.sessions());
        eprintln!(
            "WSS_BROWSER_PROFILE fingerprint={fingerprint} exact_bidirectional_payload=true tls13=true http1=true joined=true"
        );
    }
}

#[test]
fn ws_core_proxy_domain_injected_resolver_once_preserves_original_host() {
    proxy_domain::run(false);
}

#[test]
fn wss_core_proxy_domain_configured_hosts_preserves_tls_identity_host() {
    proxy_domain::run(true);
}

#[test]
fn ws_core_native_encryption_one_rtt_early_data_cleanup() {
    run_core_cell(CASES[2]);
}

#[test]
fn wss_core_xorpub_encryption_real_zero_rtt_first_write_exceeds_ed() {
    run_core_cell(CASES[3]);
}

#[test]
fn ws_core_random_encrypted_vision_mlkem_heartbeat_cleanup() {
    run_core_cell(CASES[4]);
}

#[test]
fn wss_core_native_encrypted_vision_mlkem_real_zero_rtt_cleanup() {
    run_core_cell(CASES[5]);
}

fn direct_target() -> TargetPeer {
    TargetPeer::script(|listener, stop, active| {
        let mut socket = accept(&listener, &stop).unwrap();
        *active.lock().unwrap() = Some(socket.try_clone().unwrap());
        let hello = records::tls13_client_hello_record();
        let mut received = vec![0; hello.len()];
        socket.read_exact(&mut received).unwrap();
        assert_eq!(received, hello);
        socket
            .write_all(&records::tls13_server_hello_record())
            .unwrap();
        thread::sleep(FLIGHT_GAP);
        socket
            .write_all(&records::tls13_app_record(b"ws-direct-down-1"))
            .unwrap();
        let expected = [
            records::tls13_app_record(b"ws-direct-up-1"),
            records::tls13_app_record(b"ws-direct-up-2"),
        ]
        .concat();
        let mut upload = vec![0; expected.len()];
        socket.read_exact(&mut upload).unwrap();
        assert_eq!(
            upload, expected,
            "second uplink flight must cross the Direct transition exactly once"
        );
        thread::sleep(FLIGHT_GAP);
        socket
            .write_all(&records::tls13_app_record(b"ws-direct-down-2"))
            .unwrap();
        let mut tail = Vec::new();
        socket.read_to_end(&mut tail).unwrap();
        assert_eq!(tail, [] as [u8; 0]);
        *active.lock().unwrap() = None;
    })
}

fn run_direct_cell(wss: bool) {
    let case = Case {
        name: if wss {
            "wss-random-direct"
        } else {
            "ws-native-direct"
        },
        wss,
        appearance: Some(if wss { "random" } else { "native" }),
        rtt: "1rtt",
        key: KeyKind::X25519,
        vision: true,
        early_data: 4096,
        heartbeat: 0,
    };
    let certificates = Certificates::new(case.name);
    let server = start_server(case, &certificates, false);
    let client = start_client(case, server.listener_addrs()[0], &certificates);
    let target = direct_target();
    let mut socket = socks_connect(
        client.listener_addrs()[0],
        target.address.port(),
        &records::tls13_client_hello_record(),
    );
    for expected in [
        records::tls13_server_hello_record(),
        records::tls13_app_record(b"ws-direct-down-1"),
    ] {
        let mut received = vec![0; expected.len()];
        socket.read_exact(&mut received).unwrap();
        assert_eq!(received, expected);
    }
    socket
        .write_all(&records::tls13_app_record(b"ws-direct-up-1"))
        .unwrap();
    thread::sleep(FLIGHT_GAP);
    socket
        .write_all(&records::tls13_app_record(b"ws-direct-up-2"))
        .unwrap();
    let expected = records::tls13_app_record(b"ws-direct-down-2");
    let mut received = vec![0; expected.len()];
    socket.read_exact(&mut received).unwrap();
    assert_eq!(received, expected);
    socket.shutdown(Shutdown::Write).unwrap();
    let mut tail = Vec::new();
    socket.read_to_end(&mut tail).unwrap();
    assert_eq!(tail, [] as [u8; 0]);
    drop(socket);
    target.join();
    let records = finish_client(client, case);
    assert_client_direct(&records, true);
    let snapshot = finish_server(server, case, 1);
    assert_eq!(snapshot.encryption_direct_read_committed, 1, "{snapshot:?}");
    assert_eq!(
        snapshot.encryption_direct_write_committed, 1,
        "{snapshot:?}"
    );
    assert!(
        snapshot.encryption_direct_raw_read_bytes > 0,
        "{snapshot:?}"
    );
    assert!(
        snapshot.encryption_direct_raw_write_accepted_bytes > 0,
        "{snapshot:?}"
    );
    assert!(
        snapshot.reality.is_none(),
        "WS never instantiates a Reality owner"
    );
    // Successful framed transport after both observed transitions is the
    // real Core witness. Frame-byte and outer-TLS/XOR ownership assertions
    // belong to the transport/Direct fixtures rather than inferred counters.
}

#[test]
fn ws_core_native_vision_direct_observed_in_both_directions() {
    run_direct_cell(false);
}

#[test]
fn wss_core_random_vision_direct_observed_in_both_directions() {
    run_direct_cell(true);
}

#[test]
fn ws_core_real_inner_tls13_native_directional_direct() {
    inner_tls::run(false, true);
}

#[test]
fn wss_core_real_inner_tls13_random_directional_direct() {
    inner_tls::run(true, true);
}

#[test]
fn ws_core_real_inner_tls12_native_never_direct() {
    inner_tls::run(false, false);
}

#[test]
fn wss_core_real_inner_tls12_random_never_direct() {
    inner_tls::run(true, false);
}

#[derive(Clone, Copy)]
enum CertificateFailure {
    Identity,
    IpIdentity,
    TrustRoot,
}

fn rejected_tls_client(
    server: SocketAddr,
    target_port: u16,
    certificates: &Certificates,
    failure: CertificateFailure,
) {
    let reservation = crate::test_ports::reserve_v4_tcp().unwrap();
    let other = Certificates::new("untrusted-root");
    let mut value = client_value(
        CASES[1],
        reservation.local_addr().unwrap(),
        server,
        certificates,
        false,
    );
    match failure {
        CertificateFailure::Identity => {
            value["outbound"][0]["security"]["settings"]["serverName"] =
                json!("wrong.ws-core.example.test");
        }
        CertificateFailure::IpIdentity => {
            let tls_settings = value["outbound"][0]["security"]["settings"]
                .as_object_mut()
                .unwrap();
            tls_settings.remove("serverName");
            tls_settings.insert("disableSni".to_owned(), json!(true));
            tls_settings.insert("verifyServerNames".to_owned(), json!(["127.0.0.2"]));
        }
        CertificateFailure::TrustRoot => {
            value["outbound"][0]["security"]["settings"]["trust"] =
                json!({"caCertFiles": [other.certificate]});
        }
    }
    drop(reservation);
    let client = start_client_value(&value);
    let address = client.listener_addrs()[0];
    let mut socket = TcpStream::connect_timeout(&address, BOUND).unwrap();
    bounded(&socket);
    socket.write_all(&[5, 1, 0]).unwrap();
    let mut method = [0; 2];
    socket.read_exact(&mut method).unwrap();
    assert_eq!(method, [5, 0]);
    let mut request = vec![5, 1, 0, 3, u8::try_from(TARGET_DOMAIN.len()).unwrap()];
    request.extend_from_slice(TARGET_DOMAIN.as_bytes());
    request.extend_from_slice(&target_port.to_be_bytes());
    socket.write_all(&request).unwrap();
    let mut response = [0; 4];
    let result = socket.read_exact(&mut response);
    assert!(
        result.is_err() || response[1] != 0,
        "untrusted WSS established a business session"
    );
    drop(socket);
    let control = client.control();
    wait_client(&control, 1);
    let report = client.shutdown().unwrap();
    assert!(report.cleanup_failures().is_empty(), "{report:?}");
    assert!(
        report.native_raw_socks().unwrap().resource_cleanup_clean,
        "{report:?}"
    );
    let records = control.drain_native_raw_socks_sessions();
    assert_eq!(records.len(), 1);
    assert!(records[0].report.result.is_err(), "{records:?}");
    assert!(records[0].report.io.first_failure.is_some(), "{records:?}");
    assert!(TcpListener::bind(address).is_ok());
}

fn tls_rejection_and_recovery(failure: CertificateFailure) {
    let case = CASES[1];
    let certificates = Certificates::new("wss-reject-recover");
    let server = start_server(case, &certificates, false);
    let target = TargetPeer::spawn(1, payload(70_003, 17), payload(79_111, 29));
    rejected_tls_client(
        server.listener_addrs()[0],
        target.address.port(),
        &certificates,
        failure,
    );
    let client = start_client(case, server.listener_addrs()[0], &certificates);
    exchange(client.listener_addrs()[0], target.address, case, 0);
    target.join();
    let _ = finish_client(client, case);
    let snapshot = finish_server(server, case, 1);
    assert!(snapshot.tls_handshake_failures >= 1, "{snapshot:?}");
    assert_eq!(
        snapshot.sessions_started, 1,
        "rejected authentication reached business dispatch"
    );
}

#[test]
fn wss_core_wrong_identity_rejected_same_server_recovers() {
    tls_rejection_and_recovery(CertificateFailure::Identity);
}

#[test]
fn wss_core_wrong_root_rejected_same_server_recovers() {
    tls_rejection_and_recovery(CertificateFailure::TrustRoot);
}

#[test]
fn wss_core_ip_san_identity_without_dns_sni() {
    wss_controls::ip_identity();
}

#[test]
fn wss_core_wrong_ip_san_rejected_same_server_recovers() {
    tls_rejection_and_recovery(CertificateFailure::IpIdentity);
}

#[test]
fn wss_core_expired_leaf_rejected_client_recovers_after_valid_replacement() {
    wss_controls::validity(false);
}

#[test]
fn wss_core_not_yet_valid_leaf_rejected_client_recovers_after_valid_replacement() {
    wss_controls::validity(true);
}

#[test]
fn wss_core_real_h2_alpn_mismatch_same_server_recovers() {
    wss_controls::bad_connection(false);
}

#[test]
fn wss_core_abrupt_tls_eof_after_upgrade_same_server_recovers() {
    wss_controls::bad_connection(true);
}

#[test]
fn ws_core_mixed_ws_raw_reality_mldsa_verify_failures_and_session_close_are_isolated() {
    mixed_core::failure_isolation();
}

#[test]
fn ws_core_mixed_ws_raw_reality_core_stop_joins_all_live_sessions() {
    mixed_core::whole_core_stop();
}

#[test]
#[ignore = "explicit process qualification: Xray peer via XRAY_BIN, six WS/WSS cells"]
fn ws_core_rust_client_to_xray_server_six_cells() {
    xray_peer::rust_client_to_xray_server();
}

#[test]
#[ignore = "explicit process qualification: Xray peer via XRAY_BIN, six WS/WSS cells"]
fn ws_core_xray_client_to_rust_server_six_cells() {
    xray_peer::xray_client_to_rust_server();
}
