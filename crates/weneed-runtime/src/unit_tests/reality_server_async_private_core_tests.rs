// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Original outer-TLS fault control, retaining private production method access.
use super::*;
include!("reality_server_async_core_test_fixtures.rs");

#[test]
fn reality_core_outer_tls_eof_truncation_and_reset_fail_then_same_core_recovers() {
    for failure in ["header-missing-notify", "relay-truncated-record", "relay-reset"] {
        let observation = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let observation_address = observation.local_addr().unwrap();
        let first_observation = observation_peer(observation.try_clone().unwrap());
        let core = start_core(observation_address, 3, 2);
        let control = core.control();
        let server = core.listener_addrs()[0];
        let mut stream = client(server);
        first_observation.join().unwrap();
        let failed_target = if failure == "header-missing-notify" {
            None
        } else {
            let target = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
            let destination = target.local_addr().unwrap();
            let owner = thread::spawn(move || {
                let mut socket = accept(&target);
                let mut data = Vec::new();
                if let Err(error) = socket.read_to_end(&mut data) {
                    assert_eq!(error.kind(), std::io::ErrorKind::ConnectionReset,
                        "failed-session target: {error}");
                }
                assert!(data.is_empty(), "incomplete outer record must not expose plaintext");
            });
            let outbound = VlessOutboundRuntime::from_plan(&native_vless_outbound(UUID)).unwrap();
            stream = outbound.send_request(stream, Destination {port: destination.port(),
                address: Address::Ipv4(Ipv4Addr::LOCALHOST)}).unwrap()
                .read_response().unwrap().into_inner().into_inner().unwrap();
            wait_for(&control, |s| s.sessions_started == 1);
            Some(owner)
        };
        let (mut socket, mut connection, _, _, _, _) = stream.into_async_parts().unwrap();
        if failure == "relay-truncated-record" {
            connection.connection_mut().writer().write_all(b"must-not-reach-target").unwrap();
            let mut ciphertext = Vec::new();
            while connection.connection().wants_write() {
                connection.connection_mut().write_tls(&mut ciphertext).unwrap();
            }
            assert!(ciphertext.len() > 5);
            socket.write_all(&ciphertext[..ciphertext.len() - 1]).unwrap();
        }
        let held = if failure == "relay-reset" {
            socket2::SockRef::from(&socket).set_linger(Some(Duration::ZERO)).unwrap();
            drop(socket);
            None
        } else {
            socket.shutdown(Shutdown::Write).unwrap();
            Some(socket)
        };
        let failed = wait_for(&control, |s| s.tasks_joined == 1
            && s.reality.as_ref().is_some_and(|r| r.authenticated_failed == 1));
        assert_eq!((failed.handshake_failures, failed.sessions_cancelled), (0, 0));
        if failure == "header-missing-notify" {
            assert_eq!((failed.dispatch_failures, failed.relay_failures, failed.bridge_submitted), (1, 0, 0));
            assert_eq!(failed.first_dispatch_failure.as_deref(), Some("TLS transport EOF without close_notify"));
        } else {
            assert_eq!((failed.dispatch_failures, failed.relay_failures), (0, 1));
            if failure == "relay-truncated-record" {
                assert_eq!(failed.first_relay_failure.as_deref(), Some("TLS transport EOF inside a record"));
            } else {
                assert!(failed.first_relay_failure.is_some());
            }
        }
        if let Some(owner) = failed_target { owner.join().unwrap(); }
        drop(held);
        drop(connection);
        let recovered_observation = observation_peer(observation);
        let (destination, target_owner) = target();
        exchange(client(server), destination);
        target_owner.join().unwrap();
        recovered_observation.join().unwrap();
        wait_for(&control, |s| s.tasks_joined == 2 && s.sessions_completed == 1);
        let done = shutdown(core, &control);
        let reality = done.reality.unwrap();
        assert_eq!((reality.authenticated_started, reality.authenticated_failed,
            reality.authenticated_completed, reality.authenticated_cancelled), (2, 1, 1, 0));
    }
}
