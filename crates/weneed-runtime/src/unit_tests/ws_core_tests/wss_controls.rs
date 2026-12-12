// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Strict real TLS authentication, negotiation and abnormal-close controls.

use super::*;
use rustls::pki_types::{CertificateDer, ServerName, pem::PemObject};
use rustls::{ClientConfig, ClientConnection, RootCertStore, StreamOwned};

pub(super) fn ip_identity() {
    let case = CASES[1];
    let certificates = Certificates::new("wss-ip-san");
    let server = start_server(case, &certificates, false);
    let reserve = crate::test_ports::reserve_v4_tcp().unwrap();
    let mut config = client_value(
        case,
        reserve.local_addr().unwrap(),
        server.listener_addrs()[0],
        &certificates,
        false,
    );
    let tls_settings = config["outbound"][0]["security"]["settings"]
        .as_object_mut()
        .unwrap();
    tls_settings.remove("serverName");
    tls_settings.insert("disableSni".to_owned(), json!(true));
    drop(reserve);
    let client = start_client_value(&config);
    let target = TargetPeer::spawn(1, payload(70_003, 17), payload(79_111, 29));
    exchange(client.listener_addrs()[0], target.address, case, 0);
    target.join();
    let records = finish_client(client, case);
    assert_eq!(records[0].report.io.negotiated_tls_version, Some(0x0304));
    let _ = finish_server(server, case, 1);
}

fn reject(client: &CoreInstance, port: u16) {
    let mut socket = TcpStream::connect_timeout(&client.listener_addrs()[0], BOUND).unwrap();
    bounded(&socket);
    socket.write_all(&[5, 1, 0]).unwrap();
    let mut method = [0; 2];
    socket.read_exact(&mut method).unwrap();
    assert_eq!(method, [5, 0]);
    let mut request = vec![5, 1, 0, 3, u8::try_from(TARGET_DOMAIN.len()).unwrap()];
    request.extend_from_slice(TARGET_DOMAIN.as_bytes());
    request.extend_from_slice(&port.to_be_bytes());
    socket.write_all(&request).unwrap();
    let mut response = [0; 4];
    let outcome = socket.read_exact(&mut response);
    assert!(
        outcome.is_err() || response[1] != 0,
        "bad certificate reached business routing"
    );
}

fn finish_rejected_server(server: CoreInstance) {
    let address = server.listener_addrs()[0];
    let control = server.control();
    let deadline = Instant::now() + BOUND;
    loop {
        let snapshot = control.native_vless_server_snapshot().unwrap();
        if snapshot.handshake_failures > 0 && snapshot.session_tasks == 0 {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "rejected WSS handshake did not finish: {snapshot:?}"
        );
        thread::sleep(Duration::from_millis(5));
    }
    let report = server.shutdown().unwrap();
    assert!(report.cleanup_failures().is_empty(), "{report:?}");
    assert!(!report.shutdown_bound_exceeded());
    let snapshot = control.native_vless_server_snapshot().unwrap();
    eprintln!("WSS_REJECTED_SERVER snapshot={snapshot:?}");
    assert_eq!(
        snapshot.sessions_started, 0,
        "failed TLS reached a VLESS session"
    );
    assert_eq!(snapshot.sessions_completed, 0);
    assert!(snapshot.tls_handshake_failures >= 1);
    assert_eq!(snapshot.tasks_started, snapshot.tasks_joined);
    assert_eq!(
        (
            snapshot.active,
            snapshot.handshakes,
            snapshot.session_tasks,
            snapshot.raw_io,
            snapshot.bridge_inflight,
            snapshot.reserved_active,
            snapshot.reserved_handshakes
        ),
        (0, 0, 0, 0, 0, 0, 0)
    );
    assert!(!snapshot.listener_alive && !snapshot.owner_alive && !snapshot.runtime_alive);
    assert_eq!(
        report.platform().connects_started(),
        0,
        "TLS rejection dialed a business target"
    );
    assert!(TcpListener::bind(address).is_ok());
}

fn finish_recovered_client(client: CoreInstance) {
    let address = client.listener_addrs()[0];
    let control = client.control();
    wait_client(&control, 2);
    let report = client.shutdown().unwrap();
    assert!(report.cleanup_failures().is_empty(), "{report:?}");
    assert!(!report.shutdown_bound_exceeded());
    let raw = report.native_raw_socks().unwrap();
    assert!(raw.resource_cleanup_clean, "{raw:?}");
    assert_eq!(raw.snapshot.tasks_started, raw.snapshot.tasks_joined);
    assert_eq!(
        (
            raw.snapshot.worker_threads,
            raw.snapshot.active,
            raw.snapshot.sockets,
            raw.snapshot.raw_io,
            raw.snapshot.reserved_active,
            raw.snapshot.reserved_handshakes
        ),
        (0, 0, 0, 0, 0, 0)
    );
    let records = control.drain_native_raw_socks_sessions();
    assert_eq!(records.len(), 2);
    assert!(records[0].report.result.is_err(), "{records:?}");
    assert_eq!(
        records[0].report.io.first_failure.unwrap().kind,
        VlessRawFailureKind::TlsCertificate,
        "validity rejection must retain certificate error provenance"
    );
    assert!(records[1].report.result.is_ok(), "{records:?}");
    assert!(matches!(
        records[1].report.upload_end,
        Some(VlessRawUploadEnd::WebSocketConnectionClosed { .. })
    ));
    assert_client_direct(&records, false);
    assert_eq!(
        control
            .native_raw_socks_memory_snapshot()
            .unwrap()
            .queue_capacity,
        0
    );
    assert!(TcpListener::bind(address).is_ok());
}

pub(super) fn validity(future: bool) {
    use rcgen::{
        BasicConstraints, CertificateParams, CertifiedIssuer, IsCa, KeyPair, KeyUsagePurpose,
        date_time_ymd,
    };
    let mut ca = CertificateParams::new(Vec::<String>::new()).unwrap();
    ca.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    ca.not_before = date_time_ymd(2000, 1, 1);
    ca.not_after = date_time_ymd(2100, 1, 1);
    let issuer = CertifiedIssuer::self_signed(ca, KeyPair::generate().unwrap()).unwrap();
    let material = |label: &str, first: i32, last: i32| {
        let mut leaf =
            CertificateParams::new(vec![TLS_NAME.to_owned(), "127.0.0.1".to_owned()]).unwrap();
        leaf.not_before = date_time_ymd(first, 1, 1);
        leaf.not_after = date_time_ymd(last, 1, 1);
        leaf.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ServerAuth];
        let key = KeyPair::generate().unwrap();
        let leaf = leaf.signed_by(&key, &issuer).unwrap();
        let certs = Certificates::from_der_chain(
            label,
            &[leaf.der().to_vec(), issuer.der().to_vec()],
            &key.serialize_der(),
        );
        let root = certs.write_root(issuer.der());
        (certs, root)
    };
    let (bad, root) = if future {
        material("wss-not-yet-valid", 2040, 2041)
    } else {
        material("wss-expired", 2000, 2001)
    };
    let (good, _) = material("wss-valid-replacement", 2020, 2040);
    let case = CASES[1];
    let reserve = crate::test_ports::reserve_v4_tcp().unwrap();
    let address = reserve.local_addr().unwrap();
    let bad_config = server_value(case, address, &bad, false);
    drop(reserve);
    let bad_server = start_server_value(&bad_config);
    let reserve = crate::test_ports::reserve_v4_tcp().unwrap();
    let mut config = client_value(case, reserve.local_addr().unwrap(), address, &bad, false);
    config["outbound"][0]["security"]["settings"]["trust"] = json!({"caCertFiles": [root]});
    drop(reserve);
    let client = start_client_value(&config);
    let target = TargetPeer::spawn(1, payload(70_003, 17), payload(79_111, 29));
    reject(&client, target.address.port());
    wait_client(&client.control(), 1);
    finish_rejected_server(bad_server);
    // The same client keeps its original strict CA snapshot and endpoint;
    // only the owned server generation is replaced with a valid leaf.
    let good_server = start_server_value(&server_value(case, address, &good, false));
    exchange(client.listener_addrs()[0], target.address, case, 0);
    target.join();
    finish_recovered_client(client);
    let _ = finish_server(good_server, case, 1);
    eprintln!("WSS_VALIDITY future={future} invalid_leaf_rejected=true same_client_recovered=true");
}

fn tls_config(certificates: &Certificates, h2_only: bool) -> Arc<ClientConfig> {
    let pem = std::fs::read(&certificates.certificate).unwrap();
    let mut roots = RootCertStore::empty();
    for cert in CertificateDer::pem_slice_iter(&pem) {
        roots.add(cert.unwrap()).unwrap();
    }
    let mut config = ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_protocol_versions(&[&rustls::version::TLS13])
    .unwrap()
    .with_root_certificates(roots)
    .with_no_client_auth();
    config.alpn_protocols = vec![if h2_only {
        b"h2".to_vec()
    } else {
        b"http/1.1".to_vec()
    }];
    Arc::new(config)
}

pub(super) fn bad_connection(abrupt: bool) {
    let case = CASES[1];
    let certificates = Certificates::new(if abrupt {
        "wss-abrupt"
    } else {
        "wss-h2-mismatch"
    });
    let server = start_server(case, &certificates, false);
    let address = server.listener_addrs()[0];
    let socket = TcpStream::connect_timeout(&address, BOUND).unwrap();
    bounded(&socket);
    let conn = ClientConnection::new(
        tls_config(&certificates, !abrupt),
        ServerName::try_from(TLS_NAME).unwrap(),
    )
    .unwrap();
    let mut tls = StreamOwned::new(conn, socket);
    if abrupt {
        tls.write_all(format!("GET /ws-core?token=core-query HTTP/1.1\r\nHost: {HTTP_HOST}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n").as_bytes()).unwrap();
        tls.flush().unwrap();
        let mut response = Vec::new();
        while !response.ends_with(b"\r\n\r\n") {
            let mut byte = [0];
            tls.read_exact(&mut byte).unwrap();
            response.push(byte[0]);
            assert!(response.len() <= 8192);
        }
        let response = String::from_utf8(response).unwrap();
        assert!(response.starts_with("HTTP/1.1 101 "), "{response}");
        assert!(
            response
                .to_ascii_lowercase()
                .contains("sec-websocket-accept: s3pplmbitxaq9kygzzhzrbk+xoo=")
        );
        assert_eq!(
            tls.conn.protocol_version(),
            Some(rustls::ProtocolVersion::TLSv1_3)
        );
        assert_eq!(tls.conn.alpn_protocol(), Some(b"http/1.1".as_slice()));
        // Deliberately omit both WS Close and TLS close_notify after a real
        // authenticated TLS+Upgrade establishment.
        tls.sock.shutdown(Shutdown::Both).unwrap();
    } else {
        let error = loop {
            match tls.conn.complete_io(&mut tls.sock) {
                Err(error) => break error,
                Ok(_) => assert!(
                    tls.conn.is_handshaking(),
                    "H2-only client unexpectedly negotiated WSS"
                ),
            }
        };
        assert!(
            matches!(
                error
                    .get_ref()
                    .and_then(|inner| inner.downcast_ref::<rustls::Error>()),
                Some(rustls::Error::AlertReceived(
                    rustls::AlertDescription::NoApplicationProtocol
                ))
            ),
            "actual ALPN failure: {error:?}"
        );
    }
    drop(tls);
    let client = start_client(case, address, &certificates);
    let target = TargetPeer::spawn(1, payload(70_003, 17), payload(79_111, 29));
    exchange(client.listener_addrs()[0], target.address, case, 0);
    target.join();
    let _ = finish_client(client, case);
    let snapshot = finish_server_tls_count(server, case, 1, if abrupt { 2 } else { 1 });
    assert!(
        snapshot.handshake_failures >= 1,
        "bad connection was not observed: {snapshot:?}"
    );
    if !abrupt {
        assert!(snapshot.tls_handshake_failures >= 1, "{snapshot:?}");
    }
    eprintln!("WSS_BAD_CONNECTION abrupt={abrupt} same_server_recovered=true");
}
