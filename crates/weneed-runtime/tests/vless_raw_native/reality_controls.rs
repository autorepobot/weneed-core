// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Raw Core uses the existing Reality fixture, authenticator and TCP service.
use super::*;
use weneed_runtime::{
    AllowAllSocketPolicy, CoreHostPolicy, CoreInstance, CoreInstanceBuilder,
    CoreVlessClientConfig, PlatformNetwork, PlatformNetworkCoverage,
    PlatformNetworkPurpose, SocksHandshakePolicy, SocksListenerPolicy, SocksSessionPolicy,
    VlessRawFailureKind,
};

fn start_core(server: SocketAddr, key: [u8; 32]) -> CoreInstance {
    start_core_with_total(server, key, Duration::from_secs(30))
}
fn start_core_with_total(server: SocketAddr, key: [u8; 32], total: Duration) -> CoreInstance {
    let (reservation, socks) = listener();
    let key = base64url_no_pad(&key);
    let plan = parse_native_config_json(&format!(
        r#"{{"general":{{"schema":{{"major":1,"minor":0}},"lifecycle":{{"shutdownDrainSecs":0}}}},"inbound":[{{"tag":"socks","protocol":"socks","listen":{{"address":"127.0.0.1","port":{}}},"settings":{{"versions":["5"]}}}}],"outbound":[{{"tag":"raw","protocol":"vless","server":{{"address":"127.0.0.1","port":{}}},"settings":{{"uuid":"{VLESS_UUID}"}},"transport":{{"type":"tcp"}},"security":{{"type":"reality","settings":{{"fingerprint":"chrome","serverName":"www.microsoft.com","publicKey":"{key}","shortId":"1020304050607080","clientVer":"26.6.27"}}}}}}],"route":{{"final":"raw"}}}}"#,
        socks.port(),
        server.port()
    ))
    .unwrap();
    let poll = Duration::from_millis(20);
    let session = SocksSessionPolicy::new(
        SocksHandshakePolicy::new(Duration::from_secs(10), poll).unwrap(),
        total,
        poll,
    )
    .unwrap();
    let listener_policy =
        SocksListenerPolicy::new(2048, 2048, poll, Duration::from_secs(8), session).unwrap();
    let policy = CoreHostPolicy::new(1, listener_policy, poll, poll, Duration::from_secs(15))
        .and_then(|policy| {
            policy.with_session_record_capacity(CoreHostPolicy::MAX_SESSION_RECORD_CAPACITY)
        })
        .unwrap();
    let reality = RealityClientDeadlinePolicy::new(
        Duration::from_secs(30),
        Duration::from_secs(10),
        Duration::from_secs(20),
        poll,
    )
    .unwrap();
    let client = CoreVlessClientConfig::new(reality, [26, 6, 27], provider(), fallback_verifier());
    let platform = PlatformNetwork::new(
        Arc::new(AllowAllSocketPolicy),
        PlatformNetworkCoverage::none().with(PlatformNetworkPurpose::RealityTcp),
    );
    let prepared =
        CoreInstanceBuilder::new(plan, NeverRoutingResolver, FirstAddress, platform, policy)
            .with_vless_client(client)
            .prepare()
            .unwrap();
    drop(reservation);
    prepared.start().unwrap()
}
fn connect(core: &CoreInstance, port: u16) -> (TcpStream, [u8; 10]) {
    let mut s = pending_connect(core, port);
    let mut reply = [0; 10];
    s.read_exact(&mut reply).unwrap();
    (s, reply)
}
fn pending_connect(core: &CoreInstance, port: u16) -> TcpStream {
    let mut s = TcpStream::connect(core.listener_addrs()[0]).unwrap();
    set_test_timeouts(&s);
    s.write_all(&[5, 1, 0]).unwrap();
    let mut method = [0; 2];
    s.read_exact(&mut method).unwrap();
    assert_eq!(method, [5, 0]);
    let mut request = vec![5, 1, 0, 3, 14];
    request.extend_from_slice(b"origin.example");
    request.extend_from_slice(&port.to_be_bytes());
    s.write_all(&request).unwrap();
    s
}
fn finish_core(core: CoreInstance) -> weneed_runtime::CoreNativeRawSocksSessionRecord {
    let control = core.control();
    let deadline = Instant::now() + Duration::from_secs(15);
    loop {
        let s = control.native_raw_socks_snapshot().unwrap();
        if s.tasks_joined == 1 {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "raw frontend still active: {s:?}"
        );
        thread::sleep(Duration::from_millis(5));
    }
    let report = core.shutdown().unwrap();
    assert!(report.cleanup_failures().is_empty(), "{report:?}");
    let raw = report.native_raw_socks().unwrap();
    assert!(raw.resource_cleanup_clean, "{raw:?}");
    assert_eq!(raw.snapshot.raw_io, 0);
    assert_eq!(raw.snapshot.worker_threads, 0);
    let mut records = control.drain_native_raw_socks_sessions();
    assert_eq!(records.len(), 1);
    records.pop().unwrap()
}

#[test]
fn authenticated_core_reaches_target_and_preserves_upload_half_close() {
    authenticated_half_close(false, false);
}
#[test]
fn authenticated_core_download_eof_preserves_upload() {
    authenticated_half_close(true, false);
}
fn authenticated_half_close(reverse: bool, http1: bool) {
    let plan = plain_vless_core(
        r#"[{"protocol":"direct","tag":"direct"}]"#,
        r#"{"final":"direct"}"#,
    );
    let (target, target_addr) = listener();
    let application = application_target(target, reverse);
    let dial_calls = Arc::new(AtomicUsize::new(0));
    let dial_targets = Arc::new(Mutex::new(Vec::new()));
    let service = PlainVlessTcpService::from_plans(
        &plan.inbounds()[0],
        plan.outbounds(),
        plan.routing(),
        NeverRoutingResolver,
        RecordingTcpDialer {
            endpoint: target_addr,
            calls: Arc::clone(&dial_calls),
            targets: Arc::clone(&dial_targets),
        },
        FirstAddress,
    )
    .unwrap();
    let (observation, observation_addr) = listener();
    let observation = if http1 {
        spawn_http1_observation(observation)
    } else {
        spawn_observation_target(observation)
    };
    let server = RealityServer::bind_with_alpn_profile(
        &server_plan(observation_addr),
        observation_addr,
        "127.0.0.1:0".parse().unwrap(),
        if http1 {
            weneed_reality_server_runtime::RealityServerAlpnProfile::Http1
        } else {
            weneed_reality_server_runtime::RealityServerAlpnProfile::None
        },
    )
    .unwrap();
    let address = server.local_addr().unwrap();
    let public = server.public_key();
    let stop = CancellationToken::new();
    let owner_stop = stop.clone();
    let (finished, receiver) = mpsc::sync_channel(1);
    let owner = thread::spawn(move || {
        server
            .serve(
                RealityServerExecutionLimits::new(8, 2, Duration::from_millis(20)).unwrap(),
                &owner_stop,
                move |_, session, _| {
                    let result = service.handle(session).map_err(io::Error::other)?;
                    send_handler_completion(&finished, result)
                },
            )
            .unwrap()
    });
    let core = start_core(address, public);
    let (mut socket, reply) = connect(&core, target_addr.port());
    assert_eq!(&reply[..4], &[5, 0, 0, 1]);
    let mut down = Vec::new();
    if reverse {
        socket.read_to_end(&mut down).unwrap();
        socket.write_all(b"client-to-target").unwrap();
        socket.shutdown(Shutdown::Write).unwrap();
    } else {
        socket.write_all(b"client-to-target").unwrap();
        socket.shutdown(Shutdown::Write).unwrap();
        socket.read_to_end(&mut down).unwrap();
    }
    assert_eq!(down, b"target-to-client");
    drop(socket);
    await_end_of_stream(&receiver, &stop, "Native raw Reality target half close");
    stop.cancel();
    let server_report = owner.join().unwrap();
    assert_single_authenticated_completion(&server_report);
    application.join().unwrap();
    observation.join().unwrap();
    assert_single_domain_dial(
        &dial_calls,
        &dial_targets,
        "origin.example",
        target_addr.port(),
    );
    let record = finish_core(core);
    assert_authenticated_record(&record, http1);
}
fn assert_authenticated_record(
    record: &weneed_runtime::CoreNativeRawSocksSessionRecord,
    http1: bool,
) {
    assert_eq!(
        record.report.result,
        Ok(weneed_runtime::AsyncRawSocksSessionTermination::DirectionsClosed)
    );
    assert!(record.report.io.authenticated_at.is_some());
    assert!(record.report.io.authenticated_at <= record.report.io.request_submitted_at);
    assert!(record.report.io.response_validated_at.is_some());
    assert!(record.report.io.transport_dropped_at.is_some());
    if http1 {
        assert_eq!(
            record.report.io.negotiated_alpn_escaped.as_deref(),
            Some("http/1.1")
        );
    }
    assert!(matches!(
        record.report.upload_end,
        Some(weneed_runtime::VlessRawUploadEnd::TlsCloseNotifyFlushed { .. })
    ));
}

fn application_target(target: TcpListener, reverse: bool) -> thread::JoinHandle<()> {
    if !reverse {
        return spawn_half_close_application_target(target);
    }
    thread::spawn(move || {
        let (mut socket, _) = target.accept().unwrap();
        set_test_timeouts(&socket);
        socket.write_all(b"target-to-client").unwrap();
        socket.shutdown(Shutdown::Write).unwrap();
        let mut up = Vec::new();
        socket.read_to_end(&mut up).unwrap();
        assert_eq!(up, b"client-to-target");
    })
}
fn spawn_http1_observation(listener: TcpListener) -> thread::JoinHandle<()> {
    thread::spawn(move || {
        let (mut socket, _) = listener.accept().unwrap();
        set_test_timeouts(&socket);
        let mut config = server_config(&[&rustls::version::TLS13]);
        Arc::make_mut(&mut config).alpn_protocols = vec![b"http/1.1".to_vec()];
        let mut server = ServerConnection::new(config).unwrap();
        while !server.wants_write() {
            assert_ne!(server.read_tls(&mut socket).unwrap(), 0);
            server.process_new_packets().unwrap();
        }
        while server.wants_write() {
            assert_ne!(server.write_tls(&mut socket).unwrap(), 0);
        }
        socket.flush().unwrap();
        let mut end = [0];
        assert_eq!(socket.read(&mut end).unwrap(), 0);
    })
}
#[test]
fn raw_additional_non_h2_alpn_remains_vless_byte_stream() {
    authenticated_half_close(false, true);
}

#[test]
fn raw_additional_invalid_certificate_verification_sends_no_credentials() {
    let (listener, address) = listener();
    let owner = thread::spawn(move || {
        let (socket, _) = listener.accept().unwrap();
        set_test_timeouts(&socket);
        // The Chrome fingerprint must be able to negotiate the certificate's
        // signature scheme before the client can reject its untrusted issuer.
        // The Reality Ed25519 template fails earlier with NoSignatureSchemesInCommon.
        let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let certificate = rcgen::CertificateParams::new(vec!["www.microsoft.com".to_owned()])
            .unwrap()
            .self_signed(&key)
            .unwrap();
        let config = ServerConfig::builder_with_provider(provider())
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![certificate.der().clone()],
                PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der())),
            )
            .unwrap();
        let mut stream = StreamOwned::new(ServerConnection::new(Arc::new(config)).unwrap(), socket);
        let mut body = Vec::new();
        let result = stream.read_to_end(&mut body);
        assert_eq!(body, [] as [u8; 0]);
        assert!(
            matches!(result,Err(ref e)if matches!(e.kind(),io::ErrorKind::InvalidData|io::ErrorKind::ConnectionReset|io::ErrorKind::ConnectionAborted|io::ErrorKind::UnexpectedEof)),
            "untrusted peer terminal: {result:?}"
        );
    });
    let core = start_core(address, server_public_key());
    let (socket, reply) = connect(&core, 4321);
    assert_ne!(reply[1], 0);
    drop(socket);
    owner.join().unwrap();
    let record = finish_core(core);
    // The shared TLS classifier retains the precise certificate rejection.
    assert_eq!(
        record.report.io.first_failure.unwrap().kind,
        VlessRawFailureKind::TlsCertificate
    );
    assert_eq!(record.report.io.request_header_accepted_bytes, 0);
    assert!(record.report.io.authenticated_at.is_none());
    assert!(record.report.io.request_submitted_at.is_none());
}

#[test]
fn trusted_webpki_fallback_sends_only_the_default_spider_get_and_rejects_proxy_data() {
    let (listener, address) = listener();
    let owner = thread::spawn(move || {
        let (socket, _) = listener.accept().unwrap();
        set_test_timeouts(&socket);
        // Native JSON enables the verified spiderX crawl even when the path
        // is omitted. Select H1 so the entire allowed request can be checked.
        let mut config = server_config(&[&rustls::version::TLS13]);
        Arc::make_mut(&mut config).alpn_protocols = vec![b"http/1.1".to_vec()];
        let mut stream = StreamOwned::new(ServerConnection::new(config).unwrap(), socket);
        let mut request = Vec::new();
        while !request.ends_with(b"\r\n\r\n") {
            assert!(request.len() < 4096, "unbounded spider request");
            let mut byte = [0];
            stream.read_exact(&mut byte).unwrap();
            request.push(byte[0]);
        }
        assert_eq!(stream.conn.alpn_protocol(), Some(b"http/1.1".as_slice()));
        let head = std::str::from_utf8(&request).unwrap();
        let mut lines = head.lines();
        assert_eq!(lines.next(), Some("GET / HTTP/1.1"));
        assert_eq!(lines.next(), Some("Host: www.microsoft.com"));
        assert!(lines.next().unwrap().starts_with("User-Agent: Mozilla/"));
        assert_eq!(lines.next(), Some("Accept: */*"));
        assert_eq!(lines.next(), Some("Connection: close"));
        assert_eq!(lines.next(), Some(""));
        assert_eq!(lines.next(), None);
        stream.write_all(b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n").unwrap();
        stream.conn.send_close_notify();
        stream.flush().unwrap();
        let mut extra = Vec::new();
        let end = stream.read_to_end(&mut extra);
        assert!(extra.is_empty(), "unexpected bytes after the spider GET");
        match end {
            Ok(0) => {}
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::UnexpectedEof
                        | io::ErrorKind::ConnectionReset
                        | io::ErrorKind::ConnectionAborted
                ) => {}
            other => panic!("fallback peer did not complete: {other:?}"),
        }
    });
    let core = start_core(address, server_public_key());
    let (socket, reply) = connect(&core, 4321);
    assert_ne!(reply[1], 0);
    drop(socket);
    owner.join().unwrap();
    let record = finish_core(core);
    assert_eq!(
        record.report.io.first_failure.unwrap().kind,
        VlessRawFailureKind::WebPkiFallback
    );
    assert_eq!(record.report.io.request_header_accepted_bytes, 0);
    assert!(record.report.io.request_submitted_at.is_none());
    assert!(record.report.io.authenticated_at.is_none());
}

#[test]
fn missing_tls_close_notify_is_a_transport_error() {
    let plan = plain_vless_core(
        r#"[{"protocol":"direct","tag":"direct"}]"#,
        r#"{"final":"direct"}"#,
    );
    let vless = PlainVlessInboundRuntime::from_plan(plan.inbounds()[0].vless().unwrap()).unwrap();
    let (observation, observation_addr) = listener();
    let observation = spawn_observation_target(observation);
    let server = RealityServer::bind(
        &server_plan(observation_addr),
        observation_addr,
        "127.0.0.1:0".parse().unwrap(),
    )
    .unwrap();
    let address = server.local_addr().unwrap();
    let public = server.public_key();
    let stop = CancellationToken::new();
    let owner_stop = stop.clone();
    let (sent, received) = mpsc::sync_channel(1);
    let owner = thread::spawn(move || {
        server
            .serve(
                RealityServerExecutionLimits::new(8, 2, Duration::from_millis(20)).unwrap(),
                &owner_stop,
                move |_, session, _| {
                    let accepted = vless.accept(session).map_err(io::Error::other)?;
                    let mut stream = accepted.send_response().map_err(io::Error::other)?;
                    stream.write_all(b"verified-prefix")?;
                    stream.flush()?;
                    let weneed_runtime::VlessTransport::Plain(session) = stream.into_inner() else {
                        return Err(io::Error::other("unexpected encrypted VLESS body"));
                    };
                    let (connection, socket, _, _) = session
                        .into_relay_handoff()
                        .map_err(io::Error::other)?
                        .into_parts();
                    // Deliberately send TCP FIN without the TLS close_notify record.
                    socket.shutdown(Shutdown::Write)?;
                    drop(connection);
                    drop(socket);
                    sent.send(()).map_err(io::Error::other)
                },
            )
            .unwrap()
    });
    let core = start_core(address, public);
    let (mut socket, reply) = connect(&core, 4321);
    assert_eq!(reply[1], 0);
    let mut prefix = Vec::new();
    socket.read_to_end(&mut prefix).unwrap();
    assert_eq!(prefix, b"verified-prefix");
    drop(socket);
    received.recv_timeout(Duration::from_secs(15)).unwrap();
    stop.cancel();
    let _server_report = owner.join().unwrap();
    observation.join().unwrap();
    let record = finish_core(core);
    let failure = record
        .report
        .io
        .first_failure
        .expect("truncated TLS must be recorded");
    assert_eq!(
        failure.kind,
        VlessRawFailureKind::Io(io::ErrorKind::UnexpectedEof)
    );
    assert!(record.report.result.is_err());
    assert_eq!(record.report.io.payload_read_bytes, 15);
}

fn silent_handshake(cancel: bool) {
    let (listener, address) = listener();
    let (sent, ready) = mpsc::sync_channel(1);
    let peer = thread::spawn(move || {
        let (mut socket, _) = listener.accept().unwrap();
        socket
            .set_read_timeout(Some(Duration::from_secs(15)))
            .unwrap();
        let mut header = [0; 5];
        socket.read_exact(&mut header).unwrap();
        assert_eq!(header[0], 22);
        sent.send(()).unwrap();
        let mut remainder = Vec::new();
        match socket.read_to_end(&mut remainder) {
            Ok(_) => {}
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::ConnectionReset | io::ErrorKind::ConnectionAborted
                ) => {}
            other => panic!("silent handshake peer: {other:?}"),
        }
    });
    // A separate functional deadline control: outer Core 10s versus Reality
    // phase 20s. Formal/resource Core policy remains the registered 30s.
    let core = start_core_with_total(
        address,
        server_public_key(),
        if cancel {
            Duration::from_secs(30)
        } else {
            Duration::from_secs(10)
        },
    );
    let control = core.control();
    let started = Instant::now();
    let mut socket = pending_connect(&core, 4321);
    socket
        .set_read_timeout(Some(Duration::from_secs(15)))
        .unwrap();
    ready.recv_timeout(Duration::from_secs(3)).unwrap();
    assert_eq!(
        control
            .native_raw_socks_snapshot()
            .unwrap()
            .reality_handshakes,
        1
    );
    if cancel {
        control.request_shutdown();
    }
    let mut remaining = Vec::new();
    match socket.read_to_end(&mut remaining) {
        Ok(_) => {}
        Err(e)
            if matches!(
                e.kind(),
                io::ErrorKind::ConnectionReset | io::ErrorKind::ConnectionAborted
            ) => {}
        other => panic!("pending SOCKS termination: {other:?}"),
    }
    let elapsed = started.elapsed();
    drop(socket);
    peer.join().unwrap();
    let record = finish_core(core);
    assert_eq!(record.report.io.request_header_accepted_bytes, 0);
    assert!(record.report.io.request_submitted_at.is_none());
    assert!(record.report.io.authenticated_at.is_none());
    let snapshot = control.native_raw_socks_snapshot().unwrap();
    assert_eq!(snapshot.reality_handshakes, 0);
    assert_eq!(snapshot.reality_handshakes_peak, 1);
    assert_eq!(snapshot.request_buffer_bytes, 0);
    assert_eq!(snapshot.response_buffer_bytes, 0);
    if cancel {
        assert_eq!(
            record.report.result,
            Ok(weneed_runtime::AsyncRawSocksSessionTermination::Cancelled)
        );
        assert!(elapsed < Duration::from_secs(8));
    } else {
        assert!(is_deadline(&record.report), "{:?}", record.report);
        assert!(
            elapsed >= Duration::from_secs(9) && elapsed < Duration::from_secs(15),
            "outer deadline was extended: {elapsed:?}"
        );
    }
}
fn is_deadline(report: &weneed_runtime::AsyncRawSocksSessionReport) -> bool {
    use weneed_runtime::{
        AsyncSocksSessionError, RawSessionFailure, SocksSessionError, TcpDispatchError,
        VlessRawFailure,
    };
    matches!(
        report.result,
        Err(RawSessionFailure::Transport(VlessRawFailure {
            kind: VlessRawFailureKind::Deadline,
            ..
        }) | RawSessionFailure::Frontend(AsyncSocksSessionError::Session(
            SocksSessionError::Dispatch(TcpDispatchError::DeadlineExceeded)
                | SocksSessionError::ReplyDeadlineExceeded { .. }
        )))
    )
}
#[test]
fn raw_core_shutdown_cancels_actual_pending_reality_handshake() {
    silent_handshake(true);
}
#[test]
fn raw_core_outer_deadline_bounds_longer_reality_phase() {
    silent_handshake(false);
}
