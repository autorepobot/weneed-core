#![forbid(unsafe_code)]
// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

#![cfg(feature = "experimental-vless-raw-async")]

use weneed_protocols::test_ports;

mod core_host_raw_server_tests {
use weneed_runtime::*;
include!("../src/unit_tests/core_host_raw_server_test_fixtures.rs");
include!("../src/unit_tests/core_host_raw_server_json_test_fixtures.rs");
include!("../src/unit_tests/core_host_raw_server_prepare_test_fixture.rs");

fn vless_outbound_runtime(port: u16) -> VlessOutboundRuntime {
    let config = parse_native_config_json(&format!(
        r#"{{"general":{{"schema":{{"major":1,"minor":0}}}},"inbound":[{{"tag":"in","protocol":"socks","listen":{{"address":"127.0.0.1","port":1080}},"settings":{{"versions":["5"]}}}}],"outbound":[{{"tag":"proxy","protocol":"vless","server":{{"address":"127.0.0.1","port":{port}}},"settings":{{"uuid":"{UUID}"}}}}],"route":{{"final":"proxy"}}}}"#
    ))
    .unwrap();
    let weneed_config_adapter::OutboundProtocolPlan::Vless(plan) = config.outbounds()[0].protocol()
    else {
        panic!("expected VLESS outbound plan");
    };
    VlessOutboundRuntime::from_plan(plan).unwrap()
}

#[test]
fn core_vless_server_prepare_checks_coverage_dns_owner_and_source_shape() {
    struct DenyPolicy(std::sync::atomic::AtomicUsize);
    impl PlatformSocketPolicy for DenyPolicy {
        fn protect(&self, _: PlatformSocketDescriptor, _: PlatformSocketRef<'_>) -> Result<(), PlatformPolicyError> {
            self.0.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Err(PlatformPolicyError::Denied)
        }
    }
    let port = free_port();
    let denied = Arc::new(DenyPolicy(std::sync::atomic::AtomicUsize::new(0)));
    let platform = PlatformNetwork::new(Arc::clone(&denied), PlatformNetworkCoverage::none().with(PlatformNetworkPurpose::FreedomTcp));
    let result = CoreInstanceBuilder::new(parse_native_config_json(&plain_server_json(port)).unwrap(), NoLocalDns, FirstAddress, platform.clone(), policy())
        .with_socks_execution_mode(CoreSocksExecutionMode::NativeVlessRawExperimental).prepare();
    assert!(result.is_ok(), "custom policy must be applied at the actual socket, not rejected at prepare");
    drop(result);
    assert_eq!(denied.0.load(std::sync::atomic::Ordering::SeqCst), 0);
    assert_eq!(platform.report(), PlatformNetworkReport::default());
    drop(TcpListener::bind((Ipv4Addr::LOCALHOST, port)).unwrap());

    for text in [plain_server_json(port), reality_server_json(port, SocketAddr::from((Ipv4Addr::LOCALHOST, 4321)))] {
        let platform = PlatformNetwork::new(Arc::new(AllowAllSocketPolicy), PlatformNetworkCoverage::none());
        let result = CoreInstanceBuilder::new(parse_native_config_json(&text).unwrap(), NoLocalDns, FirstAddress, platform.clone(), policy())
            .with_socks_execution_mode(CoreSocksExecutionMode::NativeVlessRawExperimental).prepare();
        assert!(matches!(result, Err(CorePrepareError::NativeRawSocks(
            CoreNativeRawSocksPrepareError::Dispatcher(TcpDispatcherBuildError::PlatformCoverage(_))
        ))), "{result:?}");
        assert_eq!(platform.report(), PlatformNetworkReport::default());
        drop(TcpListener::bind((Ipv4Addr::LOCALHOST, port)).unwrap());
    }

    let mut value: serde_json::Value = serde_json::from_str(&plain_server_json(port)).unwrap();
    value["dns"] = serde_json::json!({"resolvers":[{"tag":"hosts","type":"hosts","settings":{"entries":{"server.raw.test":"127.0.0.1"}}}],"final":"hosts"});
    let result = CoreInstanceBuilder::new(parse_native_config_json(&value.to_string()).unwrap(), NoLocalDns, FirstAddress, server_platform(), policy())
        .with_socks_execution_mode(CoreSocksExecutionMode::NativeVlessRawExperimental).prepare();
    assert!(matches!(result, Err(CorePrepareError::ConfiguredDnsOwnerRequired)));
    value.as_object_mut().unwrap().remove("dns");
    value["outbound"][0]["dial"] = serde_json::json!({"bindAddress4":"127.0.0.1"});
    let result = CoreInstanceBuilder::new(parse_native_config_json(&value.to_string()).unwrap(), NoLocalDns, FirstAddress, server_platform(), policy())
        .with_socks_execution_mode(CoreSocksExecutionMode::NativeVlessRawExperimental).prepare();
    assert!(result.is_ok(), "literal source binding is owned by the server network");
    drop(result);
    value["outbound"][0]["dial"] = serde_json::json!({"bindAddress4":"origin"});
    assert!(
        parse_native_config_json(&value.to_string()).is_err(),
        "non-literal bindAddress4 must be rejected"
    );
    drop(TcpListener::bind((Ipv4Addr::LOCALHOST, port)).unwrap());
}

#[test]
fn native_core_accepts_socks_and_mixed_vless_within_listener_bounds() {
    let port = free_port();
    let socks = format!(
        r#"{{"general":{{"schema":{{"major":1,"minor":0}}}},"inbound":[{{"tag":"local","protocol":"socks","listen":{{"address":"127.0.0.1","port":{port}}},"settings":{{"versions":["5"]}}}}],"outbound":[{{"tag":"direct","protocol":"direct"}}],"route":{{"final":"direct"}}}}"#
    );
    let plan = parse_native_config_json(&socks).unwrap();
    let prepared = CoreInstanceBuilder::new(plan, NoLocalDns, FirstAddress, server_platform(), policy())
        .prepare().unwrap();
    assert_eq!(prepared.status().socks_execution_mode(), CoreSocksExecutionMode::default());
    drop(prepared);

    let port2 = free_port();
    let mixed = format!(
        r#"{{"general":{{"schema":{{"major":1,"minor":0}}}},"inbound":[{{"tag":"server","protocol":"vless","listen":{{"address":"127.0.0.1","port":{port}}},"settings":{{"users":[{{"uuid":"{UUID}"}}]}},"transport":{{"type":"tcp"}}}},{{"tag":"local","protocol":"socks","listen":{{"address":"127.0.0.1","port":{port2}}},"settings":{{"versions":["5"]}}}}],"outbound":[{{"tag":"direct","protocol":"direct"}}],"route":{{"final":"direct"}}}}"#
    );
    let plan = parse_native_config_json(&mixed).unwrap();
    let error = CoreInstanceBuilder::new(parse_native_config_json(&mixed).unwrap(), NoLocalDns, FirstAddress, server_platform(), policy())
        .prepare().unwrap_err();
    assert!(matches!(error, CorePrepareError::TooManyInbounds {count: 2, limit: 1}));
    let old = policy();
    let policy = CoreHostPolicy::new(2, old.listener(), old.connect_poll_interval(),
        old.resolver_cancellation_bound(), old.shutdown_timeout()).unwrap();
    let core = CoreInstanceBuilder::new(plan, NoLocalDns, FirstAddress, server_platform(), policy)
        .prepare().unwrap().start().unwrap();
    let control = core.control();
    assert!(!control.request_stop_vless_inbound(1));
    assert!(control.request_stop_vless_inbound(0));
    let deadline = Instant::now() + BOUND;
    loop {
        if let Ok(rebound) = TcpListener::bind((Ipv4Addr::LOCALHOST, port)) {
            drop(rebound);
            break;
        }
        assert!(Instant::now() < deadline, "VLESS listener still owns the port");
        thread::yield_now();
    }
    let mut client = TcpStream::connect((Ipv4Addr::LOCALHOST, port2)).unwrap();
    bounded(&client);
    client.write_all(&[5, 1, 0]).unwrap();
    let mut reply = [0; 2];
    client.read_exact(&mut reply).unwrap();
    assert_eq!(reply, [5, 0]);
    drop(client);
    let report = core.shutdown().unwrap();
    assert!(report.is_clean(), "{report:?}");
    assert!(report.native_raw_socks().is_some());
    assert!(report.native_vless_server().is_some());
}

#[test]
fn native_vless_server_and_client_default_to_the_same_engine() {
    let port = free_port();
    let plan = parse_native_config_json(&plain_server_json(port)).unwrap();
    let prepared =
        CoreInstanceBuilder::new(plan, NoLocalDns, FirstAddress, server_platform(), policy())
            .prepare()
            .unwrap();
    assert_eq!(
        prepared.status().socks_execution_mode(),
        CoreSocksExecutionMode::NativeVlessRawExperimental,
        "native VLESS server config auto-dispatches on the native async engine"
    );
    drop(prepared);
    let plan = parse_native_config_json(&format!(r#"{{"inbound":[{{"tag":"socks","protocol":"socks","listen":{{"address":"127.0.0.1","port":{port}}}}}],"outbound":[{{"tag":"proxy","protocol":"vless","server":{{"address":"127.0.0.1","port":443}},"settings":{{"uuid":"{UUID}"}}}}],"route":{{"final":"proxy"}}}}"#)).unwrap();
    let client = CoreInstanceBuilder::new(plan, NoLocalDns, FirstAddress, server_platform(), policy())
        .prepare().unwrap();
    assert_eq!(client.status().socks_execution_mode(), CoreSocksExecutionMode::default());
}

#[test]
fn core_vless_server_raw_client_mode_unaffected() {
    let port = free_port();
    let socks = format!(
        r#"{{"general":{{"schema":{{"major":1,"minor":0}}}},"inbound":[{{"tag":"local","protocol":"socks","listen":{{"address":"127.0.0.1","port":{port}}},"settings":{{"versions":["5"]}}}}],"outbound":[{{"tag":"raw","protocol":"vless","server":{{"address":"127.0.0.1","port":1}},"settings":{{"uuid":"{UUID}"}},"transport":{{"type":"tcp"}},"security":{{"type":"none"}}}}],"route":{{"final":"raw"}}}}"#
    );
    let plan = parse_native_config_json(&socks).unwrap();
    let prepared = CoreInstanceBuilder::new(plan, NoLocalDns, FirstAddress, server_platform(), policy())
        .with_socks_execution_mode(CoreSocksExecutionMode::NativeVlessRawExperimental)
        .prepare()
        .unwrap();
    assert_eq!(prepared.status().state(), CoreLifecycleState::Prepared);
    assert_eq!(prepared.listener_addrs()[0].port(), port);
}

#[test]
fn core_vless_server_plain_prepare_zero_effects_and_full_lifecycle() {
    let target = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let target_address = target.local_addr().unwrap();
    let target_owner = thread::spawn(move || {
        let mut socket = accept(&target);
        let mut received = Vec::new();
        socket.read_to_end(&mut received).unwrap();
        assert_eq!(received, b"core-upload");
        socket.write_all(b"core-download").unwrap();
        socket.shutdown(Shutdown::Write).unwrap();
    });
    let port = free_port();
    let plan = parse_native_config_json(&plain_server_json(port)).unwrap();
    let platform = server_platform();
    // Prepare must have zero socket effects: the platform report stays empty
    // and the configured port remains bindable.
    let prepared = prepare_server(plan, platform.clone());
    assert_eq!(prepared.status().state(), CoreLifecycleState::Prepared);
    assert_eq!(platform.report(), PlatformNetworkReport::default());
    let probe = TcpListener::bind((Ipv4Addr::LOCALHOST, port)).unwrap();
    drop(probe);
    let core = prepared.start().unwrap();
    assert_eq!(core.status().state(), CoreLifecycleState::Running);
    assert_eq!(core.listener_addrs()[0], SocketAddr::from((Ipv4Addr::LOCALHOST, port)));
    // One exact scripted client session through the production client codec.
    let outbound = vless_outbound_runtime(port);
    let socket = TcpStream::connect(core.listener_addrs()[0]).unwrap();
    bounded(&socket);
    let pending = outbound
        .send_request(
            socket,
            Destination {
                port: target_address.port(),
                address: Address::Ipv4(Ipv4Addr::LOCALHOST),
            },
        )
        .unwrap();
    let mut body = pending.read_response().unwrap();
    body.write_all(b"core-upload").unwrap();
    let mut transport = body.into_inner();
    transport.flush().unwrap();
    transport.get_mut().shutdown(Shutdown::Write).unwrap();
    let mut reply = Vec::new();
    transport.read_to_end(&mut reply).unwrap();
    assert_eq!(reply, b"core-download");
    drop(transport);
    target_owner.join().unwrap();
    let report = core.shutdown().unwrap();
    assert!(report.cleanup_failures().is_empty(), "{report:?}");
    assert!(!report.shutdown_bound_exceeded());
    let Some(VlessServerCoreReport::Plain(server_report)) = report.native_vless_server() else {
        panic!("expected the plaintext server report: {report:?}")
    };
    assert_eq!(server_report.sessions_completed(), 1);
    assert_eq!(server_report.relay_failures(), 0);
    assert_eq!(server_report.worker_panics(), 0);
}

#[test]
fn core_vless_server_shutdown_cancels_parked_session_and_reports() {
    let target = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let target_address = target.local_addr().unwrap();
    let target_owner = thread::spawn(move || {
        let mut socket = accept(&target);
        let mut buffer = [0_u8; 64];
        let _ = socket.read(&mut buffer);
    });
    let port = free_port();
    let plan = parse_native_config_json(&plain_server_json(port)).unwrap();
    let prepared = prepare_server(plan, server_platform());
    let core = prepared.start().unwrap();
    let outbound = vless_outbound_runtime(port);
    let socket = TcpStream::connect(core.listener_addrs()[0]).unwrap();
    bounded(&socket);
    let pending = outbound
        .send_request(
            socket,
            Destination {
                port: target_address.port(),
                address: Address::Ipv4(Ipv4Addr::LOCALHOST),
            },
        )
        .unwrap();
    let mut body = pending.read_response().unwrap();
    body.write_all(b"parked").unwrap();
    body.flush().unwrap();
    thread::sleep(Duration::from_millis(200));
    let report = core.shutdown().unwrap();
    assert!(report.cleanup_failures().is_empty(), "{report:?}");
    assert!(!report.shutdown_bound_exceeded());
    let Some(VlessServerCoreReport::Plain(server_report)) = report.native_vless_server() else {
        panic!("expected the plaintext server report: {report:?}")
    };
    assert_eq!(server_report.sessions_cancelled(), 1);
    assert_eq!(server_report.sessions_completed(), 0);
    drop(body);
    target_owner.join().unwrap();
}

#[test]
fn core_vless_server_reality_full_lifecycle() {
    let observation_listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let observation_address = observation_listener.local_addr().unwrap();
    let observation = observation_peer(observation_listener);
    let target = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let target_address = target.local_addr().unwrap();
    let target_owner = thread::spawn(move || {
        let mut socket = accept(&target);
        let mut received = Vec::new();
        socket.read_to_end(&mut received).unwrap();
        assert_eq!(received, b"reality-core-upload");
        socket.write_all(b"reality-core-download").unwrap();
        socket.shutdown(Shutdown::Write).unwrap();
    });
    let port = free_port();
    let plan = parse_native_config_json(&reality_server_json(port, observation_address)).unwrap();
    let platform = server_platform();
    let prepared = prepare_server(plan, platform.clone());
    assert_eq!(platform.report(), PlatformNetworkReport::default());
    let probe = TcpListener::bind((Ipv4Addr::LOCALHOST, port)).unwrap();
    drop(probe);
    let core = prepared.start().unwrap();
    assert_eq!(core.status().state(), CoreLifecycleState::Running);
    // Scripted Reality client through the delivered direct connector.
    let server_private: [u8; 32] = [
        0x10, 0x32, 0x54, 0x76, 0x98, 0xba, 0xdc, 0xfe, 0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd,
        0xef, 0xfe, 0xdc, 0xba, 0x98, 0x76, 0x54, 0x32, 0x10, 0x0f, 0x1e, 0x2d, 0x3c, 0x4b, 0x5a,
        0x69, 0x78,
    ];
    let public_key = weneed_vless_encryption::x25519_public_key(&server_private).unwrap();
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut roots = RootCertStore::empty();
    roots.add(CertificateDer::from(ORDINARY_ROOT)).unwrap();
    let verifier = WebPkiServerVerifier::builder_with_provider(Arc::new(roots), Arc::clone(&provider))
        .build()
        .unwrap();
    let short_id: [u8; 8] = [0x10, 0x20, 0x30, 0x40, 0x50, 0x60, 0x70, 0x80];
    let factory = weneed_transport_core::RealityClientConnectionFactory::new(
        [26, 6, 27],
        public_key,
        &short_id,
        Arc::clone(&provider),
        verifier,
        Some(rustls::client::ClientHelloProfile::Chrome133),
    )
    .unwrap();
    let deadlines = RealityClientDeadlinePolicy::new(
        Duration::from_secs(5),
        Duration::from_secs(2),
        Duration::from_secs(2),
        Duration::from_millis(20),
    )
    .unwrap();
    let connector = RealityClientConnector::new(
        factory,
        ServerName::try_from("www.microsoft.com").unwrap().to_owned(),
        deadlines,
    );
    let established = connector
        .connect(core.listener_addrs()[0], CancellationToken::new())
        .unwrap();
    let EstablishedRealityClient::RealityAuthenticated(client_stream) = established else {
        panic!("scripted Reality client unexpectedly fell back");
    };
    let outbound = vless_outbound_runtime(port);
    let pending = outbound
        .send_request(
            client_stream,
            Destination {
                port: target_address.port(),
                address: Address::Ipv4(Ipv4Addr::LOCALHOST),
            },
        )
        .unwrap();
    let mut body = pending.read_response().unwrap();
    body.write_all(b"reality-core-upload").unwrap();
    let mut transport = body.into_inner();
    transport.flush().unwrap();
    transport.close_write().unwrap();
    let mut reply = Vec::new();
    transport.read_to_end(&mut reply).unwrap();
    assert_eq!(reply, b"reality-core-download");
    drop(transport);
    target_owner.join().unwrap();
    let report = core.shutdown().unwrap();
    assert!(report.cleanup_failures().is_empty(), "{report:?}");
    let Some(VlessServerCoreReport::Reality(server_report)) = report.native_vless_server() else {
        panic!("expected the Reality server report: {report:?}")
    };
    assert_eq!(server_report.authenticated_completed(), 1);
    assert_eq!(server_report.authenticated_failed(), 0);
    assert_eq!(server_report.fallback_started(), 0);
    observation.join().unwrap();
}
}
