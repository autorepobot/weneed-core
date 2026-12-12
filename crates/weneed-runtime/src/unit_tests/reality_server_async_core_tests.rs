// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Actual Core Reality controls for admission, protocol phase ownership and
//! independent application authentication. All waits have fixture deadlines.
use super::*;

include!("reality_server_async_core_test_fixtures.rs");

#[test]
fn reality_core_silent_client_capacity_release_and_healthy_recovery() {
    let observation = TcpListener::bind((Ipv4Addr::LOCALHOST,0)).unwrap();
    let observation_address = observation.local_addr().unwrap();
    let observation_owner = observation_peer(observation);
    let core = start_core(observation_address, 3, 1);
    let control = core.control();
    let server = core.listener_addrs()[0];
    let first = TcpStream::connect(server).unwrap();
    wait_for(&control, |s| s.accepted == 1 && s.handshakes == 1);
    let second = TcpStream::connect(server).unwrap();
    thread::sleep(Duration::from_millis(120));
    let held = control.native_vless_server_snapshot().unwrap();
    assert_eq!((held.accepted, held.handshakes), (1,1));
    drop(first);
    wait_for(&control, |s| s.accepted == 2 && s.handshakes == 1);
    drop(second);
    wait_for(&control, |s| s.active == 0 && s.tasks_joined == 2);
    let (destination, target_owner) = target();
    exchange(client(server), destination);
    target_owner.join().unwrap();
    observation_owner.join().unwrap();
    wait_for(&control, |s| s.sessions_completed == 1);
    let done = shutdown(core, &control);
    assert_eq!(done.handshake_peak, 1);
    assert_eq!(done.handshake_failures, 2);
    assert_eq!(done.reality.unwrap().authenticated_completed, 1);
}

#[test]
fn reality_core_slow_hello_does_not_block_healthy_spare_capacity() {
    let observation = TcpListener::bind((Ipv4Addr::LOCALHOST,0)).unwrap();
    let observation_address = observation.local_addr().unwrap();
    let observation_owner = observation_peer(observation);
    let core = start_core(observation_address, 3, 2);
    let control = core.control();
    let server = core.listener_addrs()[0];
    let mut slow = TcpStream::connect(server).unwrap();
    slow.write_all(&[22,3]).unwrap();
    let began = Instant::now();
    wait_for(&control, |s| s.handshakes == 1);
    let (destination, target_owner) = target();
    exchange(client(server), destination);
    target_owner.join().unwrap();
    let healthy = wait_for(&control, |s| s.sessions_completed == 1);
    assert_eq!(healthy.handshakes, 1, "healthy client waited for the slow peer");
    assert!(began.elapsed() < Duration::from_secs(2));
    let expired = wait_for(&control, |s| s.handshake_failures == 1);
    assert!(began.elapsed() >= Duration::from_millis(2800));
    assert!(expired.first_handshake_failure.unwrap().contains("ClientHello"));
    drop(slow);
    observation_owner.join().unwrap();
    shutdown(core, &control);
}

#[test]
fn reality_core_outer_permit_released_before_header_and_accept_deadline_not_reused() {
    let observation = TcpListener::bind((Ipv4Addr::LOCALHOST,0)).unwrap();
    let observation_address = observation.local_addr().unwrap();
    let observation_owner = observation_peer(observation);
    let core = start_core(observation_address, 2, 1);
    let control = core.control();
    let stream = client(core.listener_addrs()[0]);
    let waiting = wait_for(&control, |s| s.active == 1 && s.handshakes == 0);
    assert_eq!(waiting.reality.as_ref().unwrap().authenticated_started, 1);
    // The original Reality application has cancellation but no inherited
    // outer handshake deadline. The first valid VLESS header starts routing.
    thread::sleep(Duration::from_millis(10_150));
    let after = control.native_vless_server_snapshot().unwrap();
    assert_eq!((after.active, after.handshakes, after.dispatch_failures), (1,0,0));
    let (destination, target_owner) = target();
    exchange(stream, destination);
    target_owner.join().unwrap();
    observation_owner.join().unwrap();
    wait_for(&control, |s| s.sessions_completed == 1);
    shutdown(core, &control);
}

#[test]
fn reality_core_bad_uuid_never_dials_business_and_same_core_recovers() {
    let observation = TcpListener::bind((Ipv4Addr::LOCALHOST,0)).unwrap();
    let observation_address = observation.local_addr().unwrap();
    let one = observation_peer(observation.try_clone().unwrap());
    let two = observation_peer(observation);
    let core = start_core(observation_address, 3, 2);
    let control = core.control();
    let server = core.listener_addrs()[0];
    let business = TcpListener::bind((Ipv4Addr::LOCALHOST,0)).unwrap();
    business.set_nonblocking(true).unwrap();
    let bad = native_vless_outbound("00000000-0000-0000-0000-000000000099");
    let pending = VlessOutboundRuntime::from_plan(&bad).unwrap().send_request(client(server),
        Destination {port: business.local_addr().unwrap().port(), address: Address::Ipv4(Ipv4Addr::LOCALHOST)}).unwrap();
    assert!(pending.read_response().is_err());
    let rejected = wait_for(&control, |s| s.dispatch_failures == 1);
    assert_eq!(rejected.bridge_submitted, 0, "invalid credentials entered the routing bridge");
    assert!(matches!(business.accept(), Err(ref error) if error.kind() == std::io::ErrorKind::WouldBlock));
    drop(business);
    let (destination, target_owner) = target();
    exchange(client(server), destination);
    target_owner.join().unwrap();
    one.join().unwrap();
    two.join().unwrap();
    wait_for(&control, |s| s.sessions_completed == 1);
    let done = shutdown(core, &control);
    assert_eq!(done.bridge_submitted, 1);
    let reality = done.reality.unwrap();
    assert_eq!((reality.authenticated_completed, reality.authenticated_failed), (1,1));
}

#[test]
fn reality_core_shutdown_cancels_silent_handshake_and_drop_releases_owner() {
    let observation = TcpListener::bind((Ipv4Addr::LOCALHOST,0)).unwrap();
    for use_drop in [false, true] {
        let core = start_core(observation.local_addr().unwrap(), 2, 1);
        let control = core.control();
        let address = core.listener_addrs()[0];
        let socket = TcpStream::connect(address).unwrap();
        wait_for(&control, |s| s.handshakes == 1);
        if use_drop {
            drop(core);
            let final_state = wait_for(&control, |s| !s.owner_alive && s.tasks_joined == 1
                && s.reality.as_ref().and_then(|r|r.cpu.as_ref()).is_some_and(|cpu|cpu.worker_alive==0));
            assert_eq!((final_state.active, final_state.handshakes, final_state.tasks_finished), (0,0,1));
            assert_eq!(final_state.reality.unwrap().cpu.unwrap().worker_alive, 0);
            drop(TcpListener::bind(address).unwrap());
        } else {
            let done = shutdown(core, &control);
            assert_eq!((done.handshake_failures, done.handshakes_cancelled), (0,1));
        }
        drop(socket);
    }
}

struct ProtectionTrace {
    calls: std::sync::Mutex<Vec<PlatformNetworkPurpose>>,
    deny_observation: bool,
}

impl PlatformSocketPolicy for ProtectionTrace {
    fn protect(&self, descriptor: PlatformSocketDescriptor, socket: PlatformSocketRef<'_>)
        -> Result<(), PlatformPolicyError>
    {
        if let Ok(Some(address)) = socket.local_addr() {
            assert_eq!(address.port(), 0, "protection must precede bind/connect");
            assert!(address.ip().is_unspecified());
        }
        self.calls.lock().unwrap().push(descriptor.purpose());
        if self.deny_observation && descriptor.purpose() == PlatformNetworkPurpose::RealityTcp {
            Err(PlatformPolicyError::Denied)
        } else { Ok(()) }
    }
}

fn traced_platform(trace: &Arc<ProtectionTrace>) -> PlatformNetwork {
    PlatformNetwork::new(Arc::clone(trace), PlatformNetworkCoverage::none()
        .with(PlatformNetworkPurpose::RealityTcp).with(PlatformNetworkPurpose::FreedomTcp)
        .with(PlatformNetworkPurpose::VlessRawTcp).with(PlatformNetworkPurpose::DnsClassicUdp)
        .with(PlatformNetworkPurpose::DnsTcp))
}

fn ordinary_hello(server: SocketAddr) -> TcpStream {
    let mut socket = TcpStream::connect(server).unwrap();
    bounded(&socket);
    let mut roots = RootCertStore::empty();
    roots.add(CertificateDer::from(ORDINARY_ROOT)).unwrap();
    let config = rustls::ClientConfig::builder_with_provider(Arc::new(rustls::crypto::aws_lc_rs::default_provider()))
        .with_protocol_versions(&[&rustls::version::TLS13]).unwrap().with_root_certificates(roots).with_no_client_auth();
    let mut tls = rustls::ClientConnection::new(Arc::new(config),
        ServerName::try_from("www.microsoft.com").unwrap().to_owned()).unwrap();
    while tls.wants_write() { tls.write_tls(&mut socket).unwrap(); }
    socket
}

#[test]
fn reality_core_observation_platform_denial_prevents_target_connection() {
    let target = TcpListener::bind((Ipv4Addr::LOCALHOST,0)).unwrap();
    target.set_nonblocking(true).unwrap();
    let trace = Arc::new(ProtectionTrace {calls: std::sync::Mutex::new(Vec::new()), deny_observation: true});
    let plan = weneed_config_adapter::parse_native_config_json(&reality_server_json(
        free_port(),
        target.local_addr().unwrap(),
    ))
    .unwrap();
    let prepared = CoreInstanceBuilder::new(plan,NoLocalDns,FirstAddress,traced_platform(&trace),bounded_policy(2,2))
        .with_socks_execution_mode(CoreSocksExecutionMode::NativeVlessRawServerExperimental)
        .prepare().unwrap();
    assert!(trace.calls.lock().unwrap().is_empty());
    let core = prepared.start().unwrap();
    let control = core.control();
    // A real ordinary TLS ClientHello reaches the same observation dial as
    // an unauthenticated fallback candidate; policy denial must happen first.
    let socket = ordinary_hello(core.listener_addrs()[0]);
    let rejected = wait_for(&control, |s| s.handshake_failures == 1);
    assert_eq!(rejected.bridge_submitted,0);
    assert_eq!(*trace.calls.lock().unwrap(),vec![PlatformNetworkPurpose::RealityTcp]);
    assert!(matches!(target.accept(),Err(ref error) if error.kind()==std::io::ErrorKind::WouldBlock));
    drop(socket);
    shutdown(core,&control);
}

#[test]
fn reality_core_configured_domain_preserves_freedom_source_and_protection() {
    let observation = TcpListener::bind((Ipv4Addr::LOCALHOST,0)).unwrap();
    let observation_address = observation.local_addr().unwrap();
    let observation_owner = observation_peer(observation);
    let target = TcpListener::bind((Ipv4Addr::LOCALHOST,0)).unwrap();
    let destination = target.local_addr().unwrap();
    let target_owner = thread::spawn(move || {
        let mut socket = accept(&target);
        assert_eq!(socket.peer_addr().unwrap().ip(), IpAddr::V4(Ipv4Addr::new(127,0,0,2)));
        let mut data = Vec::new();
        socket.read_to_end(&mut data).unwrap();
        assert_eq!(data,b"fresh-business");
        socket.write_all(b"healthy-reply").unwrap();
        socket.shutdown(Shutdown::Write).unwrap();
    });
    let mut value: serde_json::Value = serde_json::from_str(&reality_server_json(free_port(),observation_address)).unwrap();
    value["dns"] = serde_json::json!({
        "resolvers": [{
            "tag": "hosts",
            "type": "hosts",
            "settings": {"entries": {"business.example.test": "127.0.0.1"}}
        }],
        "final": "hosts"
    });
    value["outbound"][0]["dial"] = serde_json::json!({
        "bindAddress4": "127.0.0.2",
        "domainResolver": "hosts"
    });
    let trace = Arc::new(ProtectionTrace {calls: std::sync::Mutex::new(Vec::new()),deny_observation: false});
    let prepared = ConfiguredCoreInstanceBuilder::new(weneed_config_adapter::parse_native_config_json(&value.to_string()).unwrap(),
        FirstAddress,traced_platform(&trace),bounded_policy(3,2))
        .with_socks_execution_mode(CoreSocksExecutionMode::NativeVlessRawServerExperimental).prepare().unwrap();
    assert!(trace.calls.lock().unwrap().is_empty());
    let core = prepared.start().unwrap();
    let control = core.control();
    exchange_to(client(core.listener_addrs()[0]),Destination {port: destination.port(),
        address: Address::Domain("business.example.test".to_owned())});
    target_owner.join().unwrap();
    observation_owner.join().unwrap();
    wait_for(&control,|s|s.sessions_completed==1);
    shutdown(core,&control);
    assert_eq!(*trace.calls.lock().unwrap(),vec![PlatformNetworkPurpose::RealityTcp,PlatformNetworkPurpose::FreedomTcp]);
}

#[test]
fn reality_core_pending_observation_isolated_from_healthy_and_stop() {
    let observation = TcpListener::bind((Ipv4Addr::LOCALHOST,0)).unwrap();
    let observation_address = observation.local_addr().unwrap();
    let parked_listener = observation.try_clone().unwrap();
    let (announced, accepted) = std::sync::mpsc::sync_channel(1);
    let parked = thread::spawn(move || {
        let mut socket = accept(&parked_listener);
        announced.send(()).unwrap();
        let mut client_hello = Vec::new();
        socket.read_to_end(&mut client_hello).unwrap();
        assert_ne!(client_hello, [] as [u8; 0]);
    });
    let core = start_core(observation_address,3,2);
    let control = core.control();
    let server = core.listener_addrs()[0];
    let slow = ordinary_hello(server);
    accepted.recv_timeout(Duration::from_secs(2)).unwrap();
    let observation_owner = observation_peer(observation);
    let (destination,target_owner) = target();
    exchange(client(server),destination);
    target_owner.join().unwrap();
    observation_owner.join().unwrap();
    let healthy = wait_for(&control,|s|s.sessions_completed==1);
    assert_eq!(healthy.handshakes,1);
    assert_eq!(healthy.handshake_failures,0);
    let done = shutdown(core,&control);
    assert_eq!((done.handshakes_cancelled,done.handshake_failures),(1,0));
    parked.join().unwrap();
    drop(slow);
}

#[test]
fn reality_core_mixed_plain_vision_selects_async_and_encryption_vision_also_selects_async() {
    let observation = TcpListener::bind((Ipv4Addr::LOCALHOST,0)).unwrap();
    observation.set_nonblocking(true).unwrap();
    for (mixed, encrypted) in [(false,false),(true,false),(false,true),(true,true)] {
        let mut config: serde_json::Value = serde_json::from_str(
            &reality_server_json(free_port(),observation.local_addr().unwrap())).unwrap();
        if mixed {
            config["inbound"][0]["settings"]["users"] = serde_json::json!([
                {"uuid": UUID},
                {"uuid": "00000000-0000-0000-0000-000000000002", "flow": "vision"}
            ]);
        }
        if encrypted {
            config["inbound"][0]["settings"]["decryption"] = serde_json::json!({
                "scheme": "mlkem768x25519plus",
                "mode": "random",
                "ticketSecs": {"min": 60, "max": 60},
                "padding": [{"probability": 100, "minBytes": 35, "maxBytes": 35}],
                "privateKeys": ["WlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlo"]
            });
        }
        let core = CoreInstanceBuilder::new(weneed_config_adapter::parse_native_config_json(&config.to_string()).unwrap(),
            NoLocalDns,FirstAddress,server_platform(),bounded_policy(3,2))
            .with_socks_execution_mode(CoreSocksExecutionMode::NativeVlessRawServerExperimental)
            .prepare().unwrap().start().unwrap();
        let control = core.control();
        // VLESS Encryption with any flow mix, including Vision+Encryption
        // and mixed users, selects the shared async engine.
        wait_for(&control, |s|s.reality.is_some());
        shutdown(core,&control);
    }
    assert!(matches!(observation.accept(),Err(ref error) if error.kind()==std::io::ErrorKind::WouldBlock));
}


