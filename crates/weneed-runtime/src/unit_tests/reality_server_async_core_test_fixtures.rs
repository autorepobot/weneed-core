// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

fn bounded_policy(active: usize, handshakes: usize) -> CoreHostPolicy {
    let poll = Duration::from_millis(5);
    let handshake = SocksHandshakePolicy::new(Duration::from_secs(10), poll).unwrap();
    let session = SocksSessionPolicy::new(handshake, Duration::from_secs(20), poll).unwrap();
    let listener = SocksListenerPolicy::new(handshakes, active, poll,
        Duration::from_secs(3), session).unwrap();
    CoreHostPolicy::new(1, listener, poll, poll, Duration::from_secs(5)).unwrap()
}

fn start_core(observation: SocketAddr, active: usize, handshakes: usize) -> CoreInstance {
    let plan = weneed_config_adapter::parse_native_config_json(&reality_server_json(
        free_port(),
        observation,
    ))
    .unwrap();
    CoreInstanceBuilder::new(plan, NoLocalDns, FirstAddress, server_platform(),
        bounded_policy(active, handshakes))
        .with_socks_execution_mode(CoreSocksExecutionMode::NativeVlessRawServerExperimental)
        .prepare().unwrap().start().unwrap()
}

fn wait_for(control: &CoreControl, predicate: impl Fn(&RawServerAsyncSnapshot) -> bool)
    -> RawServerAsyncSnapshot
{
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        let snapshot = control.native_vless_server_snapshot().expect("actual async engine");
        if predicate(&snapshot) { return snapshot; }
        assert!(Instant::now() < deadline, "Core observation deadline: {snapshot:?}");
        thread::sleep(Duration::from_millis(5));
    }
}

include!("core_host_reality_client_test_fixture.rs");

fn exchange(stream: RealityClientStream, destination: SocketAddr) {
    exchange_to(stream, Destination {port: destination.port(), address: Address::Ipv4(Ipv4Addr::LOCALHOST)});
}

struct OwnedVlessOutbound(weneed_config_adapter::CoreConfigPlan);

impl std::ops::Deref for OwnedVlessOutbound {
    type Target = weneed_config_adapter::VlessOutboundPlan;
    fn deref(&self) -> &Self::Target {
        match self.0.outbounds()[0].protocol() {
            weneed_config_adapter::OutboundProtocolPlan::Vless(plan) => plan,
            other => panic!("expected vless outbound, got {other:?}"),
        }
    }
}

fn native_vless_outbound(uuid: &str) -> OwnedVlessOutbound {
    let config = weneed_config_adapter::parse_native_config_json(&format!(
        r#"{{"general":{{"schema":{{"major":1,"minor":0}}}},"inbound":[{{"tag":"in","protocol":"socks","listen":{{"address":"127.0.0.1","port":1080}},"settings":{{"versions":["5"],"udpRelay":false}}}}],"outbound":[{{"tag":"out","protocol":"vless","server":{{"address":"127.0.0.1","port":1}},"settings":{{"uuid":"{uuid}"}}}}],"route":{{"final":"out"}}}}"#
    ))
    .unwrap();
    OwnedVlessOutbound(config)
}

fn exchange_to(stream: RealityClientStream, destination: Destination) {
    let plan = native_vless_outbound(UUID);
    let outbound = VlessOutboundRuntime::from_plan(&plan).unwrap();
    let mut body = outbound.send_request(stream, destination).unwrap().read_response().unwrap();
    body.write_all(b"fresh-business").unwrap();
    let mut stream = body.into_inner();
    stream.flush().unwrap();
    stream.close_write().unwrap();
    let mut received = Vec::new();
    stream.read_to_end(&mut received).unwrap();
    assert_eq!(received, b"healthy-reply");
}

fn target() -> (SocketAddr, JoinHandle<()>) {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST,0)).unwrap();
    let address = listener.local_addr().unwrap();
    let owner = thread::spawn(move || {
        let mut socket = accept(&listener);
        let mut received = Vec::new();
        socket.read_to_end(&mut received).unwrap();
        assert_eq!(received, b"fresh-business");
        socket.write_all(b"healthy-reply").unwrap();
        socket.shutdown(Shutdown::Write).unwrap();
    });
    (address, owner)
}

fn shutdown(core: CoreInstance, control: &CoreControl) -> RawServerAsyncSnapshot {
    let address = core.listener_addrs()[0];
    let report = core.shutdown().unwrap();
    assert!(report.cleanup_failures().is_empty(), "{report:?}");
    let snapshot = control.native_vless_server_snapshot().unwrap();
    assert_eq!(snapshot.tasks_started, snapshot.tasks_finished);
    assert_eq!(snapshot.tasks_started, snapshot.tasks_joined);
    assert_eq!((snapshot.active, snapshot.handshakes, snapshot.session_tasks, snapshot.raw_io), (0,0,0,0));
    assert_eq!((snapshot.reserved_active, snapshot.reserved_handshakes), (0,0));
    assert_eq!((snapshot.bridge_inflight, snapshot.bridge_queued, snapshot.bridge_active,
        snapshot.bridge_worker_alive), (0,0,0,0));
    let reality = snapshot.reality.as_ref().unwrap();
    let cpu = reality.cpu.as_ref().unwrap();
    assert_eq!((cpu.queued, cpu.active, cpu.inflight, cpu.worker_alive), (0,0,0,0));
    assert_eq!(cpu.submitted, cpu.finished);
    assert_eq!((reality.buffers.client_wire_bytes, reality.buffers.client_wire_capacity,
        reality.buffers.target_replay_bytes), (0,0,0));
    drop(TcpListener::bind(address).unwrap());
    snapshot
}

