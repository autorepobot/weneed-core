// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Real config/builder/dispatcher controls driven only through source notifications.
//! Loopback facts are injected; no host adapter, route or DNS setting is changed.
use super::*;
use std::sync::atomic::AtomicUsize;
use std::sync::mpsc;

const REALITY_DOMAIN: &str = "raw-reality-notification.invalid";

pub(super) struct EventSource {
    facts: Mutex<NetworkSourceSnapshot>,
    notifier: Mutex<Option<NetworkChangeNotifier>>,
    stops: AtomicUsize,
    reducer: Mutex<NetworkFactReducer>,
}

impl EventSource {
    pub(super) fn new(default: u64) -> Arc<Self> {
        Arc::new(Self {
            facts: Mutex::new(Self::facts(1, default, &[1, 2, 3], 1)),
            notifier: Mutex::new(None),
            stops: AtomicUsize::new(0),
            reducer: Mutex::new(NetworkFactReducer::default()),
        })
    }

    fn facts(sequence: u64, default: u64, paths: &[u64], view: u64) -> NetworkSourceSnapshot {
        NetworkSourceSnapshot {
            source_epoch: 1,
            accepted_sequence: sequence,
            default_ipv4: Some(PathId(default)),
            paths: paths
                .iter()
                .map(|id| {
                    NetworkPath::new(
                        PathId(*id),
                        Some(IpAddr::V4(Ipv4Addr::new(
                            127,
                            0,
                            0,
                            u8::try_from(*id).unwrap(),
                        ))),
                    )
                })
                .collect(),
            resolver_view: view,
        }
    }

    pub(super) fn emit(
        &self,
        authority: &NetworkAuthority,
        default: u64,
        paths: &[u64],
        view: u64,
    ) {
        let sequence = {
            let mut facts = self.facts.lock().unwrap();
            let sequence = facts.accepted_sequence + 1;
            *facts = Self::facts(sequence, default, paths, view);
            sequence
        };
        self.publish(authority, sequence);
        assert_eq!(
            authority.begin_candidate().unwrap().path().id,
            PathId(default)
        );
        eprintln!(
            "CORE_NOTIFICATION sequence={sequence} default={default} paths={paths:?} resolver={view} authority={:?}",
            authority.snapshot()
        );
    }

    pub(super) fn emit_addresses(&self, authority: &NetworkAuthority, addresses: &[u8]) {
        let (selected, additional) = addresses.split_first().unwrap();
        let address = |octet| IpAddr::V4(Ipv4Addr::new(127, 0, 0, octet));
        let sequence = {
            let mut facts = self.facts.lock().unwrap();
            let default = facts.default_ipv4.unwrap();
            let path = facts
                .paths
                .iter_mut()
                .find(|path| path.id == default)
                .unwrap();
            *path = NetworkPath::new(default, Some(address(*selected)))
                .with_additional_local_addresses(
                    additional.iter().map(|octet| address(*octet)).collect(),
                );
            facts.accepted_sequence += 1;
            facts.accepted_sequence
        };
        self.publish(authority, sequence);
    }

    fn publish(&self, authority: &NetworkAuthority, sequence: u64) {
        self.notifier.lock().unwrap().as_ref().unwrap().notify();
        let until = Instant::now() + BOUND;
        while authority.snapshot().accepted_sequence < sequence {
            assert!(
                Instant::now() < until,
                "notification did not reach authority: {:?}",
                authority.snapshot()
            );
            thread::sleep(Duration::from_millis(2));
        }
    }
}

impl NetworkSource for EventSource {
    fn snapshot(&self) -> Result<NetworkSourceSnapshot, NetworkSourceError> {
        self.reconcile(false)
    }
    fn stop(&self) {
        self.stops.fetch_add(1, Ordering::AcqRel);
    }
}

impl NetworkChangeSource for EventSource {
    fn register(&self, notifier: NetworkChangeNotifier) -> Result<(), NetworkSourceError> {
        *self.notifier.lock().unwrap() = Some(notifier);
        Ok(())
    }
    fn reconcile(
        &self,
        require_complete: bool,
    ) -> Result<NetworkSourceSnapshot, NetworkSourceError> {
        let observation =
            crate::network_notification_test_source::observation(&self.facts.lock().unwrap());
        self.reducer
            .lock()
            .unwrap()
            .apply(observation, require_complete)
    }
}

struct LocalDns;
impl Resolver for LocalDns {
    fn lookup(&self, _: &DomainName, _: ResolveQuery) -> Result<Vec<IpAddr>, ResolveError> {
        Ok(vec![IpAddr::V4(Ipv4Addr::LOCALHOST)])
    }
}

fn connect_domain(address: SocketAddr, target: SocketAddr, domain: &str) -> TcpStream {
    let mut socket = TcpStream::connect_timeout(&address, BOUND).unwrap();
    bounded(&socket);
    socket.write_all(&[5, 1, 0]).unwrap();
    let mut method = [0; 2];
    socket.read_exact(&mut method).unwrap();
    assert_eq!(method, [5, 0]);
    let mut request = vec![5, 1, 0, 3, u8::try_from(domain.len()).unwrap()];
    request.extend_from_slice(domain.as_bytes());
    request.extend_from_slice(&target.port().to_be_bytes());
    socket.write_all(&request).unwrap();
    let mut header = [0; 4];
    socket.read_exact(&mut header).unwrap();
    assert_eq!(&header[..3], &[5, 0, 0], "SOCKS failure: {header:?}");
    assert_eq!(header[3], 1);
    socket.read_exact(&mut [0; 6]).unwrap();
    socket
}

fn echo(socket: &mut TcpStream, bytes: &[u8]) {
    socket.write_all(bytes).unwrap();
    let mut reply = vec![0; bytes.len()];
    socket.read_exact(&mut reply).unwrap();
    assert_eq!(reply, bytes);
}

fn terminal(result: std::io::Result<usize>) {
    match result {
        Ok(0) => {}
        Err(error)
            if matches!(
                error.kind(),
                std::io::ErrorKind::ConnectionReset
                    | std::io::ErrorKind::ConnectionAborted
                    | std::io::ErrorKind::BrokenPipe
                    | std::io::ErrorKind::UnexpectedEof
                    | std::io::ErrorKind::NotConnected
            ) => {}
        other => panic!("expected actual disconnect, excluding timeout/payload: {other:?}"),
    }
}

fn echo_target(reverse_after_eof: bool) -> (Target, mpsc::Receiver<IpAddr>, mpsc::Receiver<()>) {
    let (peer_tx, peer) = mpsc::sync_channel(1);
    let (closed_tx, closed) = mpsc::sync_channel(1);
    let target = Target::script(move |mut socket| {
        let _ = peer_tx.send(socket.peer_addr().unwrap().ip());
        let mut bytes = [0; 64];
        loop {
            match socket.read(&mut bytes) {
                Ok(0) => break,
                Ok(count) => {
                    if socket.write_all(&bytes[..count]).is_err() {
                        break;
                    }
                }
                Err(error) => {
                    terminal(Err(error));
                    break;
                }
            }
        }
        let _ = closed_tx.send(());
        // Reverse data after upload EOF exercises protocol-specific half-close.
        if reverse_after_eof {
            let _ = socket.write_all(b"tail");
        }
        let _ = socket.shutdown(Shutdown::Write);
    });
    (target, peer, closed)
}

fn finish_echo(mut socket: TcpStream, closed: &mpsc::Receiver<()>, target: Target) {
    echo(&mut socket, b"after-transition");
    socket.shutdown(Shutdown::Write).unwrap();
    let mut tail = Vec::new();
    socket.read_to_end(&mut tail).unwrap();
    assert_eq!(tail, b"tail");
    closed.recv_timeout(BOUND).unwrap();
    target.join();
}

/// Transparent loopback observation: production Core peers still perform every
/// REALITY/VLESS/H2 operation; this bridge only records the physical source IP.
pub(super) struct SourceProbe {
    address: SocketAddr,
    peers: mpsc::Receiver<IpAddr>,
    stop: Arc<AtomicBool>,
    sockets: Arc<Mutex<Vec<TcpStream>>>,
    owner: Option<JoinHandle<()>>,
}

impl SourceProbe {
    pub(super) fn start(server: SocketAddr) -> Self {
        let listener = reservation();
        let address = listener.local_addr().unwrap();
        listener.set_nonblocking(true).unwrap();
        let (peers_tx, peers) = mpsc::sync_channel(2);
        let stop = Arc::new(AtomicBool::new(false));
        let sockets = Arc::new(Mutex::new(Vec::new()));
        let stopped = stop.clone();
        let active = sockets.clone();
        let owner = thread::spawn(move || {
            let mut connections = Vec::new();
            while !stopped.load(Ordering::Acquire) {
                let (mut client, peer) = match listener.accept() {
                    Ok(accepted) => accepted,
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(2));
                        continue;
                    }
                    Err(error) => panic!("source probe accept: {error}"),
                };
                let mut upstream = TcpStream::connect_timeout(&server, BOUND).unwrap();
                bounded(&client);
                bounded(&upstream);
                active
                    .lock()
                    .unwrap()
                    .extend([client.try_clone().unwrap(), upstream.try_clone().unwrap()]);
                let _ = peers_tx.send(peer.ip());
                connections.push(thread::spawn(move || {
                    let mut upload = client.try_clone().unwrap();
                    let mut upstream_write = upstream.try_clone().unwrap();
                    let upload_owner = thread::spawn(move || {
                        let _ = std::io::copy(&mut upload, &mut upstream_write);
                        let _ = upstream_write.shutdown(Shutdown::Write);
                    });
                    let _ = std::io::copy(&mut upstream, &mut client);
                    let _ = client.shutdown(Shutdown::Write);
                    upload_owner.join().unwrap();
                }));
                if connections.len() == 2 {
                    break;
                }
            }
            for connection in connections {
                connection.join().unwrap();
            }
        });
        Self {
            address,
            peers,
            stop,
            sockets,
            owner: Some(owner),
        }
    }

    pub(super) fn address(&self) -> SocketAddr {
        self.address
    }

    pub(super) fn selected(&self, octet: u8) {
        assert_eq!(
            self.peers.recv_timeout(BOUND).unwrap(),
            IpAddr::V4(Ipv4Addr::new(127, 0, 0, octet))
        );
        eprintln!(
            "CORE_PHYSICAL_SOURCE protocol_probe={} selected=127.0.0.{octet}",
            self.address
        );
    }
}

impl Drop for SourceProbe {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        for socket in &*self.sockets.lock().unwrap() {
            let _ = socket.shutdown(Shutdown::Both);
        }
        if let Some(owner) = self.owner.take() {
            let _ = owner.join();
        }
    }
}

fn source_client(
    value: &Value,
    source: Arc<EventSource>,
    secure: bool,
) -> (CoreInstance, NetworkAuthority) {
    let builder = CoreInstanceBuilder::new(
        parse_native_config_json(&value.to_string()).unwrap(),
        LocalDns,
        FirstAddress,
        platform(),
        policy().with_grpc(GrpcCorePolicy {
            max_connections: 4,
            ..policy().grpc()
        }),
    )
    .with_network_notifications(source);
    let prepared = if secure {
        builder.with_vless_client(core_security()).prepare()
    } else {
        builder.prepare()
    }
    .unwrap();
    let authority = prepared.network_authority();
    let core = prepared.start().unwrap();
    assert_eq!(authority.snapshot().accepted_sequence, 1);
    (core, authority)
}

#[test]
fn notification_direct_same_interface_retires_only_removed_source_address() {
    let held_listener = reservation();
    let address = held_listener.local_addr().unwrap();
    let value = json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "inbound": [{"tag": "local", "protocol": "socks", "listen": {"address": "127.0.0.1", "port": address.port()}, "settings": {"versions": ["5"], "udpRelay": false}}],
        "outbound": [{"tag": "direct", "protocol": "direct"}],
        "route": {"final": "direct"}
    });
    let source = EventSource::new(2);
    *source.facts.lock().unwrap() = EventSource::facts(1, 2, &[2, 3], 1);
    drop(held_listener);
    let (client, authority) = source_client(&value, source.clone(), false);
    let (old_target, old_peer, old_closed) = echo_target(false);
    let mut old = connect_domain(address, old_target.address, TARGET_DOMAIN);
    echo(&mut old, b"old-address");
    assert_eq!(
        old_peer.recv_timeout(BOUND).unwrap(),
        IpAddr::V4(Ipv4Addr::new(127, 0, 0, 2))
    );

    let other_reservation = reservation();
    let other_address = other_reservation.local_addr().unwrap();
    let mut other_value = value;
    other_value["inbound"][0]["listen"]["port"] = json!(other_address.port());
    let other_source = EventSource::new(3);
    drop(other_reservation);
    let (other, other_authority) = source_client(&other_value, other_source, false);
    let (other_target, _, other_closed) = echo_target(true);
    let mut other_stream = connect_domain(other_address, other_target.address, TARGET_DOMAIN);
    echo(&mut other_stream, b"other-instance");

    source.emit_addresses(&authority, &[1, 2]);
    assert_eq!(authority.begin_candidate().unwrap().path().id, PathId(2));
    echo(&mut old, b"unselected-valid-address-survives");
    let (new_target, new_peer, new_closed) = echo_target(true);
    let mut new = connect_domain(address, new_target.address, TARGET_DOMAIN);
    echo(&mut new, b"new-selected-address");
    assert_eq!(
        new_peer.recv_timeout(BOUND).unwrap(),
        IpAddr::V4(Ipv4Addr::LOCALHOST)
    );

    source.emit_addresses(&authority, &[1]);
    terminal(old.read(&mut [0; 1]));
    old_closed.recv_timeout(BOUND).unwrap();
    old_target.join();
    echo(&mut other_stream, b"other-instance-after-address-removal");
    finish_echo(new, &new_closed, new_target);
    let report = client.shutdown().unwrap();
    assert!(report.cleanup_failures().is_empty(), "{report:?}");
    assert!(authority.snapshot().stopped);
    assert_eq!(source.stops.load(Ordering::Acquire), 1);
    assert!(!other_authority.snapshot().stopped);
    finish_echo(other_stream, &other_closed, other_target);
    other.shutdown().unwrap();
}

#[test]
fn notification_direct_core_retains_valid_old_flow_invalidates_only_removed_path_and_isolates_instances()
 {
    let held_listener = reservation();
    let address = held_listener.local_addr().unwrap();
    let value = json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "inbound": [{"tag": "local", "protocol": "socks", "listen": {"address": "127.0.0.1", "port": address.port()}, "settings": {"versions": ["5"], "udpRelay": false}}],
        "outbound": [{"tag": "direct", "protocol": "direct"}],
        "route": {"final": "direct"}
    });
    let source = EventSource::new(1);
    drop(held_listener);
    let (client, authority) = source_client(&value, source.clone(), false);
    let (old_target, old_peer, old_closed) = echo_target(false);
    let mut old = connect_domain(address, old_target.address, TARGET_DOMAIN);
    echo(&mut old, b"before");
    assert_eq!(
        old_peer.recv_timeout(BOUND).unwrap(),
        IpAddr::V4(Ipv4Addr::LOCALHOST)
    );
    source.emit(&authority, 2, &[1, 2, 3], 1);
    echo(&mut old, b"valid-old-path-survives");
    let (new_target, new_peer, new_closed) = echo_target(true);
    let mut new = connect_domain(address, new_target.address, TARGET_DOMAIN);
    echo(&mut new, b"new-path");
    assert_eq!(
        new_peer.recv_timeout(BOUND).unwrap(),
        IpAddr::V4(Ipv4Addr::new(127, 0, 0, 2))
    );

    let other_reservation = reservation();
    let other_address = other_reservation.local_addr().unwrap();
    let mut other_value = value;
    other_value["inbound"][0]["listen"]["port"] = json!(other_address.port());
    let other_source = EventSource::new(3);
    drop(other_reservation);
    let (other, other_authority) = source_client(&other_value, other_source.clone(), false);
    let (other_target, other_peer, other_closed) = echo_target(true);
    let mut other_stream = connect_domain(other_address, other_target.address, TARGET_DOMAIN);
    echo(&mut other_stream, b"isolated");
    assert_eq!(
        other_peer.recv_timeout(BOUND).unwrap(),
        IpAddr::V4(Ipv4Addr::new(127, 0, 0, 3))
    );

    let scope = authority.resolver_scope();
    source.emit(&authority, 2, &[1, 2, 3], 1);
    assert_eq!(
        authority.resolver_scope(),
        scope,
        "no-fact-change refresh changed generations"
    );
    source.emit(&authority, 2, &[2, 3], 1);
    terminal(old.read(&mut [0; 1]));
    old_closed.recv_timeout(BOUND).unwrap();
    old_target.join();
    finish_echo(new, &new_closed, new_target);
    let report = client.shutdown().unwrap();
    assert!(report.cleanup_failures().is_empty(), "{report:?}");
    assert!(authority.snapshot().stopped);
    assert_eq!(source.stops.load(Ordering::Acquire), 1);
    echo(&mut other_stream, b"survives-other-core-stop");
    finish_echo(other_stream, &other_closed, other_target);
    assert!(!other_authority.snapshot().stopped);
    other.shutdown().unwrap();
    assert_eq!(other_source.stops.load(Ordering::Acquire), 1);
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "one actual Core keeps the selected raw REALITY and gRPC owners alive across the same source transitions"
)]
fn notification_same_core_raw_reality_and_grpc_preserve_old_flows_reuse_parent_and_reset_affected_paths()
 {
    let assets = Assets::new(Outer::Reality);
    let cell = Cell::new(Outer::Reality, 0);
    let raw_reservation = reservation();
    let raw_address = raw_reservation.local_addr().unwrap();
    let mut raw_server_value = server_value(raw_address);
    raw_server_value["inbound"][0]["transport"] = json!({"type": "tcp"});
    assets.stream(&mut raw_server_value["inbound"][0], cell, true);
    raw_server_value["dns"]["resolvers"][0]["settings"]["entries"][REALITY_DOMAIN] =
        json!("127.0.0.1");
    raw_server_value["route"]["rules"][0]["when"]["domain"] = json!([
        TARGET_DOMAIN,
        REALITY_DOMAIN
    ]);
    let raw_prepared = ConfiguredCoreInstanceBuilder::new(
        parse_native_config_json(&raw_server_value.to_string()).unwrap(),
        FirstAddress,
        platform(),
        policy(),
    )
    .with_socks_execution_mode(CoreSocksExecutionMode::NativeVlessRawServerExperimental)
    .prepare()
    .unwrap();
    drop(raw_reservation);
    let raw_server = raw_prepared.start().unwrap();
    let grpc_reservation = reservation();
    let grpc_address = grpc_reservation.local_addr().unwrap();
    let grpc_server = start_server(&server_value(grpc_address), grpc_reservation);
    let raw_probe = SourceProbe::start(raw_address);
    let grpc_probe = SourceProbe::start(grpc_address);
    let client_reservation = reservation();
    let address = client_reservation.local_addr().unwrap();
    let mut value = client_value(address, grpc_probe.address, false);
    let mut raw_outbound = value["outbound"][0].clone();
    raw_outbound["tag"] = json!("raw-reality");
    raw_outbound["server"]["port"] = json!(raw_probe.address.port());
    raw_outbound["transport"] = json!({"type": "tcp"});
    assets.stream(&mut raw_outbound, cell, false);
    value["outbound"]
        .as_array_mut()
        .unwrap()
        .push(raw_outbound);
    value["route"]["rules"].as_array_mut().unwrap().insert(
        0,
        json!({"when": {"domain": [REALITY_DOMAIN]}, "action": {"type": "route", "outbound": "raw-reality"}}),
    );
    let source = EventSource::new(1);
    drop(client_reservation);
    let (client, authority) = source_client(&value, source.clone(), true);
    let (grpc_old_target, _, grpc_old_closed) = echo_target(false);
    let (raw_old_target, _, raw_old_closed) = echo_target(false);
    let mut grpc_old = connect_domain(address, grpc_old_target.address, TARGET_DOMAIN);
    let mut raw_old = connect_domain(address, raw_old_target.address, REALITY_DOMAIN);
    echo(&mut grpc_old, b"grpc-before");
    echo(&mut raw_old, b"reality-before");
    grpc_probe.selected(1);
    raw_probe.selected(1);
    source.emit(&authority, 2, &[1, 2, 3], 1);
    echo(&mut grpc_old, b"grpc-A-valid");
    echo(&mut raw_old, b"reality-A-valid");
    let (grpc_new_target, _, grpc_new_closed) = echo_target(true);
    let (raw_new_target, _, raw_new_closed) = echo_target(true);
    let mut grpc_new = connect_domain(address, grpc_new_target.address, TARGET_DOMAIN);
    let mut raw_new = connect_domain(address, raw_new_target.address, REALITY_DOMAIN);
    echo(&mut grpc_new, b"grpc-B");
    echo(&mut raw_new, b"reality-B");
    grpc_probe.selected(2);
    raw_probe.selected(2);
    assert_eq!(
        client
            .control()
            .native_raw_socks_snapshot()
            .unwrap()
            .grpc
            .unwrap()
            .h2_connections_created,
        2
    );
    let scope = authority.resolver_scope();
    source.emit(&authority, 2, &[1, 2, 3], 1);
    assert_eq!(authority.resolver_scope(), scope);
    let reused = Target::after_upload_eof(payload(70_003, 29), payload(79_111, 30));
    exchange(address, reused.address, 29);
    reused.join();
    assert_eq!(
        client
            .control()
            .native_raw_socks_snapshot()
            .unwrap()
            .grpc
            .unwrap()
            .h2_connections_created,
        2,
        "unchanged notification lost parent reuse"
    );

    source.emit(&authority, 2, &[2, 3], 1);
    terminal(grpc_old.read(&mut [0; 1]));
    terminal(raw_old.read(&mut [0; 1]));
    grpc_old_closed.recv_timeout(BOUND).unwrap();
    raw_old_closed.recv_timeout(BOUND).unwrap();
    grpc_old_target.join();
    raw_old_target.join();
    finish_echo(grpc_new, &grpc_new_closed, grpc_new_target);
    finish_echo(raw_new, &raw_new_closed, raw_new_target);
    drop((grpc_old, raw_old));
    let control = client.control();
    wait_client(&control, 5);
    let report = client.shutdown().unwrap();
    assert!(report.cleanup_failures().is_empty(), "{report:?}");
    let raw = report.native_raw_socks().unwrap();
    assert!(raw.resource_cleanup_clean, "{raw:?}");
    let grpc = raw.snapshot.grpc.unwrap();
    assert_eq!(grpc.physical_connections, 0);
    assert_eq!(grpc.parent_tasks_started, grpc.parent_tasks_joined);
    assert_eq!(grpc.active_streams, 0);
    let records = control.drain_native_raw_socks_sessions();
    assert_eq!(records.len(), 5);
    let successful_grpc = records
        .iter()
        .filter(|r| {
            matches!(
                r.report.upload_end,
                Some(VlessRawUploadEnd::GrpcRequestEndStream { .. })
            ) && r.report.result == Ok(AsyncRawSocksSessionTermination::DirectionsClosed)
        })
        .count();
    assert_eq!(
        successful_grpc, 2,
        "healthy RPC half-close/trailers changed: {records:?}"
    );
    assert_eq!(
        records
            .iter()
            .filter(|r| r.report.io.security == Some(VlessRawSecurity::Reality)
                && r.report.io.authenticated_at.is_some())
            .count(),
        2
    );
    eprintln!("NOTIFICATION_SAME_CORE_TERMINAL grpc={grpc:?} records={records:?}");
    assert!(authority.snapshot().stopped);
    assert_eq!(source.stops.load(Ordering::Acquire), 1);
    let raw_report = raw_server.shutdown().unwrap();
    assert!(raw_report.cleanup_failures().is_empty(), "{raw_report:?}");
    finish_server(grpc_server, 3, 2);
}

struct HeldPhysicalDns {
    started: mpsc::SyncSender<()>,
    release: Mutex<Option<mpsc::Receiver<()>>>,
}

impl Resolver for HeldPhysicalDns {
    fn lookup(&self, name: &DomainName, _: ResolveQuery) -> Result<Vec<IpAddr>, ResolveError> {
        assert_eq!(name.as_str(), "node.notification.invalid");
        let held = self.release.lock().unwrap().take();
        if let Some(held) = held {
            self.started.send(()).unwrap();
            held.recv_timeout(BOUND).unwrap();
        }
        Ok(vec![IpAddr::V4(Ipv4Addr::LOCALHOST)])
    }
}

#[test]
fn notification_dns_only_change_rejects_old_physical_answer_at_actual_core_and_recovers() {
    let server_reservation = reservation();
    let server_address = server_reservation.local_addr().unwrap();
    let server = start_server(&server_value(server_address), server_reservation);
    let held_listener = reservation();
    let address = held_listener.local_addr().unwrap();
    let mut value = client_value(address, server_address, false);
    value["outbound"][0]["server"]["address"] = json!("node.notification.invalid");
    let (started_tx, started) = mpsc::sync_channel(1);
    let (release, held) = mpsc::sync_channel(1);
    let source = EventSource::new(1);
    let prepared = CoreInstanceBuilder::new(
        parse_native_config_json(&value.to_string()).unwrap(),
        HeldPhysicalDns {
            started: started_tx,
            release: Mutex::new(Some(held)),
        },
        FirstAddress,
        platform(),
        policy(),
    )
    .with_network_notifications(source.clone())
    .prepare()
    .unwrap();
    let authority = prepared.network_authority();
    drop(held_listener);
    let client = prepared.start().unwrap();
    let rejected = thread::spawn(move || {
        let mut socket = TcpStream::connect_timeout(&address, BOUND).unwrap();
        bounded(&socket);
        socket.write_all(&[5, 1, 0]).unwrap();
        let mut method = [0; 2];
        socket.read_exact(&mut method).unwrap();
        assert_eq!(method, [5, 0]);
        let mut request = vec![5, 1, 0, 3, u8::try_from(TARGET_DOMAIN.len()).unwrap()];
        request.extend_from_slice(TARGET_DOMAIN.as_bytes());
        request.extend_from_slice(&9_u16.to_be_bytes());
        socket.write_all(&request).unwrap();
        let mut reply = [0; 4];
        socket.read_exact(&mut reply).unwrap();
        assert_eq!(reply[0], 5);
        assert_ne!(reply[1], 0, "stale physical answer admitted SOCKS business");
        reply
    });
    started.recv_timeout(BOUND).unwrap();
    let before = authority.snapshot();
    source.emit(&authority, 1, &[1, 2, 3], 2);
    let after = authority.snapshot();
    assert_eq!(before.path_version, after.path_version);
    assert_eq!(before.selection_version, after.selection_version);
    assert!(after.resolver_version > before.resolver_version);
    release.send(()).unwrap();
    let rejection = rejected.join().unwrap();
    wait_client(&client.control(), 1);
    assert_eq!(
        client
            .control()
            .native_raw_socks_snapshot()
            .unwrap()
            .grpc
            .unwrap()
            .h2_connections_created,
        0,
        "stale DNS result reached physical H2 publication"
    );
    assert_eq!(
        server
            .control()
            .native_vless_server_snapshot()
            .unwrap()
            .accepted,
        0
    );
    let target = Target::after_upload_eof(payload(70_003, 59), payload(79_111, 60));
    exchange(client.listener_addrs()[0], target.address, 59);
    target.join();
    let control = client.control();
    wait_client(&control, 2);
    let report = client.shutdown().unwrap();
    assert!(report.cleanup_failures().is_empty(), "{report:?}");
    let records = control.drain_native_raw_socks_sessions();
    assert_eq!(records.len(), 2);
    assert_eq!(
        records
            .iter()
            .filter(|r| r.report.result == Ok(AsyncRawSocksSessionTermination::DirectionsClosed))
            .count(),
        1
    );
    eprintln!("NOTIFICATION_DNS_STALE rejection={rejection:?} records={records:?}");
    finish_server(server, 1, 1);
}
