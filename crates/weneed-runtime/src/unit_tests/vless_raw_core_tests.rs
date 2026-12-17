// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Native raw Core whitebox fault controls; public socket controls use a separate test target.
use crate::{
    AllowAllSocketPolicy, CoreHostPolicy, CoreInstance, CoreInstanceBuilder, PlatformNetwork, PlatformNetworkCoverage, PlatformNetworkPurpose, PreparedCorePlan, SocksHandshakePolicy, SocksListenerPolicy, SocksSessionPolicy, VlessInboundRuntime,
};
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, Shutdown, SocketAddr, TcpListener, TcpStream};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};
use weneed_config_adapter::{CoreConfigPlan, parse_native_config_json};
use weneed_routing_core::{DomainName, FirstAddress, ResolveError, ResolveQuery, Resolver};

const UUID: &str = "00000000-0000-0000-0000-000000000001";
const BOUND: Duration = Duration::from_secs(15);
struct NoLocalDns;
impl Resolver for NoLocalDns {
    fn lookup(&self, _: &DomainName, _: ResolveQuery) -> Result<Vec<IpAddr>, ResolveError> {
        panic!("raw domain forwarding must not call local resolver");
    }
}

fn policy() -> CoreHostPolicy {
    let poll = Duration::from_millis(10);
    let handshake = SocksHandshakePolicy::new(Duration::from_secs(10), poll).unwrap();
    let session = SocksSessionPolicy::new(handshake, Duration::from_secs(30), poll).unwrap();
    let listener =
        SocksListenerPolicy::new(2048, 2048, poll, Duration::from_secs(8), session).unwrap();
    CoreHostPolicy::new(1, listener, poll, poll, Duration::from_secs(15))
        .and_then(|policy| {
            policy.with_session_record_capacity(CoreHostPolicy::MAX_SESSION_RECORD_CAPACITY)
        })
        .unwrap()
}

fn config(socks: SocketAddr, server: SocketAddr, network: &str) -> CoreConfigPlan {
    parse_native_config_json(&config_value(socks, server, network).to_string()).unwrap()
}

fn config_value(socks: SocketAddr, server: SocketAddr, network: &str) -> serde_json::Value {
    let transport = if network == "raw" { "tcp" } else { network };
    serde_json::json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "inbound": [{
            "tag": "local",
            "protocol": "socks",
            "listen": {"address": socks.ip().to_string(), "port": socks.port()},
            "settings": {"versions": ["5"], "udpRelay": false}
        }],
        "outbound": [{
            "tag": "raw",
            "protocol": "vless",
            "server": {"address": server.ip().to_string(), "port": server.port()},
            "settings": {"uuid": UUID},
            "transport": {"type": transport},
            "security": {"type": "none"}
        }],
        "route": {"rules": [], "final": "raw"}
    })
}

fn prepare_plan(plan: CoreConfigPlan) -> PreparedCorePlan {
    let platform = PlatformNetwork::new(
        Arc::new(AllowAllSocketPolicy),
        PlatformNetworkCoverage::none().with(PlatformNetworkPurpose::VlessRawTcp),
    );
    CoreInstanceBuilder::new(plan, NoLocalDns, FirstAddress, platform, policy())
        .prepare()
        .unwrap()
}

fn bounded(socket: &TcpStream) {
    socket.set_nonblocking(false).unwrap();
    socket.set_read_timeout(Some(BOUND)).unwrap();
    socket.set_write_timeout(Some(BOUND)).unwrap();
}

fn accept(listener: &TcpListener) -> TcpStream {
    listener.set_nonblocking(true).unwrap();
    let deadline = Instant::now() + BOUND;
    loop {
        match listener.accept() {
            Ok((s, _)) => {
                bounded(&s);
                return s;
            }
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                assert!(Instant::now() < deadline, "fixture accept deadline");
                thread::sleep(Duration::from_millis(5));
            }
            Err(e) => panic!("fixture accept: {e}"),
        }
    }
}

fn inbound() -> VlessInboundRuntime {
    let plan = parse_native_config_json(&format!(
        r#"{{"general":{{"schema":{{"major":1,"minor":0}}}},"inbound":[{{"tag":"peer","protocol":"vless","listen":{{"address":"127.0.0.1","port":1}},"settings":{{"users":[{{"uuid":"{UUID}"}}]}},"transport":{{"type":"tcp"}},"security":{{"type":"none"}}}}],"outbound":[{{"tag":"direct","protocol":"direct"}}],"route":{{"rules":[],"final":"direct"}}}}"#
    ))
    .unwrap();
    VlessInboundRuntime::from_plan(plan.inbounds()[0].vless().unwrap()).unwrap()
}

fn socks(core: &CoreInstance, target: SocketAddr, domain: bool, pipeline: &[u8]) -> TcpStream {
    let mut socket = TcpStream::connect_timeout(&core.listener_addrs()[0], BOUND).unwrap();
    bounded(&socket);
    socket.write_all(&[5, 1, 0]).unwrap();
    let mut method = [0; 2];
    socket.read_exact(&mut method).unwrap();
    assert_eq!(method, [5, 0]);
    let mut request = vec![5, 1, 0];
    if domain {
        request.extend_from_slice(&[3, 15]);
        request.extend_from_slice(b"Target.Raw.Test");
    } else {
        request.extend_from_slice(&[1, 127, 0, 0, 1]);
    }
    request.extend_from_slice(&target.port().to_be_bytes());
    request.extend_from_slice(pipeline);
    socket.write_all(&request).unwrap();
    let mut reply = [0; 10];
    socket.read_exact(&mut reply).unwrap();
    assert_eq!(&reply[..4], &[5, 0, 0, 1]);
    socket
}

#[test]
fn raw_core_startup_panics_recover_each_acquired_owner() {
    use crate::core_host_raw_native::RawCoreTestFault;
    for fault in [
        RawCoreTestFault::AfterRuntime,
        RawCoreTestFault::AfterAuth,
        RawCoreTestFault::AfterBind,
        RawCoreTestFault::AfterListeners,
    ] {
        let reservation = crate::test_ports::reserve_v4_tcp().unwrap();
        let addr = reservation.local_addr().unwrap();
        let mut value = config_value(addr, addr, "raw");
        value["inbound"][0]["settings"] = serde_json::json!({
            "versions": ["5"],
            "udpRelay": false,
            "users": [{"username": "u", "password": "p"}]
        });
        let prepared = prepare_plan(parse_native_config_json(&value.to_string()).unwrap())
            .with_native_raw_test_fault(fault);
        drop(reservation);
        let error = prepared.start().expect_err("controlled startup fault");
        let raw = error.report().native_raw_socks().unwrap();
        assert!(raw.resource_cleanup_clean, "{raw:?}");
        assert_eq!(raw.snapshot.owner_panics, 1);
        assert_eq!(raw.snapshot.worker_threads, 0);
        assert_eq!(raw.snapshot.auth.worker_alive, 0);
        assert!(!raw.clean);
        assert!(TcpListener::bind(addr).is_ok());
    }
}

#[test]
fn raw_core_supervisor_start_failure_rolls_back_native_owner() {
    let reservation = crate::test_ports::reserve_v4_tcp().unwrap();
    let addr = reservation.local_addr().unwrap();
    let prepared = prepare_plan(config(addr, addr, "raw"));
    drop(reservation);
    let error = prepared
        .start_with_test_supervisor_failure()
        .expect_err("controlled supervisor failure");
    let raw = error.report().native_raw_socks().unwrap();
    assert!(raw.resource_cleanup_clean, "{raw:?}");
    assert_eq!(raw.snapshot.worker_threads, 0);
    assert!(TcpListener::bind(addr).is_ok());
}

#[test]
fn raw_core_session_panic_releases_lease_and_other_session_completes() {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let reservation = crate::test_ports::reserve_v4_tcp().unwrap();
    let prepared = prepare_plan(config(
        reservation.local_addr().unwrap(),
        listener.local_addr().unwrap(),
        "raw",
    ))
    .with_native_raw_test_fault(crate::core_host_raw_native::RawCoreTestFault::SessionPanic(
        1,
    ));
    drop(reservation);
    let core = prepared.start().unwrap();
    let control = core.control();
    let first = TcpStream::connect(core.listener_addrs()[0]).unwrap();
    bounded(&first);
    let deadline = Instant::now() + BOUND;
    while control.native_raw_socks_snapshot().unwrap().tasks_joined < 1 {
        assert!(Instant::now() < deadline);
        thread::sleep(Duration::from_millis(5));
    }
    drop(first);
    let peer = thread::spawn(move || {
        let mut stream = inbound()
            .accept(accept(&listener))
            .unwrap()
            .send_response()
            .unwrap();
        let mut request = Vec::new();
        stream.read_to_end(&mut request).unwrap();
        assert_eq!(request, b"after-panic");
        stream.write_all(b"ok").unwrap();
    });
    let mut socket = socks(
        &core,
        SocketAddr::from((Ipv4Addr::LOCALHOST, 4321)),
        false,
        b"after-panic",
    );
    socket.shutdown(Shutdown::Write).unwrap();
    let mut bytes = Vec::new();
    socket.read_to_end(&mut bytes).unwrap();
    assert_eq!(bytes, b"ok");
    drop(socket);
    peer.join().unwrap();
    while control.native_raw_socks_snapshot().unwrap().tasks_joined < 2 {
        assert!(Instant::now() < deadline);
        thread::sleep(Duration::from_millis(5));
    }
    let report = core.shutdown().unwrap();
    let raw = report.native_raw_socks().unwrap();
    assert!(raw.resource_cleanup_clean, "{raw:?}");
    assert_eq!(raw.snapshot.task_panics, 1);
    assert_eq!(raw.snapshot.tasks_finished, 2);
    assert_eq!(raw.snapshot.reports_completed, 1);
    assert_ne!(report.cleanup_failures(), []);
    let records = control.drain_native_raw_socks_sessions();
    assert_eq!(records.len(), 1);
    assert_eq!(records[0].id, 2);
}

#[cfg(feature = "transport-xhttp")]
#[path = "xhttp_native_owner_faults.rs"]
mod xhttp_owner;
