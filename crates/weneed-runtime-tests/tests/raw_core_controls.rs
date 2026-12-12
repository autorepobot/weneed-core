// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Real Core/SOCKS -> original VLESS inbound codec -> distinct TCP target.
//! Fixture forwarding threads are peer/target resources, never client owners.
use weneed_runtime::{
    AllowAllSocketPolicy, AsyncRawSocksSessionTermination, CoreHostPolicy, CoreInstance, CoreInstanceBuilder, CoreLifecycleState, CoreNativeRawSocksSessionRecord, CoreSocksExecutionMode, CoreVlessClientConfig, PlatformNetwork, PlatformNetworkCoverage, PlatformNetworkPurpose, PlatformNetworkReport, PreparedCorePlan, RawAcknowledgement, RealityClientDeadlinePolicy, RealityServer, SocksHandshakePolicy, SocksListenerPolicy, SocksSessionPolicy, VlessInboundRuntime, VlessRawFailureKind, VlessRawPhase, VlessRawUploadEnd, VlessRuntimeError, VlessTransport,
};
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, Shutdown, SocketAddr, TcpListener, TcpStream};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};
use weneed_reality_server_flight::CancellationToken;
use weneed_reality_server_runtime::{AcceptedConnection, RealityServerAlpnProfile};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::client::WebPkiServerVerifier;
use rustls::{RootCertStore, ServerConfig, ServerConnection};
use weneed_config_adapter::{CoreConfigPlan, StreamSecurityPlan, parse_native_config_json};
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
    CoreHostPolicy::new(1, listener, poll, poll, Duration::from_secs(15)).unwrap()
}
fn config(socks: SocketAddr, server: SocketAddr, explicit_tcp: bool) -> CoreConfigPlan {
    parse_native_config_json(&config_value(socks, server, explicit_tcp).to_string()).unwrap()
}
fn config_value(socks: SocketAddr, server: SocketAddr, explicit_tcp: bool) -> serde_json::Value {
    let mut outbound = serde_json::json!({
        "tag": "raw",
        "protocol": "vless",
        "server": {"address": server.ip().to_string(), "port": server.port()},
        "settings": {"uuid": UUID},
        "security": {"type": "none"}
    });
    if explicit_tcp {
        outbound["transport"] = serde_json::json!({"type": "tcp"});
    }
    serde_json::json!({
        "general": {
            "schema": {"major": 1, "minor": 0},
            "lifecycle": {"shutdownDrainSecs": 0}
        },
        "inbound": [{
            "tag": "local",
            "protocol": "socks",
            "listen": {"address": socks.ip().to_string(), "port": socks.port()},
            "settings": {"versions": ["5"], "udpRelay": false}
        }],
        "outbound": [outbound],
        "route": {"final": "raw"}
    })
}
fn start(server: SocketAddr, explicit_tcp: bool) -> CoreInstance {
    let reservation = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let addr = reservation.local_addr().unwrap();
    let plan = config(addr, server, explicit_tcp);
    start_plan(plan, reservation)
}
fn start_plan(plan: CoreConfigPlan, reservation: TcpListener) -> CoreInstance {
    let prepared = prepare_plan(plan);
    let control = prepared.control();
    assert_eq!(control.native_raw_socks_snapshot(), None);
    drop(reservation);
    prepared.start().unwrap()
}
fn prepare_plan(plan: CoreConfigPlan) -> PreparedCorePlan {
    let platform = PlatformNetwork::new(
        Arc::new(AllowAllSocketPolicy),
        PlatformNetworkCoverage::none().with(PlatformNetworkPurpose::VlessRawTcp),
    );
    CoreInstanceBuilder::new(plan, NoLocalDns, FirstAddress, platform, policy())
        .with_socks_execution_mode(CoreSocksExecutionMode::NativeVlessRawExperimental)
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
    let plan = parse_native_config_json(
        &serde_json::json!({
            "general": {"schema": {"major": 1, "minor": 0}},
            "inbound": [{
                "tag": "peer",
                "protocol": "vless",
                "listen": {"address": "127.0.0.1", "port": 1},
                "settings": {"users": [{"uuid": UUID}]}
            }],
            "outbound": [{"tag": "direct", "protocol": "direct"}],
            "route": {"final": "direct"}
        })
        .to_string(),
    )
    .unwrap();
    VlessInboundRuntime::from_plan(plan.inbounds()[0].vless().unwrap()).unwrap()
}
fn peer(listener: TcpListener, target: SocketAddr, domain: bool) -> thread::JoinHandle<(u64, u64)> {
    thread::spawn(move || {
        let accepted = inbound().accept(accept(&listener)).unwrap();
        let destination = accepted.request().destination().unwrap();
        assert_eq!(destination.port, target.port());
        if domain {
            assert_eq!(
                destination.address,
                weneed_vless_wire::Address::Domain("target.raw.test".to_owned())
            );
        } else {
            assert_eq!(
                destination.address,
                weneed_vless_wire::Address::Ipv4(Ipv4Addr::LOCALHOST)
            );
        }
        // A controlled remote domain mapping, with no OS DNS/hosts change.
        let mut target = TcpStream::connect_timeout(&target, BOUND).unwrap();
        bounded(&target);
        let VlessTransport::Plain(mut client) = accepted.send_response().unwrap().into_inner()
        else {
            panic!("expected raw plaintext");
        };
        let mut target_read = target.try_clone().unwrap();
        let mut client_write = client.try_clone().unwrap();
        thread::scope(|scope| {
            let down = scope.spawn(move || {
                let n = std::io::copy(&mut target_read, &mut client_write).unwrap();
                client_write.shutdown(Shutdown::Write).unwrap();
                n
            });
            let up = std::io::copy(&mut client, &mut target).unwrap();
            target.shutdown(Shutdown::Write).unwrap();
            (up, down.join().unwrap())
        })
    })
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
fn close(core: CoreInstance, expected: usize) -> Vec<CoreNativeRawSocksSessionRecord> {
    let control = core.control();
    let deadline = Instant::now() + BOUND;
    loop {
        let s = control.native_raw_socks_snapshot().unwrap();
        if s.tasks_joined == expected {
            break;
        }
        assert!(Instant::now() < deadline, "frontend did not join: {s:?}");
        thread::sleep(Duration::from_millis(5));
    }
    let report = core.shutdown().unwrap();
    assert!(report.cleanup_failures().is_empty(), "{report:?}");
    let raw = report.native_raw_socks().unwrap();
    assert!(raw.resource_cleanup_clean, "{raw:?}");
    assert!(!raw.shutdown_bound_exceeded);
    assert_eq!(raw.snapshot.reports_completed, expected);
    assert_eq!(raw.snapshot.worker_threads, 0);
    let records = control.drain_native_raw_socks_sessions();
    assert_eq!(records.len(), expected);
    assert_eq!(
        control
            .native_raw_socks_memory_snapshot()
            .unwrap()
            .queue_capacity,
        0
    );
    records
}
fn upload_half_close(domain: bool, explicit_tcp: bool) {
    let target = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let address = target.local_addr().unwrap();
    let target_owner = thread::spawn(move || {
        let mut s = accept(&target);
        let mut bytes = Vec::new();
        s.read_to_end(&mut bytes).unwrap();
        assert_eq!(bytes, b"pipeline-and-tail");
        s.write_all(b"reply-after-real-target-eof").unwrap();
        s.shutdown(Shutdown::Write).unwrap();
    });
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let core = start(listener.local_addr().unwrap(), explicit_tcp);
    let peer = peer(listener, address, domain);
    let mut socket = socks(&core, address, domain, b"pipeline-");
    socket.write_all(b"and-tail").unwrap();
    socket.shutdown(Shutdown::Write).unwrap();
    let mut reply = Vec::new();
    socket.read_to_end(&mut reply).unwrap();
    assert_eq!(reply, b"reply-after-real-target-eof");
    drop(socket);
    target_owner.join().unwrap();
    assert_eq!(peer.join().unwrap(), (17, 27));
    let records = close(core, 1);
    let r = &records[0].report;
    assert_eq!(
        r.result,
        Ok(AsyncRawSocksSessionTermination::DirectionsClosed)
    );
    assert_eq!(r.acknowledgement, RawAcknowledgement::NotApplicable);
    assert!(r.io.response_validated_at.is_some());
    assert!(r.io.transport_dropped_at.is_some());
    assert_eq!(r.io.payload_write_accepted_bytes, 17);
}
#[test]
fn raw_core_upload_eof_keeps_download_and_pipeline_once() {
    upload_half_close(false, false);
}
#[test]
fn raw_core_domain_preserves_original_spelling_without_local_dns() {
    upload_half_close(true, true);
}
#[test]
fn raw_core_download_eof_keeps_upload() {
    let target = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let address = target.local_addr().unwrap();
    let target_owner = thread::spawn(move || {
        let mut s = accept(&target);
        s.write_all(b"server-first").unwrap();
        s.shutdown(Shutdown::Write).unwrap();
        let mut up = Vec::new();
        s.read_to_end(&mut up).unwrap();
        assert_eq!(up, b"upload-after-download-eof");
    });
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let core = start(listener.local_addr().unwrap(), false);
    let peer = peer(listener, address, false);
    let mut socket = socks(&core, address, false, &[]);
    let mut down = Vec::new();
    socket.read_to_end(&mut down).unwrap();
    assert_eq!(down, b"server-first");
    socket.write_all(b"upload-after-download-eof").unwrap();
    socket.shutdown(Shutdown::Write).unwrap();
    drop(socket);
    target_owner.join().unwrap();
    assert_eq!(peer.join().unwrap(), (25, 12));
    let records = close(core, 1);
    assert_eq!(
        records[0].report.result,
        Ok(AsyncRawSocksSessionTermination::DirectionsClosed)
    );
}
#[test]
fn raw_core_upload_eof_delayed_reply_survives_beyond_go_one_second_teardown() {
    let target = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let address = target.local_addr().unwrap();
    let target_owner = thread::spawn(move || {
        let mut s = accept(&target);
        let mut bytes = Vec::new();
        s.read_to_end(&mut bytes).unwrap();
        assert_eq!(bytes, b"tail");
        thread::sleep(Duration::from_millis(1200));
        s.write_all(b"delayed-reply").unwrap();
        s.shutdown(Shutdown::Write).unwrap();
    });
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let core = start(listener.local_addr().unwrap(), false);
    let peer = peer(listener, address, false);
    let mut socket = socks(&core, address, false, b"tail");
    socket.shutdown(Shutdown::Write).unwrap();
    let started = Instant::now();
    let mut reply = Vec::new();
    socket.read_to_end(&mut reply).unwrap();
    assert_eq!(reply, b"delayed-reply");
    assert!(started.elapsed() >= Duration::from_millis(1200));
    drop(socket);
    target_owner.join().unwrap();
    assert_eq!(peer.join().unwrap(), (4, 13));
    let records = close(core, 1);
    assert_eq!(
        records[0].report.result,
        Ok(AsyncRawSocksSessionTermination::DirectionsClosed)
    );
}
#[test]
fn raw_core_download_eof_delayed_upload_survives_beyond_go_one_second_teardown() {
    let target = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let address = target.local_addr().unwrap();
    let target_owner = thread::spawn(move || {
        let mut s = accept(&target);
        s.write_all(b"down").unwrap();
        s.shutdown(Shutdown::Write).unwrap();
        let mut up = Vec::new();
        s.read_to_end(&mut up).unwrap();
        assert_eq!(up, b"late-upload");
    });
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let core = start(listener.local_addr().unwrap(), false);
    let peer = peer(listener, address, false);
    let mut socket = socks(&core, address, false, &[]);
    let mut down = Vec::new();
    socket.read_to_end(&mut down).unwrap();
    assert_eq!(down, b"down");
    thread::sleep(Duration::from_millis(1200));
    socket.write_all(b"late-upload").unwrap();
    socket.shutdown(Shutdown::Write).unwrap();
    drop(socket);
    target_owner.join().unwrap();
    assert_eq!(peer.join().unwrap(), (11, 4));
    let records = close(core, 1);
    assert_eq!(
        records[0].report.result,
        Ok(AsyncRawSocksSessionTermination::DirectionsClosed)
    );
}
#[test]
fn raw_core_single_session_cancel_preserves_other_session() {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let core = start(listener.local_addr().unwrap(), false);
    let (entered, ready) = std::sync::mpsc::sync_channel(1);
    let peer = thread::spawn(move || {
        let accepted = inbound().accept(accept(&listener)).unwrap();
        let mut first = accepted.send_response().unwrap();
        entered.send(()).unwrap();
        let mut end = [0];
        // Explicit whole-session cancellation may reset a TCP connection with
        // unread response bytes. This is not the normal half-close contract.
        match first.read(&mut end) {
            Ok(0) => {}
            Err(error)
                if matches!(
                    error.kind(),
                    std::io::ErrorKind::ConnectionReset | std::io::ErrorKind::ConnectionAborted
                ) =>
            {
                eprintln!(
                    "RAW_CANCEL_PEER|kind={:?}|os={:?}",
                    error.kind(),
                    error.raw_os_error()
                );
            }
            other => panic!("cancelled peer unexpected terminal: {other:?}"),
        }
        let accepted = inbound().accept(accept(&listener)).unwrap();
        let mut second = accepted.send_response().unwrap();
        let mut data = Vec::new();
        second.read_to_end(&mut data).unwrap();
        assert_eq!(data, b"other-session");
        second.write_all(b"still-works").unwrap();
    });
    let target = SocketAddr::from((Ipv4Addr::LOCALHOST, 4321));
    let mut first = socks(&core, target, false, &[]);
    ready.recv_timeout(BOUND).unwrap();
    assert!(core.control().cancel_native_raw_session(1));
    let mut eof = [0];
    assert_eq!(first.read(&mut eof).unwrap(), 0);
    drop(first);
    let mut second = socks(&core, target, false, b"other-session");
    second.shutdown(Shutdown::Write).unwrap();
    let mut data = Vec::new();
    second.read_to_end(&mut data).unwrap();
    assert_eq!(data, b"still-works");
    drop(second);
    peer.join().unwrap();
    let records = close(core, 2);
    assert_eq!(
        records[0].report.result,
        Ok(AsyncRawSocksSessionTermination::Cancelled)
    );
    assert_eq!(
        records[1].report.result,
        Ok(AsyncRawSocksSessionTermination::DirectionsClosed)
    );
}

#[test]
fn raw_core_cancel_after_upload_eof_is_whole_session_not_half_close() {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let core = start(listener.local_addr().unwrap(), false);
    let (entered, ready) = std::sync::mpsc::sync_channel(1);
    let (proceed_tx, proceed) = std::sync::mpsc::sync_channel(1);
    let peer = thread::spawn(move || {
        let accepted = inbound().accept(accept(&listener)).unwrap();
        let mut first = accepted.send_response().unwrap();
        let mut data = Vec::new();
        first.read_to_end(&mut data).unwrap();
        assert_eq!(data, b"tail");
        entered.send(()).unwrap();
        proceed.recv_timeout(BOUND).unwrap();
        let mut end = [0];
        match first.read(&mut end) {
            Ok(0) => {}
            Err(error)
                if matches!(
                    error.kind(),
                    std::io::ErrorKind::ConnectionReset | std::io::ErrorKind::ConnectionAborted
                ) =>
            {
                eprintln!(
                    "RAW_CANCEL_AFTER_EOF_PEER|kind={:?}|os={:?}",
                    error.kind(),
                    error.raw_os_error()
                );
            }
            other => panic!("cancel-after-eof peer unexpected terminal: {other:?}"),
        }
    });
    let target = SocketAddr::from((Ipv4Addr::LOCALHOST, 4321));
    let mut first = socks(&core, target, false, b"tail");
    first.shutdown(Shutdown::Write).unwrap();
    ready.recv_timeout(BOUND).unwrap();
    assert!(core.control().cancel_native_raw_session(1));
    let mut eof = [0];
    assert_eq!(first.read(&mut eof).unwrap(), 0);
    proceed_tx.send(()).unwrap();
    drop(first);
    peer.join().unwrap();
    let records = close(core, 1);
    assert_eq!(
        records[0].report.result,
        Ok(AsyncRawSocksSessionTermination::Cancelled)
    );
}const REALITY_SERVER_PRIVATE_KEY: &str = "EDJUdpi63P4BI0VniavN7_7cuph2VDIQDx4tPEtaaXg";
const ORDINARY_LEAF: &[u8] =
    include_bytes!("../../weneed-reality-wire/tests/fixtures/ordinary-ecdsa-leaf.der");
const ORDINARY_LEAF_KEY: &[u8] =
    include_bytes!("../../weneed-reality-wire/tests/fixtures/ordinary-ecdsa-leaf-key.pkcs8.der");
const ORDINARY_ROOT: &[u8] =
    include_bytes!("../../weneed-reality-wire/tests/fixtures/ordinary-ecdsa-root.der");
fn base64url(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut output = String::new();
    for chunk in input.chunks(3) {
        let first = chunk[0];
        let second = chunk.get(1).copied().unwrap_or(0);
        let third = chunk.get(2).copied().unwrap_or(0);
        output.push(char::from(TABLE[usize::from(first >> 2)]));
        output.push(char::from(
            TABLE[usize::from((first & 3) << 4 | second >> 4)],
        ));
        if chunk.len() > 1 {
            output.push(char::from(
                TABLE[usize::from((second & 15) << 2 | third >> 6)],
            ));
        }
        if chunk.len() > 2 {
            output.push(char::from(TABLE[usize::from(third & 63)]));
        }
    }
    output
}
fn reality_observation_config() -> Arc<ServerConfig> {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut config = ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![CertificateDer::from(ORDINARY_LEAF)],
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(ORDINARY_LEAF_KEY.to_vec())),
        )
        .unwrap();
    config.alpn_protocols = vec![b"h2".to_vec()];
    Arc::new(config)
}
fn reality_observation_peer(listener: TcpListener) -> thread::JoinHandle<()> {
    thread::spawn(move || {
        let mut socket = accept(&listener);
        let mut server = ServerConnection::new(reality_observation_config()).unwrap();
        while !server.wants_write() {
            assert!(
                server.read_tls(&mut socket).unwrap() != 0,
                "observation target saw EOF before server flight"
            );
            server.process_new_packets().unwrap();
        }
        while server.wants_write() {
            assert!(
                server.write_tls(&mut socket).unwrap() != 0,
                "observation target write zero"
            );
        }
        socket.flush().unwrap();
        let mut sink = Vec::new();
        let _ignored = std::io::copy(&mut socket, &mut sink);
    })
}
fn reality_server_core(target: SocketAddr) -> CoreConfigPlan {
    parse_native_config_json(
        &serde_json::json!({
            "general": {"schema": {"major": 1, "minor": 0}},
            "inbound": [{
                "tag": "in-reality",
                "protocol": "vless",
                "listen": {"address": "127.0.0.1", "port": 1},
                "settings": {"users": [{"uuid": UUID}]},
                "security": {
                    "type": "reality",
                    "settings": {
                        "dest": target.to_string(),
                        "serverNames": ["www.microsoft.com"],
                        "privateKey": REALITY_SERVER_PRIVATE_KEY,
                        "minClientVer": "26.6.27",
                        "maxClientVer": "26.6.27",
                        "maxTimeDiffSecs": 5,
                        "shortIds": ["1020304050607080"]
                    }
                }
            }],
            "outbound": [{"tag": "direct", "protocol": "direct"}],
            "route": {"final": "direct"}
        })
        .to_string(),
    )
    .unwrap()
}
fn reality_config_value(socks: SocketAddr, server: SocketAddr, public_key: &str) -> serde_json::Value {
    serde_json::json!({
        "general": {
            "schema": {"major": 1, "minor": 0},
            "lifecycle": {"shutdownDrainSecs": 0}
        },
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
            "transport": {"type": "tcp"},
            "security": {
                "type": "reality",
                "settings": {
                    "fingerprint": "chrome",
                    "serverName": "www.microsoft.com",
                    "publicKey": public_key,
                    "shortId": "1020304050607080",
                    "clientVer": "26.6.27"
                }
            }
        }],
        "route": {"final": "raw"}
    })
}
fn raw_reality_client_config() -> CoreVlessClientConfig {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut roots = RootCertStore::empty();
    roots.add(CertificateDer::from(ORDINARY_ROOT)).unwrap();
    let verifier = WebPkiServerVerifier::builder_with_provider(Arc::new(roots), Arc::clone(&provider))
        .build()
        .unwrap();
    let reality = RealityClientDeadlinePolicy::new(
        Duration::from_secs(5),
        Duration::from_secs(2),
        Duration::from_secs(2),
        Duration::from_millis(20),
    )
    .unwrap();
    CoreVlessClientConfig::new(reality, [26, 6, 27], provider, verifier)
}fn start_reality(server: SocketAddr, public_key: &str) -> CoreInstance {
    let reservation = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let addr = reservation.local_addr().unwrap();
    let plan = parse_native_config_json(&reality_config_value(addr, server, public_key).to_string())
        .unwrap();
    let platform = PlatformNetwork::new(
        Arc::new(AllowAllSocketPolicy),
        PlatformNetworkCoverage::none().with(PlatformNetworkPurpose::RealityTcp),
    );
    let prepared = CoreInstanceBuilder::new(plan, NoLocalDns, FirstAddress, platform, policy())
        .with_vless_client(raw_reality_client_config())
        .with_socks_execution_mode(CoreSocksExecutionMode::NativeVlessRawExperimental)
        .prepare()
        .unwrap();
    assert_eq!(prepared.control().native_raw_socks_snapshot(), None);
    drop(reservation);
    prepared.start().unwrap()
}
fn reality_peer(mut server: RealityServer, target: SocketAddr) -> thread::JoinHandle<()> {
    thread::spawn(move || {
        let accepted = server.accept(CancellationToken::new()).unwrap();
        let AcceptedConnection::Authenticated(session) = accepted.handshake().unwrap() else {
            panic!("raw Reality client fell back");
        };
        let session = session
            .with_cancellation_poll(CancellationToken::new(), Duration::from_millis(10))
            .unwrap();
        let accepted = inbound().accept(session).unwrap();
        let established = accepted.send_response().unwrap();
        let VlessTransport::Plain(session) = established.into_inner() else {
            panic!("expected plaintext VLESS body");
        };
        let target_stream = TcpStream::connect_timeout(&target, BOUND).unwrap();
        bounded(&target_stream);
        session.relay_tcp(target_stream).unwrap();
    })
}
fn reality_core(delayed_upload: bool) {
    let target = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let address = target.local_addr().unwrap();
    let target_owner = thread::spawn(move || {
        let mut s = accept(&target);
        if delayed_upload {
            s.write_all(b"down").unwrap();
            s.shutdown(Shutdown::Write).unwrap();
            let mut up = Vec::new();
            s.read_to_end(&mut up).unwrap();
            assert_eq!(up, b"late-upload");
        } else {
            let mut bytes = Vec::new();
            s.read_to_end(&mut bytes).unwrap();
            assert_eq!(bytes, b"tail");
            thread::sleep(Duration::from_millis(1200));
            s.write_all(b"delayed-reply").unwrap();
            s.shutdown(Shutdown::Write).unwrap();
        }
    });
    let observation_listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let observation_address = observation_listener.local_addr().unwrap();
    let observation = reality_observation_peer(observation_listener);
    let server_core = reality_server_core(observation_address);
    let StreamSecurityPlan::Reality(weneed_config_adapter::RealityPlan::Server(server_plan)) =
        server_core.inbounds()[0].stream().unwrap().security()
    else {
        panic!("expected server plan");
    };
    let server = RealityServer::bind_with_alpn_profile(
        server_plan,
        observation_address,
        SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
        RealityServerAlpnProfile::None,
    )
    .unwrap();
    let server_address = server.local_addr().unwrap();
    let public_key = base64url(&server.public_key());
    let peer = reality_peer(server, address);
    let core = start_reality(server_address, &public_key);
    let mut socket = socks(
        &core,
        address,
        false,
        if delayed_upload { &[] } else { b"tail" },
    );
    let started = Instant::now();
    if delayed_upload {
        let mut down = Vec::new();
        socket.read_to_end(&mut down).unwrap();
        assert_eq!(down, b"down");
        thread::sleep(Duration::from_millis(1200));
        socket.write_all(b"late-upload").unwrap();
        socket.shutdown(Shutdown::Write).unwrap();
    } else {
        socket.shutdown(Shutdown::Write).unwrap();
        let mut reply = Vec::new();
        socket.read_to_end(&mut reply).unwrap();
        assert_eq!(reply, b"delayed-reply");
    }
    assert!(started.elapsed() >= Duration::from_millis(1200));
    drop(socket);
    target_owner.join().unwrap();
    peer.join().unwrap();
    observation.join().unwrap();
    let records = close(core, 1);
    assert_eq!(
        records[0].report.result,
        Ok(AsyncRawSocksSessionTermination::DirectionsClosed)
    );
    assert!(matches!(
        records[0].report.upload_end,
        Some(VlessRawUploadEnd::TlsCloseNotifyFlushed { .. })
    ));
}
#[test]
fn raw_core_reality_upload_eof_delayed_reply_survives_beyond_go_one_second_teardown() {
    reality_core(false);
}
#[test]
fn raw_core_reality_download_eof_delayed_upload_survives_beyond_go_one_second_teardown() {
    reality_core(true);
}#[test]
fn raw_core_prepare_aliases_and_rejections_have_zero_socket_effects() {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let addr = listener.local_addr().unwrap();
    let platform = PlatformNetwork::new(
        Arc::new(AllowAllSocketPolicy),
        PlatformNetworkCoverage::all(),
    );
    for explicit_tcp in [false, true] {
        let prepared = CoreInstanceBuilder::new(
            config(addr, addr, explicit_tcp),
            NoLocalDns,
            FirstAddress,
            platform.clone(),
            policy(),
        )
        .with_socks_execution_mode(CoreSocksExecutionMode::NativeVlessRawExperimental)
        .prepare()
        .unwrap();
        assert_eq!(prepared.status().state(), CoreLifecycleState::Prepared);
        assert_eq!(platform.report(), PlatformNetworkReport::default());
        drop(prepared);
    }
    let base = config_value(addr, addr, false);
    let mut cases = Vec::new();
    let mut accepted = Vec::new();
    let mut c = base.clone();
    c["inbound"][0]["listen"]["address"] = serde_json::json!("0.0.0.0");
    accepted.push(c);
    let mut c = base.clone();
    c["outbound"][0]["server"]["address"] = serde_json::json!("server.raw.test");
    accepted.push(c);
    let mut c = base.clone();
    c["outbound"][0]["multiplex"] = serde_json::json!({"enabled": true, "protocol": "smux"});
    accepted.push(c);
    // Exceeding policy.max_socks_inbounds() (1) is rejected with zero socket effects.
    let mut c = base.clone();
    c["inbound"].as_array_mut().unwrap().push(serde_json::json!({
        "tag": "local-2",
        "protocol": "socks",
        "listen": {"address": "127.0.0.1", "port": addr.port() + 1},
        "settings": {"versions": ["5"], "udpRelay": false}
    }));
    cases.push(c);
    // Vision-u443 is rejected at native JSON validation (only "" or "vision" is allowed).
    let mut invalid_flow = base.clone();
    invalid_flow["outbound"][0]["settings"]["flow"] = serde_json::json!("xtls-rprx-vision-udp443");
    assert!(parse_native_config_json(&invalid_flow.to_string()).is_err());
    let mut c = base.clone();
    c["dns"] = serde_json::json!({
        "resolvers": [{"tag": "hosts", "type": "hosts", "settings": {"entries": {"server.raw.test": "127.0.0.1"}}}],
        "final": "hosts"
    });
    c["route"] = serde_json::json!({
        "rules": [
            {"action": {"type": "resolve", "resolver": "hosts"}},
            {"when": {"dstIp": ["127.0.0.1/32"]}, "action": {"type": "route", "outbound": "raw"}}
        ],
        "final": "raw"
    });
    cases.push(c);
    let mut c = base.clone();
    c["route"] = serde_json::json!({
        "rules": [
            {"when": {"domain": ["pass.raw.test"]}, "action": {"type": "route", "outbound": "raw"}}
        ],
        "final": "raw"
    });
    accepted.push(c);
    // Scoped node DNS and native route DNS are now prepared without effects.
    // Actual DNS work belongs to start/dispatch, never this pure boundary.
    for value in accepted {
        let plan = parse_native_config_json(&value.to_string()).unwrap();
        let prepared = CoreInstanceBuilder::new(
            plan, NoLocalDns, FirstAddress, platform.clone(), policy(),
        )
        .with_socks_execution_mode(CoreSocksExecutionMode::NativeVlessRawExperimental)
        .prepare()
        .unwrap();
        assert_eq!(prepared.status().state(), CoreLifecycleState::Prepared);
        assert_eq!(platform.report(), PlatformNetworkReport::default());
        drop(prepared);
    }
    for value in cases {
        let plan = parse_native_config_json(&value.to_string()).unwrap();
        assert!(
            CoreInstanceBuilder::new(plan, NoLocalDns, FirstAddress, platform.clone(), policy())
                .with_socks_execution_mode(CoreSocksExecutionMode::NativeVlessRawExperimental)
                .prepare()
                .is_err()
        );
        assert_eq!(platform.report(), PlatformNetworkReport::default());
    }
    // Native VLESS configs auto-select NativeVlessRawExperimental cleanly with zero socket effects.
    let auto_prepared = CoreInstanceBuilder::new(
        config(addr, addr, false),
        NoLocalDns,
        FirstAddress,
        platform.clone(),
        policy(),
    )
    .prepare()
    .unwrap();
    assert_eq!(auto_prepared.status().state(), CoreLifecycleState::Prepared);
    assert_eq!(platform.report(), PlatformNetworkReport::default());
    drop(auto_prepared);
}

fn socks_request(socket: &mut TcpStream, domain: &str, port: u16) -> [u8; 10] {
    let mut request = vec![5, 1, 0, 3, u8::try_from(domain.len()).unwrap()];
    request.extend_from_slice(domain.as_bytes());
    request.extend_from_slice(&port.to_be_bytes());
    socket.write_all(&request).unwrap();
    let mut reply = [0; 10];
    socket.read_exact(&mut reply).unwrap();
    reply
}
fn noauth(address: SocketAddr) -> TcpStream {
    let mut socket = TcpStream::connect_timeout(&address, BOUND).unwrap();
    bounded(&socket);
    socket.write_all(&[5, 1, 0]).unwrap();
    let mut reply = [0; 2];
    socket.read_exact(&mut reply).unwrap();
    assert_eq!(reply, [5, 0]);
    socket
}

#[test]
fn raw_core_domain_routes_select_vless_blackhole_and_default() {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let peer_addr = listener.local_addr().unwrap();
    let reservation = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let mut value = config_value(reservation.local_addr().unwrap(), peer_addr, false);
    value["route"] = serde_json::json!({
        "rules": [
            {"when": {"domain": ["block.raw.test"]}, "action": {"type": "reject"}},
            {"when": {"domain": ["pass.raw.test"]}, "action": {"type": "route", "outbound": "raw"}}
        ],
        "final": "raw"
    });
    let core = start_plan(
        parse_native_config_json(&value.to_string()).unwrap(),
        reservation,
    );
    let peer = thread::spawn(move || {
        for name in ["Pass.Raw.Test", "default.raw.test"] {
            let accepted = inbound().accept(accept(&listener)).unwrap();
            assert_eq!(
                accepted.request().destination().unwrap().address,
                weneed_vless_wire::Address::Domain(name.to_ascii_lowercase())
            );
            let mut stream = accepted.send_response().unwrap();
            let mut data = Vec::new();
            stream.read_to_end(&mut data).unwrap();
            assert_eq!(data, b"route");
            stream.write_all(name.as_bytes()).unwrap();
        }
        listener.set_nonblocking(true).unwrap();
        assert!(matches!(listener.accept(),Err(e)if e.kind()==std::io::ErrorKind::WouldBlock));
    });
    let mut blocked = noauth(core.listener_addrs()[0]);
    assert_eq!(socks_request(&mut blocked, "Block.Raw.Test", 4321)[1], 2);
    drop(blocked);
    for name in ["Pass.Raw.Test", "default.raw.test"] {
        let mut socket = noauth(core.listener_addrs()[0]);
        assert_eq!(socks_request(&mut socket, name, 4321)[1], 0);
        socket.write_all(b"route").unwrap();
        socket.shutdown(Shutdown::Write).unwrap();
        let mut data = Vec::new();
        socket.read_to_end(&mut data).unwrap();
        assert_eq!(data, name.as_bytes());
    }
    peer.join().unwrap();
    let records = close(core, 3);
    assert_eq!(
        records
            .iter()
            .filter(|r| r.report.result == Ok(AsyncRawSocksSessionTermination::Blocked))
            .count(),
        1
    );
}

#[test]
fn raw_core_password_fragmentation_and_rejection_precede_outbound() {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let server = listener.local_addr().unwrap();
    let reservation = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let mut value = config_value(reservation.local_addr().unwrap(), server, false);
    value["inbound"][0]["settings"] = serde_json::json!({
        "versions": ["5"],
        "udpRelay": false,
        "users": [{"username": "raw-user", "password": "raw-pass"}]
    });
    let core = start_plan(
        parse_native_config_json(&value.to_string()).unwrap(),
        reservation,
    );
    for pass in ["bad-pass", "raw-pass"] {
        let mut socket = TcpStream::connect(core.listener_addrs()[0]).unwrap();
        bounded(&socket);
        for byte in [5, 1, 2] {
            socket.write_all(&[byte]).unwrap();
        }
        let mut method = [0; 2];
        socket.read_exact(&mut method).unwrap();
        assert_eq!(method, [5, 2]);
        let mut auth = vec![1, 8];
        auth.extend_from_slice(b"raw-user");
        auth.push(8);
        auth.extend_from_slice(pass.as_bytes());
        for byte in auth {
            socket.write_all(&[byte]).unwrap();
        }
        let mut reply = [0; 2];
        socket.read_exact(&mut reply).unwrap();
        assert_eq!(reply, [1, u8::from(pass == "bad-pass")]);
        if pass == "bad-pass" {
            listener.set_nonblocking(true).unwrap();
            assert!(matches!(listener.accept(),Err(e)if e.kind()==std::io::ErrorKind::WouldBlock));
            continue;
        }
        let child = listener.try_clone().unwrap();
        let peer = thread::spawn(move || {
            let accepted = inbound().accept(accept(&child)).unwrap();
            let mut stream = accepted.send_response().unwrap();
            let mut data = Vec::new();
            stream.read_to_end(&mut data).unwrap();
            assert_eq!(data, b"password-data");
            stream.write_all(b"ok").unwrap();
        });
        assert_eq!(socks_request(&mut socket, "password.raw.test", 4321)[1], 0);
        socket.write_all(b"password-data").unwrap();
        socket.shutdown(Shutdown::Write).unwrap();
        let mut data = Vec::new();
        socket.read_to_end(&mut data).unwrap();
        assert_eq!(data, b"ok");
        peer.join().unwrap();
    }
    let records = close(core, 2);
    assert_eq!(
        records
            .iter()
            .filter(|r| r.report.io.request_submitted_at.is_some())
            .count(),
        1
    );
}

#[test]
fn raw_core_stop_joins_pending_socks_handshake() {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let core = start(listener.local_addr().unwrap(), false);
    let mut socket = TcpStream::connect(core.listener_addrs()[0]).unwrap();
    bounded(&socket);
    socket.write_all(&[5]).unwrap();
    let control = core.control();
    let deadline = Instant::now() + BOUND;
    while control.native_raw_socks_snapshot().unwrap().active == 0 {
        assert!(Instant::now() < deadline);
        thread::sleep(Duration::from_millis(5));
    }
    let report = core.shutdown().unwrap();
    let raw = report.native_raw_socks().unwrap();
    assert!(raw.resource_cleanup_clean, "{raw:?}");
    assert_eq!(raw.snapshot.accepted, 1);
    assert_eq!(raw.snapshot.cancelled, 1);
    assert_eq!(raw.snapshot.establishment_peak, 0);
    assert_eq!(control.drain_native_raw_socks_sessions().len(), 1);
}

#[test]
fn raw_core_response_error_is_preserved_through_later_cancel() {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let core = start(listener.local_addr().unwrap(), false);
    let peer = thread::spawn(move || {
        let socket = accept(&listener);
        let mut writer = socket.try_clone().unwrap();
        let _accepted = inbound().accept(socket).unwrap();
        writer.write_all(&[7]).unwrap();
    });
    let mut socket = socks(
        &core,
        SocketAddr::from((Ipv4Addr::LOCALHOST, 4321)),
        false,
        &[],
    );
    let mut data = Vec::new();
    socket.read_to_end(&mut data).unwrap();
    assert_eq!(data, [] as [u8; 0]);
    drop(socket);
    peer.join().unwrap();
    let _requested = core.control().cancel_native_raw_session(1);
    let records = close(core, 1);
    let failure = records[0].report.io.first_failure.unwrap();
    assert_eq!(failure.kind, VlessRawFailureKind::VlessVersion(7));
    assert_eq!(failure.phase, VlessRawPhase::ResponseHeader);
    assert!(records[0].report.result.is_err());
}

#[test]
fn raw_core_bind_failure_joins_created_runtime() {
    let reservation = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let addr = reservation.local_addr().unwrap();
    let error = prepare_plan(config(addr, addr, false))
        .start()
        .expect_err("occupied listener must reject startup");
    let raw = error.report().native_raw_socks().unwrap();
    assert!(raw.resource_cleanup_clean, "{raw:?}");
    assert_eq!(raw.snapshot.worker_threads, 0);
    assert_eq!(raw.snapshot.accepted, 0);
    assert!(raw.exit_error.is_some());
    assert_eq!(error.report().cleanup_failures(), []);
}







#[test]
fn raw_core_drop_cancels_silent_read_and_repeated_close_keeps_original_report() {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let core = start(listener.local_addr().unwrap(), false);
    let control = core.control();
    let (sent, ready) = std::sync::mpsc::sync_channel(1);
    let peer = thread::spawn(move || {
        let mut stream = inbound()
            .accept(accept(&listener))
            .unwrap()
            .send_response()
            .unwrap();
        sent.send(()).unwrap();
        let mut data = Vec::new();
        let end=stream.read_to_end(&mut data);
        assert!(matches!(end,Ok(0))||matches!(end,Err(ref error)if matches!(error.kind(),std::io::ErrorKind::ConnectionReset|std::io::ErrorKind::ConnectionAborted)),"Core Drop cancellation terminal: {end:?}");
        assert_eq!(data, [] as [u8; 0]);
    });
    let socket = socks(
        &core,
        SocketAddr::from((Ipv4Addr::LOCALHOST, 4321)),
        false,
        &[],
    );
    ready.recv_timeout(BOUND).unwrap();
    let deadline = Instant::now() + BOUND;
    while control
        .native_raw_socks_snapshot()
        .unwrap()
        .raw_reads_pending
        == 0
    {
        assert!(Instant::now() < deadline);
        thread::sleep(Duration::from_millis(5));
    }
    drop(core);
    drop(socket);
    peer.join().unwrap();
    let report = control.shutdown_and_wait().unwrap();
    let same = control.shutdown_and_wait().unwrap();
    assert!(Arc::ptr_eq(&report, &same));
    let raw = report.native_raw_socks().unwrap();
    assert!(raw.resource_cleanup_clean, "{raw:?}");
    assert_eq!(raw.snapshot.cancelled, 1);
    assert_eq!(raw.snapshot.registry_entries, 0);
    assert_eq!(control.drain_native_raw_socks_sessions().len(), 1);
}

#[test]
fn raw_core_wrong_uuid_gets_no_response_and_does_not_guess_server_reason() {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let reservation = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let mut value = config_value(
        reservation.local_addr().unwrap(),
        listener.local_addr().unwrap(),
        false,
    );
    value["outbound"][0]["settings"]["uuid"] =
        serde_json::json!("00000000-0000-0000-0000-000000000002");
    let core = start_plan(
        parse_native_config_json(&value.to_string()).unwrap(),
        reservation,
    );
    let peer = thread::spawn(move || {
        assert!(matches!(
            inbound().accept(accept(&listener)),
            Err(VlessRuntimeError::Session(
                weneed_vless_session::SessionError::UnknownAccount
            ))
        ));
    });
    let mut socket = socks(
        &core,
        SocketAddr::from((Ipv4Addr::LOCALHOST, 4321)),
        false,
        &[],
    );
    let mut bytes = Vec::new();
    socket.read_to_end(&mut bytes).unwrap();
    assert_eq!(bytes, [] as [u8; 0]);
    drop(socket);
    peer.join().unwrap();
    let records = close(core, 1);
    let error = records[0].report.io.first_failure.unwrap();
    assert_eq!(error.phase, VlessRawPhase::ResponseHeader);
    assert_eq!(
        error.kind,
        VlessRawFailureKind::Io(std::io::ErrorKind::UnexpectedEof)
    );
    assert_eq!(records[0].report.io.response_header_bytes, 0);
}

#[test]
fn raw_core_unsupported_commands_and_ipv6_never_create_outbound_socket() {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let core = start(listener.local_addr().unwrap(), false);
    let mut udp = noauth(core.listener_addrs()[0]);
    udp.write_all(&[5, 3, 0, 1, 127, 0, 0, 1, 0, 80]).unwrap();
    let mut reply = [0; 10];
    udp.read_exact(&mut reply).unwrap();
    assert_eq!(reply[1], 7);
    drop(udp);
    let mut bad_atyp = noauth(core.listener_addrs()[0]);
    let mut request = vec![5, 1, 0, 5, 127, 0, 0, 1];
    request.extend_from_slice(&80_u16.to_be_bytes());
    bad_atyp.write_all(&request).unwrap();
    bad_atyp.read_exact(&mut reply).unwrap();
    assert_eq!(reply[1], 8);
    drop(bad_atyp);
    let control = core.control();
    let records = close(core, 2);
    assert_eq!(records.len(), 2);
    assert_eq!(control.native_raw_socks_snapshot().unwrap().raw_io_peak, 0);
    listener.set_nonblocking(true).unwrap();
    assert!(matches!(listener.accept(),Err(e)if e.kind()==std::io::ErrorKind::WouldBlock));
}

// Insert into vless_raw_core_public_tests.rs; uses its existing real peer,
// SOCKS frontend, bounded target, zero-local-DNS and cleanup helpers.
#[test]
#[allow(
    clippy::too_many_lines,
    reason = "one live Core proves three selected outbound behaviors and both actual target EOFs"
)]
fn raw_core_mixed_direct_raw_blackhole_real_entry_and_half_close() {
    fn target(
        listener: TcpListener,
        expected: &'static [u8],
        response: &'static [u8],
    ) -> thread::JoinHandle<()> {
        thread::spawn(move || {
            let mut socket = accept(&listener);
            let mut actual = Vec::new();
            socket.read_to_end(&mut actual).unwrap();
            assert_eq!(actual, expected);
            socket.write_all(response).unwrap();
            socket.shutdown(Shutdown::Write).unwrap();
            listener.set_nonblocking(true).unwrap();
            assert!(
                matches!(listener.accept(), Err(error) if error.kind() == std::io::ErrorKind::WouldBlock)
            );
        })
    }

    let direct_target = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let direct_address = direct_target.local_addr().unwrap();
    let raw_target = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let raw_address = raw_target.local_addr().unwrap();
    let raw_listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let raw_peer_address = raw_listener.local_addr().unwrap();
    let reservation = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let local = reservation.local_addr().unwrap();
    let mut value = config_value(local, raw_peer_address, false);
    let raw = value["outbound"][0].clone();
    value["outbound"] = serde_json::json!([
        {"tag": "direct", "protocol": "direct"},
        raw
    ]);
    value["route"] = serde_json::json!({
        "rules": [
            {"when": {"domain": ["target.raw.test"]}, "action": {"type": "route", "outbound": "raw"}},
            {"when": {"dstIp": ["127.0.0.1/32"]}, "action": {"type": "route", "outbound": "direct"}},
            {"action": {"type": "reject"}}
        ]
    });
    let platform = PlatformNetwork::new(
        Arc::new(AllowAllSocketPolicy),
        PlatformNetworkCoverage::none()
            .with(PlatformNetworkPurpose::FreedomTcp)
            .with(PlatformNetworkPurpose::VlessRawTcp),
    );
    let prepared = CoreInstanceBuilder::new(
        parse_native_config_json(&value.to_string()).unwrap(),
        NoLocalDns,
        FirstAddress,
        platform.clone(),
        policy(),
    )
    .with_socks_execution_mode(CoreSocksExecutionMode::NativeVlessRawExperimental)
    .prepare()
    .unwrap();
    assert_eq!(platform.report(), PlatformNetworkReport::default());
    let direct_owner = target(direct_target, b"direct-tail", b"direct-reply-after-eof");
    let raw_owner = target(raw_target, b"raw-tail", b"raw-reply-after-eof");
    let peer_owner = peer(raw_listener, raw_address, true);
    drop(reservation);
    let core = prepared.start().unwrap();

    for (address, domain, prefix, response) in [
        (
            direct_address,
            false,
            b"direct-".as_slice(),
            b"direct-reply-after-eof".as_slice(),
        ),
        (
            raw_address,
            true,
            b"raw-".as_slice(),
            b"raw-reply-after-eof".as_slice(),
        ),
    ] {
        let mut socket = socks(&core, address, domain, prefix);
        socket.write_all(b"tail").unwrap();
        socket.shutdown(Shutdown::Write).unwrap();
        let mut actual = Vec::new();
        socket.read_to_end(&mut actual).unwrap();
        assert_eq!(actual, response);
    }
    let mut blocked = noauth(core.listener_addrs()[0]);
    assert_eq!(socks_request(&mut blocked, "unmatched.raw.test", 9)[1], 2);
    drop(blocked);
    direct_owner.join().unwrap();
    raw_owner.join().unwrap();
    assert_eq!(
        peer_owner.join().unwrap(),
        (
            u64::try_from(b"raw-tail".len()).unwrap(),
            u64::try_from(b"raw-reply-after-eof".len()).unwrap()
        )
    );
    let records = close(core, 3);
    assert_eq!(
        records
            .iter()
            .filter(|record| record.report.result == Ok(AsyncRawSocksSessionTermination::Blocked))
            .count(),
        1
    );
    let completed: Vec<_> = records
        .iter()
        .filter(|record| {
            record.report.result == Ok(AsyncRawSocksSessionTermination::DirectionsClosed)
        })
        .collect();
    assert_eq!(completed.len(), 2);
    for record in &completed {
        assert!(matches!(
            record.report.upload_end,
            Some(VlessRawUploadEnd::TcpWriteShutdown { .. })
        ));
        assert!(record.report.io.transport_dropped_at.is_some());
        assert!(record.report.io.first_failure.is_none());
    }
    let direct = completed
        .iter()
        .find(|record| record.report.io.body_mode.is_none())
        .unwrap();
    assert_eq!(direct.report.io.request_header_accepted_bytes, 0);
    assert_eq!(direct.report.io.response_header_bytes, 0);
    assert!(direct.report.io.request_submitted_at.is_none());
    assert!(direct.report.io.response_validated_at.is_none());
    assert_eq!(
        direct.report.io.payload_write_accepted_bytes,
        u64::try_from(b"direct-tail".len()).unwrap()
    );
    let raw = completed
        .iter()
        .find(|record| record.report.io.body_mode.is_some())
        .unwrap();
    assert!(raw.report.io.request_header_accepted_bytes > 0);
    assert!(raw.report.io.response_validated_at.is_some());
    let sockets = platform.report();
    assert_eq!(sockets.sockets_created(), 2);
    assert_eq!(sockets.policy_calls(), 2);
    assert_eq!(sockets.sockets_protected(), 2);
    assert_eq!(sockets.connects_started(), 2);
    assert_eq!(sockets.connects_completed(), 2);
    assert_eq!(sockets.failures(), 0);
    assert_eq!(platform.network_authority().snapshot().active_leases, 0);
    eprintln!(
        "RAW_ONLY_MIXED grpc_feature=true sessions=3 business_targets=2 proxy_peers=1 local_dns_calls=0 platform={sockets:?} records={records:?}",
    );
}
