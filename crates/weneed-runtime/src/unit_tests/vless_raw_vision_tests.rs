// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Real Core/SOCKS with the Vision body (flow=vision) through the raw client
//! and production async Vision relay over Reality. Native JSON forbids
//! unencrypted plaintext Vision without TLS/Reality or VLESS encryption; this
//! suite covers Reality+Vision framing, half-close, cancellation, backpressure,
//! Direct splice, and the native fail-closed plaintext rejection. Fixture
//! forwarding threads are peer/target resources, never client owners.
#[path = "vless_raw_abnormal_tests.rs"]
mod abnormal_disconnect;
use crate::*;
use std::io::{self, Read, Write};
use std::net::{IpAddr, Ipv4Addr, Shutdown, SocketAddr, TcpListener, TcpStream};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};
use weneed_reality_server_flight::CancellationToken;
use weneed_reality_server_runtime::{AcceptedConnection, RealityServerAlpnProfile};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::client::WebPkiServerVerifier;
use rustls::RootCertStore;
use weneed_config_adapter::{RealityPlan, parse_native_config_json};
use weneed_routing_core::{DomainName, FirstAddress, ResolveError, ResolveQuery, Resolver};

const UUID: &str = "00000000-0000-0000-0000-000000000001";
const FLOW: &str = "vision";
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
fn vision_inbound() -> VlessInboundRuntime {
    let plan = parse_native_config_json(&format!(
        r#"{{"general":{{"schema":{{"major":1,"minor":0}}}},"inbound":[{{"tag":"peer","protocol":"vless","listen":{{"address":"127.0.0.1","port":1}},"settings":{{"users":[{{"uuid":"{UUID}","flow":"{FLOW}"}}]}},"transport":{{"type":"tcp"}},"security":{{"type":"reality","settings":{{"dest":"127.0.0.1:443","serverNames":["www.microsoft.com"],"privateKey":"{REALITY_SERVER_PRIVATE_KEY}","shortIds":["1020304050607080"]}}}}}}],"outbound":[{{"tag":"direct","protocol":"direct"}}],"route":{{"rules":[],"final":"direct"}}}}"#
    ))
    .unwrap();
    VlessInboundRuntime::from_plan(plan.inbounds()[0].vless().unwrap()).unwrap()
}

fn spawn_reality_vision_server(
    target: SocketAddr,
    allow_cancel_reset: bool,
) -> (
    SocketAddr,
    String,
    thread::JoinHandle<()>,
    thread::JoinHandle<()>,
) {
    let observation_listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let observation_address = observation_listener.local_addr().unwrap();
    let observation = reality_observation_peer(observation_listener);
    let server = RealityServer::bind_with_alpn_profile(
        &reality_server_plan(observation_address),
        observation_address,
        SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
        RealityServerAlpnProfile::None,
    )
    .unwrap();
    let server_address = server.local_addr().unwrap();
    let public_key = base64url(&server.public_key());
    let peer = vision_reality_peer_with_cancel(server, target, allow_cancel_reset);
    (server_address, public_key, peer, observation)
}

fn socks(core: &CoreInstance, target: SocketAddr, pipeline: &[u8]) -> TcpStream {
    let mut socket = TcpStream::connect_timeout(&core.listener_addrs()[0], BOUND).unwrap();
    bounded(&socket);
    socket.write_all(&[5, 1, 0]).unwrap();
    let mut method = [0; 2];
    socket.read_exact(&mut method).unwrap();
    assert_eq!(method, [5, 0]);
    let mut request = vec![5, 1, 0, 1, 127, 0, 0, 1];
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

#[test]
fn native_rejects_plaintext_vision_without_encryption_or_tls() {
    let outbound_plaintext = serde_json::json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "inbound": [{
            "tag": "local",
            "protocol": "socks",
            "listen": {"address": "127.0.0.1", "port": 1080},
            "settings": {"versions": ["5"], "udpRelay": false}
        }],
        "outbound": [{
            "tag": "raw",
            "protocol": "vless",
            "server": {"address": "127.0.0.1", "port": 443},
            "settings": {"uuid": UUID, "flow": FLOW},
            "transport": {"type": "tcp"},
            "security": {"type": "none"}
        }],
        "route": {"rules": [], "final": "raw"}
    });
    assert!(parse_native_config_json(&outbound_plaintext.to_string()).is_err());

    let inbound_plaintext = format!(
        r#"{{"general":{{"schema":{{"major":1,"minor":0}}}},"inbound":[{{"tag":"peer","protocol":"vless","listen":{{"address":"127.0.0.1","port":1}},"settings":{{"users":[{{"uuid":"{UUID}","flow":"{FLOW}"}}]}},"transport":{{"type":"tcp"}},"security":{{"type":"none"}}}}],"outbound":[{{"tag":"direct","protocol":"direct"}}],"route":{{"rules":[],"final":"direct"}}}}"#
    );
    assert!(parse_native_config_json(&inbound_plaintext).is_err());
}

#[test]
fn raw_core_vision_echo_exact_and_ordered_eof() {
    let target = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let address = target.local_addr().unwrap();
    let target_owner = thread::spawn(move || {
        let mut s = accept(&target);
        let mut up = vec![0u8; 15];
        s.read_exact(&mut up).unwrap();
        assert_eq!(up, b"vision-up-exact");
        s.write_all(b"vision-down-exact-7").unwrap();
        let mut rest = Vec::new();
        s.read_to_end(&mut rest).unwrap();
        assert_eq!(rest, [] as [u8; 0]);
        s.shutdown(Shutdown::Write).unwrap();
    });
    let (server_address, public_key, peer, observation) =
        spawn_reality_vision_server(address, false);
    let core = start_reality(server_address, &public_key);
    let mut socket = socks(&core, address, b"vision-up-exact");
    let mut down = vec![0u8; 19];
    socket.read_exact(&mut down).unwrap();
    assert_eq!(down, b"vision-down-exact-7");
    socket.shutdown(Shutdown::Write).unwrap();
    let mut eof = Vec::new();
    socket.read_to_end(&mut eof).unwrap();
    assert_eq!(eof, [] as [u8; 0]);
    drop(socket);
    target_owner.join().unwrap();
    peer.join().unwrap();
    observation.join().unwrap();
    let records = close(core, 1);
    let report = &records[0].report;
    assert_eq!(
        report.result,
        Ok(AsyncRawSocksSessionTermination::DirectionsClosed)
    );
    assert_eq!(report.io.body_mode, Some(VlessRawBodyMode::Vision));
    assert!(report.io.response_validated_at.is_some());
    assert!(report.io.request_submitted_at.is_some());
    assert_eq!(report.io.payload_write_accepted_bytes, 15);
    assert_eq!(report.io.payload_read_bytes, 19);
    assert!(matches!(
        report.upload_end,
        Some(VlessRawUploadEnd::TlsCloseNotifyFlushed { .. })
    ));
}

#[test]
fn raw_core_vision_upload_eof_delayed_reply_survives_beyond_one_second() {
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
    let (server_address, public_key, peer, observation) =
        spawn_reality_vision_server(address, false);
    let core = start_reality(server_address, &public_key);
    let mut socket = socks(&core, address, b"tail");
    socket.shutdown(Shutdown::Write).unwrap();
    let started = Instant::now();
    let mut reply = Vec::new();
    socket.read_to_end(&mut reply).unwrap();
    assert_eq!(reply, b"delayed-reply");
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
    assert_eq!(records[0].report.io.body_mode, Some(VlessRawBodyMode::Vision));
}

#[test]
fn raw_core_vision_download_eof_delayed_upload_survives_beyond_one_second() {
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
    let (server_address, public_key, peer, observation) =
        spawn_reality_vision_server(address, false);
    let core = start_reality(server_address, &public_key);
    let mut socket = socks(&core, address, &[]);
    let mut down = Vec::new();
    socket.read_to_end(&mut down).unwrap();
    assert_eq!(down, b"down");
    thread::sleep(Duration::from_millis(1200));
    socket.write_all(b"late-upload").unwrap();
    socket.shutdown(Shutdown::Write).unwrap();
    drop(socket);
    target_owner.join().unwrap();
    peer.join().unwrap();
    observation.join().unwrap();
    let records = close(core, 1);
    assert_eq!(
        records[0].report.result,
        Ok(AsyncRawSocksSessionTermination::DirectionsClosed)
    );
}

#[test]
fn raw_core_vision_cancel_after_upload_eof_is_whole_session_not_half_close() {
    let target = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let address = target.local_addr().unwrap();
    let (entered, ready) = std::sync::mpsc::sync_channel(1);
    let (proceed_tx, proceed) = std::sync::mpsc::sync_channel(1);
    let target_owner = thread::spawn(move || {
        let mut s = accept(&target);
        let mut data = Vec::new();
        s.read_to_end(&mut data).unwrap();
        assert_eq!(data, b"tail");
        entered.send(()).unwrap();
        proceed.recv_timeout(BOUND).unwrap();
        let mut end = [0];
        match s.read(&mut end) {
            Ok(0) => {}
            Err(error) if expected_cancel_io(&error) => {
                eprintln!(
                    "RAW_VISION_CANCEL_AFTER_EOF_PEER|kind={:?}|os={:?}",
                    error.kind(),
                    error.raw_os_error()
                );
            }
            other => panic!("cancel-after-eof vision target unexpected terminal: {other:?}"),
        }
        let _ = s.shutdown(Shutdown::Write);
    });
    let (server_address, public_key, peer, observation) =
        spawn_reality_vision_server(address, true);
    let core = start_reality(server_address, &public_key);
    let mut first = socks(&core, address, b"tail");
    first.shutdown(Shutdown::Write).unwrap();
    ready.recv_timeout(BOUND).unwrap();
    assert!(core.control().cancel_native_raw_session(1));
    let mut eof = [0];
    assert_eq!(first.read(&mut eof).unwrap(), 0);
    proceed_tx.send(()).unwrap();
    drop(first);
    target_owner.join().unwrap();
    peer.join().unwrap();
    observation.join().unwrap();
    let records = close(core, 1);
    assert_eq!(
        records[0].report.result,
        Ok(AsyncRawSocksSessionTermination::Cancelled)
    );
    assert_eq!(records[0].report.io.body_mode, Some(VlessRawBodyMode::Vision));
}

#[test]
fn raw_core_vision_backpressure_slow_target_exact() {
    let target = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let address = target.local_addr().unwrap();
    let target_owner = thread::spawn(move || {
        let mut s = accept(&target);
        let mut total = 0u64;
        let mut sum = 0u64;
        let mut buf = [0u8; 8192];
        loop {
            match s.read(&mut buf).unwrap() {
                0 => break,
                n => {
                    total += n as u64;
                    sum = buf[..n].iter().fold(sum, |a, b| a + u64::from(*b));
                    thread::sleep(Duration::from_millis(2));
                }
            }
        }
        s.write_all(b"done").unwrap();
        s.shutdown(Shutdown::Write).unwrap();
        (total, sum)
    });
    let (server_address, public_key, peer, observation) =
        spawn_reality_vision_server(address, false);
    let core = start_reality(server_address, &public_key);
    let mut socket = socks(&core, address, &[]);
    let mut payload = Vec::with_capacity(2 * 1024 * 1024);
    let mut x: u32 = 0x1234_5678;
    while payload.len() < 2 * 1024 * 1024 {
        x = x.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
        payload.extend_from_slice(&x.to_le_bytes());
    }
    let expected_sum: u64 = payload.iter().map(|b| u64::from(*b)).sum();
    for chunk in payload.chunks(32 * 1024) {
        socket.write_all(chunk).unwrap();
    }
    socket.shutdown(Shutdown::Write).unwrap();
    let mut down = Vec::new();
    socket.read_to_end(&mut down).unwrap();
    assert_eq!(down, b"done");
    drop(socket);
    let (total, sum) = target_owner.join().unwrap();
    assert_eq!(total, 2 * 1024 * 1024);
    assert_eq!(sum, expected_sum);
    peer.join().unwrap();
    observation.join().unwrap();
    let records = close(core, 1);
    assert_eq!(
        records[0].report.result,
        Ok(AsyncRawSocksSessionTermination::DirectionsClosed)
    );
    assert_eq!(
        records[0].report.io.payload_write_accepted_bytes,
        2 * 1024 * 1024
    );
}

/// Full-duplex 1 MiB non-TLS payload both directions through Reality+Vision,
/// exercising concurrent uplink/downlink framed Vision transport at scale.
#[test]
fn raw_core_vision_plaintext_large_full_duplex_exact() {
    let target = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let address = target.local_addr().unwrap();
    // Target: echo-like duplex — read uplink to EOF while writing downlink.
    let target_owner = thread::spawn(move || {
        let s = accept(&target);
        let mut write_s = s.try_clone().unwrap();
        let writer = thread::spawn(move || {
            let mut x: u32 = 0x1357_9bdf;
            let mut sent = 0usize;
            while sent < 1024 * 1024 {
                let mut buf = Vec::with_capacity(16384);
                while buf.len() < 16384 {
                    x = x.wrapping_mul(48271).wrapping_add(1);
                    buf.extend_from_slice(&x.to_le_bytes());
                }
                write_s.write_all(&buf).unwrap();
                sent += buf.len();
            }
            sent
        });
        let mut s = s;
        let mut total = 0u64;
        let mut sum = 0u64;
        let mut buf = [0u8; 16384];
        loop {
            match s.read(&mut buf).unwrap() {
                0 => break,
                n => {
                    total += n as u64;
                    sum = buf[..n].iter().fold(sum, |a, b| a + u64::from(*b));
                }
            }
        }
        let sent = writer.join().unwrap();
        s.shutdown(Shutdown::Write).unwrap();
        (total, sum, sent)
    });
    let (server_address, public_key, peer, observation) =
        spawn_reality_vision_server(address, false);
    let core = start_reality(server_address, &public_key);
    let mut socket = socks(&core, address, &[]);
    let mut x: u32 = 0x1357_9bdf;
    let mut up = Vec::with_capacity(1024 * 1024);
    while up.len() < 1024 * 1024 {
        x = x.wrapping_mul(48271).wrapping_add(1);
        up.extend_from_slice(&x.to_le_bytes());
    }
    let expected_sum: u64 = up.iter().map(|b| u64::from(*b)).sum();
    let mut up_socket = socket.try_clone().unwrap();
    let writer = thread::spawn(move || {
        up_socket.write_all(&up).unwrap();
        up_socket.shutdown(Shutdown::Write).unwrap();
    });
    let mut down_total = 0u64;
    let mut buf = [0u8; 16384];
    loop {
        let n = socket.read(&mut buf).unwrap();
        if n == 0 {
            break;
        }
        down_total += n as u64;
    }
    assert_eq!(down_total, 1024 * 1024);
    writer.join().unwrap();
    drop(socket);
    let (total, sum, sent) = target_owner.join().unwrap();
    assert_eq!(total, 1024 * 1024);
    assert_eq!(sum, expected_sum);
    assert_eq!(sent, 1024 * 1024);
    peer.join().unwrap();
    observation.join().unwrap();
    let records = close(core, 1);
    let report = &records[0].report;
    assert_eq!(
        report.result,
        Ok(AsyncRawSocksSessionTermination::DirectionsClosed)
    );
    assert_eq!(report.io.body_mode, Some(VlessRawBodyMode::Vision));
    assert_eq!(report.io.payload_read_bytes, 1024 * 1024);
    assert_eq!(report.io.payload_write_accepted_bytes, 1024 * 1024);
}

// REALITY and Vision through the async server relay.

const REALITY_SERVER_PRIVATE_KEY: &str = "EDJUdpi63P4BI0VniavN7_7cuph2VDIQDx4tPEtaaXg";
const ORDINARY_LEAF: &[u8] =
    include_bytes!("../../../weneed-reality-wire/tests/fixtures/ordinary-ecdsa-leaf.der");
const ORDINARY_LEAF_KEY: &[u8] =
    include_bytes!("../../../weneed-reality-wire/tests/fixtures/ordinary-ecdsa-leaf-key.pkcs8.der");
const ORDINARY_ROOT: &[u8] =
    include_bytes!("../../../weneed-reality-wire/tests/fixtures/ordinary-ecdsa-root.der");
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
fn reality_observation_config() -> Arc<rustls::ServerConfig> {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut config = rustls::ServerConfig::builder_with_provider(provider)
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
        let mut server = rustls::ServerConnection::new(reality_observation_config()).unwrap();
        while !server.wants_write() {
            assert!(server.read_tls(&mut socket).unwrap() != 0, "observation target saw EOF before server flight");
            server.process_new_packets().unwrap();
        }
        while server.wants_write() {
            assert!(server.write_tls(&mut socket).unwrap() != 0, "observation target write zero");
        }
        socket.flush().unwrap();
        let mut sink = Vec::new();
        let _ignored = std::io::copy(&mut socket, &mut sink);
    })
}
struct OwnedRealityServer(weneed_config_adapter::CoreConfigPlan);

impl std::ops::Deref for OwnedRealityServer {
    type Target = weneed_config_adapter::RealityServerPlan;
    fn deref(&self) -> &Self::Target {
        match self.0.inbounds()[0].stream().map(weneed_config_adapter::StreamPlan::security) {
            Some(weneed_config_adapter::StreamSecurityPlan::Reality(RealityPlan::Server(plan))) => plan,
            _ => panic!("expected server plan"),
        }
    }
}

fn reality_server_plan(target: SocketAddr) -> OwnedRealityServer {
    let config = parse_native_config_json(&format!(
        r#"{{
            "general":{{"schema":{{"major":1,"minor":0}}}},
            "inbound":[{{
                "tag":"reality-peer","protocol":"vless",
                "listen":{{"address":"127.0.0.1","port":1}},
                "settings":{{"users":[{{"uuid":"{UUID}","flow":"{FLOW}"}}]}},
                "transport":{{"type":"tcp"}},
                "security":{{
                    "type":"reality",
                    "settings":{{
                        "dest":"{target}",
                        "serverNames":["www.microsoft.com"],
                        "privateKey":"{REALITY_SERVER_PRIVATE_KEY}",
                        "minClientVer":"26.6.27",
                        "maxClientVer":"26.6.27",
                        "maxTimeDiffSecs":5,
                        "shortIds":["1020304050607080"]
                    }}
                }}
            }}],
            "outbound":[{{"tag":"direct","protocol":"direct"}}],
            "route":{{"rules":[],"final":"direct"}}
        }}"#
    ))
    .unwrap();
    OwnedRealityServer(config)
}
fn reality_vision_config_value(
    socks: SocketAddr,
    server: SocketAddr,
    public_key: &str,
) -> serde_json::Value {
    serde_json::json!({
        "general": {"schema": {"major": 1, "minor": 0}, "lifecycle": {"shutdownDrainSecs": 0}},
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
            "settings": {"uuid": UUID, "flow": FLOW},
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
        "route": {"rules": [], "final": "raw"}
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
}
fn start_reality(server: SocketAddr, public_key: &str) -> CoreInstance {
    let reservation = crate::test_ports::reserve_v4_tcp().unwrap();
    let addr = reservation.local_addr().unwrap();
    let plan =
        parse_native_config_json(&reality_vision_config_value(addr, server, public_key).to_string())
            .unwrap();
    let platform = PlatformNetwork::new(
        Arc::new(AllowAllSocketPolicy),
        PlatformNetworkCoverage::none().with(PlatformNetworkPurpose::RealityTcp),
    );
    let prepared = CoreInstanceBuilder::new(plan, NoLocalDns, FirstAddress, platform, policy())
        .with_vless_client(raw_reality_client_config())
        .prepare()
        .unwrap();
    assert_eq!(prepared.control().native_raw_socks_snapshot(), None);
    drop(reservation);
    prepared.start().unwrap()
}

/// The authenticated peer exercises the production async Vision relay.
fn vision_reality_peer(server: RealityServer, target: SocketAddr) -> thread::JoinHandle<()> {
    vision_reality_peer_with_cancel(server, target, false)
}

fn vision_reality_peer_with_cancel(
    mut server: RealityServer,
    target: SocketAddr,
    allow_cancel_reset: bool,
) -> thread::JoinHandle<()> {
    thread::spawn(move || {
        let accepted = server.accept(CancellationToken::new()).unwrap();
        let AcceptedConnection::Authenticated(session) = accepted.handshake().unwrap() else {
            panic!("raw Reality client fell back");
        };
        let session = session
            .with_cancellation_poll(CancellationToken::new(), Duration::from_millis(10))
            .unwrap();
        let accepted = vision_inbound().accept(session).unwrap();
        let established = accepted.send_response().unwrap();
        let VlessBodyMode::Vision { user_id } = established.body_mode() else {
            panic!("expected Vision body mode");
        };
        let VlessTransport::Plain(session) = established.into_inner() else {
            panic!("expected plaintext VLESS transport over Reality");
        };
        let target_stream = TcpStream::connect_timeout(&target, BOUND).unwrap();
        bounded(&target_stream);
        let (connection, socket, cancellation, _, boundary) =
            session.into_relay_handoff().unwrap().into_record_bounded_parts();
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let result = runtime.block_on(async {
            use weneed_protocols::raw_server_async_observe::{ObservedAsyncIo, RawServerAsyncObserver};
            use weneed_protocols::reality_server_async_app::relay_reality_vision;
            use weneed_protocols::reality_server_async_handshake::AuthenticatedRealityServerProof;
            use weneed_protocols::server_network::{ServerTargetLease, ServerTcpTarget};
            use weneed_stream_transport::reality_async::RustlsAsyncStream;

            let observer = RawServerAsyncObserver::new(1, 1);
            socket.set_nonblocking(true)?;
            target_stream.set_nonblocking(true)?;
            let (io, tls_boundary) =
                ObservedAsyncIo::client_tls(tokio::net::TcpStream::from_std(socket)?, &observer);
            let stream = RustlsAsyncStream::from_server_record_boundary(io, connection, boundary);
            let target = ServerTcpTarget::new(
                tokio::net::TcpStream::from_std(target_stream)?,
                ServerTargetLease::new(None, None, None, None, None),
            );
            relay_reality_vision(
                stream,
                AuthenticatedRealityServerProof::new_authenticated(),
                tls_boundary,
                target,
                Vec::new(),
                user_id,
                weneed_vision_core::PaddingParameters::default(),
                &cancellation,
                &observer,
            )
            .await
        });
        match result {
            Ok(_) => {}
            Err(error) if allow_cancel_reset && expected_cancel_io(&error) => {}
            Err(error) => panic!("Reality Vision relay failed: {error}"),
        }
    })
}

fn reality_vision_core(delayed_upload: bool) {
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
    let server = RealityServer::bind_with_alpn_profile(
        &reality_server_plan(observation_address),
        observation_address,
        SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
        RealityServerAlpnProfile::None,
    )
    .unwrap();
    let server_address = server.local_addr().unwrap();
    let public_key = base64url(&server.public_key());
    let peer = vision_reality_peer(server, address);
    let core = start_reality(server_address, &public_key);
    let mut socket = socks(
        &core,
        address,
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
    let report = &records[0].report;
    assert_eq!(
        report.result,
        Ok(AsyncRawSocksSessionTermination::DirectionsClosed)
    );
    assert_eq!(report.io.body_mode, Some(VlessRawBodyMode::Vision));
    assert!(matches!(
        report.upload_end,
        Some(VlessRawUploadEnd::TlsCloseNotifyFlushed { .. })
    ));
}

#[test]
fn raw_core_vision_reality_upload_eof_delayed_reply_survives_beyond_one_second() {
    reality_vision_core(false);
}
#[test]
fn raw_core_vision_reality_download_eof_delayed_upload_survives_beyond_one_second() {
    reality_vision_core(true);
}

/// Transfer 1 MiB each way through the async Vision relay with independent half-closes.
#[test]
fn raw_core_vision_reality_large_exact_both_directions() {
    let target = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let address = target.local_addr().unwrap();
    let target_owner = thread::spawn(move || {
        let mut s = accept(&target);
        // Stream the 1 MiB downlink, then read the 1 MiB uplink to EOF.
        let mut x: u32 = 0x1357_9bdf;
        let mut sent = 0usize;
        while sent < 1024 * 1024 {
            let mut buf = Vec::with_capacity(16384);
            while buf.len() < 16384 {
                x = x.wrapping_mul(48271).wrapping_add(1);
                buf.extend_from_slice(&x.to_le_bytes());
            }
            s.write_all(&buf).unwrap();
            sent += buf.len();
        }
        let mut total = 0u64;
        let mut sum = 0u64;
        let mut buf = [0u8; 16384];
        loop {
            match s.read(&mut buf).unwrap() {
                0 => break,
                n => {
                    total += n as u64;
                    sum = buf[..n].iter().fold(sum, |a, b| a + u64::from(*b));
                }
            }
        }
        assert_eq!(total, 1024 * 1024);
        (total, sum)
    });
    let observation_listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let observation_address = observation_listener.local_addr().unwrap();
    let observation = reality_observation_peer(observation_listener);
    let server = RealityServer::bind_with_alpn_profile(
        &reality_server_plan(observation_address),
        observation_address,
        SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
        RealityServerAlpnProfile::None,
    )
    .unwrap();
    let server_address = server.local_addr().unwrap();
    let public_key = base64url(&server.public_key());
    let peer = vision_reality_peer(server, address);
    let core = start_reality(server_address, &public_key);
    let mut socket = socks(&core, address, &[]);
    // Upload while downloading: write the full uplink first (relay pipelines),
    // then read the full downlink, then half-close and expect EOF.
    let mut x: u32 = 0x1357_9bdf;
    let mut up = Vec::with_capacity(1024 * 1024);
    while up.len() < 1024 * 1024 {
        x = x.wrapping_mul(48271).wrapping_add(1);
        up.extend_from_slice(&x.to_le_bytes());
    }
    let expected_sum: u64 = up.iter().map(|b| u64::from(*b)).sum();
    let mut up_socket = socket.try_clone().unwrap();
    let writer = thread::spawn(move || {
        up_socket.write_all(&up).unwrap();
        up_socket.shutdown(Shutdown::Write).unwrap();
    });
    let mut down_total = 0u64;
    let mut buf = [0u8; 16384];
    loop {
        let n = socket.read(&mut buf).unwrap();
        if n == 0 {
            break;
        }
        down_total += n as u64;
    }
    assert_eq!(down_total, 1024 * 1024);
    writer.join().unwrap();
    drop(socket);
    let (total, sum) = target_owner.join().unwrap();
    assert_eq!(total, 1024 * 1024);
    assert_eq!(sum, expected_sum);
    peer.join().unwrap();
    observation.join().unwrap();
    let records = close(core, 1);
    let report = &records[0].report;
    assert_eq!(
        report.result,
        Ok(AsyncRawSocksSessionTermination::DirectionsClosed)
    );
    assert_eq!(report.io.body_mode, Some(VlessRawBodyMode::Vision));
    assert_eq!(report.io.payload_read_bytes, 1024 * 1024);
    assert_eq!(report.io.payload_write_accepted_bytes, 1024 * 1024);
    assert!(matches!(
        report.upload_end,
        Some(VlessRawUploadEnd::TlsCloseNotifyFlushed { .. })
    ));
}

// Direct close controls by layer and direction, revised 2026-09-27.
//
// Retain the original 2026-09-26 results. After Reality Direct without Encryption,
// both directions use raw I/O and the writer sends only TCP FIN. These fixtures
// exercise the codec and relay. vless_direct_go_interop covers real TLS 1.3 and Go.
// Construct TLS-shaped payloads as in weneed-vision-core/src/tls.rs:824-866.
//   Record = [content_type:1][legacy_version:2][length:2 BE][payload].
//   Handshake payload = [handshake_type:1][length:3 BE][body].
// At a complete application_data boundary with direct_copy_eligible and BufferedCopy,
// the writer uses VisionCommand::Direct (writer.rs:465-469). Subsequent batches pass
// through (writer.rs:452-453, 572-573). Reads switch at SwitchToRawAfterDelivery
// (reader.rs:289-301). Defaults are 32 padded batches and 64 KiB (writer.rs:37-46).
// With 2 to 3 batches per direction, handshake boundaries use Continue without early End.
include!("vless_raw_vision_record_test_fixtures.rs");

/// Capture wire bytes in each direction and propagate read EOF as shutdown(Write).
/// This supports byte-level checks for trailing data after `close_notify` or `shutdown`.
#[derive(Clone, Default)]
pub(crate) struct TeeCapture {
    pub(crate) c2s: Arc<std::sync::Mutex<Vec<u8>>>,
    pub(crate) s2c: Arc<std::sync::Mutex<Vec<u8>>>,
}
fn expected_cancel_io(error: &io::Error) -> bool {
    matches!(
        error.kind(),
        io::ErrorKind::ConnectionReset
            | io::ErrorKind::ConnectionAborted
            | io::ErrorKind::BrokenPipe
            | io::ErrorKind::NotConnected
    )
}

fn tee_pump(
    mut from: &TcpStream,
    mut to: &TcpStream,
    capture: &std::sync::Mutex<Vec<u8>>,
    allow_cancel_reset: bool,
) -> io::Result<()> {
    let mut chunk = [0u8; 8192];
    loop {
        let read = match from.read(&mut chunk) {
            Ok(read) => read,
            Err(error) if allow_cancel_reset && expected_cancel_io(&error) => {
                let _ = from.shutdown(Shutdown::Both);
                let _ = to.shutdown(Shutdown::Both);
                return Ok(());
            }
            Err(error) => panic!(
                "tee read failed from {:?} to {:?} after {} bytes: {error:?}",
                from.local_addr(), to.local_addr(), capture.lock().unwrap().len()
            ),
        };
        if read == 0 {
            return to.shutdown(Shutdown::Write);
        }
        capture.lock().unwrap().extend_from_slice(&chunk[..read]);
        if let Err(error) = to.write_all(&chunk[..read]) {
            assert!(allow_cancel_reset && expected_cancel_io(&error), "tee write failed: {error}");
            let _ = from.shutdown(Shutdown::Both);
            let _ = to.shutdown(Shutdown::Both);
            return Ok(());
        }
    }
}
pub(crate) fn tee_listener(upstream: SocketAddr) -> (SocketAddr, TeeCapture, thread::JoinHandle<()>) {
    tee_listener_mode(upstream, false)
}

fn tee_listener_mode(
    upstream: SocketAddr,
    allow_cancel_reset: bool,
) -> (SocketAddr, TeeCapture, thread::JoinHandle<()>) {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let address = listener.local_addr().unwrap();
    let capture = TeeCapture::default();
    let (c2s, s2c) = (Arc::clone(&capture.c2s), Arc::clone(&capture.s2c));
    let handle = thread::spawn(move || {
        let client = accept(&listener);
        let server = TcpStream::connect_timeout(&upstream, BOUND).unwrap();
        bounded(&server);
        // Keep one socket handle per endpoint until both pumps finish. In
        // particular the upload FIN must reach a peer still waiting to reply.
        thread::scope(|scope| {
            let up = scope.spawn(|| tee_pump(&client, &server, &c2s, allow_cancel_reset));
            let down = scope.spawn(|| tee_pump(&server, &client, &s2c, allow_cancel_reset));
            let ends = match (up.join(), down.join()) {
                (Ok(upload), Ok(download)) => [upload, download],
                (upload, download) => {
                    panic!("tee pump failed: upload={upload:?} download={download:?}")
                }
            };
            // In strict mode both pumps only return after read(0): all writes
            // still must succeed. Once BOTH EOFs are observed, Winsock may
            // report NotConnected for the final shutdown on an already closed
            // socket. Do not apply that exception to reads or data writes.
            for end in ends {
                if let Err(error) = end {
                    assert!(
                        error.kind() == io::ErrorKind::NotConnected
                            || (allow_cancel_reset && expected_cancel_io(&error)),
                        "tee half-close failed: {error}"
                    );
                }
            }
        });
    });
    (address, capture, handle)
}

/// Shared final-record check for the older Encryption plus Reality cases.
/// The 19-byte TLS 1.3 outer `application_data` header alone cannot establish
/// the alert contents or count. Verify the retained layer using reports and real TLS peers.
/// Reality Direct without Encryption skips this check.
pub(crate) fn assert_close_notify_tail(c2s: &[u8]) {
    const CLOSE_NOTIFY_HEADER: [u8; 5] = [0x17, 0x03, 0x03, 0x00, 0x13];
    assert!(
        c2s.len() >= 24,
        "c2s wire too short for the registered 24-byte TLS record shape: {} bytes",
        c2s.len()
    );
    let tail = &c2s[c2s.len() - 24..];
    assert_eq!(
        &tail[..5],
        &CLOSE_NOTIFY_HEADER,
        "c2s final 24 bytes do not match the registered TLS record header shape: tail={tail:02x?}"
    );
}

/// After both TCP EOFs, verify the known raw records immediately follow the old layer.
/// No outer control record may appear before FIN. Check only TLS boundaries in the
/// prefix because the ciphertext does not reveal Vision commands or TLS alerts.
fn assert_raw_record_suffix_at_eof(wire: &[u8], raw_records: &[u8], direction: &str) {
    assert_ne!(raw_records, [] as [u8; 0]);
    assert!(wire.len() > raw_records.len(), "{direction}: missing outer TLS prefix");
    let boundary = wire.len() - raw_records.len();
    assert_eq!(
        &wire[boundary..], raw_records,
        "{direction}: raw records changed or extra bytes followed them before TCP EOF"
    );
    let mut cursor = 0;
    let mut final_outer_type = 0;
    while cursor < boundary {
        assert!(cursor + 5 <= boundary, "{direction}: raw suffix splits an outer record header");
        final_outer_type = wire[cursor];
        assert!(matches!(final_outer_type, 20..=23), "{direction}: invalid outer TLS record type");
        assert_eq!(wire[cursor + 1], 3, "{direction}: invalid outer TLS record version");
        let length = usize::from(u16::from_be_bytes([wire[cursor + 3], wire[cursor + 4]]));
        cursor += 5 + length;
        assert!(cursor <= boundary, "{direction}: raw suffix splits an outer record payload");
    }
    assert_eq!(cursor, boundary, "{direction}: raw suffix is not at an outer record boundary");
    assert_eq!(final_outer_type, 23, "{direction}: final outer frame must be carried in TLS application_data");
}

#[test]
fn raw_core_vision_direct_cancel_after_upload_eof_is_whole_session_not_half_close() {
    let client_hello = tls13_client_hello_record();
    let server_hello = tls13_server_hello_record();
    let up_1 = tls13_app_record(b"direct-cancel-up-1");
    let up_2 = tls13_app_record(b"direct-cancel-up-2");
    let upload = [up_1.clone(), up_2.clone()].concat();

    let target = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let address = target.local_addr().unwrap();
    let (entered, ready) = std::sync::mpsc::sync_channel(1);
    let (proceed_tx, proceed) = std::sync::mpsc::sync_channel(1);
    let (p_hello, p_sh, p_up) = (client_hello.clone(), server_hello.clone(), upload.clone());
    let target_owner = thread::spawn(move || {
        let mut s = accept(&target);
        let mut hello = vec![0u8; p_hello.len()];
        s.read_exact(&mut hello).unwrap();
        assert_eq!(hello, p_hello);
        s.write_all(&p_sh).unwrap();
        let mut rest = Vec::new();
        s.read_to_end(&mut rest).unwrap();
        assert_eq!(rest, p_up, "Direct upload must be byte-exact before cancel");
        entered.send(()).unwrap();
        proceed.recv_timeout(BOUND).unwrap();
        let mut end = [0];
        match s.read(&mut end) {
            Ok(0) => {}
            Err(error) if expected_cancel_io(&error) => {
                eprintln!(
                    "RAW_VISION_DIRECT_CANCEL_PEER|kind={:?}|os={:?}",
                    error.kind(),
                    error.raw_os_error()
                );
            }
            other => panic!("direct cancel-after-eof vision target unexpected terminal: {other:?}"),
        }
        let _ = s.shutdown(Shutdown::Write);
    });
    let (server_address, public_key, peer, observation) =
        spawn_reality_vision_server(address, true);
    let core = start_reality(server_address, &public_key);
    let mut first = socks(&core, address, &client_hello);
    let mut buf = vec![0u8; server_hello.len()];
    first.read_exact(&mut buf).unwrap();
    assert_eq!(buf, server_hello);
    first.write_all(&up_1).unwrap();
    thread::sleep(Duration::from_millis(200));
    first.write_all(&up_2).unwrap();
    first.shutdown(Shutdown::Write).unwrap();
    ready.recv_timeout(BOUND).unwrap();
    assert!(core.control().cancel_native_raw_session(1));
    let mut eof = [0];
    assert_eq!(first.read(&mut eof).unwrap(), 0);
    proceed_tx.send(()).unwrap();
    drop(first);
    target_owner.join().unwrap();
    peer.join().unwrap();
    observation.join().unwrap();
    let records = close(core, 1);
    assert_eq!(
        records[0].report.result,
        Ok(AsyncRawSocksSessionTermination::Cancelled)
    );
    assert_eq!(records[0].report.io.body_mode, Some(VlessRawBodyMode::Vision));
}

/// For Reality Direct without Encryption, the production relay ends c2s with `up_2`
/// and s2c with `down_2+down_3`. Both start on record boundaries and end at FIN.
/// These local codec controls complement the separate real TLS and Go interop fixtures.
#[test]
fn raw_core_vision_direct_reality_raw_record_tails_and_relay_order() {
    let client_hello = tls13_client_hello_record();
    let server_hello = tls13_server_hello_record();
    let down_1 = tls13_app_record(b"direct-reality-down-1");
    let down_2 = tls13_app_record(b"direct-reality-down-2");
    let down_3 = tls13_app_record(b"direct-reality-down-3-after-upload-eof");
    let up_1 = tls13_app_record(b"direct-reality-up-1");
    let up_2 = tls13_app_record(b"direct-reality-up-2");
    let upload_rest = [up_1.clone(), up_2.clone()].concat();
    let transparent_down = [down_2.clone(), down_3.clone()].concat();

    let target = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let address = target.local_addr().unwrap();
    let (t_hello, t_sh, t_d1, t_d2, t_d3, t_rest) = (
        client_hello.clone(),
        server_hello.clone(),
        down_1.clone(),
        down_2.clone(),
        down_3.clone(),
        upload_rest.clone(),
    );
    let target_owner = thread::spawn(move || {
        let mut s = accept(&target);
        let mut hello = vec![0u8; t_hello.len()];
        s.read_exact(&mut hello).unwrap();
        assert_eq!(hello, t_hello);
        s.write_all(&t_sh).unwrap();
        thread::sleep(Duration::from_millis(200));
        s.write_all(&t_d1).unwrap();
        thread::sleep(Duration::from_millis(200));
        s.write_all(&t_d2).unwrap();
        let mut rest = Vec::new();
        s.read_to_end(&mut rest).unwrap();
        assert_eq!(rest, t_rest, "Direct upload must be byte-exact with zero trailing bytes");
        s.write_all(&t_d3).unwrap();
        s.shutdown(Shutdown::Write).unwrap();
    });
    let observation_listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let observation_address = observation_listener.local_addr().unwrap();
    let observation = reality_observation_peer(observation_listener);
    let server = RealityServer::bind_with_alpn_profile(
        &reality_server_plan(observation_address),
        observation_address,
        SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
        RealityServerAlpnProfile::None,
    )
    .unwrap();
    let server_address = server.local_addr().unwrap();
    let public_key = base64url(&server.public_key());
    let (tee_address, capture, tee) = tee_listener(server_address);
    let peer = vision_reality_peer(server, address);
    let core = start_reality(tee_address, &public_key);

    let mut socket = socks(&core, address, &client_hello);
    let mut buf = vec![0u8; server_hello.len()];
    socket.read_exact(&mut buf).unwrap();
    assert_eq!(buf, server_hello);
    let mut buf = vec![0u8; down_1.len()];
    socket.read_exact(&mut buf).unwrap();
    assert_eq!(buf, down_1);
    let mut buf = vec![0u8; down_2.len()];
    socket.read_exact(&mut buf).unwrap();
    assert_eq!(buf, down_2);
    socket.write_all(&up_1).unwrap();
    thread::sleep(Duration::from_millis(200));
    socket.write_all(&up_2).unwrap();
    socket.shutdown(Shutdown::Write).unwrap();
    let mut tail = Vec::new();
    socket.read_to_end(&mut tail).unwrap();
    assert_eq!(tail, down_3, "download after upload EOF must arrive intact through the async Vision relay");
    let mut eof = [0u8; 1];
    assert_eq!(socket.read(&mut eof).unwrap(), 0, "zero bytes after download EOF");
    drop(socket);

    target_owner.join().unwrap();
    peer.join().unwrap();
    observation.join().unwrap();
    tee.join().unwrap();
    let c2s = capture.c2s.lock().unwrap().clone();
    let s2c = capture.s2c.lock().unwrap().clone();
    assert_raw_record_suffix_at_eof(&c2s, &up_2, "c2s");
    assert_raw_record_suffix_at_eof(&s2c, &transparent_down, "s2c");
    let records = close(core, 1);
    let report = &records[0].report;
    assert_eq!(
        report.result,
        Ok(AsyncRawSocksSessionTermination::DirectionsClosed)
    );
    assert_eq!(report.io.body_mode, Some(VlessRawBodyMode::Vision));
    assert!(matches!(
        report.upload_end,
        Some(VlessRawUploadEnd::TcpWriteShutdown { .. })
    ));
}

/// Reality Direct without Encryption. After upload FIN, wait 1200 ms
/// (longer than Go's roughly 1 s teardown window) and verify the exact reply.
#[test]
fn raw_core_vision_direct_reality_upload_eof_delayed_reply_survives_beyond_one_second() {
    let client_hello = tls13_client_hello_record();
    let server_hello = tls13_server_hello_record();
    let up_1 = tls13_app_record(b"direct-delayed-up-1");
    let up_2 = tls13_app_record(b"direct-delayed-up-2");
    let reply = tls13_app_record(b"direct-delayed-reply-beyond-one-second");
    let upload = [up_1.clone(), up_2.clone()].concat();

    let target = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let address = target.local_addr().unwrap();
    let (t_hello, t_sh, t_rest, t_reply) = (
        client_hello.clone(),
        server_hello.clone(),
        upload.clone(),
        reply.clone(),
    );
    let target_owner = thread::spawn(move || {
        let mut s = accept(&target);
        let mut hello = vec![0u8; t_hello.len()];
        s.read_exact(&mut hello).unwrap();
        assert_eq!(hello, t_hello);
        s.write_all(&t_sh).unwrap();
        let mut rest = Vec::new();
        s.read_to_end(&mut rest).unwrap();
        assert_eq!(rest, t_rest);
        thread::sleep(Duration::from_millis(1200));
        s.write_all(&t_reply).unwrap();
        s.shutdown(Shutdown::Write).unwrap();
    });
    let observation_listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let observation_address = observation_listener.local_addr().unwrap();
    let observation = reality_observation_peer(observation_listener);
    let server = RealityServer::bind_with_alpn_profile(
        &reality_server_plan(observation_address),
        observation_address,
        SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
        RealityServerAlpnProfile::None,
    )
    .unwrap();
    let server_address = server.local_addr().unwrap();
    let public_key = base64url(&server.public_key());
    let (tee_address, capture, tee) = tee_listener(server_address);
    let peer = vision_reality_peer(server, address);
    let core = start_reality(tee_address, &public_key);

    let mut socket = socks(&core, address, &client_hello);
    let mut buf = vec![0u8; server_hello.len()];
    socket.read_exact(&mut buf).unwrap();
    assert_eq!(buf, server_hello);
    socket.write_all(&up_1).unwrap();
    thread::sleep(Duration::from_millis(200));
    socket.write_all(&up_2).unwrap();
    socket.shutdown(Shutdown::Write).unwrap();
    let started = Instant::now();
    let mut got = Vec::new();
    socket.read_to_end(&mut got).unwrap();
    assert_eq!(got, reply);
    assert!(started.elapsed() >= Duration::from_millis(1200));
    drop(socket);
    target_owner.join().unwrap();
    peer.join().unwrap();
    observation.join().unwrap();
    tee.join().unwrap();
    assert_raw_record_suffix_at_eof(&capture.c2s.lock().unwrap(), &up_2, "delayed-reply c2s");
    let records = close(core, 1);
    let report = &records[0].report;
    assert_eq!(
        report.result,
        Ok(AsyncRawSocksSessionTermination::DirectionsClosed)
    );
    assert_eq!(report.io.body_mode, Some(VlessRawBodyMode::Vision));
    assert!(matches!(
        report.upload_end,
        Some(VlessRawUploadEnd::TcpWriteShutdown { .. })
    ));
}

/// Reverse direction. After raw download FIN the client waits
/// 1200 ms before uploading. Verify exact upload bytes.
#[test]
fn raw_core_vision_direct_reality_download_eof_delayed_upload_survives_beyond_one_second() {
    let client_hello = tls13_client_hello_record();
    let server_hello = tls13_server_hello_record();
    let down_1 = tls13_app_record(b"direct-delayed-down-1");
    let down_2 = tls13_app_record(b"direct-delayed-down-2");
    let up_1 = tls13_app_record(b"direct-late-up-1");
    let up_2 = tls13_app_record(b"direct-late-up-2");
    let download = [server_hello.clone(), down_1.clone(), down_2.clone()].concat();
    let upload = [client_hello.clone(), up_1.clone(), up_2.clone()].concat();

    let target = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let address = target.local_addr().unwrap();
    let (t_sh, t_d1, t_d2, t_up) = (
        server_hello.clone(),
        down_1.clone(),
        down_2.clone(),
        upload.clone(),
    );
    let target_owner = thread::spawn(move || {
        let mut s = accept(&target);
        s.write_all(&t_sh).unwrap();
        thread::sleep(Duration::from_millis(200));
        s.write_all(&t_d1).unwrap();
        thread::sleep(Duration::from_millis(200));
        s.write_all(&t_d2).unwrap();
        s.shutdown(Shutdown::Write).unwrap();
        let mut up = Vec::new();
        s.read_to_end(&mut up).unwrap();
        assert_eq!(up, t_up, "late upload after download EOF must be byte-exact (C2)");
    });
    let observation_listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let observation_address = observation_listener.local_addr().unwrap();
    let observation = reality_observation_peer(observation_listener);
    let server = RealityServer::bind_with_alpn_profile(
        &reality_server_plan(observation_address),
        observation_address,
        SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
        RealityServerAlpnProfile::None,
    )
    .unwrap();
    let server_address = server.local_addr().unwrap();
    let public_key = base64url(&server.public_key());
    let (tee_address, capture, tee) = tee_listener(server_address);
    let peer = vision_reality_peer(server, address);
    let core = start_reality(tee_address, &public_key);

    let mut socket = socks(&core, address, &client_hello);
    let started = Instant::now();
    let mut down = Vec::new();
    socket.read_to_end(&mut down).unwrap();
    assert_eq!(down, download);
    thread::sleep(Duration::from_millis(1200));
    socket.write_all(&up_1).unwrap();
    thread::sleep(Duration::from_millis(200));
    socket.write_all(&up_2).unwrap();
    socket.shutdown(Shutdown::Write).unwrap();
    assert!(started.elapsed() >= Duration::from_millis(1200));
    drop(socket);
    target_owner.join().unwrap();
    peer.join().unwrap();
    observation.join().unwrap();
    tee.join().unwrap();
    assert_raw_record_suffix_at_eof(&capture.c2s.lock().unwrap(), &up_2, "delayed-upload c2s");
    assert_raw_record_suffix_at_eof(&capture.s2c.lock().unwrap(), &down_2, "delayed-upload s2c");
    let records = close(core, 1);
    let report = &records[0].report;
    assert_eq!(
        report.result,
        Ok(AsyncRawSocksSessionTermination::DirectionsClosed)
    );
    assert_eq!(report.io.body_mode, Some(VlessRawBodyMode::Vision));
    assert!(matches!(
        report.upload_end,
        Some(VlessRawUploadEnd::TcpWriteShutdown { .. })
    ));
}

/// Explicit codec control over Reality: only upload promises Direct. The
/// reverse direction remains framed inside outer TLS through a delayed
/// non-TLS response after the raw upload FIN.
#[test]
fn raw_core_vision_one_direction_direct_keeps_reverse_continue_frames() {
    let client_hello = tls13_client_hello_record();
    let server_hello = tls13_server_hello_record();
    let up_1 = tls13_app_record(b"one-way-direct-first");
    let up_2 = tls13_app_record(b"one-way-direct-raw-tail");
    let reply = b"reverse-still-framed-after-upload-fin";
    let target = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let address = target.local_addr().unwrap();
    let (received_first, first_ready) = std::sync::mpsc::sync_channel(1);
    let (hello, sh, first, second) = (
        client_hello.clone(), server_hello.clone(), up_1.clone(), up_2.clone(),
    );
    let target_owner = thread::spawn(move || {
        let mut socket = accept(&target);
        let mut bytes = vec![0; hello.len()];
        socket.read_exact(&mut bytes).unwrap();
        assert_eq!(bytes, hello);
        socket.write_all(&sh).unwrap();
        let mut bytes = vec![0; first.len()];
        socket.read_exact(&mut bytes).unwrap();
        assert_eq!(bytes, first);
        received_first.send(()).unwrap();
        let mut rest = Vec::new();
        socket.read_to_end(&mut rest).unwrap();
        assert_eq!(rest, second);
        thread::sleep(Duration::from_millis(1200));
        socket.write_all(reply).unwrap();
        socket.shutdown(Shutdown::Write).unwrap();
    });
    let (server_address, public_key, peer, observation) =
        spawn_reality_vision_server(address, false);
    let (tee_address, capture, tee) = tee_listener(server_address);
    let core = start_reality(tee_address, &public_key);
    let mut socket = socks(&core, address, &client_hello);
    let mut hello = vec![0; server_hello.len()];
    socket.read_exact(&mut hello).unwrap();
    assert_eq!(hello, server_hello);
    socket.write_all(&up_1).unwrap();
    first_ready.recv_timeout(BOUND).unwrap();
    socket.write_all(&up_2).unwrap();
    socket.shutdown(Shutdown::Write).unwrap();
    let mut tail = Vec::new();
    socket.read_to_end(&mut tail).unwrap();
    assert_eq!(tail, reply);
    drop(socket);
    target_owner.join().unwrap();
    peer.join().unwrap();
    observation.join().unwrap();
    tee.join().unwrap();
    assert_raw_record_suffix_at_eof(&capture.c2s.lock().unwrap(), &up_2, "one-way-direct c2s");
    let reverse = capture.s2c.lock().unwrap();
    assert!(
        !reverse.ends_with(reply),
        "reverse direction must remain encrypted/framed rather than raw"
    );
    let mut cursor = 0usize;
    while cursor < reverse.len() {
        assert!(cursor + 5 <= reverse.len(), "reverse truncated outer TLS record header");
        assert!(matches!(reverse[cursor], 20..=23), "reverse invalid outer TLS record type");
        assert_eq!(reverse[cursor + 1], 3, "reverse invalid outer TLS record version");
        let len = usize::from(u16::from_be_bytes([reverse[cursor + 3], reverse[cursor + 4]]));
        cursor += 5 + len;
        assert!(cursor <= reverse.len(), "reverse truncated outer TLS record payload");
    }
    assert_eq!(cursor, reverse.len(), "reverse must end cleanly on outer TLS record boundary");
    drop(reverse);
    let records = close(core, 1);
    assert_eq!(records[0].report.result, Ok(AsyncRawSocksSessionTermination::DirectionsClosed));
    assert!(matches!(records[0].report.upload_end, Some(VlessRawUploadEnd::TcpWriteShutdown { .. })));
}

/// Cancellation after confirmed raw upload data closes the whole no-Encryption
/// Reality session. Both application directions are still open at cancellation.
#[test]
fn raw_core_vision_direct_reality_cancel_closes_both_directions_after_raw_payload() {
    let client_hello = tls13_client_hello_record();
    let server_hello = tls13_server_hello_record();
    let up_1 = tls13_app_record(b"reality-cancel-final-framed-batch");
    let up_2 = tls13_app_record(b"reality-cancel-confirmed-raw-batch");
    let target = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let address = target.local_addr().unwrap();
    let (received, ready) = std::sync::mpsc::sync_channel(1);
    let (hello, sh, first, second) = (
        client_hello.clone(), server_hello.clone(), up_1.clone(), up_2.clone(),
    );
    let target_owner = thread::spawn(move || {
        let mut socket = accept(&target);
        let mut bytes = vec![0; hello.len()];
        socket.read_exact(&mut bytes).unwrap();
        assert_eq!(bytes, hello);
        socket.write_all(&sh).unwrap();
        for payload in [first, second] {
            let mut bytes = vec![0; payload.len()];
            socket.read_exact(&mut bytes).unwrap();
            assert_eq!(bytes, payload);
            received.send(()).unwrap();
        }
        match socket.read(&mut [0; 1]) {
            Ok(0) => {}
            Err(error) if expected_cancel_io(&error) => {}
            other => panic!("target must observe cancellation without extra bytes: {other:?}"),
        }
        let _ = socket.shutdown(Shutdown::Write);
    });
    let observation_listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let observation_address = observation_listener.local_addr().unwrap();
    let observation = reality_observation_peer(observation_listener);
    let server = RealityServer::bind_with_alpn_profile(
        &reality_server_plan(observation_address),
        observation_address,
        SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
        RealityServerAlpnProfile::None,
    ).unwrap();
    let public_key = base64url(&server.public_key());
    let (tee_address, capture, tee) = tee_listener_mode(server.local_addr().unwrap(), true);
    let peer = vision_reality_peer_with_cancel(server, address, true);
    let core = start_reality(tee_address, &public_key);
    let mut socket = socks(&core, address, &client_hello);
    let mut hello = vec![0; server_hello.len()];
    socket.read_exact(&mut hello).unwrap();
    assert_eq!(hello, server_hello);
    socket.write_all(&up_1).unwrap();
    ready.recv_timeout(BOUND).unwrap();
    socket.write_all(&up_2).unwrap();
    ready.recv_timeout(BOUND).unwrap();
    assert!(core.control().cancel_native_raw_session(1));
    match socket.read(&mut [0; 1]) {
        Ok(0) => {}
        Err(error) if expected_cancel_io(&error) => {}
        other => panic!("SOCKS peer must observe whole-session cancellation: {other:?}"),
    }
    drop(socket);
    target_owner.join().unwrap();
    peer.join().unwrap();
    observation.join().unwrap();
    tee.join().unwrap();
    assert_raw_record_suffix_at_eof(&capture.c2s.lock().unwrap(), &up_2, "cancelled Reality upload");
    let records = close(core, 1);
    assert_eq!(records[0].report.result, Ok(AsyncRawSocksSessionTermination::Cancelled));
    assert_eq!(records[0].report.io.body_mode, Some(VlessRawBodyMode::Vision));
    assert!(records[0].report.upload_end.is_none(), "cancel happened before upload EOF");
}
