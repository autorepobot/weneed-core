// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! One formal Core owns WS, RAW and REALITY listeners plus configured DNS.
//! Known public test fixtures supply the REALITY certificate/key/ML-DSA seed;
//! no deployed credential or external network is used.

use super::*;
use weneed_reality_server::RealityCertificateTemplate;
use rustls::client::WebPkiServerVerifier;
use rustls::pki_types::{CertificateDer, PrivatePkcs8KeyDer};
use rustls::{RootCertStore, ServerConfig, ServerConnection};

const REALITY_NAME: &str = "www.microsoft.com";
const REALITY_KEY: &str = "EDJUdpi63P4BI0VniavN7_7cuph2VDIQDx4tPEtaaXg";
const REALITY_PRIVATE: [u8; 32] = [
    0x10, 0x32, 0x54, 0x76, 0x98, 0xba, 0xdc, 0xfe, 0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef,
    0xfe, 0xdc, 0xba, 0x98, 0x76, 0x54, 0x32, 0x10, 0x0f, 0x1e, 0x2d, 0x3c, 0x4b, 0x5a, 0x69, 0x78,
];
const MLDSA_SEED: [u8; 32] = [
    0x80, 0x81, 0x82, 0x83, 0x84, 0x85, 0x86, 0x87, 0x88, 0x89, 0x8a, 0x8b, 0x8c, 0x8d, 0x8e, 0x8f,
    0x90, 0x91, 0x92, 0x93, 0x94, 0x95, 0x96, 0x97, 0x98, 0x99, 0x9a, 0x9b, 0x9c, 0x9d, 0x9e, 0x9f,
];
const ROOT: &[u8] = include_bytes!("../../../../weneed-reality-wire/tests/fixtures/ordinary-ecdsa-root.der");

fn network() -> PlatformNetwork {
    PlatformNetwork::new(
        Arc::new(AllowAllSocketPolicy),
        PlatformNetworkCoverage::none()
            .with(PlatformNetworkPurpose::VlessRawTcp)
            .with(PlatformNetworkPurpose::FreedomTcp)
            .with(PlatformNetworkPurpose::RealityTcp)
            .with(PlatformNetworkPurpose::DnsTcp)
            .with(PlatformNetworkPurpose::DnsClassicUdp),
    )
}

fn group_policy() -> CoreHostPolicy {
    let poll = Duration::from_millis(10);
    let handshake = SocksHandshakePolicy::new(Duration::from_secs(10), poll).unwrap();
    let session = SocksSessionPolicy::new(handshake, Duration::from_secs(30), poll).unwrap();
    let listener = SocksListenerPolicy::new(8, 16, poll, BOUND, session).unwrap();
    CoreHostPolicy::new(3, listener, poll, poll, BOUND).unwrap()
}

fn observation(connections: usize) -> TargetPeer {
    TargetPeer::script(move |listener, stop, active| {
        // Reuse reality_client_lifecycle::large_observation_server_config's
        // real certificate padding: ML-DSA cannot fit the tiny ordinary leaf
        // flight. This is generated fixture material, never a fake TLS flight.
        let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let mut parameters = rcgen::CertificateParams::default();
        let mut state = 0x9e37_79b9_7f4a_7c15_u64;
        let padding = (0..32 * 1024)
            .map(|_| {
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                state.to_le_bytes()[0]
            })
            .collect();
        parameters
            .custom_extensions
            .push(rcgen::CustomExtension::from_oid_content(
                &[1, 3, 6, 1, 4, 1, 55_555, 1],
                padding,
            ));
        let certificate = parameters.self_signed(&key).unwrap();
        let mut config = ServerConfig::builder_with_provider(Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![certificate.der().clone()],
            PrivatePkcs8KeyDer::from(key.serialize_der()).into(),
        )
        .unwrap();
        config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
        let config = Arc::new(config);
        for sequence in 0..connections {
            let mut socket = accept(&listener, &stop).unwrap();
            *active.lock().unwrap() = Some(socket.try_clone().unwrap());
            let mut server = ServerConnection::new(Arc::clone(&config)).unwrap();
            // REALITY borrows this genuine server flight; the observation
            // connection is deliberately not an authenticated business TLS.
            while !server.wants_write() {
                assert_ne!(server.read_tls(&mut socket).unwrap(), 0);
                server.process_new_packets().unwrap();
            }
            while server.wants_write() {
                assert_ne!(server.write_tls(&mut socket).unwrap(), 0);
            }
            socket.flush().unwrap();
            let mut scratch = [0; 4096];
            loop {
                match socket.read(&mut scratch) {
                    Ok(0) => break,
                    Ok(_) => {}
                    Err(error) if error.kind() == std::io::ErrorKind::ConnectionReset => break,
                    Err(error) => panic!("borrowed REALITY observation termination: {error:?}"),
                }
            }
            *active.lock().unwrap() = None;
            eprintln!("MIXED_REALITY_OBSERVATION sequence={sequence} original_socket_eof=true");
        }
    })
}

struct Mixed {
    core: CoreInstance,
    control: CoreControl,
    addresses: [SocketAddr; 3],
    observation: TargetPeer,
}

impl Mixed {
    fn start(observations: usize) -> Self {
        let observation = observation(observations);
        let reservations = (0..3)
            .map(|_| TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap())
            .collect::<Vec<_>>();
        let addresses: [SocketAddr; 3] =
            std::array::from_fn(|index| reservations[index].local_addr().unwrap());
        let value = json!({
            "general": {"schema": {"major": 1, "minor": 0}, "lifecycle": {"shutdownDrainSecs": 0}},
            "inbound": [
                {
                    "tag": "mixed-ws",
                    "protocol": "vless",
                    "listen": {"address": "127.0.0.1", "port": addresses[0].port()},
                    "settings": {"users": [{"uuid": UUID}]},
                    "transport": {
                        "type": "ws",
                        "settings": {"host": HTTP_HOST, "path": "/ws-core?token=core-query", "maxEarlyDataBytes": 4096}
                    },
                    "security": {"type": "none"}
                },
                {
                    "tag": "mixed-raw",
                    "protocol": "vless",
                    "listen": {"address": "127.0.0.1", "port": addresses[1].port()},
                    "settings": {"users": [{"uuid": UUID}]},
                    "transport": {"type": "tcp"},
                    "security": {"type": "none"}
                },
                {
                    "tag": "mixed-reality",
                    "protocol": "vless",
                    "listen": {"address": "127.0.0.1", "port": addresses[2].port()},
                    "settings": {"users": [{"uuid": UUID}]},
                    "transport": {"type": "tcp"},
                    "security": {
                        "type": "reality",
                        "settings": {
                            "dest": observation.address.to_string(),
                            "serverNames": [REALITY_NAME],
                            "privateKey": REALITY_KEY,
                            "minClientVer": "26.6.27",
                            "maxClientVer": "26.6.27",
                            "maxTimeDiffSecs": 5,
                            "shortIds": ["1020304050607080"],
                            "mldsa65Seed": base64url(&MLDSA_SEED)
                        }
                    }
                }
            ],
            "dns": {
                "resolvers": [{"tag": "hosts", "type": "hosts", "settings": {"entries": {(TARGET_DOMAIN): "127.0.0.1"}}}],
                "final": "hosts"
            },
            "outbound": [{"tag": "direct", "protocol": "direct", "dial": {"domainResolver": "hosts"}}],
            "route": {
                "rules": [
                    {"when": {"domain": [TARGET_DOMAIN]}, "action": {"type": "route", "outbound": "direct"}},
                    {"action": {"type": "reject"}}
                ]
            }
        });
        let prepared = ConfiguredCoreInstanceBuilder::new(
            parse_native_config_json(&value.to_string()).unwrap(),
            FirstAddress,
            network(),
            group_policy(),
        )
        .with_socks_execution_mode(CoreSocksExecutionMode::NativeVlessRawServerExperimental)
        .prepare()
        .unwrap();
        assert!(
            prepared
                .control()
                .native_vless_server_snapshots()
                .is_empty()
        );
        drop(reservations);
        let core = prepared.start().unwrap();
        assert_eq!(core.listener_addrs(), addresses.as_slice());
        let control = core.control();
        let mixed = Self {
            core,
            control,
            addresses,
            observation,
        };
        mixed.wait(|snapshots| {
            snapshots
                .iter()
                .all(|snapshot| snapshot.listener_alive && snapshot.owner_alive)
        });
        mixed
    }

    fn snapshots(&self) -> Vec<RawServerAsyncSnapshot> {
        indexed(&self.control)
    }

    fn wait(
        &self,
        ready: impl Fn(&[RawServerAsyncSnapshot]) -> bool,
    ) -> Vec<RawServerAsyncSnapshot> {
        let deadline = Instant::now() + BOUND;
        loop {
            let snapshots = self.snapshots();
            if ready(&snapshots) {
                return snapshots;
            }
            assert!(
                Instant::now() < deadline,
                "mixed Core observation deadline: {snapshots:?}"
            );
            thread::sleep(Duration::from_millis(5));
        }
    }

    fn running(&self) {
        assert_eq!(self.core.status().state(), CoreLifecycleState::Running);
        assert!(!self.core.status().shutdown_requested());
        assert!(
            self.snapshots()
                .iter()
                .all(|snapshot| snapshot.listener_alive && snapshot.owner_alive)
        );
    }

    fn finish(self, completed: [usize; 3], cancelled: [usize; 3]) {
        let Self {
            core,
            control,
            addresses,
            observation,
        } = self;
        let report = core.shutdown().unwrap();
        assert!(report.cleanup_failures().is_empty(), "{report:?}");
        assert!(!report.shutdown_bound_exceeded(), "{report:?}");
        let Some(VlessServerCoreReport::Group(reports)) = report.native_vless_server() else {
            panic!("expected independent indexed group reports: {report:?}");
        };
        assert_eq!(reports.len(), 3);
        for (index, entry) in reports.iter().enumerate() {
            assert_eq!(entry.inbound_index, index);
            assert!(!entry.failed, "{entry:?}");
            assert!(matches!(
                (index, entry.report.as_deref()),
                (0, Some(VlessServerCoreReport::WebSocket(_)))
                    | (1, Some(VlessServerCoreReport::Plain(_)))
                    | (2, Some(VlessServerCoreReport::Reality(_)))
            ));
        }
        for (index, snapshot) in indexed(&control).iter().enumerate() {
            eprintln!(
                "MIXED_SERVER_TERMINAL inbound={index} completed={} cancelled={} failures={} active={} tasks_started={} tasks_joined={} snapshot={snapshot:?}",
                snapshot.sessions_completed,
                snapshot.sessions_cancelled,
                snapshot.handshake_failures,
                snapshot.active,
                snapshot.tasks_started,
                snapshot.tasks_joined
            );
            assert_eq!(
                snapshot.sessions_completed, completed[index],
                "inbound {index}: {snapshot:?}"
            );
            assert_eq!(
                snapshot.sessions_cancelled, cancelled[index],
                "inbound {index}: {snapshot:?}"
            );
            assert_eq!(snapshot.tasks_started, snapshot.tasks_finished);
            assert_eq!(snapshot.tasks_started, snapshot.tasks_joined);
            assert_eq!(
                (
                    snapshot.active,
                    snapshot.handshakes,
                    snapshot.session_tasks,
                    snapshot.raw_io,
                    snapshot.reserved_active,
                    snapshot.reserved_handshakes,
                    snapshot.bridge_inflight,
                    snapshot.bridge_queued,
                    snapshot.bridge_active,
                    snapshot.bridge_worker_alive
                ),
                (0, 0, 0, 0, 0, 0, 0, 0, 0, 0)
            );
            assert!(!snapshot.listener_alive && !snapshot.owner_alive && !snapshot.runtime_alive);
            assert_eq!(
                (
                    snapshot.task_panics,
                    snapshot.tasks_aborted,
                    snapshot.worker_panics
                ),
                (0, 0, 0)
            );
            if let Some(reality) = &snapshot.reality {
                let cpu = reality.cpu.as_ref().unwrap();
                assert_eq!(
                    (cpu.queued, cpu.active, cpu.inflight, cpu.worker_alive),
                    (0, 0, 0, 0)
                );
            }
        }
        let dns = report.configured_network().unwrap();
        assert!(dns.lookups_succeeded() > 0, "{dns:?}");
        assert_eq!((dns.udp_queries(), dns.configured_tcp_queries()), (0, 0));
        for address in addresses {
            assert!(
                TcpListener::bind(address).is_ok(),
                "mixed listener remained owned: {address}"
            );
        }
        observation.join();
    }
}

fn indexed(control: &CoreControl) -> Vec<RawServerAsyncSnapshot> {
    let indexed = control.native_vless_server_snapshots();
    assert_eq!(
        indexed.len(),
        3,
        "every listener needs a distinct observation identity"
    );
    indexed
        .iter()
        .enumerate()
        .map(|(index, (inbound, snapshot))| {
            assert_eq!(*inbound, index);
            snapshot.clone()
        })
        .collect()
}

fn dependencies() -> CoreVlessClientConfig {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut roots = RootCertStore::empty();
    roots.add(CertificateDer::from(ROOT)).unwrap();
    let verifier =
        WebPkiServerVerifier::builder_with_provider(Arc::new(roots), Arc::clone(&provider))
            .build()
            .unwrap();
    let reality = RealityClientDeadlinePolicy::new(
        Duration::from_secs(5),
        Duration::from_secs(2),
        Duration::from_secs(2),
        Duration::from_millis(10),
    )
    .unwrap();
    CoreVlessClientConfig::new(reality, [26, 6, 27], provider, verifier)
}

#[derive(Clone, Copy)]
enum Carrier<'a> {
    Ws,
    Raw,
    Reality(Option<&'a [u8]>),
}

fn client(server: SocketAddr, certificates: &Certificates, carrier: Carrier<'_>) -> CoreInstance {
    let reserve = crate::test_ports::reserve_v4_tcp().unwrap();
    let mut value = client_value(
        CASES[0],
        reserve.local_addr().unwrap(),
        server,
        certificates,
        false,
    );
    match carrier {
        Carrier::Ws => {}
        Carrier::Raw => {
            value["outbound"][0]["transport"] = json!({"type": "tcp"});
            value["outbound"][0]["security"] = json!({"type": "none"});
        }
        Carrier::Reality(verify) => {
            let mut reality = json!({
                "fingerprint": "chrome",
                "serverName": REALITY_NAME,
                "publicKey": base64url(&weneed_vless_encryption::x25519_public_key(&REALITY_PRIVATE).unwrap()),
                "shortId": "1020304050607080",
                "clientVer": "26.6.27"
            });
            if let Some(verify) = verify {
                reality["mldsa65Verify"] = json!(base64url(verify));
            }
            value["outbound"][0]["transport"] = json!({"type": "tcp"});
            value["outbound"][0]["security"] = json!({"type": "reality", "settings": reality});
        }
    }
    let builder = CoreInstanceBuilder::new(
        parse_native_config_json(&value.to_string()).unwrap(),
        NoLocalDns,
        FirstAddress,
        network(),
        policy(),
    );
    let prepared = match carrier {
        Carrier::Ws => builder.prepare().unwrap(),
        Carrier::Raw => builder
            .with_socks_execution_mode(CoreSocksExecutionMode::NativeVlessRawExperimental)
            .prepare()
            .unwrap(),
        Carrier::Reality(_) => builder
            .with_vless_client(dependencies())
            .with_socks_execution_mode(CoreSocksExecutionMode::NativeVlessRawExperimental)
            .prepare()
            .unwrap(),
    };
    drop(reserve);
    prepared.start().unwrap()
}

fn finish_client_any(core: CoreInstance, expected_success: Option<bool>) {
    let address = core.listener_addrs()[0];
    let control = core.control();
    wait_client(&control, 1);
    let report = core.shutdown().unwrap();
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
            raw.snapshot.reserved_handshakes,
            raw.snapshot.task_panics
        ),
        (0, 0, 0, 0, 0, 0, 0)
    );
    let records = control.drain_native_raw_socks_sessions();
    assert_eq!(records.len(), 1);
    eprintln!(
        "MIXED_CLIENT_TERMINAL expected_business_success={expected_success:?} record={:?}",
        records[0]
    );
    if let Some(success) = expected_success {
        assert_eq!(records[0].report.result.is_ok(), success, "{records:?}");
    }
    // None denotes an intentional remote whole-Core stop, not a successful
    // complete business exchange. The exact terminal error stays in evidence.
    assert_eq!(
        control
            .native_raw_socks_memory_snapshot()
            .unwrap()
            .queue_capacity,
        0
    );
    assert!(TcpListener::bind(address).is_ok());
}

fn hold_target(second_round: bool) -> TargetPeer {
    TargetPeer::script(move |listener, stop, active| {
        let mut socket = accept(&listener, &stop).unwrap();
        *active.lock().unwrap() = Some(socket.try_clone().unwrap());
        let mut byte = [0];
        socket.read_exact(&mut byte).unwrap();
        assert_eq!(&byte, b"a");
        socket.write_all(b"before").unwrap();
        if second_round {
            socket.read_exact(&mut byte).unwrap();
            assert_eq!(&byte, b"b");
            socket.write_all(b"after").unwrap();
        }
        let mut tail = Vec::new();
        socket.read_to_end(&mut tail).unwrap();
        assert_eq!(tail, [] as [u8; 0]);
        *active.lock().unwrap() = None;
    })
}

fn held(client: &CoreInstance, target: &TargetPeer) -> TcpStream {
    let mut socket = socks_connect(client.listener_addrs()[0], target.address.port(), b"a");
    let mut reply = [0; 6];
    socket.read_exact(&mut reply).unwrap();
    assert_eq!(&reply, b"before");
    socket
}

fn resume_and_close(mut socket: TcpStream) {
    socket.write_all(b"b").unwrap();
    let mut reply = [0; 5];
    socket.read_exact(&mut reply).unwrap();
    assert_eq!(&reply, b"after");
    socket.shutdown(Shutdown::Write).unwrap();
    let mut tail = Vec::new();
    socket.read_to_end(&mut tail).unwrap();
    assert_eq!(tail, [] as [u8; 0]);
}

fn reject_verify(client: &CoreInstance, port: u16) {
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
    let result = socket.read_exact(&mut response);
    assert!(
        result.is_err() || response[1] != 0,
        "incorrect ML-DSA verify established business"
    );
}

fn malformed_ws(address: SocketAddr) {
    let mut socket = TcpStream::connect_timeout(&address, BOUND).unwrap();
    bounded(&socket);
    socket.write_all(b"GET /ws-core?token=core-query HTTP/1.1\r\nHost: wrong-host.invalid\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n").unwrap();
    let mut reply = [0; 8192];
    match socket.read(&mut reply) {
        Ok(count) => assert!(!reply[..count].starts_with(b"HTTP/1.1 101")),
        Err(error) => assert!(
            matches!(
                error.kind(),
                std::io::ErrorKind::ConnectionReset | std::io::ErrorKind::ConnectionAborted
            ),
            "unexpected invalid-WS termination: {error:?}"
        ),
    }
}

pub(super) fn failure_isolation() {
    let certificates = Certificates::new("mixed-failure");
    let mixed = Mixed::start(3);
    let ws = client(mixed.addresses[0], &certificates, Carrier::Ws);
    let raw = client(mixed.addresses[1], &certificates, Carrier::Raw);
    let ws_target = hold_target(true);
    let raw_target = hold_target(true);
    let ws_socket = held(&ws, &ws_target);
    let raw_socket = held(&raw, &raw_target);
    mixed.wait(|s| s[0].sessions_started == 1 && s[1].sessions_started == 1);
    let reality_target = TargetPeer::spawn(2, payload(70_003, 17), payload(79_111, 29));
    let wrong = RealityCertificateTemplate::generate_with_mldsa65_seed(&[0x42; 32]).unwrap();
    let wrong_client = client(
        mixed.addresses[2],
        &certificates,
        Carrier::Reality(wrong.mldsa65_verify_key()),
    );
    reject_verify(&wrong_client, reality_target.address.port());
    finish_client_any(wrong_client, Some(false));
    malformed_ws(mixed.addresses[0]);
    mixed.wait(|s| s[0].handshake_failures >= 1 && s[2].handshake_failures >= 1);
    mixed.running();
    let correct = RealityCertificateTemplate::generate_with_mldsa65_seed(&MLDSA_SEED).unwrap();
    let verified = client(
        mixed.addresses[2],
        &certificates,
        Carrier::Reality(correct.mldsa65_verify_key()),
    );
    exchange(
        verified.listener_addrs()[0],
        reality_target.address,
        CASES[0],
        0,
    );
    finish_client_any(verified, Some(true));
    // Closing this completed WS session must leave RAW and shared DNS alive.
    resume_and_close(ws_socket);
    ws_target.join();
    let _ = finish_client(ws, CASES[0]);
    mixed.wait(|s| s[0].sessions_completed == 1);
    mixed.running();
    resume_and_close(raw_socket);
    raw_target.join();
    finish_client_any(raw, Some(true));
    let legacy = client(mixed.addresses[2], &certificates, Carrier::Reality(None));
    exchange(
        legacy.listener_addrs()[0],
        reality_target.address,
        CASES[0],
        1,
    );
    finish_client_any(legacy, Some(true));
    reality_target.join();
    mixed.wait(|s| {
        s[0].sessions_completed == 1 && s[1].sessions_completed == 1 && s[2].sessions_completed == 2
    });
    mixed.running();
    mixed.finish([1, 1, 2], [0, 0, 0]);
}

pub(super) fn whole_core_stop() {
    let certificates = Certificates::new("mixed-core-stop");
    let mixed = Mixed::start(1);
    let correct = RealityCertificateTemplate::generate_with_mldsa65_seed(&MLDSA_SEED).unwrap();
    let carriers = [
        Carrier::Ws,
        Carrier::Raw,
        Carrier::Reality(correct.mldsa65_verify_key()),
    ];
    let clients = carriers
        .into_iter()
        .enumerate()
        .map(|(index, carrier)| client(mixed.addresses[index], &certificates, carrier))
        .collect::<Vec<_>>();
    let targets = (0..3).map(|_| hold_target(false)).collect::<Vec<_>>();
    let sockets = clients
        .iter()
        .zip(&targets)
        .map(|(client, target)| held(client, target))
        .collect::<Vec<_>>();
    mixed.wait(|s| {
        s.iter()
            .all(|snapshot| snapshot.sessions_started == 1 && snapshot.active == 1)
    });
    mixed.finish([0, 0, 0], [1, 1, 1]);
    for mut socket in sockets {
        let mut byte = [0];
        match socket.read(&mut byte) {
            Ok(count) => assert_eq!(
                count, 0,
                "cancelled Core emitted unregistered business bytes"
            ),
            Err(error) => assert!(
                matches!(
                    error.kind(),
                    std::io::ErrorKind::ConnectionReset
                        | std::io::ErrorKind::ConnectionAborted
                        | std::io::ErrorKind::UnexpectedEof
                ),
                "unexpected cancellation wake: {error:?}"
            ),
        }
    }
    for target in targets {
        target.join();
    }
    for client in clients {
        finish_client_any(client, None);
    }
}
