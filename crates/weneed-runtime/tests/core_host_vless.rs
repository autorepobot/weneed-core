#![cfg(all(windows, feature = "transport-xhttp"))]
// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause


use std::io::{self, Read, Write};
use std::net::{IpAddr, Ipv4Addr, Shutdown, SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Barrier, mpsc};
use std::thread;
use std::time::{Duration, Instant};

use weneed_reality_server::{RealityServerAuthenticator, RealityServerPolicy};
use rustls::client::WebPkiServerVerifier;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::{RootCertStore, ServerConfig, ServerConnection};
use weneed_config_adapter::{RealityTargetPlan, parse_native_config_json};
use weneed_routing_core::{
    Destination, DialError, Dialer, DomainName, FirstAddress, Host, ResolveError, ResolveQuery,
    Resolver,
};
use weneed_protocols::reality_h2_peer::{
    ConfigDrivenNetworkBuildFailure, ConfigDrivenNetworkDependencies,
    ConfigDrivenRealityH2Policy, ConfigDrivenRealityH2RunReport, ConfigDrivenRealityH2Runtime,
    ConfigDrivenResolver, ConfigDrivenTcpDialer, RealityXhttpH2EndpointPolicy,
};
use weneed_runtime::{
    AllowAllSocketPolicy, ConfiguredCoreInstanceBuilder, CoreHostPolicy,
    CoreInstance, CoreInstanceBuilder, CoreRunReport, CoreSocksExecutionMode,
    CoreVlessClientConfig, PlatformNetwork, PlatformNetworkCoverage, PlatformNetworkPurpose,
    RealityClientDeadlinePolicy, RealityServerExecutionLimits,
    SocksHandshakePolicy, SocksListenerPolicy, SocksSessionPolicy,
};

const ORDINARY_LEAF: &[u8] =
    include_bytes!("../../weneed-reality-wire/tests/fixtures/ordinary-ecdsa-leaf.der");
const ORDINARY_LEAF_KEY: &[u8] =
    include_bytes!("../../weneed-reality-wire/tests/fixtures/ordinary-ecdsa-leaf-key.pkcs8.der");
const REALITY_PRIVATE_KEY: &str = "EDJUdpi63P4BI0VniavN7_7cuph2VDIQDx4tPEtaaXg";
const REALITY_PRIVATE_KEY_BYTES: [u8; 32] = [
    0x10, 0x32, 0x54, 0x76, 0x98, 0xba, 0xdc, 0xfe, 0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef,
    0xfe, 0xdc, 0xba, 0x98, 0x76, 0x54, 0x32, 0x10, 0x0f, 0x1e, 0x2d, 0x3c, 0x4b, 0x5a, 0x69, 0x78,
];
const REALITY_SHORT_ID: &str = "1020304050607080";
const REALITY_SHORT_ID_BYTES: [u8; 8] = [0x10, 0x20, 0x30, 0x40, 0x50, 0x60, 0x70, 0x80];
const VLESS_UUID: &str = "00112233-4455-6677-8899-aabbccddeeff";
const REJECTING_VLESS_UUID: &str = "11112233-4455-6677-8899-aabbccddeeff";
const SERVER_NAME: &str = "www.microsoft.com";
const POLL: Duration = Duration::from_millis(10);
const IO_TIMEOUT: Duration = Duration::from_secs(10);

struct LiteralResolver {
    cancelled: Arc<AtomicBool>,
}

impl Resolver for LiteralResolver {
    fn lookup(
        &self,
        _domain: &DomainName,
        _query: ResolveQuery,
    ) -> Result<Vec<IpAddr>, ResolveError> {
        Err(ResolveError::failed("literal-only integration resolver"))
    }
}

impl ConfigDrivenResolver for LiteralResolver {
    fn cancellation_bound(&self) -> Duration {
        POLL
    }

    fn cancel(&self) {
        self.cancelled.store(true, Ordering::Release);
    }
}

struct DirectDialer {
    cancelled: Arc<AtomicBool>,
}

impl Dialer for DirectDialer {
    type Connection = TcpStream;

    fn dial(&self, target: &Destination) -> Result<Self::Connection, DialError> {
        if self.cancelled.load(Ordering::Acquire) {
            return Err(DialError::new("integration dialer cancelled"));
        }
        let Host::Ip(address) = target.host() else {
            return Err(DialError::new("integration dialer requires a literal IP"));
        };
        TcpStream::connect(SocketAddr::new(*address, target.port()))
            .map_err(|_| DialError::new("integration target connect failed"))
    }
}

impl ConfigDrivenTcpDialer for DirectDialer {
    fn cancellation_bound(&self) -> Duration {
        POLL
    }

    fn cancel(&self) {
        self.cancelled.store(true, Ordering::Release);
    }
}

#[test]
fn socks_core_vless_reality_xhttp_plain() {
    run_case("");
}

#[test]
fn socks_core_vless_reality_xhttp_vision() {
    let dummy_addr = SocketAddr::from((Ipv4Addr::LOCALHOST, 443));
    let server_err = parse_native_config_json(&server_json_with_client_id(
        "vision",
        443,
        dummy_addr,
        VLESS_UUID,
    ))
    .unwrap_err();
    assert!(
        server_err
            .to_string()
            .contains("Vision without VLESS encryption requires pure tcp transport"),
        "unexpected server parse error: {server_err}"
    );
    let client_err = parse_native_config_json(&client_json(
        "vision",
        SocketAddr::from((Ipv4Addr::LOCALHOST, 1080)),
        dummy_addr,
        &base64url_no_pad(&test_reality_public_key()),
    ))
    .unwrap_err();
    assert!(
        client_err
            .to_string()
            .contains("Vision without VLESS encryption requires pure tcp transport"),
        "unexpected client parse error: {client_err}"
    );
}

#[test]
fn configured_dns_resolves_vless_domain_in_complete_core_owner_tree() {
    let observation = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let observation_addr = observation.local_addr().unwrap();
    let observation_worker = thread::spawn(move || run_observation_target(&observation));
    let target = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let target_addr = target.local_addr().unwrap();
    let target_worker = thread::spawn(move || run_target(&target));
    let (server, resolver_cancelled, dialer_cancelled) = start_server("", observation_addr);
    let socks_reservation = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let socks_addr = socks_reservation.local_addr().unwrap();
    let core = start_configured_core(socks_reservation, server.local_addr(), server.public_key());

    let exchange = socks_exchange(socks_addr, target_addr);

    let core_report = core.shutdown().unwrap();
    let server_report = server.shutdown().unwrap();
    target_worker.join().unwrap().unwrap();
    observation_worker.join().unwrap().unwrap();
    assert_eq!(&exchange.reply[..4], &[5, 0, 0, 1]);
    assert_eq!(exchange.downlink, b"core-vless-downlink");
    assert!(core_report.is_clean(), "{core_report:?}");
    assert_eq!(core_report.dispatcher().established(), 1);
    assert_eq!(core_report.platform().connects_completed(), 1);
    let network = core_report.configured_network().unwrap();
    assert_eq!(network.commands_admitted(), 1);
    assert_eq!(network.lookups_succeeded(), 1);
    assert_eq!(network.lookups_failed(), 0);
    assert_eq!(network.udp_queries(), 0);
    assert_eq!(
        core_report.socks_execution_mode(),
        CoreSocksExecutionMode::NativeVlessRawExperimental
    );
    let raw = core_report.native_raw_socks().unwrap();
    assert!(raw.resource_cleanup_clean, "{raw:?}");
    assert_eq!(raw.snapshot.accepted, 1);
    assert_eq!(raw.snapshot.directions_closed, 1);
    assert_eq!(raw.snapshot.session_errors, 0);
    assert_eq!(raw.snapshot.raw_io, 0);
    assert_eq!(raw.snapshot.worker_threads, 0);
    assert_eq!(server_report.h2().accepted_requests(), 1);
    assert!(resolver_cancelled.load(Ordering::Acquire));
    assert!(dialer_cancelled.load(Ordering::Acquire));
    drop(TcpListener::bind(socks_addr).unwrap());
}

#[test]
fn core_shutdown_cancels_reality_establishment_without_socks_success() {
    let stalled_reality = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let stalled_reality_addr = stalled_reality.local_addr().unwrap();
    let (handshake_started_tx, handshake_started_rx) = mpsc::sync_channel(1);
    let stalled_reality_worker =
        thread::spawn(move || run_stalled_reality_peer(&stalled_reality, &handshake_started_tx));

    let socks_reservation = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let socks_addr = socks_reservation.local_addr().unwrap();
    let core = start_core(
        "",
        socks_reservation,
        stalled_reality_addr,
        test_reality_public_key(),
    );

    let mut client = TcpStream::connect(core.listener_addrs()[0]).unwrap();
    client.set_read_timeout(Some(IO_TIMEOUT)).unwrap();
    client.set_write_timeout(Some(IO_TIMEOUT)).unwrap();
    client
        .write_all(&socks_connect_request(SocketAddr::from((
            Ipv4Addr::LOCALHOST,
            9,
        ))))
        .unwrap();
    let mut method = [0_u8; 2];
    client.read_exact(&mut method).unwrap();
    assert_eq!(method, [5, 0]);
    let first_flight = handshake_started_rx
        .recv_timeout(Duration::from_secs(2))
        .unwrap();
    assert!(first_flight > 0);

    let shutdown_started = Instant::now();
    let core_report = core.shutdown().unwrap();
    let shutdown_elapsed = shutdown_started.elapsed();
    let mut socks_terminal_bytes = Vec::new();
    client.read_to_end(&mut socks_terminal_bytes).unwrap();
    let reality_bytes = stalled_reality_worker.join().unwrap().unwrap();

    assert_eq!(socks_terminal_bytes, [] as [u8; 0]);
    assert!(reality_bytes >= first_flight);
    assert!(
        shutdown_elapsed <= Duration::from_secs(5),
        "{shutdown_elapsed:?}"
    );
    assert!(!core_report.shutdown_bound_exceeded(), "{core_report:?}");
    assert_eq!(
        core_report.socks_execution_mode(),
        CoreSocksExecutionMode::NativeVlessRawExperimental
    );
    let raw = core_report.native_raw_socks().unwrap();
    assert!(raw.resource_cleanup_clean, "{raw:?}");
    assert_eq!(raw.snapshot.accepted, 1);
    assert_eq!(raw.snapshot.cancelled, 1);
    assert_eq!(raw.snapshot.directions_closed, 0);
    assert_eq!(raw.snapshot.blocked, 0);
    assert_eq!(raw.snapshot.session_errors, 0);
    assert_eq!(raw.snapshot.active, 0);
    assert_eq!(raw.snapshot.handshakes, 0);
    assert_eq!(raw.snapshot.raw_io, 0);
    assert_eq!(raw.snapshot.worker_threads, 0);
    assert_eq!(core_report.dispatcher().established(), 0);
    assert_eq!(core_report.platform().connects_completed(), 1);
    assert!(core_report.cleanup_failures().is_empty(), "{core_report:?}");
    drop(TcpListener::bind(socks_addr).unwrap());
    drop(TcpListener::bind(stalled_reality_addr).unwrap());
}

#[test]
fn remote_refusal_returns_general_failure_and_releases_every_owner() {
    let refused_reservation = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let refused_addr = refused_reservation.local_addr().unwrap();
    drop(refused_reservation);
    let socks_reservation = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let socks_addr = socks_reservation.local_addr().unwrap();
    let core = start_core(
        "",
        socks_reservation,
        refused_addr,
        test_reality_public_key(),
    );

    let reply = socks_failure(core.listener_addrs()[0]);
    let report = core.shutdown().unwrap();

    assert_general_failure(&reply);
    assert_failed_establishment_cleanup(&report, 0, 1);
    assert_eq!(report.platform().connects_started(), 1);
    assert_eq!(report.platform().connects_completed(), 0);
    assert_eq!(report.platform().failures(), 1);
    drop(TcpListener::bind(socks_addr).unwrap());
    drop(TcpListener::bind(refused_addr).unwrap());
}

#[test]
fn silent_reality_peer_hits_its_fixed_deadline_without_socks_success() {
    let stalled_reality = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let stalled_reality_addr = stalled_reality.local_addr().unwrap();
    let (handshake_started_tx, handshake_started_rx) = mpsc::sync_channel(1);
    let stalled_reality_worker =
        thread::spawn(move || run_stalled_reality_peer(&stalled_reality, &handshake_started_tx));
    let socks_reservation = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let socks_addr = socks_reservation.local_addr().unwrap();
    let core = start_core_with_security(
        "",
        socks_reservation,
        stalled_reality_addr,
        test_reality_public_key(),
        short_deadline_client_security(),
    );

    let started = Instant::now();
    let reply = socks_failure(core.listener_addrs()[0]);
    let elapsed = started.elapsed();
    let first_flight = handshake_started_rx
        .recv_timeout(Duration::from_secs(1))
        .unwrap();
    let report = core.shutdown().unwrap();
    let peer_bytes = stalled_reality_worker.join().unwrap().unwrap();

    assert_general_failure(&reply);
    assert!(first_flight > 0);
    assert!(peer_bytes >= first_flight);
    assert!(elapsed < Duration::from_secs(2), "{elapsed:?}");
    assert_failed_establishment_cleanup(&report, 1, 0);
    drop(TcpListener::bind(socks_addr).unwrap());
    drop(TcpListener::bind(stalled_reality_addr).unwrap());
}

#[test]
fn malformed_tls_peer_returns_general_failure_without_vless_commit() {
    let malformed_tls = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let malformed_tls_addr = malformed_tls.local_addr().unwrap();
    let (first_flight_tx, first_flight_rx) = mpsc::sync_channel(1);
    let malformed_tls_worker =
        thread::spawn(move || run_malformed_tls_peer(&malformed_tls, &first_flight_tx));
    let socks_reservation = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let socks_addr = socks_reservation.local_addr().unwrap();
    let core = start_core(
        "",
        socks_reservation,
        malformed_tls_addr,
        test_reality_public_key(),
    );

    let reply = socks_failure(core.listener_addrs()[0]);
    let report = core.shutdown().unwrap();
    let peer_bytes = malformed_tls_worker.join().unwrap().unwrap();

    assert_general_failure(&reply);
    assert_eq!(peer_bytes, first_flight_rx.recv().unwrap());
    assert!(peer_bytes > 0);
    assert_failed_establishment_cleanup(&report, 1, 0);
    drop(TcpListener::bind(socks_addr).unwrap());
    drop(TcpListener::bind(malformed_tls_addr).unwrap());
}

#[test]
fn vless_rejection_after_upload_ready_closes_after_one_socks_success() {
    let observation = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let observation_addr = observation.local_addr().unwrap();
    let observation_worker = thread::spawn(move || run_observation_target(&observation));
    let target = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    target.set_nonblocking(true).unwrap();
    let target_addr = target.local_addr().unwrap();
    let (server, resolver_cancelled, dialer_cancelled) =
        start_server_with_client_id("", observation_addr, REJECTING_VLESS_UUID);
    let socks_reservation = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let socks_addr = socks_reservation.local_addr().unwrap();
    let core = start_core(
        "",
        socks_reservation,
        server.local_addr(),
        server.public_key(),
    );

    let (mut client, reply) = open_socks_session(core.listener_addrs()[0], target_addr, &[]);
    assert_eq!(&reply[..4], &[5, 0, 0, 1]);
    expect_closed_without_payload(&mut client);
    assert!(matches!(target.accept(), Err(error) if error.kind() == io::ErrorKind::WouldBlock));
    let core_report = core.shutdown().unwrap();
    let server_report = server.shutdown().unwrap();
    observation_worker.join().unwrap().unwrap();

    assert!(core_report.is_clean(), "{core_report:?}");
    assert_eq!(
        core_report.socks_execution_mode(),
        CoreSocksExecutionMode::NativeVlessRawExperimental
    );
    assert_eq!(core_report.dispatcher().established(), 1);
    assert_eq!(core_report.dispatcher().failed(), 0);
    let raw = core_report.native_raw_socks().unwrap();
    assert!(raw.resource_cleanup_clean, "{raw:?}");
    assert_eq!(raw.snapshot.accepted, 1);
    assert_eq!(raw.snapshot.session_errors, 1);
    assert_eq!(raw.snapshot.active, 0);
    assert_eq!(raw.snapshot.handshakes, 0);
    assert_eq!(raw.snapshot.raw_io, 0);
    assert_eq!(raw.snapshot.worker_threads, 0);
    assert_eq!(server_report.h2().accepted_requests(), 1);
    assert!(resolver_cancelled.load(Ordering::Acquire));
    assert!(dialer_cancelled.load(Ordering::Acquire));
    drop(target);
    drop(TcpListener::bind(target_addr).unwrap());
    drop(TcpListener::bind(socks_addr).unwrap());
}

#[test]
fn active_session_reset_keeps_sibling_and_shared_h2_parent_alive() {
    let observation = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let observation_addr = observation.local_addr().unwrap();
    let observation_worker = thread::spawn(move || run_observation_target(&observation));

    let reset_listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let reset_addr = reset_listener.local_addr().unwrap();
    let reset_target = spawn_reset_target(reset_listener, b"first-session-uplink");
    let success_listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let success_addr = success_listener.local_addr().unwrap();
    let success_target = thread::spawn(move || {
        run_target_exchange(
            &success_listener,
            b"second-session-uplink",
            b"second-session-downlink",
        )
    });

    let (server, resolver_cancelled, dialer_cancelled) = start_server("", observation_addr);
    let socks_reservation = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let socks_addr = socks_reservation.local_addr().unwrap();
    let core = start_core(
        "",
        socks_reservation,
        server.local_addr(),
        server.public_key(),
    );

    let (mut first_client, first_reply) =
        open_socks_session(socks_addr, reset_addr, b"first-session-uplink");
    assert_eq!(&first_reply[..4], &[5, 0, 0, 1]);
    reset_target
        .payload_seen
        .recv_timeout(Duration::from_secs(2))
        .unwrap();
    let (writer_started, first_writer) =
        spawn_write_until_closed(first_client.try_clone().unwrap());
    writer_started.recv_timeout(Duration::from_secs(2)).unwrap();
    reset_target.trigger.send(()).unwrap();
    expect_closed_without_payload(&mut first_client);
    let writer_error = first_writer.join().unwrap();
    assert!(is_connection_close(writer_error), "{writer_error:?}");
    reset_target.worker.join().unwrap().unwrap();
    drop(first_client);

    let (mut second_client, second_reply) =
        open_socks_session(socks_addr, success_addr, b"second-session-uplink");
    assert_eq!(&second_reply[..4], &[5, 0, 0, 1]);
    second_client.shutdown(Shutdown::Write).unwrap();
    let mut second_downlink = Vec::new();
    second_client.read_to_end(&mut second_downlink).unwrap();
    assert_eq!(second_downlink, b"second-session-downlink");
    success_target.join().unwrap().unwrap();

    let core_report = core.shutdown().unwrap();
    let server_report = server.shutdown().unwrap();
    observation_worker.join().unwrap().unwrap();
    assert_active_session_isolation(&core_report, &server_report);
    assert!(resolver_cancelled.load(Ordering::Acquire));
    assert!(dialer_cancelled.load(Ordering::Acquire));
    drop(TcpListener::bind(socks_addr).unwrap());
}

#[test]
fn concurrent_vless_sessions_share_one_parent_and_release_every_resource() {
    const SESSIONS: usize = 8;

    let observation = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let observation_addr = observation.local_addr().unwrap();
    let observation_worker = thread::spawn(move || run_observation_target(&observation));
    let target = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let target_addr = target.local_addr().unwrap();
    let target_worker = spawn_concurrent_echo_target(target, SESSIONS);
    let (server, resolver_cancelled, dialer_cancelled) = start_server("", observation_addr);
    let socks_reservation = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let socks_addr = socks_reservation.local_addr().unwrap();
    let core = start_core(
        "",
        socks_reservation,
        server.local_addr(),
        server.public_key(),
    );

    let start = Arc::new(Barrier::new(SESSIONS + 1));
    let clients = (0..SESSIONS)
        .map(|id| {
            let start = Arc::clone(&start);
            thread::spawn(move || {
                let uplink = format!("concurrent-uplink-{id:02}").into_bytes();
                start.wait();
                let downlink = socks_payload_exchange(socks_addr, target_addr, &uplink);
                let mut expected = b"echo:".to_vec();
                expected.extend_from_slice(&uplink);
                assert_eq!(downlink, expected);
            })
        })
        .collect::<Vec<_>>();
    start.wait();
    for client in clients {
        client.join().unwrap();
    }

    target_worker.join().unwrap().unwrap();
    let core_report = core.shutdown().unwrap();
    let server_report = server.shutdown().unwrap();
    observation_worker.join().unwrap().unwrap();

    assert!(core_report.is_clean(), "{core_report:?}");
    assert_eq!(
        core_report.socks_execution_mode(),
        CoreSocksExecutionMode::NativeVlessRawExperimental
    );
    assert_eq!(core_report.dispatcher().dispatched(), SESSIONS);
    assert_eq!(core_report.dispatcher().established(), SESSIONS);
    assert_eq!(core_report.dispatcher().failed(), 0);
    assert_eq!(core_report.platform().connects_completed(), 1);
    let raw = core_report.native_raw_socks().unwrap();
    assert!(raw.resource_cleanup_clean, "{raw:?}");
    assert_eq!(raw.snapshot.accepted, SESSIONS);
    assert_eq!(raw.snapshot.directions_closed, SESSIONS);
    assert_eq!(raw.snapshot.session_errors, 0);
    assert_eq!(raw.snapshot.cancelled, 0);
    assert_eq!(raw.snapshot.active_peak, SESSIONS);
    assert_eq!(raw.snapshot.active, 0);
    assert_eq!(raw.snapshot.handshakes, 0);
    assert_eq!(raw.snapshot.raw_io, 0);
    assert_eq!(raw.snapshot.worker_threads, 0);
    assert_eq!(server_report.h2().accepted_requests(), SESSIONS);
    assert_eq!(
        server_report.h2().parents_completed() + server_report.h2().parents_cancelled(),
        1
    );
    assert_eq!(server_report.h2().reports_merged(), 1);
    assert!(resolver_cancelled.load(Ordering::Acquire));
    assert!(dialer_cancelled.load(Ordering::Acquire));
    drop(TcpListener::bind(socks_addr).unwrap());
    drop(TcpListener::bind(target_addr).unwrap());
}

fn start_server(
    flow: &str,
    observation_addr: SocketAddr,
) -> (
    ConfigDrivenRealityH2Runtime,
    Arc<AtomicBool>,
    Arc<AtomicBool>,
) {
    start_server_with_client_id(flow, observation_addr, VLESS_UUID)
}

fn start_server_with_client_id(
    flow: &str,
    observation_addr: SocketAddr,
    client_id: &str,
) -> (
    ConfigDrivenRealityH2Runtime,
    Arc<AtomicBool>,
    Arc<AtomicBool>,
) {
    let public_reservation = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let public_port = public_reservation.local_addr().unwrap().port();
    drop(public_reservation);
    let server_plan = parse_native_config_json(&server_json_with_client_id(
        flow,
        public_port,
        observation_addr,
        client_id,
    ))
    .unwrap();
    let resolver_cancelled = Arc::new(AtomicBool::new(false));
    let dialer_cancelled = Arc::new(AtomicBool::new(false));
    let resolver_flag = Arc::clone(&resolver_cancelled);
    let dialer_flag = Arc::clone(&dialer_cancelled);
    let server = ConfigDrivenRealityH2Runtime::spawn(
        server_plan,
        move |_target: &RealityTargetPlan| {
            Ok::<_, ConfigDrivenNetworkBuildFailure>(ConfigDrivenNetworkDependencies::new(
                observation_addr,
                LiteralResolver {
                    cancelled: resolver_flag,
                },
                DirectDialer {
                    cancelled: dialer_flag,
                },
                FirstAddress,
            ))
        },
        server_policy(),
    )
    .unwrap();
    (server, resolver_cancelled, dialer_cancelled)
}

fn start_core(
    flow: &str,
    socks_reservation: TcpListener,
    server_addr: SocketAddr,
    public_key: [u8; 32],
) -> CoreInstance {
    start_core_with_security(
        flow,
        socks_reservation,
        server_addr,
        public_key,
        client_security(),
    )
}

fn start_core_with_security(
    flow: &str,
    socks_reservation: TcpListener,
    server_addr: SocketAddr,
    public_key: [u8; 32],
    security: CoreVlessClientConfig,
) -> CoreInstance {
    let socks_addr = socks_reservation.local_addr().unwrap();
    let client_plan = parse_native_config_json(&client_json(
        flow,
        socks_addr,
        server_addr,
        &base64url_no_pad(&public_key),
    ))
    .unwrap();
    let platform = PlatformNetwork::new(
        Arc::new(AllowAllSocketPolicy),
        PlatformNetworkCoverage::none().with(PlatformNetworkPurpose::RealityTcp),
    );
    let prepared = CoreInstanceBuilder::new(
        client_plan,
        LiteralResolver {
            cancelled: Arc::new(AtomicBool::new(false)),
        },
        FirstAddress,
        platform,
        core_policy(),
    )
    .with_vless_client(security)
    .prepare()
    .unwrap();
    drop(socks_reservation);
    prepared.start().unwrap()
}

fn start_configured_core(
    socks_reservation: TcpListener,
    server_addr: SocketAddr,
    public_key: [u8; 32],
) -> CoreInstance {
    const REALITY_DOMAIN: &str = "configured-reality.test";
    let socks_addr = socks_reservation.local_addr().unwrap();
    let dns = format!(
        r#","dns":{{"resolvers":[{{"tag":"hosts","type":"hosts","settings":{{"entries":{{"{REALITY_DOMAIN}":"{}"}}}}}}],"final":"hosts"}}"#,
        server_addr.ip()
    );
    let client_plan = parse_native_config_json(&client_json_with_host(
        "",
        socks_addr,
        REALITY_DOMAIN,
        server_addr.port(),
        &base64url_no_pad(&public_key),
        Some(&dns),
    ))
    .unwrap();
    let platform = PlatformNetwork::new(
        Arc::new(AllowAllSocketPolicy),
        PlatformNetworkCoverage::none().with(PlatformNetworkPurpose::RealityTcp),
    );
    let prepared =
        ConfiguredCoreInstanceBuilder::new(client_plan, FirstAddress, platform, core_policy())
            .with_vless_client(client_security())
            .prepare()
            .unwrap();
    drop(socks_reservation);
    prepared.start().unwrap()
}

struct ResetTarget {
    payload_seen: mpsc::Receiver<()>,
    trigger: mpsc::SyncSender<()>,
    worker: thread::JoinHandle<io::Result<()>>,
}

fn spawn_reset_target(listener: TcpListener, expected: &'static [u8]) -> ResetTarget {
    let (payload_seen_tx, payload_seen) = mpsc::sync_channel(1);
    let (trigger, trigger_rx) = mpsc::sync_channel(1);
    let worker = thread::spawn(move || {
        let mut socket = accept_with_deadline(&listener)?;
        socket.set_read_timeout(Some(IO_TIMEOUT))?;
        let mut payload = vec![0_u8; expected.len()];
        socket.read_exact(&mut payload)?;
        if payload != expected {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "reset target received unexpected uplink",
            ));
        }
        payload_seen_tx
            .send(())
            .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "payload observer dropped"))?;
        trigger_rx
            .recv_timeout(Duration::from_secs(2))
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "reset trigger timed out"))?;
        let socket = socket2::Socket::from(socket);
        socket.set_linger(Some(Duration::ZERO))?;
        drop(socket);
        Ok(())
    });
    ResetTarget {
        payload_seen,
        trigger,
        worker,
    }
}

fn spawn_write_until_closed(
    mut socket: TcpStream,
) -> (mpsc::Receiver<()>, thread::JoinHandle<io::ErrorKind>) {
    let (started_tx, started) = mpsc::sync_channel(1);
    let worker = thread::spawn(move || {
        socket
            .set_write_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let payload = [0x5a_u8; 16 * 1024];
        socket.write_all(&payload).unwrap();
        started_tx.send(()).unwrap();
        for _ in 0..16_384 {
            if let Err(error) = socket.write_all(&payload) {
                return error.kind();
            }
        }
        panic!("reset-session writer exhausted its bound without observing closure")
    });
    (started, worker)
}

fn spawn_concurrent_echo_target(
    listener: TcpListener,
    expected_connections: usize,
) -> thread::JoinHandle<io::Result<()>> {
    thread::spawn(move || {
        let release = Arc::new(Barrier::new(expected_connections + 1));
        let workers = (0..expected_connections)
            .map(|_| {
                let mut socket = accept_with_deadline(&listener)?;
                let release = Arc::clone(&release);
                Ok(thread::spawn(move || -> io::Result<()> {
                    socket.set_read_timeout(Some(IO_TIMEOUT))?;
                    socket.set_write_timeout(Some(IO_TIMEOUT))?;
                    let mut uplink = Vec::new();
                    socket.read_to_end(&mut uplink)?;
                    release.wait();
                    socket.write_all(b"echo:")?;
                    socket.write_all(&uplink)?;
                    socket.shutdown(Shutdown::Write)?;
                    Ok(())
                }))
            })
            .collect::<io::Result<Vec<_>>>()?;
        release.wait();
        for worker in workers {
            worker
                .join()
                .map_err(|_| io::Error::other("concurrent target worker panicked"))??;
        }
        Ok(())
    })
}

fn expect_closed_without_payload(socket: &mut TcpStream) {
    let mut byte = [0_u8; 1];
    match socket.read(&mut byte) {
        Ok(0) => {}
        Err(error) if is_connection_close(error.kind()) => {}
        result => panic!("reset session returned unexpected downlink result: {result:?}"),
    }
}

fn is_connection_close(kind: io::ErrorKind) -> bool {
    matches!(
        kind,
        io::ErrorKind::BrokenPipe
            | io::ErrorKind::ConnectionAborted
            | io::ErrorKind::ConnectionReset
            | io::ErrorKind::NotConnected
    )
}

fn assert_active_session_isolation(core: &CoreRunReport, server: &ConfigDrivenRealityH2RunReport) {
    assert!(core.is_clean(), "{core:?}");
    assert_eq!(
        core.socks_execution_mode(),
        CoreSocksExecutionMode::NativeVlessRawExperimental
    );
    let raw = core.native_raw_socks().unwrap();
    assert!(raw.resource_cleanup_clean, "{raw:?}");
    assert_eq!(raw.snapshot.accepted, 2, "{core:?}");
    assert_eq!(raw.snapshot.directions_closed, 1, "{core:?}");
    assert_eq!(raw.snapshot.session_errors, 1, "{core:?}");
    assert_eq!(raw.snapshot.cancelled, 0, "{core:?}");
    assert_eq!(raw.snapshot.active, 0);
    assert_eq!(raw.snapshot.handshakes, 0);
    assert_eq!(raw.snapshot.raw_io, 0);
    assert_eq!(raw.snapshot.worker_threads, 0);
    assert_eq!(core.dispatcher().established(), 2);
    assert_eq!(core.platform().connects_completed(), 1);

    let h2 = server.h2();
    assert_eq!(h2.parents_failed(), 0, "{server:?}");
    assert_eq!(
        h2.parents_completed() + h2.parents_cancelled(),
        1,
        "{server:?}"
    );
    assert_eq!(h2.reports_merged(), 1, "{server:?}");
    assert_eq!(h2.accepted_requests(), 2, "{server:?}");
}

fn run_case(flow: &str) {
    let observation = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let observation_addr = observation.local_addr().unwrap();
    let observation_worker = thread::spawn(move || run_observation_target(&observation));

    let target = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let target_addr = target.local_addr().unwrap();
    let target_worker = thread::spawn(move || run_target(&target));

    let (server, resolver_cancelled, dialer_cancelled) = start_server(flow, observation_addr);

    let socks_reservation = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let core = start_core(
        flow,
        socks_reservation,
        server.local_addr(),
        server.public_key(),
    );

    let exchange = socks_exchange(core.listener_addrs()[0], target_addr);

    let core_report = core.shutdown().unwrap();
    let server_report = server.shutdown().unwrap();
    let target_result = target_worker.join().unwrap();
    let observation_result = observation_worker.join().unwrap();
    assert_eq!(
        &exchange.reply[..4],
        &[5, 0, 0, 1],
        "core={core_report:?}; server={server_report:?}; target={target_result:?}; observation={observation_result:?}"
    );
    assert_eq!(exchange.downlink, b"core-vless-downlink");
    assert!(core_report.is_clean(), "{core_report:?}");
    assert_eq!(
        core_report.socks_execution_mode(),
        CoreSocksExecutionMode::NativeVlessRawExperimental
    );
    assert_eq!(core_report.dispatcher().established(), 1);
    assert_eq!(core_report.platform().connects_completed(), 1);
    let raw = core_report.native_raw_socks().unwrap();
    assert!(raw.resource_cleanup_clean, "{raw:?}");
    assert_eq!(raw.snapshot.accepted, 1);
    assert_eq!(raw.snapshot.directions_closed, 1);
    assert_eq!(raw.snapshot.session_errors, 0);
    assert_eq!(raw.snapshot.raw_io, 0);
    assert_eq!(raw.snapshot.worker_threads, 0);
    assert!(server_report.server().is_some());
    target_result.unwrap();
    observation_result.unwrap();
    assert!(resolver_cancelled.load(Ordering::Acquire));
    assert!(dialer_cancelled.load(Ordering::Acquire));
}

struct SocksExchange {
    reply: [u8; 10],
    downlink: Vec<u8>,
}

fn socks_exchange(listener: SocketAddr, target: SocketAddr) -> SocksExchange {
    let (mut client, reply) = open_socks_session(listener, target, &[]);
    assert_eq!(&reply[..4], &[5, 0, 0, 1]);
    client.write_all(b"core-vless-uplink").unwrap();
    client.shutdown(Shutdown::Write).unwrap();
    let mut downlink = Vec::new();
    client.read_to_end(&mut downlink).unwrap();
    SocksExchange { reply, downlink }
}

fn socks_payload_exchange(listener: SocketAddr, target: SocketAddr, payload: &[u8]) -> Vec<u8> {
    let (mut client, reply) = open_socks_session(listener, target, payload);
    assert_eq!(&reply[..4], &[5, 0, 0, 1]);
    client.shutdown(Shutdown::Write).unwrap();
    let mut downlink = Vec::new();
    client.read_to_end(&mut downlink).unwrap();
    downlink
}

fn socks_failure(listener: SocketAddr) -> [u8; 10] {
    socks_failure_to(listener, SocketAddr::from((Ipv4Addr::LOCALHOST, 9)))
}

fn socks_failure_to(listener: SocketAddr, target: SocketAddr) -> [u8; 10] {
    let mut client = TcpStream::connect(listener).unwrap();
    client.set_read_timeout(Some(IO_TIMEOUT)).unwrap();
    client.set_write_timeout(Some(IO_TIMEOUT)).unwrap();
    let mut request = socks_connect_request(target);
    request.extend_from_slice(b"must-not-be-relayed");
    client.write_all(&request).unwrap();
    let mut method = [0_u8; 2];
    client.read_exact(&mut method).unwrap();
    assert_eq!(method, [5, 0]);
    let mut reply = [0_u8; 10];
    client.read_exact(&mut reply).unwrap();
    reply
}

fn assert_general_failure(reply: &[u8; 10]) {
    assert!(
        matches!(&reply[..4], [5, 1 | 6, 0, 1]),
        "unexpected SOCKS5 failure reply: {:?}",
        &reply[..4]
    );
}

fn assert_failed_establishment_cleanup(
    report: &CoreRunReport,
    connects_completed: usize,
    platform_failures: usize,
) {
    assert!(report.is_clean(), "{report:?}");
    assert_eq!(
        report.socks_execution_mode(),
        CoreSocksExecutionMode::NativeVlessRawExperimental
    );
    assert_eq!(report.dispatcher().dispatched(), 1);
    assert_eq!(report.dispatcher().established(), 0);
    assert_eq!(report.dispatcher().failed(), 1);
    assert_eq!(report.platform().connects_completed(), connects_completed);
    assert_eq!(report.platform().failures(), platform_failures);
    let raw = report.native_raw_socks().unwrap();
    assert!(raw.resource_cleanup_clean, "{raw:?}");
    assert_eq!(raw.snapshot.accepted, 1);
    assert_eq!(raw.snapshot.directions_closed, 0);
    assert_eq!(raw.snapshot.session_errors, 1);
    assert_eq!(raw.snapshot.cancelled, 0);
    assert_eq!(raw.snapshot.active, 0);
    assert_eq!(raw.snapshot.handshakes, 0);
    assert_eq!(raw.snapshot.raw_io, 0);
    assert_eq!(raw.snapshot.worker_threads, 0);
}

fn open_socks_session(
    listener: SocketAddr,
    target: SocketAddr,
    initial_payload: &[u8],
) -> (TcpStream, [u8; 10]) {
    let mut client = TcpStream::connect(listener).unwrap();
    client.set_read_timeout(Some(IO_TIMEOUT)).unwrap();
    client.set_write_timeout(Some(IO_TIMEOUT)).unwrap();
    let mut request = socks_connect_request(target);
    request.extend_from_slice(initial_payload);
    client.write_all(&request).unwrap();
    let mut method = [0_u8; 2];
    client.read_exact(&mut method).unwrap();
    assert_eq!(method, [5, 0]);
    let mut reply = [0_u8; 10];
    client.read_exact(&mut reply).unwrap();
    (client, reply)
}

fn socks_connect_request(target: SocketAddr) -> Vec<u8> {
    let SocketAddr::V4(target_v4) = target else {
        panic!("integration target must be IPv4")
    };
    let mut request = vec![5, 1, 0, 5, 1, 0, 1];
    request.extend_from_slice(&target_v4.ip().octets());
    request.extend_from_slice(&target_v4.port().to_be_bytes());
    request
}

fn run_stalled_reality_peer(
    listener: &TcpListener,
    handshake_started: &mpsc::SyncSender<usize>,
) -> io::Result<usize> {
    let mut socket = accept_with_deadline(listener)?;
    socket.set_read_timeout(Some(IO_TIMEOUT))?;
    let mut buffer = [0_u8; 4096];
    let first_flight = socket.read(&mut buffer)?;
    if first_flight == 0 {
        return Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "Reality peer received EOF before the first flight",
        ));
    }
    handshake_started
        .send(first_flight)
        .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "handshake observer dropped"))?;
    let mut total = first_flight;
    loop {
        match socket.read(&mut buffer) {
            Ok(0) => return Ok(total),
            Ok(read) => total += read,
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::ConnectionReset | io::ErrorKind::ConnectionAborted
                ) =>
            {
                return Ok(total);
            }
            Err(error) => return Err(error),
        }
    }
}

fn run_malformed_tls_peer(
    listener: &TcpListener,
    first_flight_observer: &mpsc::SyncSender<usize>,
) -> io::Result<usize> {
    let mut socket = accept_with_deadline(listener)?;
    socket.set_read_timeout(Some(IO_TIMEOUT))?;
    socket.set_write_timeout(Some(IO_TIMEOUT))?;
    let mut buffer = [0_u8; 4096];
    let first_flight = socket.read(&mut buffer)?;
    if first_flight == 0 {
        return Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "malformed TLS peer received EOF before ClientHello",
        ));
    }
    first_flight_observer
        .send(first_flight)
        .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "TLS observer dropped"))?;
    socket.write_all(&[0x16, 0x03, 0x03, 0x00, 0x01, 0xff])?;
    socket.flush()?;
    Ok(first_flight)
}

fn test_reality_public_key() -> [u8; 32] {
    RealityServerAuthenticator::new(
        &REALITY_PRIVATE_KEY_BYTES,
        RealityServerPolicy::new(vec![SERVER_NAME.to_owned()], vec![REALITY_SHORT_ID_BYTES]),
    )
    .unwrap()
    .public_key()
}

fn run_target(listener: &TcpListener) -> io::Result<()> {
    run_target_exchange(listener, b"core-vless-uplink", b"core-vless-downlink")
}

fn run_target_exchange(
    listener: &TcpListener,
    expected_uplink: &[u8],
    downlink: &[u8],
) -> io::Result<()> {
    let mut socket = accept_with_deadline(listener)?;
    socket.set_read_timeout(Some(IO_TIMEOUT)).unwrap();
    socket.set_write_timeout(Some(IO_TIMEOUT)).unwrap();
    let mut uplink = Vec::new();
    socket.read_to_end(&mut uplink)?;
    if uplink != expected_uplink {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "target received unexpected uplink",
        ));
    }
    socket.write_all(downlink)?;
    socket.shutdown(Shutdown::Write)?;
    Ok(())
}

fn run_observation_target(listener: &TcpListener) -> io::Result<()> {
    let mut socket = accept_with_deadline(listener)?;
    socket.set_read_timeout(Some(IO_TIMEOUT))?;
    socket.set_write_timeout(Some(IO_TIMEOUT))?;
    let mut connection = ServerConnection::new(observation_server_config())
        .map_err(|error| io::Error::other(error.to_string()))?;
    let read = connection.read_tls(&mut socket)?;
    if read == 0 {
        return Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "observation target received EOF before ClientHello",
        ));
    }
    connection
        .process_new_packets()
        .map_err(|error| io::Error::other(error.to_string()))?;
    while connection.wants_write() {
        if connection.write_tls(&mut socket)? == 0 {
            return Err(io::Error::new(
                io::ErrorKind::WriteZero,
                "observation target made no write progress",
            ));
        }
    }
    socket.flush()?;
    let mut end = [0_u8; 1];
    if socket.read(&mut end)? != 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "observation target received trailing data",
        ));
    }
    Ok(())
}

fn accept_with_deadline(listener: &TcpListener) -> io::Result<TcpStream> {
    listener.set_nonblocking(true)?;
    let deadline = Instant::now() + Duration::from_secs(2);
    loop {
        match listener.accept() {
            Ok((socket, _)) => {
                socket.set_nonblocking(false)?;
                return Ok(socket);
            }
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                if Instant::now() >= deadline {
                    return Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "integration listener accept deadline exceeded",
                    ));
                }
                thread::sleep(POLL);
            }
            Err(error) => return Err(error),
        }
    }
}

fn observation_server_config() -> Arc<ServerConfig> {
    let mut config = ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_protocol_versions(&[&rustls::version::TLS13])
    .unwrap()
    .with_no_client_auth()
    .with_single_cert(
        vec![CertificateDer::from(ORDINARY_LEAF)],
        PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(ORDINARY_LEAF_KEY.to_vec())),
    )
    .unwrap();
    config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    Arc::new(config)
}

fn server_policy() -> ConfigDrivenRealityH2Policy {
    ConfigDrivenRealityH2Policy::new(
        RealityServerExecutionLimits::new(8, 4, POLL).unwrap(),
        RealityXhttpH2EndpointPolicy::new(16, 8, POLL, Duration::from_secs(3)).unwrap(),
    )
}

fn core_policy() -> CoreHostPolicy {
    let handshake = SocksHandshakePolicy::new(Duration::from_secs(2), POLL).unwrap();
    let session = SocksSessionPolicy::new(handshake, Duration::from_secs(8), POLL).unwrap();
    let listener = SocksListenerPolicy::new(8, 16, POLL, Duration::from_secs(4), session).unwrap();
    CoreHostPolicy::new(1, listener, POLL, POLL, Duration::from_secs(5)).unwrap()
}

fn client_security() -> CoreVlessClientConfig {
    client_security_with_reality(
        RealityClientDeadlinePolicy::new(
            Duration::from_secs(6),
            Duration::from_secs(2),
            Duration::from_secs(4),
            POLL,
        )
        .unwrap(),
    )
}

fn short_deadline_client_security() -> CoreVlessClientConfig {
    client_security_with_reality(
        RealityClientDeadlinePolicy::new(
            Duration::from_millis(800),
            Duration::from_millis(250),
            Duration::from_millis(500),
            POLL,
        )
        .unwrap(),
    )
}

fn client_security_with_reality(reality: RealityClientDeadlinePolicy) -> CoreVlessClientConfig {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let roots = webpki_roots::TLS_SERVER_ROOTS
        .iter()
        .cloned()
        .collect::<RootCertStore>();
    let verifier =
        WebPkiServerVerifier::builder_with_provider(Arc::new(roots), Arc::clone(&provider))
            .build()
            .unwrap();
    CoreVlessClientConfig::new(reality, [0, 0, 1], provider, verifier)
}

fn server_json_with_client_id(
    flow: &str,
    port: u16,
    observation: SocketAddr,
    client_id: &str,
) -> String {
    let flow_field = if flow.is_empty() {
        String::new()
    } else {
        format!(r#","flow":"{flow}""#)
    };
    format!(
        r#"{{
            "general":{{"schema":{{"major":1,"minor":0}},"lifecycle":{{"shutdownDrainSecs":0}}}},
            "inbound":[{{
                "tag":"public-h2","protocol":"vless",
                "listen":{{"address":"127.0.0.1","port":{port}}},
                "settings":{{
                    "users":[{{"uuid":"{client_id}"{flow_field}}}]
                }},
                "transport":{{
                    "type":"xhttp",
                    "settings":{{
                        "host":"{SERVER_NAME}","path":"/xhttp/","mode":"stream-one",
                        "httpVersions":["h2"],"padding":{{"bytes":100}}
                    }}
                }},
                "security":{{
                    "type":"reality",
                    "settings":{{
                        "dest":"{observation}","serverNames":["{SERVER_NAME}"],
                        "privateKey":"{REALITY_PRIVATE_KEY}",
                        "shortIds":["{REALITY_SHORT_ID}"]
                    }}
                }}
            }}],
            "outbound":[{{"tag":"direct","protocol":"direct"}}],
            "route":{{"final":"direct"}}
        }}"#,
    )
}

fn client_json(flow: &str, socks: SocketAddr, server: SocketAddr, public_key: &str) -> String {
    client_json_with_host(
        flow,
        socks,
        &server.ip().to_string(),
        server.port(),
        public_key,
        None,
    )
}

fn client_json_with_host(
    flow: &str,
    socks: SocketAddr,
    server_host: &str,
    server_port: u16,
    public_key: &str,
    extra: Option<&str>,
) -> String {
    let flow_field = if flow.is_empty() {
        String::new()
    } else {
        format!(r#","flow":"{flow}""#)
    };
    format!(
        r#"{{
            "general":{{"schema":{{"major":1,"minor":0}},"lifecycle":{{"shutdownDrainSecs":0}}}},
            "inbound":[{{
                "tag":"local","protocol":"socks",
                "listen":{{"address":"{}","port":{}}},
                "settings":{{"versions":["5"]}}
            }}],
            "outbound":[{{
                "tag":"proxy","protocol":"vless",
                "server":{{"address":"{server_host}","port":{server_port}}},
                "settings":{{
                    "uuid":"{VLESS_UUID}"{flow_field}
                }},
                "transport":{{
                    "type":"xhttp",
                    "settings":{{
                        "host":"{SERVER_NAME}","path":"/xhttp/","mode":"stream-one",
                        "httpVersion":"h2","padding":{{"bytes":100}}
                    }}
                }},
                "security":{{
                    "type":"reality",
                    "settings":{{
                        "fingerprint":"chrome","serverName":"{SERVER_NAME}",
                        "publicKey":"{public_key}","shortId":"{REALITY_SHORT_ID}"
                    }}
                }}
            }}],
            "route":{{"final":"proxy"}}{}
        }}"#,
        socks.ip(),
        socks.port(),
        extra.unwrap_or_default(),
    )
}

fn base64url_no_pad(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut output = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let first = chunk[0];
        let second = chunk.get(1).copied().unwrap_or(0);
        let third = chunk.get(2).copied().unwrap_or(0);
        output.push(char::from(TABLE[usize::from(first >> 2)]));
        output.push(char::from(
            TABLE[usize::from(((first & 0x03) << 4) | (second >> 4))],
        ));
        if chunk.len() > 1 {
            output.push(char::from(
                TABLE[usize::from(((second & 0x0f) << 2) | (third >> 6))],
            ));
        }
        if chunk.len() > 2 {
            output.push(char::from(TABLE[usize::from(third & 0x3f)]));
        }
    }
    output
}
