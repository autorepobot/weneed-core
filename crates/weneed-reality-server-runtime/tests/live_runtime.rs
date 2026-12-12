// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

#[path = "live_runtime/handshake_boundaries.rs"]
mod live_boundaries;
use std::io::{Read, Write};
use std::net::{Shutdown, SocketAddr, TcpListener, TcpStream};
use std::sync::{Arc, mpsc};
use std::thread;
use std::time::Duration;

use weneed_reality_server_flight::{CancellationToken, FlightError, FlightLimits};
use weneed_reality_server::{
    RealityCertificateTemplate, RealityServerAuthenticator, RealityServerPolicy,
};
use weneed_reality_server_runtime::{
    AcceptedConnection, AuthenticatedRelayTermination, DeadlineError, FlightDeadlinePolicy,
    FlightPhase, RealityListenerError, RealityServerListener, RealityServerRuntime, RuntimeError,
    RuntimeLimits,
};
use weneed_reality_wire::{RealityCertificateVerification, RealityClientAuth};
use rustls::client::WebPkiServerVerifier;
use rustls::client::danger::ServerCertVerifier;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
use rustls::{
    ClientConfig, ClientConnection, RootCertStore, ServerConfig, ServerConnection, StreamOwned,
};

const ORDINARY_ROOT: &[u8] =
    include_bytes!("../../weneed-reality-wire/tests/fixtures/ordinary-ecdsa-root.der");
const ORDINARY_LEAF: &[u8] =
    include_bytes!("../../weneed-reality-wire/tests/fixtures/ordinary-ecdsa-leaf.der");
const ORDINARY_LEAF_KEY: &[u8] =
    include_bytes!("../../weneed-reality-wire/tests/fixtures/ordinary-ecdsa-leaf-key.pkcs8.der");
const REALITY_CERTIFICATE: &[u8] =
    include_bytes!("../../weneed-reality-wire/tests/fixtures/reality-ed25519.der");
const REALITY_PRIVATE_KEY: &[u8] =
    include_bytes!("../../weneed-reality-wire/tests/fixtures/reality-ed25519-key.pkcs8.der");
const SERVER_PRIVATE_KEY: [u8; 32] = [
    0x10, 0x32, 0x54, 0x76, 0x98, 0xba, 0xdc, 0xfe, 0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef,
    0xfe, 0xdc, 0xba, 0x98, 0x76, 0x54, 0x32, 0x10, 0x0f, 0x1e, 0x2d, 0x3c, 0x4b, 0x5a, 0x69, 0x78,
];
const SHORT_ID: [u8; 8] = [0x10, 0x20, 0x30, 0x40, 0x50, 0x60, 0x70, 0x80];

fn provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::aws_lc_rs::default_provider())
}

fn roots() -> RootCertStore {
    let mut roots = RootCertStore::empty();
    roots
        .add(CertificateDer::from(ORDINARY_ROOT))
        .expect("fixture root must parse");
    roots
}

fn fallback_verifier() -> Arc<dyn ServerCertVerifier> {
    WebPkiServerVerifier::builder_with_provider(Arc::new(roots()), provider())
        .build()
        .expect("fixture verifier must build")
}

fn ordinary_server_config() -> Arc<ServerConfig> {
    Arc::new(
        ServerConfig::builder_with_provider(provider())
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![CertificateDer::from(ORDINARY_LEAF)],
                PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(ORDINARY_LEAF_KEY.to_vec())),
            )
            .unwrap(),
    )
}

fn runtime(target_address: SocketAddr) -> (RealityServerRuntime, [u8; 32]) {
    runtime_with_deadlines(target_address, default_deadlines())
}

fn default_deadlines() -> FlightDeadlinePolicy {
    FlightDeadlinePolicy::new(
        Duration::from_secs(5),
        Duration::from_secs(2),
        Duration::from_secs(2),
        Duration::from_secs(2),
        Duration::from_secs(2),
        Duration::from_secs(1),
        Duration::from_millis(20),
    )
    .unwrap()
}

fn runtime_with_deadlines(
    target_address: SocketAddr,
    deadlines: FlightDeadlinePolicy,
) -> (RealityServerRuntime, [u8; 32]) {
    let authenticator = Arc::new(
        RealityServerAuthenticator::new(
            &SERVER_PRIVATE_KEY,
            RealityServerPolicy::new(vec!["www.microsoft.com".to_owned()], vec![SHORT_ID]),
        )
        .unwrap(),
    );
    let public_key = authenticator.public_key();
    let certificate = Arc::new(
        RealityCertificateTemplate::new(REALITY_CERTIFICATE.to_vec(), REALITY_PRIVATE_KEY.to_vec())
            .unwrap(),
    );
    let limits = RuntimeLimits::new(
        64 * 1024,
        32 * 1024,
        FlightLimits::new(256 * 1024, 64, 16 * 1024, 4096).unwrap(),
    )
    .unwrap();
    (
        RealityServerRuntime::new(
            target_address,
            authenticator,
            certificate,
            deadlines,
            limits,
        ),
        public_key,
    )
}

fn listener() -> (TcpListener, SocketAddr) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    (listener, address)
}

#[test]
fn listener_cancellation_does_not_accept_or_start_a_session() {
    let (target_listener, target_address) = listener();
    let (runtime, _) = runtime(target_address);
    let mut server = RealityServerListener::bind(
        "127.0.0.1:0".parse().unwrap(),
        Arc::new(runtime),
        Duration::from_millis(10),
    )
    .unwrap();
    let cancellation = CancellationToken::new();
    cancellation.cancel();

    assert!(matches!(
        server.accept(cancellation),
        Err(RealityListenerError::Cancelled)
    ));
    drop(target_listener);
}

#[test]
fn pending_handshake_keeps_the_original_accept_deadline() {
    let (target_listener, target_address) = listener();
    let deadlines = FlightDeadlinePolicy::new(
        Duration::from_millis(50),
        Duration::from_secs(1),
        Duration::from_secs(1),
        Duration::from_secs(1),
        Duration::from_secs(1),
        Duration::from_secs(1),
        Duration::from_millis(10),
    )
    .unwrap();
    let (runtime, _) = runtime_with_deadlines(target_address, deadlines);
    let mut server = RealityServerListener::bind(
        "127.0.0.1:0".parse().unwrap(),
        Arc::new(runtime),
        Duration::from_millis(10),
    )
    .unwrap();
    let server_address = server.local_addr().unwrap();
    let client = TcpStream::connect(server_address).unwrap();
    let pending = server.accept(CancellationToken::new()).unwrap();
    assert_eq!(pending.peer_addr(), client.local_addr().unwrap());

    thread::sleep(Duration::from_millis(70));
    assert!(matches!(
        pending.handshake(),
        Err(RuntimeError::Deadline(DeadlineError::TotalExpired {
            phase: FlightPhase::ClientHello
        }))
    ));
    drop(client);
    drop(target_listener);
}

fn set_test_timeouts(socket: &TcpStream) {
    socket
        .set_read_timeout(Some(Duration::from_secs(3)))
        .unwrap();
    socket
        .set_write_timeout(Some(Duration::from_secs(3)))
        .unwrap();
}

fn spawn_observation_target(listener: TcpListener) -> thread::JoinHandle<()> {
    thread::spawn(move || {
        let (mut socket, _) = listener.accept().unwrap();
        set_test_timeouts(&socket);
        let mut server = ServerConnection::new(ordinary_server_config()).unwrap();
        let read = server.read_tls(&mut socket).unwrap();
        assert_ne!(read, 0);
        server.process_new_packets().unwrap();
        while server.wants_write() {
            assert_ne!(server.write_tls(&mut socket).unwrap(), 0);
        }
        socket.flush().unwrap();

        let mut byte = [0u8; 1];
        assert_eq!(socket.read(&mut byte).unwrap(), 0);
    })
}

fn spawn_echo_target(listener: TcpListener) -> thread::JoinHandle<()> {
    thread::spawn(move || {
        let (socket, _) = listener.accept().unwrap();
        set_test_timeouts(&socket);
        let connection = ServerConnection::new(ordinary_server_config()).unwrap();
        let mut stream = StreamOwned::new(connection, socket);
        let mut request = [0u8; 4];
        stream.read_exact(&mut request).unwrap();
        assert_eq!(&request, b"ping");
        stream.write_all(b"pong").unwrap();
        stream.flush().unwrap();
    })
}

fn spawn_fragmented_echo_target(listener: TcpListener) -> thread::JoinHandle<()> {
    thread::spawn(move || {
        let (mut socket, _) = listener.accept().unwrap();
        set_test_timeouts(&socket);
        let mut server = ServerConnection::new(ordinary_server_config()).unwrap();
        let read = server.read_tls(&mut socket).unwrap();
        assert_ne!(read, 0);
        server.process_new_packets().unwrap();

        let mut initial_flight = Vec::new();
        while server.wants_write() {
            assert_ne!(server.write_tls(&mut initial_flight).unwrap(), 0);
        }
        assert!(initial_flight.len() > 3);
        let fragment = initial_flight.len().div_ceil(3);
        for chunk in initial_flight.chunks(fragment) {
            socket.write_all(chunk).unwrap();
            socket.flush().unwrap();
            thread::sleep(Duration::from_millis(5));
        }

        let mut stream = StreamOwned::new(server, socket);
        let mut request = [0u8; 4];
        stream.read_exact(&mut request).unwrap();
        assert_eq!(&request, b"ping");
        stream.write_all(b"pong").unwrap();
        stream.flush().unwrap();
    })
}

fn spawn_raw_target(listener: TcpListener, response: &'static [u8]) -> thread::JoinHandle<()> {
    thread::spawn(move || {
        let (mut socket, _) = listener.accept().unwrap();
        set_test_timeouts(&socket);
        let mut client_hello = [0u8; 4096];
        assert_ne!(socket.read(&mut client_hello).unwrap(), 0);
        socket.write_all(response).unwrap();
        socket.flush().unwrap();
    })
}

fn spawn_stalling_target(
    listener: TcpListener,
    accepted: mpsc::Sender<()>,
) -> thread::JoinHandle<()> {
    thread::spawn(move || {
        let (mut socket, _) = listener.accept().unwrap();
        set_test_timeouts(&socket);
        let mut client_hello = [0u8; 4096];
        assert_ne!(socket.read(&mut client_hello).unwrap(), 0);
        accepted.send(()).unwrap();
        let mut byte = [0u8; 1];
        assert_eq!(socket.read(&mut byte).unwrap(), 0);
    })
}

fn reality_connection(public_key: [u8; 32]) -> (ClientConnection, RealityClientAuth) {
    reality_connection_with(public_key, &SHORT_ID)
}

fn reality_connection_with(
    public_key: [u8; 32],
    short_id: &[u8],
) -> (ClientConnection, RealityClientAuth) {
    let auth =
        RealityClientAuth::new([26, 6, 27], public_key, short_id, fallback_verifier()).unwrap();
    let config = ClientConfig::builder_with_provider(provider())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .dangerous()
        .with_custom_certificate_verifier(auth.certificate_verifier())
        .with_no_client_auth()
        .with_client_hello_session_id_provider(auth.session_id_provider());
    let connection = ClientConnection::new(
        Arc::new(config),
        ServerName::try_from("www.microsoft.com")
            .unwrap()
            .to_owned(),
    )
    .unwrap();
    (connection, auth)
}

fn ordinary_connection() -> ClientConnection {
    let config = ClientConfig::builder_with_provider(provider())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_root_certificates(roots())
        .with_no_client_auth();
    ClientConnection::new(
        Arc::new(config),
        ServerName::try_from("www.microsoft.com")
            .unwrap()
            .to_owned(),
    )
    .unwrap()
}

fn send_initial_client_hello(address: SocketAddr, connection: &mut ClientConnection) -> TcpStream {
    let mut wire = Vec::new();
    while connection.wants_write() {
        assert_ne!(connection.write_tls(&mut wire).unwrap(), 0);
    }
    assert_ne!(wire, Vec::<u8>::new());
    let mut socket = TcpStream::connect(address).unwrap();
    set_test_timeouts(&socket);
    socket.write_all(&wire).unwrap();
    socket.flush().unwrap();
    socket
}

fn reality_client(
    public_key: [u8; 32],
    address: SocketAddr,
) -> (StreamOwned<ClientConnection, TcpStream>, RealityClientAuth) {
    let (connection, auth) = reality_connection(public_key);
    let socket = TcpStream::connect(address).unwrap();
    set_test_timeouts(&socket);
    (StreamOwned::new(connection, socket), auth)
}

fn ordinary_client(address: SocketAddr) -> StreamOwned<ClientConnection, TcpStream> {
    let connection = ordinary_connection();
    let socket = TcpStream::connect(address).unwrap();
    set_test_timeouts(&socket);
    StreamOwned::new(connection, socket)
}

fn assert_reality_credentials_fall_back(
    client_public_key: [u8; 32],
    short_id: &[u8],
    runtime: RealityServerRuntime,
    runtime_address: SocketAddr,
    runtime_listener: TcpListener,
) {
    let server = thread::spawn(move || {
        let (socket, _) = runtime_listener.accept().unwrap();
        set_test_timeouts(&socket);
        let AcceptedConnection::Fallback(session) =
            runtime.accept(socket, CancellationToken::new()).unwrap()
        else {
            panic!("invalid Reality credentials unexpectedly authenticated");
        };
        assert_eq!(
            session.relay().unwrap(),
            weneed_reality_server_runtime::FallbackRelayTermination::EndOfStream
        );
    });

    let (connection, auth) = reality_connection_with(client_public_key, short_id);
    let socket = TcpStream::connect(runtime_address).unwrap();
    set_test_timeouts(&socket);
    let mut client = StreamOwned::new(connection, socket);
    client.write_all(b"ping").unwrap();
    client.flush().unwrap();
    let mut response = [0u8; 4];
    client.read_exact(&mut response).unwrap();
    assert_eq!(&response, b"pong");
    assert_eq!(
        auth.verification_outcome(),
        RealityCertificateVerification::WebPkiFallback
    );
    drop(client);
    server.join().unwrap();
}

#[test]
fn authenticated_client_uses_the_observed_target_shape_and_local_session() {
    let (target_listener, target_address) = listener();
    let target = spawn_observation_target(target_listener);
    let (runtime, public_key) = runtime(target_address);
    let (runtime_listener, runtime_address) = listener();
    let server = thread::spawn(move || {
        let (socket, _) = runtime_listener.accept().unwrap();
        set_test_timeouts(&socket);
        let AcceptedConnection::Authenticated(mut session) =
            runtime.accept(socket, CancellationToken::new()).unwrap()
        else {
            panic!("valid Reality client unexpectedly fell back");
        };
        let mut request = [0u8; 4];
        session.read_exact(&mut request).unwrap();
        assert_eq!(&request, b"ping");
        session.write_all(b"pong").unwrap();
        session.flush().unwrap();
    });

    let (mut client, auth) = reality_client(public_key, runtime_address);
    client.write_all(b"ping").unwrap();
    client.flush().unwrap();
    let mut response = [0u8; 4];
    client.read_exact(&mut response).unwrap();
    assert_eq!(&response, b"pong");
    assert_eq!(
        auth.verification_outcome(),
        RealityCertificateVerification::RealityAuthenticated
    );

    server.join().unwrap();
    target.join().unwrap();
}

#[test]
fn authenticated_relay_preserves_both_application_half_closes() {
    let (observation_listener, observation_address) = listener();
    let observation = spawn_observation_target(observation_listener);
    let (relay_listener, relay_address) = listener();
    let relay_target = thread::spawn(move || {
        let (mut target, _) = relay_listener.accept().unwrap();
        set_test_timeouts(&target);
        target.write_all(b"before-").unwrap();
        target.flush().unwrap();

        let mut upload = Vec::new();
        target.read_to_end(&mut upload).unwrap();
        assert_eq!(upload, b"client-upload");

        target.write_all(b"after").unwrap();
        target.flush().unwrap();
        target.shutdown(Shutdown::Write).unwrap();
    });

    let (runtime, public_key) = runtime(observation_address);
    let (runtime_listener, runtime_address) = listener();
    let server = thread::spawn(move || {
        let (socket, _) = runtime_listener.accept().unwrap();
        set_test_timeouts(&socket);
        let cancellation = CancellationToken::new();
        let AcceptedConnection::Authenticated(session) =
            runtime.accept(socket, cancellation.clone()).unwrap()
        else {
            panic!("valid Reality client unexpectedly fell back");
        };
        let session = (*session)
            .with_cancellation_poll(cancellation, Duration::from_millis(10))
            .unwrap();
        let target = TcpStream::connect(relay_address).unwrap();
        assert_eq!(
            session.relay_tcp(target).unwrap(),
            AuthenticatedRelayTermination::EndOfStream
        );
    });

    let (mut client, auth) = reality_client(public_key, runtime_address);
    client.write_all(b"client-upload").unwrap();
    client.flush().unwrap();
    client.conn.send_close_notify();
    client.flush().unwrap();
    client.sock.shutdown(Shutdown::Write).unwrap();

    let mut download = Vec::new();
    client.read_to_end(&mut download).unwrap();
    assert_eq!(download, b"before-after");
    assert_eq!(
        auth.verification_outcome(),
        RealityCertificateVerification::RealityAuthenticated
    );

    server.join().unwrap();
    relay_target.join().unwrap();
    observation.join().unwrap();
}

#[test]
fn authenticated_relay_cancellation_interrupts_silent_sockets() {
    let (observation_listener, observation_address) = listener();
    let observation = spawn_observation_target(observation_listener);
    let (relay_listener, relay_address) = listener();
    let (target_received_tx, target_received_rx) = mpsc::channel();
    let relay_target = thread::spawn(move || {
        let (mut target, _) = relay_listener.accept().unwrap();
        set_test_timeouts(&target);
        let mut ping = [0u8; 4];
        target.read_exact(&mut ping).unwrap();
        assert_eq!(&ping, b"ping");
        target_received_tx.send(()).unwrap();
        let mut trailing = Vec::new();
        target.read_to_end(&mut trailing).unwrap();
        assert_eq!(trailing, Vec::<u8>::new());
    });

    let (runtime, public_key) = runtime(observation_address);
    let (runtime_listener, runtime_address) = listener();
    let cancellation = CancellationToken::new();
    let server_cancellation = cancellation.clone();
    let (started_tx, started_rx) = mpsc::channel();
    let server = thread::spawn(move || {
        let (socket, _) = runtime_listener.accept().unwrap();
        set_test_timeouts(&socket);
        let AcceptedConnection::Authenticated(session) =
            runtime.accept(socket, server_cancellation.clone()).unwrap()
        else {
            panic!("valid Reality client unexpectedly fell back");
        };
        let session = (*session)
            .with_cancellation_poll(server_cancellation, Duration::from_millis(10))
            .unwrap();
        let target = TcpStream::connect(relay_address).unwrap();
        started_tx.send(()).unwrap();
        session.relay_tcp(target).unwrap()
    });

    let (mut client, _) = reality_client(public_key, runtime_address);
    client.write_all(b"ping").unwrap();
    client.flush().unwrap();
    started_rx.recv_timeout(Duration::from_secs(3)).unwrap();
    target_received_rx
        .recv_timeout(Duration::from_secs(3))
        .unwrap();
    cancellation.cancel();

    assert_eq!(
        server.join().unwrap(),
        AuthenticatedRelayTermination::Cancelled
    );
    drop(client);
    relay_target.join().unwrap();
    observation.join().unwrap();
}

#[test]
fn authenticated_relay_rejects_tls_truncation_after_draining_plaintext() {
    let (observation_listener, observation_address) = listener();
    let observation = spawn_observation_target(observation_listener);
    let (relay_listener, relay_address) = listener();
    let relay_target = thread::spawn(move || {
        let (mut target, _) = relay_listener.accept().unwrap();
        set_test_timeouts(&target);
        let mut received = Vec::new();
        target.read_to_end(&mut received).unwrap();
        assert_eq!(received, b"truncated-after-this");
    });

    let (runtime, public_key) = runtime(observation_address);
    let (runtime_listener, runtime_address) = listener();
    let server = thread::spawn(move || {
        let (socket, _) = runtime_listener.accept().unwrap();
        set_test_timeouts(&socket);
        let cancellation = CancellationToken::new();
        let AcceptedConnection::Authenticated(session) =
            runtime.accept(socket, cancellation.clone()).unwrap()
        else {
            panic!("valid Reality client unexpectedly fell back");
        };
        let session = (*session)
            .with_cancellation_poll(cancellation, Duration::from_millis(10))
            .unwrap();
        let target = TcpStream::connect(relay_address).unwrap();
        session.relay_tcp(target)
    });

    let (mut client, _) = reality_client(public_key, runtime_address);
    client.write_all(b"truncated-after-this").unwrap();
    client.flush().unwrap();
    client.sock.shutdown(Shutdown::Write).unwrap();

    assert!(matches!(
        server.join().unwrap(),
        Err(RuntimeError::UnexpectedEof(
            "authenticated Reality client application stream"
        ))
    ));
    drop(client);
    relay_target.join().unwrap();
    observation.join().unwrap();
}

#[test]
fn ordinary_client_falls_back_to_the_live_target_without_losing_bytes() {
    let (target_listener, target_address) = listener();
    let target = spawn_echo_target(target_listener);
    let (runtime, _public_key) = runtime(target_address);
    let (runtime_listener, runtime_address) = listener();
    let server = thread::spawn(move || {
        let (socket, _) = runtime_listener.accept().unwrap();
        set_test_timeouts(&socket);
        let AcceptedConnection::Fallback(session) =
            runtime.accept(socket, CancellationToken::new()).unwrap()
        else {
            panic!("ordinary TLS client unexpectedly authenticated as Reality");
        };
        assert_eq!(
            session.relay().unwrap(),
            weneed_reality_server_runtime::FallbackRelayTermination::EndOfStream
        );
    });

    let mut client = ordinary_client(runtime_address);
    client.write_all(b"ping").unwrap();
    client.flush().unwrap();
    let mut response = [0u8; 4];
    client.read_exact(&mut response).unwrap();
    assert_eq!(&response, b"pong");
    drop(client);

    server.join().unwrap();
    target.join().unwrap();
}

#[test]
fn fragmented_target_flight_survives_exact_fallback_handoff() {
    let (target_listener, target_address) = listener();
    let target = spawn_fragmented_echo_target(target_listener);
    let (runtime, _public_key) = runtime(target_address);
    let (runtime_listener, runtime_address) = listener();
    let server = thread::spawn(move || {
        let (socket, _) = runtime_listener.accept().unwrap();
        set_test_timeouts(&socket);
        let AcceptedConnection::Fallback(session) =
            runtime.accept(socket, CancellationToken::new()).unwrap()
        else {
            panic!("ordinary TLS client unexpectedly authenticated as Reality");
        };
        assert_eq!(
            session.relay().unwrap(),
            weneed_reality_server_runtime::FallbackRelayTermination::EndOfStream
        );
    });

    let mut client = ordinary_client(runtime_address);
    client.write_all(b"ping").unwrap();
    client.flush().unwrap();
    let mut response = [0u8; 4];
    client.read_exact(&mut response).unwrap();
    assert_eq!(&response, b"pong");
    drop(client);

    server.join().unwrap();
    target.join().unwrap();
}

#[test]
fn wrong_short_id_uses_strict_webpki_fallback() {
    let (target_listener, target_address) = listener();
    let target = spawn_echo_target(target_listener);
    let (runtime, public_key) = runtime(target_address);
    let (runtime_listener, runtime_address) = listener();

    assert_reality_credentials_fall_back(
        public_key,
        &[0xff; SHORT_ID.len()],
        runtime,
        runtime_address,
        runtime_listener,
    );
    target.join().unwrap();
}

#[test]
fn wrong_reality_public_key_uses_strict_webpki_fallback() {
    let (target_listener, target_address) = listener();
    let target = spawn_echo_target(target_listener);
    let (runtime, mut public_key) = runtime(target_address);
    public_key[0] ^= 0x80;
    let (runtime_listener, runtime_address) = listener();

    assert_reality_credentials_fall_back(
        public_key,
        &SHORT_ID,
        runtime,
        runtime_address,
        runtime_listener,
    );
    target.join().unwrap();
}

#[test]
fn truncated_client_hello_is_rejected_before_target_dial() {
    let (target_listener, target_address) = listener();
    let (runtime, _public_key) = runtime(target_address);
    let (runtime_listener, runtime_address) = listener();
    let server = thread::spawn(move || {
        let (socket, _) = runtime_listener.accept().unwrap();
        match runtime.accept(socket, CancellationToken::new()) {
            Err(error) => error,
            Ok(_) => panic!("truncated ClientHello unexpectedly produced a session"),
        }
    });

    let mut client = TcpStream::connect(runtime_address).unwrap();
    set_test_timeouts(&client);
    client
        .write_all(&[0x16, 0x03, 0x03, 0x00, 0x10, 0x01])
        .unwrap();
    client.shutdown(Shutdown::Write).unwrap();

    assert!(matches!(
        server.join().unwrap(),
        RuntimeError::UnexpectedEof("ClientHello capture")
    ));
    target_listener.set_nonblocking(true).unwrap();
    assert!(matches!(
        target_listener.accept(),
        Err(error) if error.kind() == std::io::ErrorKind::WouldBlock
    ));
}

#[test]
fn cancellation_interrupts_client_hello_capture_before_target_dial() {
    let (target_listener, target_address) = listener();
    let (runtime, _public_key) = runtime(target_address);
    let cancellation = CancellationToken::new();
    let server_cancellation = cancellation.clone();
    let (accepted_tx, accepted_rx) = mpsc::channel();
    let (runtime_listener, runtime_address) = listener();
    let server = thread::spawn(move || {
        let (socket, _) = runtime_listener.accept().unwrap();
        accepted_tx.send(()).unwrap();
        match runtime.accept(socket, server_cancellation) {
            Err(error) => error,
            Ok(_) => panic!("cancelled ClientHello capture unexpectedly produced a session"),
        }
    });

    let _silent_client = TcpStream::connect(runtime_address).unwrap();
    accepted_rx.recv_timeout(Duration::from_secs(1)).unwrap();
    cancellation.cancel();

    assert!(matches!(
        server.join().unwrap(),
        RuntimeError::Deadline(DeadlineError::Cancelled {
            phase: FlightPhase::ClientHello
        })
    ));
    target_listener.set_nonblocking(true).unwrap();
    assert!(matches!(
        target_listener.accept(),
        Err(error) if error.kind() == std::io::ErrorKind::WouldBlock
    ));
}

#[test]
fn refused_target_never_escapes_as_a_connected_socket() {
    let (unused_listener, target_address) = listener();
    drop(unused_listener);
    let deadlines = FlightDeadlinePolicy::new(
        Duration::from_secs(3),
        Duration::from_secs(1),
        Duration::from_millis(150),
        Duration::from_secs(1),
        Duration::from_secs(1),
        Duration::from_secs(1),
        Duration::from_millis(10),
    )
    .unwrap();
    let (runtime, _public_key) = runtime_with_deadlines(target_address, deadlines);
    let (runtime_listener, runtime_address) = listener();
    let server = thread::spawn(move || {
        let (socket, _) = runtime_listener.accept().unwrap();
        match runtime.accept(socket, CancellationToken::new()) {
            Err(error) => error,
            Ok(_) => panic!("refused target connection unexpectedly produced a session"),
        }
    });

    let mut connection = ordinary_connection();
    let _client = send_initial_client_hello(runtime_address, &mut connection);

    let error = server.join().unwrap();
    assert!(
        matches!(
            error,
            RuntimeError::Io { .. }
                | RuntimeError::Deadline(DeadlineError::PhaseExpired {
                    phase: FlightPhase::TargetDial
                })
        ),
        "unexpected target refusal error: {error:?}"
    );
}

#[test]
fn truncated_target_record_is_rejected_without_fallback_handoff() {
    const TRUNCATED_RECORD: &[u8] = &[0x16, 0x03, 0x03, 0x00, 0x04, 0x02, 0x00];
    let (target_listener, target_address) = listener();
    let target = spawn_raw_target(target_listener, TRUNCATED_RECORD);
    let (runtime, _public_key) = runtime(target_address);
    let (runtime_listener, runtime_address) = listener();
    let server = thread::spawn(move || {
        let (socket, _) = runtime_listener.accept().unwrap();
        match runtime.accept(socket, CancellationToken::new()) {
            Err(error) => error,
            Ok(_) => panic!("truncated target record unexpectedly produced a session"),
        }
    });

    let mut connection = ordinary_connection();
    let _client = send_initial_client_hello(runtime_address, &mut connection);

    assert!(matches!(
        server.join().unwrap(),
        RuntimeError::TargetFlight(FlightError::TruncatedRecordBody {
            expected: 4,
            received: 2
        })
    ));
    target.join().unwrap();
}

#[test]
fn plaintext_target_response_is_rejected_as_invalid_tls() {
    let (target_listener, target_address) = listener();
    let target = spawn_raw_target(target_listener, b"HTTP/1.1 200 OK\r\n\r\n");
    let (runtime, _public_key) = runtime(target_address);
    let (runtime_listener, runtime_address) = listener();
    let server = thread::spawn(move || {
        let (socket, _) = runtime_listener.accept().unwrap();
        match runtime.accept(socket, CancellationToken::new()) {
            Err(error) => error,
            Ok(_) => panic!("plaintext target unexpectedly produced a session"),
        }
    });

    let mut connection = ordinary_connection();
    let _client = send_initial_client_hello(runtime_address, &mut connection);

    assert!(matches!(
        server.join().unwrap(),
        RuntimeError::TargetFlight(FlightError::InvalidRecordType(0x48))
    ));
    target.join().unwrap();
}

#[test]
fn cancellation_interrupts_target_observation() {
    let (target_listener, target_address) = listener();
    let (accepted_tx, accepted_rx) = mpsc::channel();
    let target = spawn_stalling_target(target_listener, accepted_tx);
    let (runtime, _public_key) = runtime(target_address);
    let cancellation = CancellationToken::new();
    let server_cancellation = cancellation.clone();
    let (runtime_listener, runtime_address) = listener();
    let server = thread::spawn(move || {
        let (socket, _) = runtime_listener.accept().unwrap();
        match runtime.accept(socket, server_cancellation) {
            Err(error) => error,
            Ok(_) => panic!("cancelled observation unexpectedly produced a session"),
        }
    });

    let mut connection = ordinary_connection();
    let _client = send_initial_client_hello(runtime_address, &mut connection);
    accepted_rx.recv_timeout(Duration::from_secs(1)).unwrap();
    cancellation.cancel();

    assert!(matches!(
        server.join().unwrap(),
        RuntimeError::Deadline(DeadlineError::Cancelled {
            phase: FlightPhase::TargetObservation
        })
    ));
    target.join().unwrap();
}

#[test]
fn silent_target_expires_only_the_observation_phase() {
    let deadlines = FlightDeadlinePolicy::new(
        Duration::from_secs(3),
        Duration::from_secs(1),
        Duration::from_secs(1),
        Duration::from_millis(150),
        Duration::from_secs(1),
        Duration::from_secs(1),
        Duration::from_millis(10),
    )
    .unwrap();
    let (target_listener, target_address) = listener();
    let (accepted_tx, accepted_rx) = mpsc::channel();
    let target = spawn_stalling_target(target_listener, accepted_tx);
    let (runtime, _public_key) = runtime_with_deadlines(target_address, deadlines);
    let (runtime_listener, runtime_address) = listener();
    let server = thread::spawn(move || {
        let (socket, _) = runtime_listener.accept().unwrap();
        match runtime.accept(socket, CancellationToken::new()) {
            Err(error) => error,
            Ok(_) => panic!("silent target unexpectedly produced a session"),
        }
    });

    let mut connection = ordinary_connection();
    let _client = send_initial_client_hello(runtime_address, &mut connection);
    accepted_rx.recv_timeout(Duration::from_secs(1)).unwrap();

    assert!(matches!(
        server.join().unwrap(),
        RuntimeError::Deadline(DeadlineError::PhaseExpired {
            phase: FlightPhase::TargetObservation
        })
    ));
    target.join().unwrap();
}

#[test]
fn authenticated_handshake_uses_its_own_non_refreshing_deadline() {
    let deadlines = FlightDeadlinePolicy::new(
        Duration::from_secs(3),
        Duration::from_secs(1),
        Duration::from_secs(1),
        Duration::from_secs(1),
        Duration::from_millis(150),
        Duration::from_secs(1),
        Duration::from_millis(10),
    )
    .unwrap();
    let (target_listener, target_address) = listener();
    let target = spawn_observation_target(target_listener);
    let (runtime, public_key) = runtime_with_deadlines(target_address, deadlines);
    let (runtime_listener, runtime_address) = listener();
    let server = thread::spawn(move || {
        let (socket, _) = runtime_listener.accept().unwrap();
        match runtime.accept(socket, CancellationToken::new()) {
            Err(error) => error,
            Ok(_) => panic!("incomplete Reality handshake unexpectedly produced a session"),
        }
    });

    let (mut connection, _auth) = reality_connection(public_key);
    let _client = send_initial_client_hello(runtime_address, &mut connection);

    assert!(matches!(
        server.join().unwrap(),
        RuntimeError::Deadline(DeadlineError::PhaseExpired {
            phase: FlightPhase::AuthenticatedHandshake
        })
    ));
    target.join().unwrap();
}
