// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Fresh async adapter qualification using the existing genuine Rustls flight
//! generator and ordinary TLS validity control. Ignored cases run serially.
//! The original sync fixture evidence is neither rerun nor relabeled here.
use super::*;
use std::fs;
use std::io::{Cursor, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use std::thread;
use std::time::Duration;
use weneed_reality_server_flight::FlightLimits;
use weneed_reality_server::{RealityCertificateTemplate, RealityServerAuthenticator, RealityServerPolicy};
use weneed_reality_server_runtime::{FlightDeadlinePolicy, RuntimeLimits};
use weneed_reality_wire::{RealityCertificateVerification, RealityClientAuth, UnixTimeError, UnixTimeSource};
use rustls::client::WebPkiServerVerifier;
use rustls::client::danger::ServerCertVerifier;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
use rustls::{ClientConfig, ClientConnection, RootCertStore, ServerConfig, StreamOwned};
use crate::PlatformNetwork;
use crate::server_resolution::ServerResolutionBackend;
use crate::reality_server_async_cpu::RealityCpuOwner;

const ORDINARY_ROOT: &[u8] =
    include_bytes!("../../../weneed-reality-wire/tests/fixtures/ordinary-ecdsa-root.der");
const ORDINARY_LEAF: &[u8] =
    include_bytes!("../../../weneed-reality-wire/tests/fixtures/ordinary-ecdsa-leaf.der");
const ORDINARY_LEAF_KEY: &[u8] =
    include_bytes!("../../../weneed-reality-wire/tests/fixtures/ordinary-ecdsa-leaf-key.pkcs8.der");
const REALITY_CERTIFICATE: &[u8] =
    include_bytes!("../../../weneed-reality-wire/tests/fixtures/reality-ed25519.der");
const REALITY_PRIVATE_KEY: &[u8] =
    include_bytes!("../../../weneed-reality-wire/tests/fixtures/reality-ed25519-key.pkcs8.der");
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

const IO_BOUND: Duration = Duration::from_secs(4);
const POLL: Duration = Duration::from_millis(10);
const LARGE_RECORD: usize = 16_406;
const HEALTHY_RECORD: usize = 2_048;
const REPLAY_DEFAULT: usize = 256 * 1024;
const RECORD_DEFAULT: usize = 64;

#[derive(Clone, Copy, Debug)]
enum CredentialRejection { ShortId, ServerName, Time }

#[derive(Clone, Copy, Debug)]
enum OuterWait { Deadline, Cancel }

#[derive(Debug)]
struct StaleTime;
impl UnixTimeSource for StaleTime {
    fn unix_seconds(&self) -> Result<u64, UnixTimeError> { Ok(1) }
}

fn credential_client(public_key: [u8; 32], rejection: Option<CredentialRejection>)
    -> (ClientConnection, RealityClientAuth) {
    let short_id = if matches!(rejection, Some(CredentialRejection::ShortId)) { [0x55; 8] } else { SHORT_ID };
    let auth = if matches!(rejection, Some(CredentialRejection::Time)) {
        RealityClientAuth::with_time_source([26, 6, 27], public_key, &short_id, Arc::new(StaleTime), fallback_verifier()).unwrap()
    } else {
        RealityClientAuth::new([26, 6, 27], public_key, &short_id, fallback_verifier()).unwrap()
    };
    let config = ClientConfig::builder_with_provider(provider())
        .with_protocol_versions(&[&rustls::version::TLS13]).unwrap()
        .dangerous().with_custom_certificate_verifier(auth.certificate_verifier())
        .with_no_client_auth().with_client_hello_session_id_provider(auth.session_id_provider());
    let name = if matches!(rejection, Some(CredentialRejection::ServerName)) { "example.com" } else { "www.microsoft.com" };
    (ClientConnection::new(Arc::new(config), ServerName::try_from(name).unwrap().to_owned()).unwrap(), auth)
}

#[derive(Clone, Copy, Debug)]
#[allow(clippy::struct_excessive_bools, reason = "These are independent frozen fixture dimensions: HRR, trickle, fragmentation and Core template, not protocol states")]
struct Profile {
    encrypted: Option<usize>,
    total_records: Option<usize>,
    hrr: bool,
    trickle: bool,
    segmented: bool,
    encrypted_records: usize,
    core_template: bool,
    rejection: Option<CredentialRejection>,
    outer_wait: Option<OuterWait>,
}
impl Profile {
    const fn healthy() -> Self {
        Self {
            encrypted: Some(HEALTHY_RECORD),
            total_records: None,
            hrr: false,
            trickle: false,
            segmented: false,
            encrypted_records: 1,
            core_template: false,
            rejection: None,
            outer_wait: None,
        }
    }
}
#[derive(Clone, Copy, Debug)]
enum Expected {
    Accept,
    Replay(usize, usize),
    Records(usize),
    ObservationDeadline,
    Hrr,
    Fallback(bool),
    FallbackCancelled,
    FallbackReset,
    OuterDeadline,
    OuterCancelled,
}
impl Expected {
    fn matches(self, error: &RuntimeError) -> bool {
        match (self, error) {
            (
                Self::Replay(limit, attempted),
                RuntimeError::TargetFlight(FlightError::ReplayLimitExceeded {
                    limit: actual_limit,
                    attempted: actual,
                }),
            ) => limit == *actual_limit && attempted == *actual,
            (
                Self::Records(limit),
                RuntimeError::TargetFlight(FlightError::TooManyRecords { limit: actual }),
            ) => limit == *actual,
            (
                Self::ObservationDeadline,
                RuntimeError::Deadline(DeadlineError::PhaseExpired {
                    phase: FlightPhase::TargetObservation,
                }),
            ) | (
                Self::Hrr,
                RuntimeError::TargetFlight(FlightError::InvalidServerHello(
                    "HelloRetryRequest is not a final ServerHello",
                )),
            ) | (Self::OuterDeadline, RuntimeError::Deadline(DeadlineError::PhaseExpired { phase: FlightPhase::AuthenticatedHandshake }))
            | (Self::OuterCancelled, RuntimeError::Deadline(DeadlineError::Cancelled { phase: FlightPhase::AuthenticatedHandshake })) => true,
            _ => false,
        }
    }
}
fn fail(error: impl std::fmt::Display) -> String {
    error.to_string()
}
fn check(value: bool, message: &str) -> Result<(), String> {
    if value { Ok(()) } else { Err(message.into()) }
}
fn fresh_root() -> Result<PathBuf, String> {
    let root = PathBuf::from(
        std::env::var_os("WENEED_HANDSHAKE_CASE_DIR").ok_or("fresh case directory required")?,
    );
    check(root.is_dir(), "runner must create case directory")?;
    let directory = root.join("fixture");
    fs::create_dir(&directory).map_err(fail)?;
    Ok(directory)
}
fn bind_local() -> Result<(TcpListener, SocketAddr), String> {
    let socket = TcpListener::bind("127.0.0.1:0").map_err(fail)?;
    let address = socket.local_addr().map_err(fail)?;
    check(
        ![10808, 10812, 10814].contains(&address.port()),
        "protected port selected",
    )?;
    Ok((socket, address))
}
fn timed(socket: &TcpStream) -> Result<(), String> {
    socket.set_nonblocking(false).map_err(fail)?;
    socket.set_read_timeout(Some(IO_BOUND)).map_err(fail)?;
    socket.set_write_timeout(Some(IO_BOUND)).map_err(fail)
}
fn accept_local(listener: &TcpListener, cancel: &CancellationToken) -> Result<TcpStream, String> {
    listener.set_nonblocking(true).map_err(fail)?;
    let until = Instant::now() + IO_BOUND;
    loop {
        check(
            !cancel.is_cancelled() && Instant::now() < until,
            "fixture accept deadline/cancel",
        )?;
        match listener.accept() {
            Ok((socket, _)) => {
                timed(&socket)?;
                return Ok(socket);
            }
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => thread::sleep(POLL),
            Err(error) => return Err(fail(error)),
        }
    }
}
struct Worker<T> {
    cancel: CancellationToken,
    handle: Option<thread::JoinHandle<Result<T, String>>>,
}
impl<T> Worker<T> {
    fn join(&mut self) -> Result<T, String> {
        self.handle
            .take()
            .ok_or("worker already joined")?
            .join()
            .map_err(|_| "worker panic".to_owned())?
    }
}
impl<T> Drop for Worker<T> {
    fn drop(&mut self) {
        self.cancel.cancel();
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

fn record_lengths(wire: &[u8]) -> Result<Vec<(u8, usize)>, String> {
    let mut offset = 0;
    let mut records = Vec::new();
    while offset < wire.len() {
        check(wire.len() - offset >= 5, "truncated recorded TLS header")?;
        let length = 5 + usize::from(u16::from_be_bytes([wire[offset + 3], wire[offset + 4]]));
        check(offset + length <= wire.len(), "truncated recorded TLS body")?;
        records.push((wire[offset], length));
        offset += length;
    }
    Ok(records)
}
fn reframe_hello(wire: &[u8], total: usize) -> Result<Vec<u8>, String> {
    let records = record_lengths(wire)?;
    let plaintext = records.iter().take_while(|(kind, _)| *kind == 22).count();
    let fragments = total
        .checked_sub(records.len() - plaintext)
        .ok_or("invalid fragment total")?;
    let mut header_bytes = Vec::new();
    let mut offset = 0;
    for (_, length) in &records[..plaintext] {
        header_bytes.extend_from_slice(&wire[offset + 5..offset + length]);
        offset += length;
    }
    check(
        fragments > 0 && header_bytes.len() >= fragments,
        "nonempty ServerHello fragments unavailable",
    )?;
    let mut output = Vec::new();
    let mut position = 0;
    for index in 0..fragments {
        let length = (header_bytes.len() - position).div_ceil(fragments - index);
        output.extend_from_slice(&[22, wire[1], wire[2]]);
        output.extend_from_slice(&u16::try_from(length).map_err(fail)?.to_be_bytes());
        output.extend_from_slice(&header_bytes[position..position + length]);
        position += length;
    }
    output.extend_from_slice(&wire[offset..]);
    check(
        record_lengths(&output)?.len() == total,
        "reframed count mismatch",
    )?;
    Ok(output)
}
fn target_config(profile: Profile) -> Result<Arc<ServerConfig>, String> {
    let mut crypto = rustls::crypto::aws_lc_rs::default_provider();
    if profile.hrr {
        crypto.kx_groups = vec![rustls::crypto::aws_lc_rs::kx_group::SECP256R1];
    }
    let mut config = ServerConfig::builder_with_provider(Arc::new(crypto))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(fail)?
        .with_no_client_auth()
        .with_single_cert(
            vec![CertificateDer::from(ORDINARY_LEAF)],
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(ORDINARY_LEAF_KEY.to_vec())),
        )
        .map_err(fail)?;
    config.send_tls13_tickets = 0;
    Ok(Arc::new(config))
}
struct Flight {
    hello: Vec<u8>,
    connection: ServerConnection,
    wire: Vec<u8>,
    profile: Profile,
}
fn prepare(
    connection: &mut ClientConnection,
    profile: Profile,
    directory: &Path,
) -> Result<Flight, String> {
    fs::create_dir(directory).map_err(fail)?;
    let mut hello = Vec::new();
    while connection.wants_write() {
        check(
            connection.write_tls(&mut hello).map_err(fail)? > 0,
            "client hello write zero",
        )?;
    }
    let mut target = ServerConnection::new(target_config(profile)?).map_err(fail)?;
    if let Some(length) = profile.encrypted {
        target
            .set_handshake_flight_shape(
                rustls::server::ServerHandshakeFlightShape::new(vec![length; profile.encrypted_records]).map_err(fail)?,
            )
            .map_err(fail)?;
    }
    let mut cursor = Cursor::new(&hello);
    while cursor.position() < hello.len() as u64 {
        check(
            target.read_tls(&mut cursor).map_err(fail)? > 0,
            "target hello read zero",
        )?;
        target.process_new_packets().map_err(fail)?;
    }
    let mut wire = Vec::new();
    while target.wants_write() {
        check(
            target.write_tls(&mut wire).map_err(fail)? > 0,
            "target flight write zero",
        )?;
    }
    if let Some(total) = profile.total_records {
        wire = reframe_hello(&wire, total)?;
    }
    if profile.hrr {
        const HRR: [u8; 32] = [
            0xcf, 0x21, 0xad, 0x74, 0xe5, 0x9a, 0x61, 0x11, 0xbe, 0x1d, 0x8c, 0x02, 0x1e, 0x65,
            0xb8, 0x91, 0xc2, 0xa2, 0x11, 0x16, 0x7a, 0xbb, 0x8c, 0x5e, 0x07, 0x9e, 0x09, 0xe2,
            0xc8, 0xa8, 0x33, 0x9c,
        ];
        check(
            wire.windows(HRR.len()).any(|part| part == HRR),
            "target did not generate genuine HRR random",
        )?;
    }
    let records = record_lengths(&wire)?;
    fs::write(directory.join("client-hello.bin"), &hello).map_err(fail)?;
    fs::write(directory.join("target-flight.bin"), &wire).map_err(fail)?;
    fs::write(
        directory.join("target-flight.txt"),
        format!(
            "profile={profile:?}\nbytes={}\nrecords={}\nlengths={records:?}\n",
            wire.len(),
            records.len()
        ),
    )
    .map_err(fail)?;
    Ok(Flight {
        hello,
        connection: target,
        wire,
        profile,
    })
}

struct Captured {
    socket: TcpStream,
    read: Vec<u8>,
}
impl Read for Captured {
    fn read(&mut self, bytes: &mut [u8]) -> io::Result<usize> {
        let read = self.socket.read(bytes)?;
        if self.read.len() + read > 1024 * 1024 {
            return Err(io::Error::other(
                "bounded client handshake capture exceeded",
            ));
        }
        self.read.extend_from_slice(&bytes[..read]);
        Ok(read)
    }
}
impl Write for Captured {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.socket.write(bytes)
    }
    fn flush(&mut self) -> io::Result<()> {
        self.socket.flush()
    }
}
fn client_exchange(
    mut connection: ClientConnection,
    hello: &[u8],
    address: SocketAddr,
    directory: &Path,
) -> Result<Vec<(u8, usize)>, String> {
    let socket = TcpStream::connect_timeout(&address, IO_BOUND).map_err(fail)?;
    timed(&socket)?;
    let mut captured = Captured {
        socket,
        read: Vec::new(),
    };
    captured.write_all(hello).map_err(fail)?;
    let handshake = (|| {
        while connection.is_handshaking() {
            connection.complete_io(&mut captured).map_err(fail)?;
        }
        Ok::<(), String>(())
    })();
    fs::write(directory.join("client-handshake-read.bin"), &captured.read).map_err(fail)?;
    fs::write(
        directory.join("client-handshake-result.txt"),
        format!("{handshake:?}\n"),
    )
    .map_err(fail)?;
    handshake?;
    let lengths = record_lengths(&captured.read)?;
    let mut tls = StreamOwned::new(connection, captured);
    tls.write_all(b"ping").map_err(fail)?;
    tls.flush().map_err(fail)?;
    let mut reply = [0; 4];
    tls.read_exact(&mut reply).map_err(fail)?;
    check(&reply == b"pong", "client business mismatch")?;
    tls.conn.send_close_notify();
    tls.flush().map_err(fail)?;
    let mut tail = Vec::new();
    tls.read_to_end(&mut tail).map_err(fail)?;
    check(tail.is_empty(), "unexpected client business tail")?;
    Ok(lengths)
}

fn ordinary_control(profile: Profile, directory: &Path) -> Result<(), String> {
    let mut client = ordinary_connection();
    let flight = prepare(&mut client, profile, directory)?;
    let hello = flight.hello.clone();
    let (listener, address) = bind_local()?;
    let token = CancellationToken::new();
    let cancel = token.clone();
    let handle = thread::spawn(move || {
        let mut socket = accept_local(&listener, &cancel)?;
        let mut actual = vec![0; flight.hello.len()];
        socket.read_exact(&mut actual).map_err(fail)?;
        check(
            actual == flight.hello,
            "ordinary control ClientHello changed",
        )?;
        socket.write_all(&flight.wire).map_err(fail)?;
        let mut tls = StreamOwned::new(flight.connection, socket);
        let mut ping = [0; 4];
        tls.read_exact(&mut ping).map_err(fail)?;
        check(&ping == b"ping", "ordinary control upload mismatch")?;
        tls.write_all(b"pong").map_err(fail)?;
        tls.flush().map_err(fail)?;
        tls.conn.send_close_notify();
        tls.flush().map_err(fail)?;
        let mut tail = Vec::new();
        tls.read_to_end(&mut tail).map_err(fail)?;
        check(
            tail.is_empty()
                && tls.conn.protocol_version() == Some(rustls::ProtocolVersion::TLSv1_3),
            "ordinary TLS control invalid",
        )
    });
    let mut worker = Worker {
        cancel: token,
        handle: Some(handle),
    };
    client_exchange(client, &hello, address, directory)?;
    worker.join()?;
    drop(TcpListener::bind(address).map_err(fail)?);
    fs::write(
        directory.join("ordinary-control.txt"),
        "TLS1.3 handshake and exact ping/pong succeeded; original socket and thread joined\n",
    )
    .map_err(fail)
}

fn runtime_limits(
    address: SocketAddr,
    replay: usize,
    records: usize,
    deadlines: FlightDeadlinePolicy,
    profile: Profile,
) -> Result<(Arc<RealityServerRuntime>, [u8; 32]), String> {
    let policy = RealityServerPolicy::new(vec!["www.microsoft.com".to_owned()], vec![SHORT_ID]);
    let policy = if matches!(profile.rejection, Some(CredentialRejection::Time)) {
        policy.with_maximum_time_difference(Some(Duration::from_secs(10)))
    } else { policy };
    let authenticator = Arc::new(
        RealityServerAuthenticator::new(
            &SERVER_PRIVATE_KEY,
            policy,
        )
        .map_err(fail)?,
    );
    let public_key = authenticator.public_key();
    let certificate = Arc::new(if profile.core_template {
        RealityCertificateTemplate::generate().map_err(fail)?
    } else {
        RealityCertificateTemplate::new(REALITY_CERTIFICATE.to_vec(), REALITY_PRIVATE_KEY.to_vec()).map_err(fail)?
    });
    let limits = RuntimeLimits::new(
        64 * 1024,
        32 * 1024,
        FlightLimits::new(replay, records, 16 * 1024, 4096).map_err(fail)?,
    )
    .map_err(fail)?;
    Ok((
        Arc::new(RealityServerRuntime::new(
            address,
            authenticator,
            certificate,
            deadlines,
            limits,
        )),
        public_key,
    ))
}

fn send_fallback(mut socket: TcpStream, flight: Flight, directory: &Path, terminal: Expected) -> Result<(), String> {
    let mut actual = vec![0; flight.hello.len()];
    socket.read_exact(&mut actual).map_err(fail)?;
    check(actual == flight.hello, "fallback target received a different ClientHello")?;
    fs::write(directory.join("target-received-hello.bin"), &actual).map_err(fail)?;
    if flight.profile.segmented {
        for byte in &flight.wire[..5] {
            socket.write_all(&[*byte]).map_err(fail)?;
            thread::sleep(POLL);
        }
        for body in flight.wire[5..].chunks(4096) {
            socket.write_all(body).map_err(fail)?;
            thread::sleep(POLL);
        }
    } else {
        socket.write_all(&flight.wire).map_err(fail)?;
    }
    if matches!(terminal, Expected::FallbackCancelled) {
        let mut follow_up = [0; 1];
        let ended = socket.read(&mut follow_up);
        check(matches!(ended, Ok(0)) || ended.as_ref().is_err_and(|error| matches!(error.kind(),
            io::ErrorKind::ConnectionReset | io::ErrorKind::ConnectionAborted)), "cancelled fallback target was not retired")?;
        return fs::write(directory.join("target-live.txt"), format!("hello_exact=true\ninitial_flight_bytes={}\nclient_finished_not_forwarded=true\noriginal_observation_socket_retired_on_cancel=true\nterminal={ended:?}\n", flight.wire.len())).map_err(fail);
    }
    let mut tls = StreamOwned::new(flight.connection, socket);
    let mut ping = [0; 4];
    tls.read_exact(&mut ping).map_err(fail)?;
    check(&ping == b"ping", "fallback target upload mismatch")?;
    if matches!(terminal, Expected::FallbackReset) {
        socket2::SockRef::from(&tls.sock).set_linger(Some(Duration::ZERO)).map_err(fail)?;
        drop(tls);
        return fs::write(directory.join("target-live.txt"), "hello_exact=true\nordinary_tls_completed=true\nbusiness_upload_exact=true\noriginal_observation_socket_reset_before_reply=true\n").map_err(fail);
    }
    tls.write_all(b"pong").map_err(fail)?;
    tls.flush().map_err(fail)?;
    tls.conn.send_close_notify();
    tls.flush().map_err(fail)?;
    let mut tail = Vec::new();
    tls.read_to_end(&mut tail).map_err(fail)?;
    check(tail.is_empty(), "fallback target upload tail")?;
    fs::write(directory.join("target-live.txt"), format!("hello_exact=true\ninitial_flight_bytes={}\nsegmented={}\noriginal_observation_socket_completed_ordinary_tls=true\nbusiness_exact=true\n", flight.wire.len(), flight.profile.segmented)).map_err(fail)
}

fn hold_client_finished(mut connection: ClientConnection, hello: &[u8], address: SocketAddr,
    directory: &Path, mode: OuterWait, cancel: &CancellationToken) -> Result<(), String> {
    let socket = TcpStream::connect_timeout(&address, IO_BOUND).map_err(fail)?;
    timed(&socket)?;
    let mut captured = Captured { socket, read: Vec::new() };
    captured.write_all(hello).map_err(fail)?;
    // Processing ServerFinished queues the genuine ClientFinished. Never
    // complete_io/write_tls here: the server must remain in its outer phase.
    while connection.is_handshaking() {
        check(connection.read_tls(&mut captured).map_err(fail)? > 0, "server ended before Finished wait")?;
        connection.process_new_packets().map_err(fail)?;
    }
    check(connection.wants_write(), "real ClientFinished was not pending")?;
    fs::write(directory.join("client-handshake-read.bin"), &captured.read).map_err(fail)?;
    if matches!(mode, OuterWait::Cancel) { cancel.cancel(); }
    let mut terminal = [0; 1];
    let ended = captured.socket.read(&mut terminal);
    check(matches!(ended, Ok(0)) || ended.as_ref().is_err_and(|error| matches!(error.kind(),
        io::ErrorKind::ConnectionReset | io::ErrorKind::ConnectionAborted | io::ErrorKind::BrokenPipe)),
        "outer wait did not end through deadline/cancel socket retirement")?;
    fs::write(directory.join("client-finished-held.txt"), format!("mode={mode:?}\nserver_finished_valid=true\nclient_finished_queued=true\nclient_finished_written=false\nterminal={ended:?}\n")).map_err(fail)
}

fn send_observation(
    mut socket: TcpStream,
    flight: Flight,
    directory: &Path,
    cancel: &CancellationToken,
) -> Result<(), String> {
    let began = Instant::now();
    let mut received = vec![0; flight.hello.len()];
    socket.read_exact(&mut received).map_err(fail)?;
    check(
        received == flight.hello,
        "live target received a different prepared ClientHello",
    )?;
    fs::write(directory.join("target-received-hello.bin"), &received).map_err(fail)?;
    // The actual Rustls connection is retained through target retirement; its
    // flight is not arbitrary TLS-looking data. Reality intentionally does not
    // complete the observation target's handshake.
    let _connection = flight.connection;
    socket.set_nonblocking(true).map_err(fail)?;
    let mut offset = 0;
    let mut chunks = 0;
    let end = loop {
        check(
            !cancel.is_cancelled() && began.elapsed() < IO_BOUND,
            "observation fixture deadline/cancel",
        )?;
        if offset < flight.wire.len() {
            let length = if flight.profile.trickle {
                8
            } else if flight.profile.segmented {
                if offset < 5 { 1 } else { 4096 }
            } else {
                flight.wire.len()
            };
            let stop = (offset + length).min(flight.wire.len());
            match socket.write(&flight.wire[offset..stop]) {
                Ok(0) => return Err("observation write zero".into()),
                Ok(written) => {
                    offset += written;
                    chunks += 1;
                }
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {}
                Err(error)
                    if matches!(
                        error.kind(),
                        io::ErrorKind::ConnectionReset
                            | io::ErrorKind::ConnectionAborted
                            | io::ErrorKind::BrokenPipe
                    ) =>
                {
                    break format!("write:{:?}/os={:?}", error.kind(), error.raw_os_error());
                }
                Err(error) => return Err(fail(error)),
            }
        }
        match socket.peek(&mut [0; 1]) {
            Ok(0) => break "tcp-eof".into(),
            Ok(_) => {
                return Err("observation target received unexpected follow-up TLS bytes".into());
            }
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {}
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::ConnectionReset | io::ErrorKind::ConnectionAborted
                ) =>
            {
                break format!("read:{:?}/os={:?}", error.kind(), error.raw_os_error());
            }
            Err(error) => return Err(fail(error)),
        }
        thread::sleep(if flight.profile.trickle {
            Duration::from_millis(20)
        } else {
            POLL
        });
    };
    fs::write(directory.join("target-live.txt"),format!("hello_exact=true\ngenerated_flight_bytes={}\nwritten_bytes={offset}\nprogress_chunks={chunks}\nelapsed_ms={}\nterminal={end}\nconnection_retained_until_retirement=true\nobservation_handshake_completed=false\n",flight.wire.len(),began.elapsed().as_millis())).map_err(fail)?;
    if flight.profile.trickle {
        check(
            chunks >= 3 && offset < flight.wire.len(),
            "slow-data case did not make bounded partial progress",
        )?;
    }
    Ok(())
}

#[allow(clippy::too_many_lines, clippy::large_futures, reason = "Two genuine TLS cases share the original listener/runtime/CPU owner and cleanup proof, including the frozen two 16KiB fallback direction buffers")]
fn run_pair(directory: &Path, profile: Profile, replay_delta: Option<isize>, record_limit: usize, expected_kind: Expected) -> Result<(), String> {
    fs::create_dir(directory).map_err(fail)?;
    ordinary_control(Profile { trickle: false, ..profile }, &directory.join("ordinary-validity"))?;
    let (_, public_key) = runtime_limits("127.0.0.1:9".parse().map_err(fail)?, REPLAY_DEFAULT,
        RECORD_DEFAULT, default_deadlines(), profile)?;
    let (mut first, first_auth) = credential_client(public_key, profile.rejection);
    let first_flight = prepare(&mut first, profile, &directory.join("first"))?;
    let first_target_wire = first_flight.wire.clone();
    let observed_bytes = first_flight.wire.len();
    let observed_records = record_lengths(&first_flight.wire)?.len();
    let replay = match replay_delta { Some(delta) => observed_bytes.checked_add_signed(delta).ok_or("replay budget overflow")?, None => REPLAY_DEFAULT };
    let expected = match expected_kind { Expected::Replay(_, _) => Expected::Replay(replay, observed_bytes), other => other };
    let (mut healthy, healthy_auth) = reality_connection(public_key);
    let healthy_flight = prepare(&mut healthy, Profile::healthy(), &directory.join("recovery"))?;
    check(healthy_flight.wire.len() <= replay && record_lengths(&healthy_flight.wire)?.len() <= record_limit,
        "recovery does not fit identical limits")?;
    fs::write(directory.join("frozen-limits.txt"), format!("expected={expected:?}\nreplay_limit={replay}\nrecord_limit={record_limit}\nfirst_target_bytes={observed_bytes}\nfirst_target_records={observed_records}\nprofile={profile:?}\nrecovery_uses_same_limits=true\nlimits_frozen_before_runtime_network=true\n")).map_err(fail)?;
    let deadlines = if profile.trickle {
        FlightDeadlinePolicy::new(Duration::from_secs(3), Duration::from_secs(1), Duration::from_secs(1),
            Duration::from_millis(250), Duration::from_secs(1), Duration::from_secs(1), POLL).map_err(fail)?
    } else if profile.outer_wait.is_some() {
        FlightDeadlinePolicy::new(Duration::from_secs(3), Duration::from_secs(1), Duration::from_secs(1),
            Duration::from_secs(1), Duration::from_millis(250), Duration::from_secs(1), POLL).map_err(fail)?
    } else { default_deadlines() };
    let (target_listener, target_address) = bind_local()?;
    let (runtime, actual_key) = runtime_limits(target_address, replay, record_limit, deadlines, profile)?;
    check(actual_key == public_key, "runtime authentication identity changed")?;
    let (server, server_address) = bind_local()?;
    server.set_nonblocking(true).map_err(fail)?;
    fs::write(directory.join("owners.txt"), format!("runtime_instances=1\nserver_listener_instances=1\nserver={server_address}\ntarget={target_address}\nconnections=2\nasync_runtime_workers=2\npure_cpu_workers=2\nengine=new_async_handshake\n")).map_err(fail)?;
    let first_hello = first_flight.hello.clone();
    let healthy_hello = healthy_flight.hello.clone();
    let target_cancel = CancellationToken::new();
    let target_token = target_cancel.clone();
    let target_directory = directory.to_owned();
    let target_handle = thread::spawn(move || {
        for (name, flight) in [("first", first_flight), ("recovery", healthy_flight)] {
            let socket = accept_local(&target_listener, &target_token)?;
            if name == "first" && matches!(expected, Expected::Fallback(true) | Expected::FallbackCancelled | Expected::FallbackReset) {
                send_fallback(socket, flight, &target_directory.join(name), expected)?;
            } else {
                send_observation(socket, flight, &target_directory.join(name), &target_token)?;
            }
        }
        Ok(())
    });
    let mut target_owner = Worker { cancel: target_cancel, handle: Some(target_handle) };
    let server_cancel = CancellationToken::new();
    let first_connection_cancel = CancellationToken::new();
    let first_token = first_connection_cancel.clone();
    let server_token = server_cancel.clone();
    let server_directory = directory.to_owned();
    let server_handle = thread::spawn(move || {
        let driver = tokio::runtime::Builder::new_multi_thread().worker_threads(2).enable_all().build().map_err(fail)?;
        let cpu = RealityCpuOwner::start(2, server_token.clone()).map_err(fail)?;
        let cpu_state = cpu.state();
        let cpu_handle = cpu.handle();
        let buffers = RealityHandshakeBufferState::new();
        let observer = RawServerAsyncObserver::new(2, 2);
        let reality = crate::reality_server_async_observe::RealityServerAsyncObserver::default();
        let network = Arc::new(ServerNetwork::new(ServerResolutionBackend::configured(Arc::new(OnceLock::new())),
            PlatformNetwork::default(), IO_BOUND, POLL));
        let result = driver.block_on(async {
            let listener = tokio::net::TcpListener::from_std(server).map_err(fail)?;
            for (name, wanted) in [("first", expected), ("recovery", Expected::Accept)] {
                let (client, _) = tokio::select! {
                    biased;
                    () = server_token.cancelled() => return Err("fixture server cancelled".to_owned()),
                    result = tokio::time::timeout(IO_BOUND, listener.accept()) => result.map_err(fail)?.map_err(fail)?,
                };
                let accepted_at = Instant::now();
                let began = Instant::now();
                let result = handshake(
                    client,
                    accepted_at,
                    RealityAsyncHandshakeContext::new(
                        Arc::clone(&runtime),
                        Arc::clone(&network),
                        cpu_handle.clone(),
                        if name == "first" { first_token.clone() } else { server_token.clone() },
                        observer.clone(),
                        Arc::clone(&buffers),
                    ),
                )
                .await;
                let elapsed = began.elapsed();
                match result {
                    Ok(RealityAsyncHandshakeOutcome::Authenticated(handoff)) => {
                        check(matches!(wanted, Expected::Accept), "bad target unexpectedly authenticated")?;
                        let (mut stream, _cancel, _proof, _boundary) = handoff.into_parts();
                        tokio::time::timeout(IO_BOUND, async {
                            let mut ping = [0; 4];
                            stream.read_exact(&mut ping).await.map_err(fail)?;
                            check(&ping == b"ping", "authenticated business upload mismatch")?;
                            stream.write_all(b"pong").await.map_err(fail)?;
                            stream.flush().await.map_err(fail)?;
                            stream.shutdown().await.map_err(fail)?;
                            let mut tail = Vec::new();
                            stream.read_to_end(&mut tail).await.map_err(fail)?;
                            check(tail.is_empty(), "authenticated upload tail")
                        }).await.map_err(fail)??;
                        drop(stream);
                        fs::write(server_directory.join(name).join("server-result.txt"),
                            format!("authenticated=true\nbusiness_exact=true\nelapsed_ms={}\n", elapsed.as_millis())).map_err(fail)?;
                    }
                    Ok(RealityAsyncHandshakeOutcome::Fallback(handoff)) => {
                        let should_transfer = match wanted {
                            Expected::Fallback(should_transfer) => should_transfer,
                            Expected::FallbackCancelled | Expected::FallbackReset => true,
                            _ => return Err("authenticated credentials incorrectly fell back".to_owned()),
                        };
                        if should_transfer {
                            let terminal = tokio::time::timeout(IO_BOUND,
                                crate::reality_server_async_session::relay_fallback_for_test(handoff, &reality)).await.map_err(fail)?;
                            let exact = match wanted {
                                Expected::Fallback(true) => matches!(terminal, Ok(weneed_reality_server_runtime::AuthenticatedRelayTermination::EndOfStream)),
                                Expected::FallbackCancelled => matches!(terminal, Ok(weneed_reality_server_runtime::AuthenticatedRelayTermination::Cancelled)),
                                Expected::FallbackReset => terminal.as_ref().is_err_and(|error| matches!(error.kind(), io::ErrorKind::ConnectionReset | io::ErrorKind::ConnectionAborted)),
                                _ => false,
                            };
                            fs::write(server_directory.join(name).join("fallback-terminal.txt"), format!("expected={wanted:?}\nterminal={terminal:?}\n")).map_err(fail)?;
                            check(exact, "ordinary fallback terminal classification changed")?;
                        } else {
                            let (client, target, mut prefix, cancellation) = handoff.into_parts();
                            let mut wire = Vec::new();
                            prefix.read_to_end(&mut wire).map_err(fail)?;
                            check(!wire.is_empty() && first_target_wire.starts_with(&wire), "fallback lost/changed the original observation prefix")?;
                            cancellation.cancel();
                            drop((client, target, prefix));
                        }
                        let ordinary_tls_completed = matches!(wanted, Expected::Fallback(true) | Expected::FallbackReset);
                        fs::write(server_directory.join(name).join("server-result.txt"),
                            format!("authenticated=false\nactual_fallback_handoff=true\nordinary_tls_completed={ordinary_tls_completed}\napplication_entry_called=false\nobservation_target_is_allowed=true\nbusiness_dial_not_authorized_by_fallback=true\nreality={:?}\n", reality.snapshot())).map_err(fail)?;
                    }
                    Err(error) => {
                        fs::write(server_directory.join(name).join("server-result.txt"), format!("authenticated=false\nexpected={wanted:?}\nerror={error:?}\nelapsed_ms={}\n", elapsed.as_millis())).map_err(fail)?;
                        check(wanted.matches(&error), "wrong typed handshake rejection")?;
                        if matches!(wanted, Expected::ObservationDeadline | Expected::OuterDeadline) {
                            check(elapsed >= Duration::from_millis(200) && elapsed < Duration::from_secs(1),
                                "slow-data deadline refreshed or unrelated timeout fired")?;
                        }
                    }
                }
                tokio::time::timeout(Duration::from_secs(1), async {
                    while cpu_state.snapshot().inflight != 0 { tokio::task::yield_now().await; }
                }).await.map_err(fail)?;
                let buffer = buffers.snapshot();
                check(buffer.client_wire_bytes == 0 && buffer.client_wire_capacity == 0 && buffer.target_replay_bytes == 0,
                    "public handshake buffers did not return to zero")?;
                fs::write(server_directory.join(name).join("async-owner-snapshot.txt"),
                    format!("cpu={:?}\nbuffers={buffer:?}\nraw={:?}\n", cpu_state.snapshot(), observer.snapshot())).map_err(fail)?;
                if name == "first" && profile.encrypted_records > 1 {
                    // For a genuine TLS1.3 initial flight, plaintext is only
                    // the bounded ServerHello (possibly fragmented) and CCS.
                    // Cover CCS read before later shape rejection with the
                    // unchanged 64-total-record bound, rather than assuming
                    // the accepted shape's single CCS. Before CapacityReady,
                    // encrypted capacity < R;
                    // one final full record can add at most 16645 wire bytes.
                    // R <= 8316 is the fixed Core template bound frozen in A.
                    // This does not cover arbitrary observer-admitted junk.
                    const CORE_OBSERVATION_BOUND: usize = 16_388 + 64 * 5 + 64 * 6 + (8_316 - 1) + 32 * 22 + 16_645;
                    const WEAK_PREVIEW_OBSERVATION_BOUND: usize = 16_388 + 64 * 5 + 64 * 6 + (16_384 - 1) + 32 * 22 + 16_645;
                    check(CORE_OBSERVATION_BOUND == 42_756 && WEAK_PREVIEW_OBSERVATION_BOUND == 50_824
                        && WEAK_PREVIEW_OBSERVATION_BOUND < REPLAY_DEFAULT, "fixed Core source bound reached the production byte budget")?;
                    check(observed_bytes == 50_439 && observed_records == 5, "genuine three-record target flight changed")?;
                    check(buffer.observed_target_bytes_peak == 17_627 && buffer.observed_target_records_peak == 3,
                        "async observation did not stop exactly after SH+CCS+first encrypted record")?;
                    check(buffer.preview_wire_peak <= 16_384 && buffer.observed_target_bytes_peak <= CORE_OBSERVATION_BOUND,
                        "actual Core preview/observation exceeded its independent source envelope")?;
                    fs::write(server_directory.join("production-reachability.txt"), format!("production_limit={REPLAY_DEFAULT}\ngenerated_flight_bytes={observed_bytes}\ngenerated_records={observed_records}\nordinary_tls_validity_completed_before_async=true\nactual_observed_bytes={}\nactual_completed_records={}\nfirst_complete_encrypted_record_reached_capacity_ready=true\ncore_required_plaintext_source_bound=8316\ncore_genuine_tls13_observation_source_bound={CORE_OBSERVATION_BOUND}\nweak_required_plaintext_source_bound=16384\nweak_genuine_tls13_observation_source_bound={WEAK_PREVIEW_OBSERVATION_BOUND}\nsource_bound_scope=fixed_Core_template_and_genuine_TLS13_initial_flight\nproduction_256k_threshold_dynamically_reached=false\narbitrary_observer_admitted_input_unreachability_claimed=false\n", buffer.observed_target_bytes_peak, buffer.observed_target_records_peak)).map_err(fail)?;
                }
            }
            Ok::<(), String>(())
        });
        let joined = cpu.shutdown().map_err(fail)?;
        check(joined.worker_alive == 0 && joined.inflight == 0 && joined.queued == 0 && joined.active == 0 && joined.finished == joined.submitted,
            "CPU owner not truly joined/settled")?;
        fs::write(server_directory.join("cpu-final.txt"), format!("{joined:?}\n")).map_err(fail)?;
        drop(driver);
        result
    });
    let mut server_owner = Worker { cancel: server_cancel, handle: Some(server_handle) };
    let first_result = if let Some(mode) = profile.outer_wait {
        hold_client_finished(first, &first_hello, server_address, &directory.join("first"), mode, &first_connection_cancel)
            .map(|()| Vec::new())
    } else { client_exchange(first, &first_hello, server_address, &directory.join("first")) };
    fs::write(directory.join("first").join("authentication.txt"), format!("verification={:?}\nresult={first_result:?}\n", first_auth.verification_outcome())).map_err(fail)?;
    if matches!(expected, Expected::Accept) {
        let lengths = first_result?;
        check(first_auth.verification_outcome() == RealityCertificateVerification::RealityAuthenticated, "first authentication missing")?;
        let encrypted: Vec<_> = lengths.into_iter().filter_map(|(kind, length)| (kind == 23).then_some(length)).collect();
        check(encrypted == vec![profile.encrypted.ok_or("accepted flight missing encrypted shape")?],
            "client handshake shape differs from the exact observed target prefix")?;
    } else if matches!(expected, Expected::Fallback(true)) {
        first_result?;
        check(first_auth.verification_outcome() == RealityCertificateVerification::WebPkiFallback,
            "rejected credentials did not complete ordinary TLS fallback")?;
        let recorded = fs::read(directory.join("first").join("client-handshake-read.bin")).map_err(fail)?;
        let generated = fs::read(directory.join("first").join("target-flight.bin")).map_err(fail)?;
        check(recorded.starts_with(&generated), "fallback initial target flight was omitted/duplicated/changed")?;
    } else if matches!(expected, Expected::FallbackCancelled) {
        first_result?;
        check(first_auth.verification_outcome() == RealityCertificateVerification::WebPkiFallback,
            "cancelled fallback did not first accept the ordinary target certificate")?;
    } else if matches!(expected, Expected::FallbackReset) {
        check(first_result.is_err() && first_auth.verification_outcome() == RealityCertificateVerification::WebPkiFallback,
            "fallback reset did not follow successful ordinary certificate verification")?;
    } else if profile.outer_wait.is_some() {
        first_result?;
        check(first_auth.verification_outcome() == RealityCertificateVerification::RealityAuthenticated,
            "Finished wait was not after a valid genuine server flight")?;
    } else {
        check(first_result.is_err() && first_auth.verification_outcome() != RealityCertificateVerification::RealityAuthenticated,
            "rejected flight reached authenticated client")?;
    }
    let recovered = client_exchange(healthy, &healthy_hello, server_address, &directory.join("recovery"))?;
    check(healthy_auth.verification_outcome() == RealityCertificateVerification::RealityAuthenticated, "same-server recovery failed authentication")?;
    fs::write(directory.join("recovery").join("authentication.txt"), format!("verification={:?}\nclient_records={recovered:?}\nbusiness_exact=true\n", healthy_auth.verification_outcome())).map_err(fail)?;
    server_owner.join()?;
    target_owner.join()?;
    drop(TcpListener::bind(server_address).map_err(fail)?);
    drop(TcpListener::bind(target_address).map_err(fail)?);
    fs::write(directory.join("cleanup.txt"), "original_server_thread_joined=true\noriginal_target_thread_joined=true\noriginal_cpu_workers_joined=true\nasync_runtime_dropped=true\nserver_listener_rebound=true\ntarget_listener_rebound=true\naccepted_connections=2\nsame_server_recovery=true\n").map_err(fail)
}
#[test]
#[ignore = "explicit serial live Reality byte-budget qualification; fresh WENEED_HANDSHAKE_CASE_DIR"]
fn byte_budget_edges_and_recovery() -> Result<(), String> {
    let root = fresh_root()?;
    let profile = Profile {
        encrypted: Some(LARGE_RECORD),
        ..Profile::healthy()
    };
    for (name, delta, expected) in [
        ("budget-below", -1, Expected::Replay(0, 0)),
        ("budget-exact", 0, Expected::Accept),
        ("budget-above", 1, Expected::Accept),
    ] {
        run_pair(
            &root.join(name),
            profile,
            Some(delta),
            RECORD_DEFAULT,
            expected,
        )?;
    }
    Ok(())
}
#[test]
#[ignore = "explicit serial live Reality record63/64/65 qualification; fresh WENEED_HANDSHAKE_CASE_DIR"]
fn record_budget_edges_and_recovery() -> Result<(), String> {
    let root = fresh_root()?;
    for count in [63, 64, 65] {
        let expected = if count > RECORD_DEFAULT {
            Expected::Records(RECORD_DEFAULT)
        } else {
            Expected::Accept
        };
        run_pair(
            &root.join(format!("records-{count}")),
            Profile {
                total_records: Some(count),
                ..Profile::healthy()
            },
            None,
            RECORD_DEFAULT,
            expected,
        )?;
    }
    Ok(())
}
#[test]
#[ignore = "explicit serial live Reality slow-data absolute deadline; fresh WENEED_HANDSHAKE_CASE_DIR"]
fn slow_flight_absolute_deadline_and_recovery() -> Result<(), String> {
    let root = fresh_root()?;
    run_pair(
        &root.join("slow"),
        Profile {
            trickle: true,
            ..Profile::healthy()
        },
        None,
        RECORD_DEFAULT,
        Expected::ObservationDeadline,
    )
}
#[test]
#[ignore = "explicit serial genuine TLS1.3 HRR boundary; fresh WENEED_HANDSHAKE_CASE_DIR"]
fn genuine_hrr_rejection_and_recovery() -> Result<(), String> {
    let root = fresh_root()?;
    run_pair(
        &root.join("hrr"),
        Profile {
            encrypted: None,
            hrr: true,
            ..Profile::healthy()
        },
        None,
        RECORD_DEFAULT,
        Expected::Hrr,
    )
}

#[test]
#[ignore = "explicit serial new async genuine large record fragmentation and recovery; fresh WENEED_HANDSHAKE_CASE_DIR"]
fn large_record_coalesced_and_segmented_recovery() -> Result<(), String> {
    let root = fresh_root()?;
    for (name, segmented) in [("coalesced", false), ("header-byte-body-4096", true)] {
        run_pair(&root.join(name), Profile { encrypted: Some(LARGE_RECORD), segmented, core_template: true,
            ..Profile::healthy() }, None, RECORD_DEFAULT, Expected::Accept)?;
    }
    Ok(())
}

#[test]
#[ignore = "explicit serial genuine multi-record flight, actual async stopping point and fixed Core source bound; fresh WENEED_HANDSHAKE_CASE_DIR"]
fn production_byte_threshold_reachability_uses_actual_observation() -> Result<(), String> {
    let root = fresh_root()?;
    run_pair(&root.join("production-256k"), Profile { encrypted: Some(LARGE_RECORD), encrypted_records: 3,
        core_template: true, ..Profile::healthy() }, None, RECORD_DEFAULT, Expected::Accept)
}

#[test]
#[ignore = "explicit serial genuine shortId/SNI/time async fallback wiring and same owner recovery; fresh WENEED_HANDSHAKE_CASE_DIR"]
fn credential_rejections_fallback_and_recovery() -> Result<(), String> {
    let root = fresh_root()?;
    for (name, rejection, relay, segmented) in [
        ("short-id", CredentialRejection::ShortId, true, false),
        ("server-name", CredentialRejection::ServerName, false, false),
        ("time", CredentialRejection::Time, true, true),
    ] {
        run_pair(&root.join(name), Profile { rejection: Some(rejection), segmented,
            ..Profile::healthy() }, None, RECORD_DEFAULT, Expected::Fallback(relay))?;
    }
    Ok(())
}

#[test]
#[ignore = "explicit serial genuine ClientFinished Pending deadline/cancel and same owner recovery; fresh WENEED_HANDSHAKE_CASE_DIR"]
fn outer_finished_wait_deadline_cancel_and_recovery() -> Result<(), String> {
    let root = fresh_root()?;
    for (name, mode, expected) in [("deadline", OuterWait::Deadline, Expected::OuterDeadline),
        ("cancel", OuterWait::Cancel, Expected::OuterCancelled)] {
        run_pair(&root.join(name), Profile { outer_wait: Some(mode), ..Profile::healthy() },
            None, RECORD_DEFAULT, expected)?;
    }
    Ok(())
}

#[test]
#[ignore = "explicit serial genuine fallback Pending cancel/target reset and same owner recovery; fresh WENEED_HANDSHAKE_CASE_DIR"]
fn fallback_cancel_reset_and_same_owner_recovery() -> Result<(), String> {
    let root = fresh_root()?;
    for (name, outer_wait, expected) in [("cancel", Some(OuterWait::Cancel), Expected::FallbackCancelled),
        ("target-reset", None, Expected::FallbackReset)] {
        run_pair(&root.join(name), Profile { rejection: Some(CredentialRejection::ShortId), outer_wait,
            segmented: true, ..Profile::healthy() }, None, RECORD_DEFAULT, expected)?;
    }
    Ok(())
}
