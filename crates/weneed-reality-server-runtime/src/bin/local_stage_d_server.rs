#![forbid(unsafe_code)]
// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

#![cfg_attr(
    not(test),
    forbid(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::todo,
        clippy::unimplemented,
        clippy::allow_attributes_without_reason,
    )
)]

use std::env;
use std::fs::OpenOptions;
use std::io::{self, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::thread;
use std::time::Duration;

use weneed_reality_server_flight::{CancellationToken, FlightLimits};
use weneed_reality_server::{
    RealityCertificateTemplate, RealityServerAuthenticator, RealityServerPolicy,
};
use weneed_reality_server_runtime::{
    AcceptedConnection, FlightDeadlinePolicy, RealityServerRuntime, RuntimeLimits,
};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::{ServerConfig, ServerConnection};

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

#[derive(Debug)]
struct Options {
    listen: String,
    connections: usize,
    ready_file: PathBuf,
    events_file: PathBuf,
}

type TargetServer = thread::JoinHandle<Result<(), io::Error>>;

fn main() {
    if let Err(error) = run() {
        eprintln!("local Stage D Reality server: {error}");
        std::process::exit(1);
    }
}

fn run() -> Result<(), Box<dyn std::error::Error>> {
    let options = parse_options()?;
    let (target_address, target) = spawn_tls_target(options.connections)?;
    let runtime = runtime(target_address)?;
    let listener = TcpListener::bind(&options.listen)?;

    write_atomic(
        &options.ready_file,
        listener.local_addr()?.to_string().as_bytes(),
    )?;

    for index in 0..options.connections {
        let (socket, _) = listener.accept()?;
        set_test_timeouts(&socket)?;
        let outcome = handle_connection(&runtime, socket);
        match outcome {
            Ok(outcome) => append_event(&options.events_file, index, outcome)?,
            Err(error) => {
                append_event(&options.events_file, index, &format!("ERROR:{error}"))?;
                return Err(error);
            }
        }
    }

    target
        .join()
        .map_err(|_| "local TLS target thread panicked")??;
    Ok(())
}

fn runtime(
    target_address: std::net::SocketAddr,
) -> Result<RealityServerRuntime, Box<dyn std::error::Error>> {
    let authenticator = Arc::new(RealityServerAuthenticator::new(
        &SERVER_PRIVATE_KEY,
        RealityServerPolicy::new(vec!["www.microsoft.com".to_owned()], vec![SHORT_ID]),
    )?);
    let certificate = Arc::new(RealityCertificateTemplate::new(
        REALITY_CERTIFICATE.to_vec(),
        REALITY_PRIVATE_KEY.to_vec(),
    )?);
    let deadlines = FlightDeadlinePolicy::new(
        Duration::from_secs(10),
        Duration::from_secs(3),
        Duration::from_secs(2),
        Duration::from_secs(3),
        Duration::from_secs(3),
        Duration::from_secs(2),
        Duration::from_millis(20),
    )?;
    let limits = RuntimeLimits::new(
        64 * 1024,
        32 * 1024,
        FlightLimits::new(256 * 1024, 64, 16 * 1024, 4096)?,
    )?;
    Ok(RealityServerRuntime::new(
        target_address,
        authenticator,
        certificate,
        deadlines,
        limits,
    ))
}

fn handle_connection(
    runtime: &RealityServerRuntime,
    socket: TcpStream,
) -> Result<&'static str, Box<dyn std::error::Error>> {
    match runtime.accept(socket, CancellationToken::new())? {
        AcceptedConnection::Authenticated(mut session) => {
            let mut request = [0u8; 4];
            session.read_exact(&mut request)?;
            if request != *b"ping" {
                return Err(format!("authenticated payload was {request:?}, expected ping").into());
            }
            session.write_all(b"pong")?;
            session.flush()?;
            Ok("AUTHENTICATED_PING_PONG")
        }
        AcceptedConnection::Fallback(session) => {
            session.relay()?;
            Ok("FALLBACK_TLS_COMPLETE")
        }
    }
}

fn spawn_tls_target(
    connections: usize,
) -> Result<(std::net::SocketAddr, TargetServer), Box<dyn std::error::Error>> {
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let address = listener.local_addr()?;
    let config = ordinary_target_config()?;
    let target = thread::spawn(move || {
        for _ in 0..connections {
            let (mut socket, _) = listener.accept()?;
            set_test_timeouts(&socket)?;
            let mut connection = ServerConnection::new(Arc::clone(&config))
                .map_err(|error| io::Error::other(error.to_string()))?;
            while connection.is_handshaking() {
                match connection.complete_io(&mut socket) {
                    Ok((0, 0)) => break,
                    Ok(_) => {}
                    Err(error) if is_expected_target_disconnect(&error) => break,
                    Err(error) => return Err(error),
                }
            }
        }
        Ok(())
    });
    Ok((address, target))
}

fn ordinary_target_config() -> Result<Arc<ServerConfig>, rustls::Error> {
    Ok(Arc::new(
        ServerConfig::builder_with_provider(
            Arc::new(rustls::crypto::aws_lc_rs::default_provider()),
        )
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_no_client_auth()
        .with_single_cert(
            vec![CertificateDer::from(ORDINARY_LEAF)],
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(ORDINARY_LEAF_KEY.to_vec())),
        )?,
    ))
}

fn is_expected_target_disconnect(error: &io::Error) -> bool {
    matches!(
        error.kind(),
        io::ErrorKind::UnexpectedEof
            | io::ErrorKind::ConnectionAborted
            | io::ErrorKind::ConnectionReset
            | io::ErrorKind::BrokenPipe
    )
}

fn set_test_timeouts(socket: &TcpStream) -> io::Result<()> {
    let timeout = Some(Duration::from_secs(15));
    socket.set_read_timeout(timeout)?;
    socket.set_write_timeout(timeout)
}

fn parse_options() -> Result<Options, Box<dyn std::error::Error>> {
    let mut listen = "127.0.0.1:0".to_string();
    let mut connections = 3usize;
    let mut ready_file = None;
    let mut events_file = None;
    let mut arguments = env::args().skip(1);
    while let Some(argument) = arguments.next() {
        let value = arguments
            .next()
            .ok_or_else(|| format!("missing value for {argument}"))?;
        match argument.as_str() {
            "--listen" => listen = value,
            "--connections" => connections = value.parse()?,
            "--ready-file" => ready_file = Some(PathBuf::from(value)),
            "--events-file" => events_file = Some(PathBuf::from(value)),
            _ => return Err(format!("unknown argument {argument}").into()),
        }
    }
    if connections == 0 {
        return Err("--connections must be positive".into());
    }
    Ok(Options {
        listen,
        connections,
        ready_file: ready_file.ok_or("--ready-file is required")?,
        events_file: events_file.ok_or("--events-file is required")?,
    })
}

fn write_atomic(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let temporary = path.with_extension("tmp");
    std::fs::write(&temporary, bytes)?;
    std::fs::rename(temporary, path)
}

fn append_event(path: &Path, index: usize, event: &str) -> io::Result<()> {
    let mut file = OpenOptions::new().create(true).append(true).open(path)?;
    writeln!(file, "{index}:{event}")
}
