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
use std::io::{self, Cursor, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use weneed_reality_server_flight::{
    CancellationToken, FlightError, FlightLifetime, FlightLimits, UndecidedTargetFlight,
};
use weneed_reality_server::{
    ClientHelloAccumulator, ClientHelloProgress, RealityCertificateTemplate,
    RealityServerAuthenticator, RealityServerPolicy, rustls_server_handshake_shape,
};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::sign::SingleCertAndKey;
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
const MAX_CLIENT_WIRE: usize = 64 * 1024;
const MAX_CLIENT_HELLO: usize = 32 * 1024;
const CONNECTION_TIMEOUT: Duration = Duration::from_secs(10);

#[derive(Debug)]
struct Options {
    listen: String,
    connections: usize,
    ready_file: PathBuf,
    events_file: PathBuf,
}

fn main() {
    if let Err(error) = run() {
        eprintln!("local Reality server: {error}");
        std::process::exit(1);
    }
}

fn run() -> Result<(), Box<dyn std::error::Error>> {
    let options = parse_options()?;
    let listener = TcpListener::bind(&options.listen)?;
    let authenticator = RealityServerAuthenticator::new(
        &SERVER_PRIVATE_KEY,
        RealityServerPolicy::new(vec!["www.microsoft.com".to_owned()], vec![SHORT_ID]),
    )?;
    let certificate_template = RealityCertificateTemplate::new(
        REALITY_CERTIFICATE.to_vec(),
        REALITY_PRIVATE_KEY.to_vec(),
    )?;
    let target_config = ordinary_target_config()?;

    write_atomic(
        &options.ready_file,
        listener.local_addr()?.to_string().as_bytes(),
    )?;
    for index in 0..options.connections {
        let (mut stream, _) = listener.accept()?;
        let cancellation = CancellationToken::new();
        let lifetime =
            FlightLifetime::new(Instant::now() + CONNECTION_TIMEOUT, cancellation.clone());
        let outcome = handle_connection(
            &mut stream,
            &authenticator,
            &certificate_template,
            Arc::clone(&target_config),
            &lifetime,
        );
        cancellation.cancel();
        match outcome {
            Ok(outcome) => append_event(&options.events_file, index, outcome)?,
            Err(error) => {
                append_event(&options.events_file, index, &format!("ERROR:{error}"))?;
                return Err(error);
            }
        }
    }
    Ok(())
}

fn handle_connection(
    stream: &mut TcpStream,
    authenticator: &RealityServerAuthenticator,
    certificate_template: &RealityCertificateTemplate,
    target_config: Arc<ServerConfig>,
    lifetime: &FlightLifetime,
) -> Result<&'static str, Box<dyn std::error::Error>> {
    let (parsed, retained_client_wire) = read_client_hello(stream, lifetime)?;

    let mut target = ServerConnection::new(target_config)?;
    feed_tls(&mut target, &retained_client_wire)
        .map_err(|error| format!("ordinary target rejected ClientHello: {error}"))?;
    let target_flight = collect_pending_tls(&mut target)?;
    if target_flight.is_empty() {
        return Err("local target produced an empty initial flight".into());
    }
    let target_observation = observe_target_flight(&target_flight, lifetime)?;
    drop(target_flight);

    let now = SystemTime::now().duration_since(UNIX_EPOCH)?;
    let Some(authenticated) = authenticator.authenticate_at(&parsed, now)? else {
        let mut fallback = target_observation.into_fallback_at(Instant::now(), io::empty())?;
        write_fallback_prefix(&mut fallback, stream, lifetime)?;
        complete_server_handshake(&mut target, stream, lifetime)?;
        return Ok("FALLBACK_TLS_COMPLETE");
    };

    let target_shape = target_observation
        .authenticate_at(Instant::now())?
        .into_shape();
    let shape = rustls_server_handshake_shape(&target_shape)?;
    let material = certificate_template.material_for(&authenticated);
    let config = Arc::new(
        ServerConfig::builder_with_provider(
            Arc::new(rustls::crypto::aws_lc_rs::default_provider()),
        )
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_no_client_auth()
        .with_cert_resolver(Arc::new(SingleCertAndKey::from(
            material.into_certified_key(),
        ))),
    );
    let mut server = ServerConnection::new(config)?;
    server.enable_reality_ed25519_signature_compatibility()?;
    server.set_handshake_flight_shape(shape)?;
    feed_tls(&mut server, &retained_client_wire)
        .map_err(|error| format!("Reality server rejected ClientHello: {error}"))?;
    write_pending_tls(&mut server, stream, lifetime)?;
    complete_server_handshake(&mut server, stream, lifetime)?;

    let plaintext = read_plaintext(&mut server, stream, 4, lifetime)?;
    if plaintext != b"ping" {
        return Err(format!("authenticated payload was {plaintext:?}, expected ping").into());
    }
    server.writer().write_all(b"pong")?;
    write_pending_tls(&mut server, stream, lifetime)?;
    Ok("AUTHENTICATED_PING_PONG")
}

fn read_client_hello(
    stream: &mut TcpStream,
    lifetime: &FlightLifetime,
) -> Result<(weneed_reality_server::ParsedClientHello, Vec<u8>), Box<dyn std::error::Error>> {
    let mut accumulator = ClientHelloAccumulator::new(MAX_CLIENT_WIRE, MAX_CLIENT_HELLO)?;
    let mut buffer = [0u8; 2048];
    loop {
        prepare_stream_io(stream, lifetime)?;
        let read = stream.read(&mut buffer)?;
        if read == 0 {
            return Err("client closed before completing ClientHello".into());
        }
        let Some(chunk) = buffer.get(..read) else {
            return Err("read exceeded ClientHello buffer size".into());
        };
        if accumulator.push(chunk)? == ClientHelloProgress::Complete {
            return accumulator.into_parts().map_err(Into::into);
        }
    }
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

fn observe_target_flight(
    target_flight: &[u8],
    lifetime: &FlightLifetime,
) -> Result<UndecidedTargetFlight, Box<dyn std::error::Error>> {
    let limits = FlightLimits::new(256 * 1024, 64, 16 * 1024, 4096)?;
    let mut observer = UndecidedTargetFlight::new(limits, lifetime.clone());
    for chunk in target_flight.chunks(2048) {
        observer.ingest_at(Instant::now(), chunk)?;
    }
    Ok(observer)
}

fn feed_tls(server: &mut ServerConnection, wire: &[u8]) -> Result<(), Box<dyn std::error::Error>> {
    server.read_tls(&mut Cursor::new(wire))?;
    server.process_new_packets()?;
    Ok(())
}

fn complete_server_handshake(
    server: &mut ServerConnection,
    stream: &mut TcpStream,
    lifetime: &FlightLifetime,
) -> Result<(), Box<dyn std::error::Error>> {
    let mut reads = 0usize;
    while server.is_handshaking() {
        reads += 1;
        if reads > 16 {
            return Err("handshake exceeded bounded read count".into());
        }
        prepare_stream_io(stream, lifetime)?;
        let read = server.read_tls(stream)?;
        if read == 0 {
            return Err("client closed during TLS handshake".into());
        }
        server.process_new_packets()?;
        write_pending_tls(server, stream, lifetime)?;
    }
    Ok(())
}

fn read_plaintext(
    server: &mut ServerConnection,
    stream: &mut TcpStream,
    expected: usize,
    lifetime: &FlightLifetime,
) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    let mut plaintext = Vec::with_capacity(expected);
    let mut reads = 0usize;
    while plaintext.len() < expected {
        match server.reader().read_to_end(&mut plaintext) {
            Ok(_) => {}
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {}
            Err(error) => return Err(error.into()),
        }
        if plaintext.len() >= expected {
            break;
        }
        reads += 1;
        if reads > 16 {
            return Err("application payload exceeded bounded read count".into());
        }
        prepare_stream_io(stream, lifetime)?;
        let read = server.read_tls(stream)?;
        if read == 0 {
            return Err("client closed before authenticated payload".into());
        }
        server.process_new_packets()?;
    }
    if plaintext.len() != expected {
        return Err("authenticated payload length mismatch".into());
    }
    Ok(plaintext)
}

fn collect_pending_tls(server: &mut ServerConnection) -> io::Result<Vec<u8>> {
    let mut wire = Vec::new();
    while server.wants_write() {
        server.write_tls(&mut wire)?;
    }
    Ok(wire)
}

fn write_pending_tls(
    server: &mut ServerConnection,
    stream: &mut TcpStream,
    lifetime: &FlightLifetime,
) -> io::Result<()> {
    while server.wants_write() {
        prepare_stream_io(stream, lifetime)?;
        server.write_tls(stream)?;
    }
    prepare_stream_io(stream, lifetime)?;
    stream.flush()
}

fn write_fallback_prefix(
    fallback: &mut impl Read,
    stream: &mut TcpStream,
    lifetime: &FlightLifetime,
) -> io::Result<()> {
    let mut buffer = [0u8; 8192];
    loop {
        remaining_stream_io_timeout(lifetime, Instant::now())?;
        let read = fallback.read(&mut buffer)?;
        if read == 0 {
            break;
        }
        let Some(chunk) = buffer.get(..read) else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "fallback read exceeded buffer size",
            ));
        };
        prepare_stream_io(stream, lifetime)?;
        stream.write_all(chunk)?;
    }
    prepare_stream_io(stream, lifetime)?;
    stream.flush()
}

fn prepare_stream_io(stream: &TcpStream, lifetime: &FlightLifetime) -> io::Result<()> {
    let remaining = remaining_stream_io_timeout(lifetime, Instant::now())?;
    stream.set_read_timeout(Some(remaining))?;
    stream.set_write_timeout(Some(remaining))
}

fn remaining_stream_io_timeout(lifetime: &FlightLifetime, now: Instant) -> io::Result<Duration> {
    lifetime.remaining_at(now).map_err(lifetime_io_error)
}

fn lifetime_io_error(error: FlightError) -> io::Error {
    let kind = match error {
        FlightError::Cancelled => io::ErrorKind::Interrupted,
        FlightError::DeadlineExceeded => io::ErrorKind::TimedOut,
        _ => io::ErrorKind::Other,
    };
    io::Error::new(kind, error)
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn connection_budget_is_absolute_and_not_refreshed_per_operation() {
        let start = Instant::now();
        let lifetime =
            FlightLifetime::new(start + Duration::from_secs(10), CancellationToken::new());

        assert_eq!(
            remaining_stream_io_timeout(&lifetime, start + Duration::from_secs(3)).unwrap(),
            Duration::from_secs(7)
        );
        assert_eq!(
            remaining_stream_io_timeout(&lifetime, start + Duration::from_secs(7)).unwrap(),
            Duration::from_secs(3)
        );
        assert_eq!(
            remaining_stream_io_timeout(&lifetime, start + Duration::from_secs(10))
                .unwrap_err()
                .kind(),
            io::ErrorKind::TimedOut
        );
    }

    #[test]
    fn connection_cancellation_maps_to_interrupted_io() {
        let start = Instant::now();
        let cancellation = CancellationToken::new();
        let lifetime = FlightLifetime::new(start + Duration::from_secs(10), cancellation.clone());
        cancellation.cancel();

        assert_eq!(
            remaining_stream_io_timeout(&lifetime, start)
                .unwrap_err()
                .kind(),
            io::ErrorKind::Interrupted
        );
    }
}
