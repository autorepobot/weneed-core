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

//! Production H3 interop peer (Stage 2 Batch D test asset).
//!
//! Field-aligned READY/TERMINAL protocol matching the frozen Go peer (quic-go v0.61.0):
//! `server <cert.pem> <priv.key>` or `client <127.0.0.1:port> <ca.pem>`.
//! Absolute process budget is 30 seconds; any failure writes to stderr and exits with code 1.

use std::{
    env,
    io::Write,
    net::{Ipv4Addr, SocketAddr},
    process::ExitCode,
    sync::Arc,
    time::{Duration, Instant},
};

use bytes::Bytes;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject};

use weneed_h3_transport::{
    client::H3ClientConnection,
    endpoint::{H3EndpointOwner, immediate_rebind},
    error::{H3Error, protocol_violation},
    interop::{
        REQUEST_BODY, REQUEST_PATH, RESPONSE_BODY, SERVER_NAME, interop_request, interop_response,
        verify_request_head, verify_response_head,
    },
    server::H3ServerConnection,
    task_runtime::{LiveCounts, Snapshot, TrackedRuntime},
    tls,
};

const PROCESS_TIMEOUT: Duration = Duration::from_secs(30);
const IMPLEMENTATION: &str = "weneed-h3";
const USAGE: &str = "Usage:\n  weneed-h3-interop-peer server <cert.pem> <priv.key> [--requests N]\n  weneed-h3-interop-peer client <127.0.0.1:port> <ca.pem> [--streams N]";

fn main() -> ExitCode {
    let started = Instant::now();
    let runtime = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(runtime) => runtime,
        Err(error) => {
            eprintln!("tokio runtime construction failed: {error}");
            return ExitCode::FAILURE;
        }
    };
    match runtime.block_on(async move {
        tokio::time::timeout(PROCESS_TIMEOUT, run(started))
            .await
            .map_err(|_| H3Error::Timeout("process absolute"))?
    }) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("{error}");
            ExitCode::FAILURE
        }
    }
}

async fn run(started: Instant) -> Result<(), H3Error> {
    let args: Vec<String> = env::args().skip(1).collect();
    match args.as_slice() {
        [flag] if flag == "--help" || flag == "-h" => {
            println!("Weneed Core HTTP/3 interop peer\n{USAGE}");
            Ok(())
        }
        [flag] if flag == "--version" || flag == "-V" => {
            println!(
                "Weneed Core {} (HTTP/3 interop peer)",
                env!("CARGO_PKG_VERSION")
            );
            Ok(())
        }
        [mode, first, second, extra @ ..] if mode == "server" => {
            let requests = parse_repeats(extra, "--requests")?;
            run_server(started, first, second, requests).await
        }
        [mode, first, second, extra @ ..] if mode == "client" => {
            let server: SocketAddr = first
                .parse()
                .map_err(|_| protocol_violation("client server address is not a socket address"))?;
            if !matches!(server.ip(), std::net::IpAddr::V4(ip) if ip.is_loopback()) {
                return Err(protocol_violation(
                    "client server address must be IPv4 loopback",
                ));
            }
            let streams = parse_repeats(extra, "--streams")?;
            run_client(started, server, second, streams).await
        }
        _ => Err(protocol_violation(USAGE)),
    }
}

/// Parses the optional Batch E repetition flag (defaults to 1, preserving Stage 2 default wire shape).
fn parse_repeats(extra: &[String], flag: &str) -> Result<usize, H3Error> {
    match extra {
        [] => Ok(1),
        [name, value] if name == flag => value
            .parse::<usize>()
            .ok()
            .filter(|count| (1..=64).contains(count))
            .ok_or_else(|| protocol_violation(format!("{flag} must be in 1..=64"))),
        _ => Err(protocol_violation(format!(
            "unknown trailing arguments for {flag}"
        ))),
    }
}

fn loopback_ephemeral() -> SocketAddr {
    SocketAddr::from((Ipv4Addr::LOCALHOST, 0))
}

fn print_line(line: &str) -> Result<(), H3Error> {
    let mut stdout = std::io::stdout().lock();
    writeln!(stdout, "{line}")?;
    stdout.flush()?;
    Ok(())
}

fn ensure_zero(counts: &LiveCounts) -> Result<(), H3Error> {
    let snapshot = counts.snapshot();
    if snapshot == Snapshot::ZERO {
        Ok(())
    } else {
        Err(protocol_violation(format!(
            "non-zero terminal live counts: {snapshot:?}"
        )))
    }
}

async fn run_server(
    started: Instant,
    cert_path: &str,
    key_path: &str,
    requests: usize,
) -> Result<(), H3Error> {
    let certificates: Vec<CertificateDer<'static>> = CertificateDer::pem_file_iter(cert_path)
        .map_err(|error| H3Error::TrustMaterial(format!("read certificate PEM: {error}")))?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|error| H3Error::TrustMaterial(format!("parse certificate PEM: {error}")))?;
    let private_key = PrivateKeyDer::from_pem_file(key_path)
        .map_err(|error| H3Error::TrustMaterial(format!("read private key PEM: {error}")))?;

    let counts = Arc::new(LiveCounts::default());
    let runtime = Arc::new(TrackedRuntime::new(Arc::clone(&counts.tasks)));
    let owner = H3EndpointOwner::server(
        loopback_ephemeral(),
        tls::server_config(certificates, private_key)?,
        &counts,
        &runtime,
    )?;
    let local_address = owner.local_addr()?;
    print_line(&format!(
        "H3_INTEROP_READY|version=1|implementation={IMPLEMENTATION}|role=server|local_addr={local_address}"
    ))?;

    let mut connection = H3ServerConnection::accept(&owner, &counts).await?;
    let remote_address = connection.remote_address();
    let authority = format!("{SERVER_NAME}:{}", local_address.port());
    let mut served = 0_usize;
    let mut request_bytes_total = 0_usize;
    while served < requests {
        let mut request = connection.recv_request(&counts).await?;
        verify_request_head(request.request(), &authority)?;
        let request_body = request.recv_full_body().await?;
        if request_body != REQUEST_BODY {
            return Err(protocol_violation("server request body mismatch"));
        }
        request_bytes_total += request_body.len();
        request
            .respond(interop_response()?, Bytes::from_static(RESPONSE_BODY))
            .await?;
        served += 1;
    }
    connection.shutdown().await?;
    let local_address = owner.close_and_drain().await?;
    immediate_rebind(local_address)?;
    ensure_zero(&counts)?;

    print_line(&format!(
        "H3_INTEROP_PEER|version=1|implementation={IMPLEMENTATION}|role=server|result=PASS|local_addr={local_address}|remote_addr={remote_address}|method=POST|authority={authority}|path={REQUEST_PATH}|tls_verified=client_asserted|server_name={SERVER_NAME}|alpn=h3|early_data=false|request_count={served}|request_bytes={}|response_count={served}|response_bytes={}|status=200|retries=0|endpoints_live=0|connections_live=0|requests_live=0|tasks_live=0|listeners_live=0|rebind=true|elapsed_ms={}",
        request_bytes_total,
        RESPONSE_BODY.len(),
        started.elapsed().as_millis(),
    ))?;
    Ok(())
}

async fn run_client(
    started: Instant,
    server_address: SocketAddr,
    ca_path: &str,
    streams: usize,
) -> Result<(), H3Error> {
    let mut roots = rustls::RootCertStore::empty();
    for certificate in CertificateDer::pem_file_iter(ca_path)
        .map_err(|error| H3Error::TrustMaterial(format!("read CA PEM: {error}")))?
    {
        let certificate = certificate
            .map_err(|error| H3Error::TrustMaterial(format!("parse CA PEM: {error}")))?;
        roots
            .add(certificate)
            .map_err(|error| H3Error::TrustMaterial(format!("CA rejected: {error}")))?;
    }

    let counts = Arc::new(LiveCounts::default());
    let runtime = Arc::new(TrackedRuntime::new(Arc::clone(&counts.tasks)));
    let owner = H3EndpointOwner::client(
        loopback_ephemeral(),
        tls::client_config(roots)?,
        &counts,
        &runtime,
    )?;
    let connection =
        H3ClientConnection::connect(&owner, server_address, SERVER_NAME, &counts).await?;
    let remote_address = connection.remote_address();
    if remote_address != server_address {
        return Err(protocol_violation(
            "client connected to an unexpected remote address",
        ));
    }
    let authority = format!("{SERVER_NAME}:{}", server_address.port());
    // Batch E (Stage 4): drive N concurrent POST streams on one connection (default 1,
    // byte-identical to Stage 2); each stream mirrors the bounded `post` steps and checks the contract.
    let mut tasks = tokio::task::JoinSet::new();
    for _ in 0..streams {
        let mut send_request = connection.send_request_handle();
        let authority = authority.clone();
        tasks.spawn(async move {
            let request = interop_request(&authority)?;
            let mut stream =
                tokio::time::timeout(Duration::from_secs(10), send_request.send_request(request))
                    .await
                    .map_err(|_| H3Error::Timeout("client request HEADERS"))??;
            tokio::time::timeout(
                Duration::from_secs(10),
                stream.send_data(Bytes::from_static(REQUEST_BODY)),
            )
            .await
            .map_err(|_| H3Error::Timeout("client request DATA"))??;
            tokio::time::timeout(Duration::from_secs(10), stream.finish())
                .await
                .map_err(|_| H3Error::Timeout("client request finish"))??;
            let response = tokio::time::timeout(Duration::from_secs(10), stream.recv_response())
                .await
                .map_err(|_| H3Error::Timeout("client response HEADERS"))??;
            verify_response_head(response.status(), response.headers())?;
            let body = weneed_h3_transport::client::recv_full_body(&mut stream).await?;
            if body != RESPONSE_BODY {
                return Err(protocol_violation("client response body mismatch"));
            }
            Ok::<_, H3Error>(body.len())
        });
    }
    let mut response_bytes_total = 0_usize;
    while let Some(joined) = tasks.join_next().await {
        response_bytes_total += joined
            .map_err(|error| protocol_violation(format!("client stream task failed: {error}")))??;
    }
    connection.close().await?;
    let local_address = owner.close_and_drain().await?;
    immediate_rebind(local_address)?;
    ensure_zero(&counts)?;

    print_line(&format!(
        "H3_INTEROP_PEER|version=1|implementation={IMPLEMENTATION}|role=client|result=PASS|local_addr={local_address}|remote_addr={remote_address}|method=POST|authority={authority}|path={REQUEST_PATH}|tls_verified=true|server_name={SERVER_NAME}|alpn=h3|early_data=false|request_count={streams}|request_bytes={}|response_count={streams}|response_bytes={}|status=200|retries=0|endpoints_live=0|connections_live=0|requests_live=0|tasks_live=0|listeners_live=0|rebind=true|elapsed_ms={}",
        REQUEST_BODY.len() * streams,
        response_bytes_total,
        started.elapsed().as_millis(),
    ))?;
    Ok(())
}
