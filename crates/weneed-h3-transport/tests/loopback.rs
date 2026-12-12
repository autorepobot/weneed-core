#![forbid(unsafe_code)]
// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause


//! Full loopback integration tests: real-TLS HTTP/3 POST bidirectional exchange
//! with zero-residue lifecycle teardown, plus cancellation propagation during
//! handshake. Security boundaries verified live: plain QUIC TLS over UDP, no
//! REALITY, no TCP assumptions, no H2 connection ownership.

use std::{
    net::{Ipv4Addr, SocketAddr, UdpSocket},
    sync::Arc,
    time::Duration,
};

use bytes::Bytes;
use rustls::pki_types::{CertificateDer, PrivatePkcs8KeyDer};
use tokio::time::timeout;

use weneed_h3_transport::{
    client::H3ClientConnection,
    endpoint::{H3EndpointOwner, immediate_rebind, join_task},
    error::H3Error,
    interop::{
        REQUEST_BODY, RESPONSE_BODY, SERVER_NAME, interop_request, interop_response,
        verify_request_head, verify_response_head,
    },
    server::H3ServerConnection,
    task_runtime::{LiveCounts, Snapshot, TrackedRuntime},
    tls,
};

#[path = "loopback/local_shutdown.rs"]
mod local_shutdown;

#[path = "loopback/peer_address_policy.rs"]
mod peer_address_policy;

#[path = "loopback/request_resolver_retirement.rs"]
mod request_resolver_retirement;

/// Absolute budget for the entire loopback test case (aligned with the 30-second bakeoff bound).
const LOOPBACK_TIMEOUT: Duration = Duration::from_secs(30);

fn loopback_addr() -> SocketAddr {
    SocketAddr::from((Ipv4Addr::LOCALHOST, 0))
}

/// Real TLS: self-signed localhost certificate via rcgen (aws-lc-rs); the client
/// trusts only this certificate and performs normal hostname verification.
fn localhost_tls() -> Result<(quinn::ServerConfig, quinn::ClientConfig), H3Error> {
    let certified = rcgen::generate_simple_self_signed(vec![SERVER_NAME.to_owned()])
        .map_err(|error| H3Error::Protocol(format!("rcgen certificate failed: {error}")))?;
    let certificate = CertificateDer::from(certified.cert);
    let private_key = PrivatePkcs8KeyDer::from(certified.signing_key.serialize_der());
    let server = tls::server_config(vec![certificate.clone()], private_key.into())?;
    let mut roots = rustls::RootCertStore::empty();
    roots
        .add(certificate)
        .map_err(|error| H3Error::Protocol(format!("root store rejected certificate: {error}")))?;
    let client = tls::client_config(roots)?;
    Ok((server, client))
}

#[tokio::test(flavor = "current_thread")]
async fn loopback_post_bidirectional_exchange_with_lifecycle_zero() {
    timeout(LOOPBACK_TIMEOUT, run_positive_exchange())
        .await
        .expect("loopback exchange exceeded its 30-second absolute timeout")
        .expect("loopback exchange must pass");
}

async fn run_positive_exchange() -> Result<(), H3Error> {
    let counts = Arc::new(LiveCounts::default());
    let (server_config, client_config) = localhost_tls()?;

    let server_runtime = Arc::new(TrackedRuntime::new(Arc::clone(&counts.tasks)));
    let server_owner =
        H3EndpointOwner::server(loopback_addr(), server_config, &counts, &server_runtime)?;
    let server_address = server_owner.local_addr()?;
    let server_counts = Arc::clone(&counts);
    let server_task = tokio::spawn(async move { run_server(server_owner, server_counts).await });

    let client_runtime = Arc::new(TrackedRuntime::new(Arc::clone(&counts.tasks)));
    let client_owner =
        H3EndpointOwner::client(loopback_addr(), client_config, &counts, &client_runtime)?;
    let client_address = client_owner.local_addr()?;
    run_client(client_owner, server_address, &counts).await?;
    join_task("server owner task", server_task).await?;

    assert_ne!(
        server_address, client_address,
        "loopback endpoints must bind distinct addresses"
    );
    assert_eq!(
        counts.snapshot(),
        Snapshot::ZERO,
        "terminal live counts must be zero"
    );
    Ok(())
}

async fn run_client(
    owner: H3EndpointOwner,
    server_address: SocketAddr,
    counts: &Arc<LiveCounts>,
) -> Result<(), H3Error> {
    let mut connection =
        H3ClientConnection::connect(&owner, server_address, SERVER_NAME, counts).await?;
    assert_eq!(
        connection.remote_address(),
        server_address,
        "client remote address must be reciprocal"
    );
    let authority = format!("{SERVER_NAME}:{}", server_address.port());
    let response = connection
        .post(
            interop_request(&authority)?,
            Bytes::from_static(REQUEST_BODY),
            counts,
        )
        .await?;
    verify_response_head(response.status, &response.headers)?;
    assert_eq!(
        response.body, RESPONSE_BODY,
        "client response body mismatch"
    );
    connection.close().await?;
    let local_address = owner.close_and_drain().await?;
    immediate_rebind(local_address)?;
    Ok(())
}

async fn run_server(owner: H3EndpointOwner, counts: Arc<LiveCounts>) -> Result<(), H3Error> {
    let local_address = owner.local_addr()?;
    let authority = format!("{SERVER_NAME}:{}", local_address.port());
    let mut connection = H3ServerConnection::accept(&owner, &counts).await?;
    let mut request = connection.recv_request(&counts).await?;
    verify_request_head(request.request(), &authority)?;
    let request_body = request.recv_full_body().await?;
    assert_eq!(request_body, REQUEST_BODY, "server request body mismatch");
    request
        .respond(interop_response()?, Bytes::from_static(RESPONSE_BODY))
        .await?;
    connection.shutdown().await?;
    let local_address = owner.close_and_drain().await?;
    immediate_rebind(local_address)?;
    Ok(())
}

#[tokio::test(flavor = "current_thread")]
async fn handshake_cancellation_leaves_zero_residue() {
    timeout(LOOPBACK_TIMEOUT, run_handshake_cancellation())
        .await
        .expect("handshake cancellation exceeded its 30-second absolute timeout")
        .expect("handshake cancellation must pass");
}

/// Handshake cancellation: the peer holds a blackhole socket that never replies;
/// client connect times out at the step budget, and dropping `Connecting` must
/// leave the endpoint with zero residue.
async fn run_handshake_cancellation() -> Result<(), H3Error> {
    let blackhole = UdpSocket::bind(loopback_addr())?;
    let target = blackhole.local_addr()?;

    let counts = Arc::new(LiveCounts::default());
    let (_, client_config) = localhost_tls()?;
    let runtime = Arc::new(TrackedRuntime::new(Arc::clone(&counts.tasks)));
    let owner = H3EndpointOwner::client(loopback_addr(), client_config, &counts, &runtime)?;

    let Err(error) = H3ClientConnection::connect(&owner, target, SERVER_NAME, &counts).await else {
        panic!("connecting to a blackhole must fail");
    };
    assert!(
        matches!(error, H3Error::Timeout("client QUIC connect")),
        "blackhole connect must surface the bounded step timeout, got: {error}"
    );

    let local_address = owner.close_and_drain().await?;
    immediate_rebind(local_address)?;
    assert_eq!(
        counts.snapshot(),
        Snapshot::ZERO,
        "cancelled handshake must leave zero residue"
    );
    drop(blackhole);
    Ok(())
}
