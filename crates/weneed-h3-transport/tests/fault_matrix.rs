#![forbid(unsafe_code)]
// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause


//! H3 fault battery (aligned with H2-equivalent controls): typed rejection of
//! ALPN mismatch, malformed input, idle/step timeout, close semantics, and
//! physical parent loss (for the H3 MVP, abrupt peer close of the underlying QUIC
//! connection). Handshake cancellation is covered in `loopback.rs`. Every case
//! verifies zero terminal residue (task join, endpoint idle, drain, rebind, zero counts).

use std::{
    net::{Ipv4Addr, SocketAddr},
    sync::Arc,
    time::Duration,
};

use quinn::crypto::rustls::QuicServerConfig;
use rustls::pki_types::{CertificateDer, PrivatePkcs8KeyDer};
use tokio::time::timeout;

use weneed_h3_transport::{
    client::H3ClientConnection,
    endpoint::{H3EndpointOwner, immediate_rebind, join_task, join_task_within},
    error::H3Error,
    interop::SERVER_NAME,
    server::H3ServerConnection,
    task_runtime::{LiveCounts, Snapshot, TrackedRuntime},
    tls,
};

const FAULT_TIMEOUT: Duration = Duration::from_secs(30);

fn loopback_addr() -> SocketAddr {
    SocketAddr::from((Ipv4Addr::LOCALHOST, 0))
}

fn localhost_certificate() -> Result<(Vec<CertificateDer<'static>>, PrivatePkcs8KeyDer<'static>, rustls::RootCertStore), H3Error> {
    let certified = rcgen::generate_simple_self_signed(vec![SERVER_NAME.to_owned()])
        .map_err(|error| H3Error::Protocol(format!("rcgen certificate failed: {error}")))?;
    let certificate = CertificateDer::from(certified.cert);
    let private_key = PrivatePkcs8KeyDer::from(certified.signing_key.serialize_der());
    let mut roots = rustls::RootCertStore::empty();
    roots
        .add(certificate.clone())
        .map_err(|error| H3Error::Protocol(format!("root store rejected certificate: {error}")))?;
    Ok((vec![certificate], private_key, roots))
}

fn client_config(roots: rustls::RootCertStore) -> Result<quinn::ClientConfig, H3Error> {
    tls::client_config(roots)
}

/// Misconfigured server matching the redline setup except offering `h2` ALPN (fault injection bypassing `tls.rs`).
fn mismatched_alpn_server_config(
    certificates: Vec<CertificateDer<'static>>,
    private_key: PrivatePkcs8KeyDer<'static>,
) -> Result<quinn::ServerConfig, H3Error> {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut tls_config = rustls::ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_no_client_auth()
        .with_single_cert(certificates, private_key.into())?;
    tls_config.alpn_protocols = vec![b"h2".to_vec()];
    tls_config.max_early_data_size = 0;
    Ok(quinn::ServerConfig::with_crypto(Arc::new(
        QuicServerConfig::try_from(tls_config).map_err(H3Error::QuicCrypto)?,
    )))
}

fn redline_server_config(
    certificates: Vec<CertificateDer<'static>>,
    private_key: PrivatePkcs8KeyDer<'static>,
) -> Result<quinn::ServerConfig, H3Error> {
    tls::server_config(certificates, private_key.into())
}

async fn drain_and_assert_zero(
    owner: H3EndpointOwner,
    counts: &LiveCounts,
) -> Result<(), H3Error> {
    let local_address = owner.close_and_drain().await?;
    immediate_rebind(local_address)?;
    assert_eq!(counts.snapshot(), Snapshot::ZERO);
    Ok(())
}

/// ALPN mismatch — server offers only `h2` while client requires `h3`; both sides
/// must observe a typed connection error during handshake and leave zero residue.
#[tokio::test(flavor = "current_thread")]
async fn alpn_mismatch_typed_rejection_lifecycle_zero() {
    timeout(FAULT_TIMEOUT, run_alpn_mismatch())
        .await
        .expect("alpn mismatch case exceeded its 30-second absolute timeout")
        .expect("alpn mismatch case must pass");
}

async fn run_alpn_mismatch() -> Result<(), H3Error> {
    let (certificates, private_key, roots) = localhost_certificate()?;

    let server_counts = Arc::new(LiveCounts::default());
    let server_runtime = Arc::new(TrackedRuntime::new(Arc::clone(&server_counts.tasks)));
    let server_owner = H3EndpointOwner::server(
        loopback_addr(),
        mismatched_alpn_server_config(certificates, private_key)?,
        &server_counts,
        &server_runtime,
    )?;
    let server_address = server_owner.local_addr()?;
    let server_counts_task = Arc::clone(&server_counts);
    let server_task = tokio::spawn(async move {
        let Err(error) = H3ServerConnection::accept(&server_owner, &server_counts_task).await else { panic!("mismatched ALPN handshake must fail") };
        assert!(
            matches!(error, H3Error::Connection(_)),
            "server must surface a typed connection error, got: {error}"
        );
        drain_and_assert_zero(server_owner, &server_counts_task).await
    });

    let client_counts = Arc::new(LiveCounts::default());
    let client_runtime = Arc::new(TrackedRuntime::new(Arc::clone(&client_counts.tasks)));
    let client_owner = H3EndpointOwner::client(
        loopback_addr(),
        client_config(roots)?,
        &client_counts,
        &client_runtime,
    )?;
    let Err(client_error) = H3ClientConnection::connect(&client_owner, server_address, SERVER_NAME, &client_counts).await else { panic!("mismatched ALPN handshake must fail") };
    assert!(
        matches!(client_error, H3Error::Connection(_)),
        "client must surface a typed connection error, got: {client_error}"
    );
    drain_and_assert_zero(client_owner, &client_counts).await?;
    join_task("alpn-mismatch server task", server_task).await?;
    Ok(())
}

/// Malformed input — client bypasses the H3 layer, opens a fake control uni stream,
/// and sends a non-SETTINGS first frame; server must reject with a typed connection error and zero residue.
#[tokio::test(flavor = "current_thread")]
async fn malformed_control_stream_typed_rejection_lifecycle_zero() {
    timeout(FAULT_TIMEOUT, run_malformed_control_stream())
        .await
        .expect("malformed-input case exceeded its 30-second absolute timeout")
        .expect("malformed-input case must pass");
}

async fn run_malformed_control_stream() -> Result<(), H3Error> {
    let (certificates, private_key, roots) = localhost_certificate()?;

    let server_counts = Arc::new(LiveCounts::default());
    let server_runtime = Arc::new(TrackedRuntime::new(Arc::clone(&server_counts.tasks)));
    let server_owner = H3EndpointOwner::server(
        loopback_addr(),
        redline_server_config(certificates, private_key)?,
        &server_counts,
        &server_runtime,
    )?;
    let server_address = server_owner.local_addr()?;
    let server_counts_task = Arc::clone(&server_counts);
    let server_task = tokio::spawn(async move {
        // QUIC handshake and H3 construction succeed; malformed frame triggers on request admission (control stream parse).
        let mut connection = H3ServerConnection::accept(&server_owner, &server_counts_task).await?;
        let Err(error) = connection.recv_request(&server_counts_task).await else { panic!("malformed control stream must not yield a request") };
        assert!(
            matches!(error, H3Error::H3Connection(_)),
            "server must surface a typed H3 rejection, got: {error}"
        );
        drop(connection);
        drain_and_assert_zero(server_owner, &server_counts_task).await
    });

    let client_counts = Arc::new(LiveCounts::default());
    let client_runtime = Arc::new(TrackedRuntime::new(Arc::clone(&client_counts.tasks)));
    let client_owner = H3EndpointOwner::client(
        loopback_addr(),
        client_config(roots)?,
        &client_counts,
        &client_runtime,
    )?;
    let connection = client_owner
        .endpoint()
        .connect(server_address, SERVER_NAME)?
        .await?;
    let connection_guard = LiveCounts::guard(&client_counts.connections);
    tls::ensure_h3_alpn(&connection)?;
    // Forge a control stream (stream type 0x00) and send a HEADERS first frame (must be SETTINGS).
    let mut uni = connection.open_uni().await?;
    uni.write_all(&[0x00, 0x01, 0x00])
        .await
        .map_err(|error| H3Error::Protocol(format!("malformed write failed: {error}")))?;
    uni.finish()
        .map_err(|error| H3Error::Protocol(format!("malformed finish failed: {error}")))?;
    let terminal = connection.closed().await;
    drop(uni);
    drop(connection_guard);
    drop(connection);
    assert!(
        matches!(terminal, quinn::ConnectionError::ApplicationClosed(_) | quinn::ConnectionError::LocallyClosed),
        "client must observe a typed connection terminal, got: {terminal}"
    );
    drain_and_assert_zero(client_owner, &client_counts).await?;
    join_task("malformed-input server task", server_task).await?;
    Ok(())
}

/// Idle/timeout — client sends no request after QUIC+H3 setup; server must surface
/// a typed timeout at the request-admission step budget and leave zero residue.
#[tokio::test(flavor = "current_thread")]
async fn idle_connection_step_timeout_lifecycle_zero() {
    timeout(Duration::from_secs(45), run_idle_timeout())
        .await
        .expect("idle-timeout case exceeded its 45-second absolute timeout")
        .expect("idle-timeout case must pass");
}

async fn run_idle_timeout() -> Result<(), H3Error> {
    let (certificates, private_key, roots) = localhost_certificate()?;

    let server_counts = Arc::new(LiveCounts::default());
    let server_runtime = Arc::new(TrackedRuntime::new(Arc::clone(&server_counts.tasks)));
    let server_owner = H3EndpointOwner::server(
        loopback_addr(),
        redline_server_config(certificates, private_key)?,
        &server_counts,
        &server_runtime,
    )?;
    let server_address = server_owner.local_addr()?;
    let server_counts_task = Arc::clone(&server_counts);
    let server_task = tokio::spawn(async move {
        let mut connection = H3ServerConnection::accept(&server_owner, &server_counts_task).await?;
        let Err(error) = connection.recv_request(&server_counts_task).await else { panic!("idle connection must not yield a request") };
        assert!(
            matches!(error, H3Error::Timeout("server request admission")),
            "server must surface the bounded admission timeout, got: {error}"
        );
        drop(connection);
        drain_and_assert_zero(server_owner, &server_counts_task).await
    });

    let client_counts = Arc::new(LiveCounts::default());
    let client_runtime = Arc::new(TrackedRuntime::new(Arc::clone(&client_counts.tasks)));
    let client_owner = H3EndpointOwner::client(
        loopback_addr(),
        client_config(roots)?,
        &client_counts,
        &client_runtime,
    )?;
    let connection =
        H3ClientConnection::connect(&client_owner, server_address, SERVER_NAME, &client_counts).await?;
    // Server hits the 10-second step budget before draining to zero; join budget must exceed their sum.
    join_task_within("idle server task", server_task, Duration::from_secs(25)).await?;
    connection.close().await?;
    drain_and_assert_zero(client_owner, &client_counts).await?;
    Ok(())
}

/// Close semantics / physical parent loss — client abruptly closes the underlying QUIC
/// connection without H3 GOAWAY mid-session; server must observe a typed connection terminal
/// during request admission and leave zero residue.
#[tokio::test(flavor = "current_thread")]
async fn abrupt_quic_close_without_goaway_typed_detection_lifecycle_zero() {
    timeout(FAULT_TIMEOUT, run_abrupt_close())
        .await
        .expect("abrupt-close case exceeded its 30-second absolute timeout")
        .expect("abrupt-close case must pass");
}

async fn run_abrupt_close() -> Result<(), H3Error> {
    let (certificates, private_key, roots) = localhost_certificate()?;

    let server_counts = Arc::new(LiveCounts::default());
    let server_runtime = Arc::new(TrackedRuntime::new(Arc::clone(&server_counts.tasks)));
    let server_owner = H3EndpointOwner::server(
        loopback_addr(),
        redline_server_config(certificates, private_key)?,
        &server_counts,
        &server_runtime,
    )?;
    let server_address = server_owner.local_addr()?;
    let (accepted_tx, accepted_rx) = tokio::sync::oneshot::channel::<()>();
    let server_counts_task = Arc::clone(&server_counts);
    let server_task = tokio::spawn(async move {
        let mut connection = H3ServerConnection::accept(&server_owner, &server_counts_task).await?;
        if accepted_tx.send(()).is_err() {
            drop(connection);
            return drain_and_assert_zero(server_owner, &server_counts_task).await;
        }
        let Err(error) = connection.recv_request(&server_counts_task).await else { panic!("abruptly closed connection must not yield a request") };
        assert!(
            matches!(error, H3Error::H3Connection(_)),
            "server must surface a typed H3 connection terminal, got: {error}"
        );
        drop(connection);
        drain_and_assert_zero(server_owner, &server_counts_task).await
    });

    let client_counts = Arc::new(LiveCounts::default());
    let client_runtime = Arc::new(TrackedRuntime::new(Arc::clone(&client_counts.tasks)));
    let client_owner = H3EndpointOwner::client(
        loopback_addr(),
        client_config(roots)?,
        &client_counts,
        &client_runtime,
    )?;
    let connection =
        H3ClientConnection::connect(&client_owner, server_address, SERVER_NAME, &client_counts).await?;
    if accepted_rx.await.is_err() {
        connection.close().await?;
        drain_and_assert_zero(client_owner, &client_counts).await?;
        join_task("abrupt-close server task", server_task).await?;
        return Err(H3Error::Protocol(
            "server exited before completing H3 accept".to_owned(),
        ));
    }
    connection.close_abrupt(0x100, b"abrupt-close-fault-parent-loss");
    // A locally initiated abrupt close appears normal to the h3 driver; the key invariant
    // is that the driver joins within budget without hanging and the server observes a typed error.
    connection.close().await?;
    drain_and_assert_zero(client_owner, &client_counts).await?;
    join_task("abrupt-close server task", server_task).await?;
    Ok(())
}
