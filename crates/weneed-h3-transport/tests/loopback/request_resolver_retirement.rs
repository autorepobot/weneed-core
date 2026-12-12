// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! A reset header resolver must retire before peer GOAWAY can finish acceptance.

use std::{net::SocketAddr, sync::Arc, time::Duration};

use bytes::Bytes;
use tokio::{sync::oneshot, time::timeout};
use weneed_h3_transport::{
    endpoint::{H3EndpointOwner, bounded, immediate_rebind, join_task},
    error::{H3Error, protocol_violation},
    h3, h3_quinn,
    interop::SERVER_NAME,
    task_runtime::{LiveCounts, Snapshot, TrackedRuntime},
};

use super::{LOOPBACK_TIMEOUT, localhost_tls, loopback_addr};

// A short observation budget after the controlled reset and GOAWAY. Production
// setup, shutdown and drain retain their ordinary budgets.
const RETIREMENT_OBSERVATION: Duration = Duration::from_secs(1);
const CONTROL_AND_SETTINGS: &[u8] = &[0x00, 0x04, 0x00];
const PARTIAL_HEADERS: &[u8] = &[0x01, 0x08, 0x00];
const GOAWAY: &[u8] = &[0x07, 0x01, 0x00];

#[tokio::test(flavor = "current_thread")]
async fn reset_resolver_retires_before_peer_goaway() {
    let observed = timeout(LOOPBACK_TIMEOUT, run_case())
        .await
        .expect("resolver retirement exceeded the original whole-test budget")
        .expect("resolver retirement fixture and owned cleanup must succeed");
    eprintln!(
        "H3_RESOLVER_RETIREMENT|resolution_error={:?}|accept_after_goaway={:?}|server_quic_alive={}|client_quic_alive={}",
        observed.resolution_error,
        observed.accept_after_goaway,
        observed.server_quic_alive,
        observed.client_quic_alive,
    );
    assert!(matches!(
        observed.resolution_error,
        Some(h3::error::StreamError::RemoteTerminate { code, .. })
            if code == h3::error::Code::H3_REQUEST_CANCELLED
    ));
    assert!(observed.server_quic_alive && observed.client_quic_alive);
    assert!(
        observed.accept_after_goaway.is_ok(),
        "reset resolver left a request pending after peer GOAWAY: {:?}",
        observed.accept_after_goaway
    );
}

struct Observation {
    resolution_error: Option<h3::error::StreamError>,
    accept_after_goaway: Result<(), H3Error>,
    server_quic_alive: bool,
    client_quic_alive: bool,
}

struct ServerSignals {
    resolver_ready: oneshot::Sender<()>,
    reset_observed: oneshot::Sender<()>,
    goaway_sent: oneshot::Receiver<()>,
    retirement_checked: oneshot::Sender<()>,
    release: oneshot::Receiver<()>,
}

struct ClientSignals {
    resolver_ready: oneshot::Receiver<()>,
    reset_observed: oneshot::Receiver<()>,
    goaway_sent: oneshot::Sender<()>,
    retirement_checked: oneshot::Receiver<()>,
    release: oneshot::Sender<()>,
}

fn signals() -> (ServerSignals, ClientSignals) {
    let (resolver_tx, resolver_rx) = oneshot::channel();
    let (reset_tx, reset_rx) = oneshot::channel();
    let (goaway_tx, goaway_rx) = oneshot::channel();
    let (checked_tx, checked_rx) = oneshot::channel();
    let (release_tx, release_rx) = oneshot::channel();
    (
        ServerSignals {
            resolver_ready: resolver_tx,
            reset_observed: reset_tx,
            goaway_sent: goaway_rx,
            retirement_checked: checked_tx,
            release: release_rx,
        },
        ClientSignals {
            resolver_ready: resolver_rx,
            reset_observed: reset_rx,
            goaway_sent: goaway_tx,
            retirement_checked: checked_rx,
            release: release_tx,
        },
    )
}

async fn barrier(step: &'static str, receiver: oneshot::Receiver<()>) -> Result<(), H3Error> {
    bounded(step, receiver)
        .await?
        .map_err(|_| protocol_violation(format!("{step}: sender disappeared")))
}

async fn run_case() -> Result<Observation, H3Error> {
    let counts = Arc::new(LiveCounts::default());
    let (server_config, client_config) = localhost_tls()?;
    let server_runtime = Arc::new(TrackedRuntime::new(Arc::clone(&counts.tasks)));
    let server_owner =
        H3EndpointOwner::server(loopback_addr(), server_config, &counts, &server_runtime)?;
    let server_address = server_owner.local_addr()?;
    let (server_signals, client_signals) = signals();
    let server_counts = Arc::clone(&counts);
    let task_guard = LiveCounts::guard(&counts.tasks);
    let server = tokio::spawn(async move {
        let _task_guard = task_guard;
        run_server(server_owner, server_counts, server_signals).await
    });
    let client_runtime = Arc::new(TrackedRuntime::new(Arc::clone(&counts.tasks)));
    let client_owner =
        H3EndpointOwner::client(loopback_addr(), client_config, &counts, &client_runtime)?;
    let client = run_client(client_owner, server_address, &counts, client_signals).await;
    let server = join_task("resolver retirement server", server).await;
    let mut observed = server?;
    observed.client_quic_alive = client?;
    assert_eq!(counts.snapshot(), Snapshot::ZERO);
    Ok(observed)
}

async fn run_server(
    owner: H3EndpointOwner,
    counts: Arc<LiveCounts>,
    signals: ServerSignals,
) -> Result<Observation, H3Error> {
    let incoming = bounded("resolver server incoming", owner.endpoint().accept())
        .await?
        .ok_or_else(|| protocol_violation("resolver endpoint closed before admission"))?;
    let quic = bounded("resolver server handshake", incoming).await??;
    let connection_guard = LiveCounts::guard(&counts.connections);
    let mut server: h3::server::Connection<_, Bytes> = bounded(
        "resolver server HTTP/3 setup",
        h3::server::Connection::new(h3_quinn::Connection::new(quic.clone())),
    )
    .await??;
    let resolver = bounded("resolver request acceptance", server.accept())
        .await??
        .ok_or_else(|| protocol_violation("GOAWAY arrived before the reset fixture"))?;
    let request_guard = LiveCounts::guard(&counts.requests);
    let _ = signals.resolver_ready.send(());
    let outcome = bounded("controlled header reset", resolver.resolve_request()).await?;
    let resolution_error = match outcome {
        Err(error) => Some(error),
        Ok((_request, stream)) => {
            drop(stream);
            None
        }
    };
    drop(request_guard);
    let _ = signals.reset_observed.send(());
    barrier("client GOAWAY sent", signals.goaway_sent).await?;
    // Retain the outcome, including the expected original timeout, through all
    // cleanup. Do not close QUIC to make this public accept call complete.
    let accept_after_goaway = match timeout(RETIREMENT_OBSERVATION, server.accept()).await {
        Ok(Ok(None)) => Ok(()),
        Ok(Ok(Some(resolver))) => {
            drop(resolver);
            Err(protocol_violation(
                "unexpected request after controlled GOAWAY",
            ))
        }
        Ok(Err(error)) => Err(error.into()),
        Err(_) => Err(H3Error::Timeout(
            "reset resolver retirement after peer GOAWAY",
        )),
    };
    let server_quic_alive = quic.close_reason().is_none();
    let _ = signals.retirement_checked.send(());
    barrier("release resolver server cleanup", signals.release).await?;
    drop(server);
    drop(quic);
    drop(connection_guard);
    let local = owner.close_and_drain().await?;
    immediate_rebind(local)?;
    Ok(Observation {
        resolution_error,
        accept_after_goaway,
        server_quic_alive,
        client_quic_alive: false,
    })
}

async fn run_client(
    owner: H3EndpointOwner,
    server: SocketAddr,
    counts: &Arc<LiveCounts>,
    signals: ClientSignals,
) -> Result<bool, H3Error> {
    let quic = bounded(
        "resolver client handshake",
        owner.endpoint().connect(server, SERVER_NAME)?,
    )
    .await??;
    let connection_guard = LiveCounts::guard(&counts.connections);
    let mut control = bounded("raw client control stream", quic.open_uni()).await??;
    bounded(
        "raw client SETTINGS",
        control.write_all(CONTROL_AND_SETTINGS),
    )
    .await?
    .map_err(|error| protocol_violation(format!("client SETTINGS write: {error}")))?;
    let (mut partial_send, partial_receive) =
        bounded("raw partial request stream", quic.open_bi()).await??;
    bounded(
        "raw partial HEADERS",
        partial_send.write_all(PARTIAL_HEADERS),
    )
    .await?
    .map_err(|error| protocol_violation(format!("partial HEADERS write: {error}")))?;
    barrier("server owns header resolver", signals.resolver_ready).await?;
    partial_send
        .reset(0x10c_u32.into())
        .map_err(|error| protocol_violation(format!("partial request reset: {error}")))?;
    barrier("server observed request reset", signals.reset_observed).await?;
    bounded("raw client GOAWAY", control.write_all(GOAWAY))
        .await?
        .map_err(|error| protocol_violation(format!("client GOAWAY write: {error}")))?;
    let _ = signals.goaway_sent.send(());
    barrier("server checked resolver retirement", signals.retirement_checked).await?;
    let alive_before_cleanup = quic.close_reason().is_none();
    let _ = signals.release.send(());
    quic.close(0x100_u32.into(), b"resolver retirement fixture cleanup");
    drop(control);
    drop(partial_send);
    drop(partial_receive);
    drop(quic);
    drop(connection_guard);
    let local = owner.close_and_drain().await?;
    immediate_rebind(local)?;
    Ok(alive_before_cleanup)
}
