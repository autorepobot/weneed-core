// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! QUIC endpoint ownership: construction, terminal drain, and immediate-rebind gate.
//!
//! Each endpoint is bound to a [`TrackedRuntime`] and a [`LiveCounts`] instance;
//! the shutdown sequence is fixed as `wait_idle` -> drop endpoint -> `drain`
//! driver tasks -> caller runs immediate rebind and zero-count assertions. Raw
//! detached `tokio::spawn` driver tasks are forbidden.

use std::{
    future::IntoFuture,
    net::{SocketAddr, UdpSocket},
    sync::Arc,
    time::{Duration, Instant},
};

use tokio::{
    task::JoinHandle,
    time::{timeout, timeout_at},
};

use crate::{
    error::{H3Error, protocol_violation},
    task_runtime::{LiveCounts, LiveGuard, TrackedRuntime},
};

/// Uniform budget for a single async step (connect, handshake, request, close, join),
/// aligned with the 10-second bakeoff step bound.
pub const STEP_TIMEOUT: Duration = Duration::from_secs(10);

/// Engineering normal-close budget, leaving the existing process supervisor
/// room for explicit failure cleanup. This is not a QUIC protocol upper bound.
pub const NORMAL_SHUTDOWN_BUDGET: Duration = Duration::from_secs(150);

/// Freezes one wait-idle deadline from a verified closed connection's actual
/// Close timer. Missing coverage must be represented by `None`, which preserves
/// the ordinary step allowance. Runtime drain retains its own ten-second slot.
#[must_use]
pub fn protocol_drain_deadline(
    close_deadline: Option<Instant>,
    normal_deadline: Instant,
) -> Instant {
    let latest = normal_deadline
        .checked_sub(crate::task_runtime::TASK_DRAIN_TIMEOUT)
        .unwrap_or_else(Instant::now);
    protocol_idle_deadline(close_deadline, latest)
}

/// Bounds the protocol idle wait by a deadline which already excludes the
/// caller's task-drain reserve.
#[must_use]
pub fn protocol_idle_deadline(close_deadline: Option<Instant>, latest: Instant) -> Instant {
    let now = Instant::now();
    let ordinary = now + STEP_TIMEOUT;
    let advised = close_deadline
        .and_then(|deadline| deadline.checked_add(STEP_TIMEOUT))
        .map_or(ordinary, |deadline| deadline.max(ordinary));
    advised.min(latest)
}

/// Wraps an async step with [`STEP_TIMEOUT`]; expiration maps to [`H3Error::Timeout`].
///
/// # Errors
///
/// Returns `H3Error::Timeout(step)` if the step exceeds [`STEP_TIMEOUT`].
pub async fn bounded<F: IntoFuture>(step: &'static str, future: F) -> Result<F::Output, H3Error> {
    timeout(STEP_TIMEOUT, future.into_future())
        .await
        .map_err(|_| H3Error::Timeout(step))
}

/// Joins a driver task returning `Result`; on timeout, aborts and joins so nothing is detached.
/// The task's own error is propagated directly so callers only need a single `?`.
///
/// # Errors
///
/// Fails if the task panics or is cancelled, join times out, or the task returns an error.
pub async fn join_task<T>(
    step: &'static str,
    task: JoinHandle<Result<T, H3Error>>,
) -> Result<T, H3Error> {
    join_task_within(step, task, STEP_TIMEOUT).await
}

/// Explicit-budget form of [`join_task`] (for tasks whose internal wait exceeds [`STEP_TIMEOUT`],
/// such as a server task that waits for a 10-second step timeout before draining to zero).
///
/// # Errors
///
/// Fails if the task panics or is cancelled, join times out, or the task returns an error.
pub async fn join_task_within<T>(
    step: &'static str,
    mut task: JoinHandle<Result<T, H3Error>>,
    budget: Duration,
) -> Result<T, H3Error> {
    if let Ok(result) = timeout(budget, &mut task).await {
        return result.map_err(|error| {
            protocol_violation(format!("{step} panicked or was cancelled: {error}"))
        })?;
    }
    task.abort();
    let _ = task.await;
    Err(H3Error::Timeout(step))
}

/// Bound owner tying together an endpoint, its tracked runtime, and live guards.
///
/// Construction acquires an endpoint guard (plus a listener guard on servers);
/// teardown must go through [`H3EndpointOwner::close_and_drain`] or the five live
/// counters will not return to zero.
pub struct H3EndpointOwner {
    endpoint: quinn::Endpoint,
    runtime: Arc<TrackedRuntime>,
    endpoint_guard: LiveGuard,
    listener_guard: Option<LiveGuard>,
}

impl H3EndpointOwner {
    /// Constructs a client endpoint from a caller-bound UDP socket and tracked runtime.
    ///
    /// # Errors
    ///
    /// Returns an I/O error if UDP bind or endpoint creation fails.
    pub fn client(
        bind: SocketAddr,
        client_config: quinn::ClientConfig,
        counts: &Arc<LiveCounts>,
        runtime: &Arc<TrackedRuntime>,
    ) -> Result<Self, H3Error> {
        let socket = UdpSocket::bind(bind)?;
        let runtime_handle: Arc<dyn quinn::Runtime> = runtime.clone();
        let endpoint_config = if client_config.is_chrome_parrot() {
            quinn::EndpointConfig::chrome_parrot()
        } else {
            quinn::EndpointConfig::default()
        };
        let mut endpoint = quinn::Endpoint::new(
            endpoint_config,
            None,
            socket,
            runtime_handle,
        )?;
        endpoint.set_default_client_config(client_config);
        Ok(Self {
            endpoint,
            runtime: Arc::clone(runtime),
            endpoint_guard: LiveCounts::guard(&counts.endpoints),
            listener_guard: None,
        })
    }

    /// Constructs a server endpoint (acquiring a listener live guard).
    ///
    /// # Errors
    ///
    /// Returns an I/O error if UDP bind or endpoint creation fails.
    pub fn server(
        bind: SocketAddr,
        server_config: quinn::ServerConfig,
        counts: &Arc<LiveCounts>,
        runtime: &Arc<TrackedRuntime>,
    ) -> Result<Self, H3Error> {
        let socket = UdpSocket::bind(bind)?;
        Self::server_with_socket(socket, server_config, counts, runtime)
    }

    /// Takes ownership of a preconfigured UDP socket and the usual server guards.
    /// Socket capacity may be configured before Quinn registers it with the runtime.
    ///
    /// # Errors
    ///
    /// Returns the same endpoint-construction error as `server`.
    pub fn server_with_socket(
        socket: UdpSocket,
        server_config: quinn::ServerConfig,
        counts: &Arc<LiveCounts>,
        runtime: &Arc<TrackedRuntime>,
    ) -> Result<Self, H3Error> {
        let runtime_handle: Arc<dyn quinn::Runtime> = runtime.clone();
        let endpoint = quinn::Endpoint::new(
            quinn::EndpointConfig::default(),
            Some(server_config),
            socket,
            runtime_handle,
        )?;
        Ok(Self {
            endpoint,
            runtime: Arc::clone(runtime),
            endpoint_guard: LiveCounts::guard(&counts.endpoints),
            listener_guard: Some(LiveCounts::guard(&counts.listeners)),
        })
    }

    /// Takes ownership of a preconfigured client abstract UDP socket and [`quinn::EndpointConfig`].
    ///
    /// # Errors
    ///
    /// Returns the same endpoint-construction error as [`Self::client`].
    pub fn client_with_abstract_socket(
        endpoint_config: quinn::EndpointConfig,
        socket: Arc<dyn quinn::AsyncUdpSocket>,
        counts: &Arc<LiveCounts>,
        runtime: &Arc<TrackedRuntime>,
    ) -> Result<Self, H3Error> {
        let runtime_handle: Arc<dyn quinn::Runtime> = Arc::<TrackedRuntime>::clone(runtime);
        let endpoint = quinn::Endpoint::new_with_abstract_socket(
            endpoint_config,
            None,
            socket,
            runtime_handle,
        )?;
        Ok(Self {
            endpoint,
            runtime: Arc::clone(runtime),
            endpoint_guard: LiveCounts::guard(&counts.endpoints),
            listener_guard: None,
        })
    }

    /// Takes ownership of a preconfigured server abstract UDP socket and [`quinn::EndpointConfig`].
    ///
    /// # Errors
    ///
    /// Returns the same endpoint-construction error as [`Self::server`].
    pub fn server_with_abstract_socket(
        endpoint_config: quinn::EndpointConfig,
        socket: Arc<dyn quinn::AsyncUdpSocket>,
        server_config: quinn::ServerConfig,
        counts: &Arc<LiveCounts>,
        runtime: &Arc<TrackedRuntime>,
    ) -> Result<Self, H3Error> {
        let runtime_handle: Arc<dyn quinn::Runtime> = Arc::<TrackedRuntime>::clone(runtime);
        let endpoint = quinn::Endpoint::new_with_abstract_socket(
            endpoint_config,
            Some(server_config),
            socket,
            runtime_handle,
        )?;
        Ok(Self {
            endpoint,
            runtime: Arc::clone(runtime),
            endpoint_guard: LiveCounts::guard(&counts.endpoints),
            listener_guard: Some(LiveCounts::guard(&counts.listeners)),
        })
    }

    /// Borrows the underlying endpoint (for connecting or accepting).
    #[must_use]
    pub fn endpoint(&self) -> &quinn::Endpoint {
        &self.endpoint
    }

    /// Reads the bound local socket address.
    ///
    /// # Errors
    ///
    /// Returns an I/O error if the endpoint is closed.
    pub fn local_addr(&self) -> Result<SocketAddr, H3Error> {
        Ok(self.endpoint.local_addr()?)
    }

    /// Terminal teardown sequence: `wait_idle` -> drop endpoint and guards -> drain driver tasks.
    ///
    /// Returns the original local address so the caller can immediately verify
    /// [`immediate_rebind`]. After this returns, task counts must be zero aside from
    /// any caller-owned connection/request guards; five-counter zero and rebind checks
    /// are asserted explicitly by the caller afterwards.
    ///
    /// # Errors
    ///
    /// Returns an error if `wait_idle` times out or draining driver tasks fails.
    pub async fn close_and_drain(self) -> Result<SocketAddr, H3Error> {
        self.close_and_drain_observed(|_, _, _| {}).await
    }

    /// The same terminal sequence with start/completion observations retained
    /// by the caller even when a phase fails. `None` marks a phase start.
    ///
    /// # Errors
    ///
    /// Returns the same idle or tracked-runtime failure as `close_and_drain`.
    pub async fn close_and_drain_observed(
        self,
        observe: impl FnMut(&'static str, Option<(Duration, bool)>, usize),
    ) -> Result<SocketAddr, H3Error> {
        self.close_and_drain_until(Instant::now() + STEP_TIMEOUT, observe)
            .await
    }

    /// Uses a caller-frozen absolute idle deadline, then joins tracked drivers.
    /// An idle timeout still returns failure after explicit owned cleanup.
    ///
    /// # Errors
    ///
    /// Reports idle and/or tracked-runtime cleanup failures without hiding either.
    pub async fn close_and_drain_until(
        self,
        idle_deadline: Instant,
        mut observe: impl FnMut(&'static str, Option<(Duration, bool)>, usize),
    ) -> Result<SocketAddr, H3Error> {
        let local_address = self.endpoint.local_addr()?;
        observe("wait_idle", None, self.endpoint.open_connections());
        let started = Instant::now();
        let idle = timeout_at(
            tokio::time::Instant::from_std(idle_deadline),
            self.endpoint.wait_idle(),
        )
        .await
        .map_err(|_| H3Error::Timeout("endpoint wait_idle"));
        observe(
            "wait_idle",
            Some((started.elapsed(), idle.is_ok())),
            self.endpoint.open_connections(),
        );
        if idle.is_err() {
            // wait_idle itself does not close a live connection. This is an
            // explicitly failed cleanup path, never a successful graceful close.
            observe(
                "forced_endpoint_close",
                None,
                self.endpoint.open_connections(),
            );
            let started = Instant::now();
            self.endpoint
                .close(0x100_u32.into(), b"endpoint drain timeout");
            observe(
                "forced_endpoint_close",
                Some((started.elapsed(), true)),
                self.endpoint.open_connections(),
            );
        }
        drop(self.endpoint);
        drop(self.endpoint_guard);
        drop(self.listener_guard);
        observe("runtime_drain", None, 0);
        let started = Instant::now();
        let drained = self.runtime.drain().await;
        observe(
            "runtime_drain",
            Some((started.elapsed(), drained.is_ok())),
            0,
        );
        match (idle, drained) {
            (Err(primary), Err(cleanup)) => {
                return Err(H3Error::TerminalCleanup {
                    primary: Box::new(primary),
                    cleanup: Box::new(cleanup.into()),
                });
            }
            (Err(error), Ok(())) => return Err(error),
            (Ok(()), Err(error)) => return Err(error.into()),
            (Ok(()), Ok(())) => {}
        }
        Ok(local_address)
    }
}

/// Immediate rebind check: performs exactly one `UdpSocket::bind` on the same
/// address with no sleep, yield, retry, backoff, or fallback address — proving
/// driver tasks have truly released the socket.
///
/// # Errors
///
/// Returns an I/O error on bind failure (e.g., Windows WSAEADDRINUSE 10048), proving
/// socket ownership has not drained to zero.
pub fn immediate_rebind(local_address: SocketAddr) -> Result<(), H3Error> {
    let rebind = UdpSocket::bind(local_address)?;
    drop(rebind);
    Ok(())
}
