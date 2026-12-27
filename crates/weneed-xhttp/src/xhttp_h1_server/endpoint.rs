// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::{
    Arc, CancellationToken, DEFAULT_MAX_CONNECTIONS, Duration, Error, H1CodecError,
    H1ServerHandler, H1ServerPolicy, HTTP1_ALPN, Handle, Instant, JoinError, JoinHandle, Mutex,
    MutexGuard, ServerConfig, SocketAddr, fmt, io, std_mpsc, thread,
};
#[cfg(any(test, feature = "test-support"))]
use super::H1ServerConnectionDiagnostics;
use super::accept_loop::{H1ServerOwnerContext, h1_server_owner};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum H1ServerLifecycle {
    Active,
    Draining,
    Closed,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum H1ServerConnectionEnd {
    PeerClosed,
    RequestClose,
    ResponseClose,
    RequestLimit,
    IdleTimeout,
    MaxLifetime,
    Draining,
    Cancelled,
    RequestTimeout,
    EarlyClose,
    /// The upload was incomplete or contained bytes past the application terminal.
    IncompleteUpload(io::ErrorKind),
    StreamingAborted,
    TlsHandshake,
    AlpnMismatch,
    Io,
    Framing(H1CodecError),
    InvalidResponse(H1CodecError),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct H1ServerConnectionReport {
    pub(super) end: H1ServerConnectionEnd,
    pub(super) requests: usize,
    pub(super) bytes_read: u64,
    pub(super) bytes_written: u64,
}

impl H1ServerConnectionReport {
    #[must_use]
    pub const fn end(self) -> H1ServerConnectionEnd {
        self.end
    }

    #[must_use]
    pub const fn requests(self) -> usize {
        self.requests
    }

    #[must_use]
    pub const fn bytes_read(self) -> u64 {
        self.bytes_read
    }

    #[must_use]
    pub const fn bytes_written(self) -> u64 {
        self.bytes_written
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct H1ServerSnapshot {
    pub(super) lifecycle: H1ServerLifecycle,
    pub(super) connection_limit: usize,
    pub(super) live_workers: usize,
    pub(super) live_connections: usize,
    pub(super) live_requests: usize,
    pub(super) accepted_connections: u64,
    pub(super) completed_connections: u64,
    pub(super) completed_requests: u64,
    pub(super) peak_connections: usize,
    pub(super) accept_failures: u64,
    pub(super) connection_panics: u64,
    pub(super) forced_aborts: u64,
    pub(super) bytes_read: u64,
    pub(super) bytes_written: u64,
    pub(super) last_end: Option<H1ServerConnectionEnd>,
}

impl H1ServerSnapshot {
    #[must_use]
    pub const fn lifecycle(self) -> H1ServerLifecycle {
        self.lifecycle
    }

    #[must_use]
    pub const fn connection_limit(self) -> usize {
        self.connection_limit
    }

    #[must_use]
    pub const fn live_workers(self) -> usize {
        self.live_workers
    }

    #[must_use]
    pub const fn live_connections(self) -> usize {
        self.live_connections
    }

    #[must_use]
    pub const fn live_requests(self) -> usize {
        self.live_requests
    }

    #[must_use]
    pub const fn accepted_connections(self) -> u64 {
        self.accepted_connections
    }

    #[must_use]
    pub const fn completed_connections(self) -> u64 {
        self.completed_connections
    }

    #[must_use]
    pub const fn completed_requests(self) -> u64 {
        self.completed_requests
    }

    #[must_use]
    pub const fn peak_connections(self) -> usize {
        self.peak_connections
    }

    #[must_use]
    pub const fn accept_failures(self) -> u64 {
        self.accept_failures
    }

    #[must_use]
    pub const fn connection_panics(self) -> u64 {
        self.connection_panics
    }

    #[must_use]
    pub const fn forced_aborts(self) -> u64 {
        self.forced_aborts
    }

    #[must_use]
    pub const fn bytes_read(self) -> u64 {
        self.bytes_read
    }

    #[must_use]
    pub const fn bytes_written(self) -> u64 {
        self.bytes_written
    }

    #[must_use]
    pub const fn last_end(self) -> Option<H1ServerConnectionEnd> {
        self.last_end
    }
}

#[derive(Debug)]
pub(super) struct H1ServerState {
    pub(super) snapshot: H1ServerSnapshot,
    #[cfg(any(test, feature = "test-support"))]
    pub(super) connection_diagnostics: Option<Arc<H1ServerConnectionDiagnostics>>,
}

#[derive(Debug)]
pub(super) struct H1ServerObserver {
    pub(super) state: Mutex<H1ServerState>,
}

impl H1ServerObserver {
    pub(super) fn new(connection_limit: usize) -> Self {
        Self {
            state: Mutex::new(H1ServerState {
                #[cfg(any(test, feature = "test-support"))]
                connection_diagnostics: None,
                snapshot: H1ServerSnapshot {
                    lifecycle: H1ServerLifecycle::Active,
                    connection_limit,
                    live_workers: 1,
                    live_connections: 0,
                    live_requests: 0,
                    accepted_connections: 0,
                    completed_connections: 0,
                    completed_requests: 0,
                    peak_connections: 0,
                    accept_failures: 0,
                    connection_panics: 0,
                    forced_aborts: 0,
                    bytes_read: 0,
                    bytes_written: 0,
                    last_end: None,
                },
            }),
        }
    }

    pub(super) fn lock(&self) -> MutexGuard<'_, H1ServerState> {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    pub(super) fn snapshot(&self) -> H1ServerSnapshot {
        self.lock().snapshot
    }

    pub(super) fn set_lifecycle(&self, lifecycle: H1ServerLifecycle) {
        self.lock().snapshot.lifecycle = lifecycle;
    }

    pub(super) fn open_connection(self: &Arc<Self>) -> H1ServerConnectionGauge {
        let mut state = self.lock();
        state.snapshot.accepted_connections = state.snapshot.accepted_connections.saturating_add(1);
        state.snapshot.live_connections = state.snapshot.live_connections.saturating_add(1);
        state.snapshot.peak_connections = state
            .snapshot
            .peak_connections
            .max(state.snapshot.live_connections);
        H1ServerConnectionGauge {
            observer: Arc::clone(self),
        }
    }

    pub(super) fn open_request(self: &Arc<Self>) -> H1ServerRequestGauge {
        let mut state = self.lock();
        state.snapshot.live_requests = state.snapshot.live_requests.saturating_add(1);
        H1ServerRequestGauge {
            observer: Arc::clone(self),
        }
    }

    pub(super) fn record_connection(&self, report: H1ServerConnectionReport) {
        let mut state = self.lock();
        state.snapshot.completed_connections =
            state.snapshot.completed_connections.saturating_add(1);
        state.snapshot.bytes_read = state.snapshot.bytes_read.saturating_add(report.bytes_read);
        state.snapshot.bytes_written = state
            .snapshot
            .bytes_written
            .saturating_add(report.bytes_written);
        state.snapshot.last_end = Some(report.end);
    }

    pub(super) fn record_join_error(&self, error: &JoinError) {
        let mut state = self.lock();
        if error.is_panic() {
            state.snapshot.connection_panics = state.snapshot.connection_panics.saturating_add(1);
        }
    }

    pub(super) fn record_accept_failure(&self) {
        let mut state = self.lock();
        state.snapshot.accept_failures = state.snapshot.accept_failures.saturating_add(1);
    }

    pub(super) fn record_forced_aborts(&self, count: usize) {
        let mut state = self.lock();
        state.snapshot.forced_aborts = state.snapshot.forced_aborts.saturating_add(count as u64);
    }

    pub(super) fn close(&self) {
        let mut state = self.lock();
        state.snapshot.lifecycle = H1ServerLifecycle::Closed;
        state.snapshot.live_workers = 0;
    }
}

pub(super) struct H1ServerConnectionGauge {
    pub(super) observer: Arc<H1ServerObserver>,
}

impl Drop for H1ServerConnectionGauge {
    fn drop(&mut self) {
        let mut state = self.observer.lock();
        state.snapshot.live_connections = state.snapshot.live_connections.saturating_sub(1);
    }
}

pub(super) struct H1ServerRequestGauge {
    pub(super) observer: Arc<H1ServerObserver>,
}

impl Drop for H1ServerRequestGauge {
    fn drop(&mut self) {
        let mut state = self.observer.lock();
        state.snapshot.live_requests = state.snapshot.live_requests.saturating_sub(1);
        state.snapshot.completed_requests = state.snapshot.completed_requests.saturating_add(1);
    }
}

/// Terminal endpoint shutdown evidence.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct H1ServerEndpointReport {
    pub(super) snapshot: H1ServerSnapshot,
    pub(super) shutdown_duration: Duration,
    pub(super) drain_timed_out: bool,
    pub(super) report_threshold_exceeded: bool,
}

impl H1ServerEndpointReport {
    #[must_use]
    pub const fn snapshot(self) -> H1ServerSnapshot {
        self.snapshot
    }

    #[must_use]
    pub const fn shutdown_duration(self) -> Duration {
        self.shutdown_duration
    }

    #[must_use]
    pub const fn drain_timed_out(self) -> bool {
        self.drain_timed_out
    }

    #[must_use]
    pub const fn report_threshold_exceeded(self) -> bool {
        self.report_threshold_exceeded
    }
}

impl Default for H1ServerEndpointReport {
    fn default() -> Self {
        let observer = H1ServerObserver::new(DEFAULT_MAX_CONNECTIONS);
        observer.close();
        Self {
            snapshot: observer.snapshot(),
            shutdown_duration: Duration::ZERO,
            drain_timed_out: false,
            report_threshold_exceeded: false,
        }
    }
}

#[derive(Clone)]
pub(super) enum H1ServerTransport {
    Plain,
    Tls {
        config: Arc<ServerConfig>,
        handshake_timeout: Duration,
    },
}

/// TCP endpoint owning one current-thread Tokio runtime and every H1
/// connection task spawned on it. It can own plain TCP or ordinary TLS;
/// Reality adapters use [`serve_h1_connection`] after authentication.
pub struct H1ServerEndpoint {
    pub(super) local_address: SocketAddr,
    pub(super) draining: CancellationToken,
    pub(super) forced: CancellationToken,
    pub(super) observer: Arc<H1ServerObserver>,
    pub(super) owner: Option<JoinHandle<H1ServerEndpointReport>>,
}

impl H1ServerEndpoint {
    /// Binds and starts a bounded plain-TCP H1 endpoint.
    ///
    /// # Errors
    ///
    /// Returns thread, runtime, bind, startup-channel, or owner-panic failure.
    pub fn spawn<H>(
        address: SocketAddr,
        handler: H,
        policy: H1ServerPolicy,
    ) -> Result<Self, H1ServerEndpointBuildError>
    where
        H: H1ServerHandler,
    {
        Self::spawn_with_handler_factory_and_transport(
            address,
            move |_, _| handler,
            policy,
            H1ServerTransport::Plain,
        )
    }

    /// Binds and starts a bounded ordinary-TLS H1 endpoint. The server
    /// configuration must advertise HTTP/1.1; a negotiated H2 connection is
    /// rejected before any HTTP bytes reach the handler.
    ///
    /// # Errors
    ///
    /// Returns invalid TLS policy, thread, runtime, bind, startup-channel, or
    /// owner-panic failure.
    pub fn spawn_tls<H>(
        address: SocketAddr,
        handler: H,
        policy: H1ServerPolicy,
        config: Arc<ServerConfig>,
        handshake_timeout: Duration,
    ) -> Result<Self, H1ServerEndpointBuildError>
    where
        H: H1ServerHandler,
    {
        Self::validate_tls_transport(&config, handshake_timeout)?;
        Self::spawn_with_handler_factory_and_transport(
            address,
            move |_, _| handler,
            policy,
            H1ServerTransport::Tls {
                config,
                handshake_timeout,
            },
        )
    }

    /// # Errors
    ///
    /// Returns `H1ServerEndpointBuildError` if validation, state transition, or transport execution fails.
    pub fn spawn_with_handler_factory<F, H>(
        address: SocketAddr,
        handler_factory: F,
        policy: H1ServerPolicy,
    ) -> Result<Self, H1ServerEndpointBuildError>
    where
        F: FnOnce(Handle, CancellationToken) -> H + Send + 'static,
        H: H1ServerHandler,
    {
        Self::spawn_with_handler_factory_and_transport(
            address,
            handler_factory,
            policy,
            H1ServerTransport::Plain,
        )
    }

    /// # Errors
    ///
    /// Returns `H1ServerEndpointBuildError` if validation, state transition, or transport execution fails.
    pub fn spawn_tls_with_handler_factory<F, H>(
        address: SocketAddr,
        handler_factory: F,
        policy: H1ServerPolicy,
        config: Arc<ServerConfig>,
        handshake_timeout: Duration,
    ) -> Result<Self, H1ServerEndpointBuildError>
    where
        F: FnOnce(Handle, CancellationToken) -> H + Send + 'static,
        H: H1ServerHandler,
    {
        Self::validate_tls_transport(&config, handshake_timeout)?;
        Self::spawn_with_handler_factory_and_transport(
            address,
            handler_factory,
            policy,
            H1ServerTransport::Tls {
                config,
                handshake_timeout,
            },
        )
    }

    pub(super) fn validate_tls_transport(
        config: &ServerConfig,
        handshake_timeout: Duration,
    ) -> Result<(), H1ServerEndpointBuildError> {
        if handshake_timeout.is_zero() {
            return Err(H1ServerEndpointBuildError::ZeroTlsHandshakeTimeout);
        }
        if Instant::now().checked_add(handshake_timeout).is_none() {
            return Err(H1ServerEndpointBuildError::TlsHandshakeTimeoutOverflow);
        }
        if !config
            .alpn_protocols
            .iter()
            .any(|protocol| protocol.as_slice() == HTTP1_ALPN)
        {
            return Err(H1ServerEndpointBuildError::TlsMissingHttp1Alpn);
        }
        Ok(())
    }

    pub(super) fn spawn_with_handler_factory_and_transport<F, H>(
        address: SocketAddr,
        handler_factory: F,
        policy: H1ServerPolicy,
        transport: H1ServerTransport,
    ) -> Result<Self, H1ServerEndpointBuildError>
    where
        F: FnOnce(Handle, CancellationToken) -> H + Send + 'static,
        H: H1ServerHandler,
    {
        let draining = CancellationToken::new();
        let forced = CancellationToken::new();
        let observer = Arc::new(H1ServerObserver::new(policy.max_connections));
        let resource_budgets = weneed_platform_net::connection_budget::current_resource_budgets();
        let inbound_budget = resource_budgets
            .as_ref()
            .map(|budgets| budgets.new_inbound_listener_budget());
        let owner_context = H1ServerOwnerContext {
            policy,
            transport,
            draining: draining.clone(),
            forced: forced.clone(),
            observer: Arc::clone(&observer),
            resource_budgets,
            inbound_budget,
        };
        let (startup, ready) = std_mpsc::sync_channel(1);
        let owner = thread::Builder::new()
            .name("weneed-xhttp-h1-server".to_owned())
            .spawn(move || h1_server_owner(address, handler_factory, owner_context, &startup))
            .map_err(H1ServerEndpointBuildError::OwnerThread)?;

        match ready.recv() {
            Ok(Ok(local_address)) => Ok(Self {
                local_address,
                draining,
                forced,
                observer,
                owner: Some(owner),
            }),
            Ok(Err(error)) => {
                let _ = owner.join();
                Err(error)
            }
            Err(_) => match owner.join() {
                Ok(_) => Err(H1ServerEndpointBuildError::StartupChannelClosed),
                Err(payload) => Err(H1ServerEndpointBuildError::OwnerPanicked(panic_message(
                    payload.as_ref(),
                ))),
            },
        }
    }

    #[must_use]
    pub const fn local_address(&self) -> SocketAddr {
        self.local_address
    }

    #[must_use]
    pub fn snapshot(&self) -> H1ServerSnapshot {
        self.observer.snapshot()
    }

    /// Enables value-only terminal observations for subsequently accepted
    /// connections. Attach before exposing the endpoint address to clients.
    /// Existing connections retain their original optional sink.
    #[cfg(any(test, feature = "test-support"))]
    pub fn set_connection_diagnostics(&self, diagnostics: Arc<H1ServerConnectionDiagnostics>) {
        self.observer.lock().connection_diagnostics = Some(diagnostics);
    }

    pub fn begin_draining(&self) {
        self.draining.cancel();
    }

    pub fn force_shutdown(&self) {
        self.draining.cancel();
        self.forced.cancel();
    }

    /// Gracefully drains, escalates within policy, and joins the owner thread.
    ///
    /// # Errors
    ///
    /// Returns a redacted owner-panic failure after the thread is joined.
    pub fn shutdown(mut self) -> Result<H1ServerEndpointReport, H1ServerEndpointShutdownError> {
        self.begin_draining();
        self.join_owner()
    }

    pub(super) fn join_owner(&mut self) -> Result<H1ServerEndpointReport, H1ServerEndpointShutdownError> {
        let Some(owner) = self.owner.take() else {
            return Ok(H1ServerEndpointReport {
                snapshot: self.observer.snapshot(),
                shutdown_duration: Duration::ZERO,
                drain_timed_out: false,
                report_threshold_exceeded: false,
            });
        };
        owner.join().map_err(|payload| {
            H1ServerEndpointShutdownError::OwnerPanicked(panic_message(payload.as_ref()))
        })
    }
}

impl fmt::Debug for H1ServerEndpoint {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("H1ServerEndpoint")
            .field("local_address", &self.local_address)
            .field("snapshot", &self.snapshot())
            .finish_non_exhaustive()
    }
}

impl Drop for H1ServerEndpoint {
    fn drop(&mut self) {
        if self.owner.is_none() {
            return;
        }
        self.draining.cancel();
        self.forced.cancel();
        let _ = self.join_owner();
    }
}

#[derive(Debug)]
pub enum H1ServerEndpointBuildError {
    ZeroTlsHandshakeTimeout,
    TlsHandshakeTimeoutOverflow,
    TlsMissingHttp1Alpn,
    OwnerThread(io::Error),
    Runtime(io::Error),
    Bind(io::Error),
    StartupChannelClosed,
    OwnerPanicked(Box<str>),
}

impl fmt::Display for H1ServerEndpointBuildError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ZeroTlsHandshakeTimeout => {
                formatter.write_str("H1 TLS handshake timeout must be non-zero")
            }
            Self::TlsHandshakeTimeoutOverflow => {
                formatter.write_str("H1 TLS handshake timeout exceeds the monotonic clock range")
            }
            Self::TlsMissingHttp1Alpn => {
                formatter.write_str("H1 TLS server configuration must advertise http/1.1")
            }
            Self::OwnerThread(error) => {
                write!(formatter, "failed to start H1 owner thread: {error}")
            }
            Self::Runtime(error) => write!(formatter, "failed to build H1 runtime: {error}"),
            Self::Bind(error) => write!(formatter, "failed to bind H1 listener: {error}"),
            Self::StartupChannelClosed => formatter.write_str("H1 owner closed during startup"),
            Self::OwnerPanicked(message) => write!(formatter, "H1 owner panicked: {message}"),
        }
    }
}

impl Error for H1ServerEndpointBuildError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::OwnerThread(error) | Self::Runtime(error) | Self::Bind(error) => Some(error),
            Self::ZeroTlsHandshakeTimeout
            | Self::TlsHandshakeTimeoutOverflow
            | Self::TlsMissingHttp1Alpn
            | Self::StartupChannelClosed
            | Self::OwnerPanicked(_) => None,
        }
    }
}

#[derive(Debug, Eq, PartialEq)]
pub enum H1ServerEndpointShutdownError {
    OwnerPanicked(Box<str>),
}

impl fmt::Display for H1ServerEndpointShutdownError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::OwnerPanicked(message) => write!(formatter, "H1 owner panicked: {message}"),
        }
    }
}

impl Error for H1ServerEndpointShutdownError {}

pub(super) fn panic_message(payload: &(dyn std::any::Any + Send)) -> Box<str> {
    if let Some(message) = payload.downcast_ref::<&str>() {
        (*message).into()
    } else if let Some(message) = payload.downcast_ref::<String>() {
        message.clone().into_boxed_str()
    } else {
        "non-string panic payload".into()
    }
}
