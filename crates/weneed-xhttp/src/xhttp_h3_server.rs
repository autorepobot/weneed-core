// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! The shared HTTP/3 listener for the packet harness and config-driven XHTTP.
//!
//! H3 accept uses the existing `xhttp_packet_up_server` request routing.
//! The router shares the [`XhttpPacketApplication`] used by
//! [`XhttpH2ApplicationRouter`] for packet-up admission and session registration.

use std::{
    error::Error,
    fmt,
    net::SocketAddr,
    sync::{Arc, Mutex, atomic::Ordering, mpsc},
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};

use bytes::Bytes;
use http::{HeaderMap, Method, StatusCode};
use weneed_config_adapter::{XhttpMode, XhttpPlan};
pub use weneed_h3_transport::{
    endpoint::H3EndpointOwner,
    task_runtime::{LiveCounts, TrackedRuntime},
};
use weneed_h3_transport::{
    endpoint::{
        NORMAL_SHUTDOWN_BUDGET, STEP_TIMEOUT, immediate_rebind, protocol_drain_deadline,
        protocol_idle_deadline,
    },
    error::H3Error,
    server::{H3AdmissionProgress, H3Request, H3ServerConnection},
    task_runtime::Snapshot,
};

use crate::CancellationToken;
use crate::xhttp_application_request::{
    ExtractedMetadata, MetadataExtractionError, PacketPayloadError,
};
use crate::xhttp_h2_application_router::XhttpH2ApplicationRouter;
use crate::xhttp_packet_application::XhttpPacketApplication;
use crate::xhttp_session_registry::XhttpSessionRegistryPolicy;

#[path = "xhttp_h3_lifecycle.rs"]
mod lifecycle;

#[cfg(feature = "transport-xhttp-h3")]
#[path = "xhttp_h3_core_requests.rs"]
pub mod inbound;

#[cfg(test)]
#[path = "unit_tests/xhttp_h3_error_classification_tests.rs"]
mod error_classification_tests;
pub use lifecycle::{
    H3AdmissionObservation, H3ConnectionCloseObservation, H3LifecycleStage,
    H3RequestFailureObservation, H3RequestFailureScope, H3RequestOperation,
    H3ServerLifecycleSnapshot, XhttpH3PacketEndpointObserver,
};

/// Cloneable H3 packet-up router with a `Send + Sync` registry handle.
#[derive(Clone)]
pub struct XhttpH3PacketApplicationRouter {
    pub application: XhttpPacketApplication,
}

impl XhttpH3PacketApplicationRouter {
    /// Builds an H3 router with the same plan and registry as H2.
    ///
    /// # Errors
    ///
    /// Returns an error if the plan, packet budget or runtime cannot be built.
    pub fn spawn(
        plan: &XhttpPlan,
        cancellation: CancellationToken,
    ) -> Result<Self, XhttpH3ApplicationRouterBuildError> {
        let router = XhttpH2ApplicationRouter::spawn(plan, cancellation)?;
        Ok(Self {
            application: router.application_clone(),
        })
    }

    /// Builds a router with an explicit registry budget enforced at runtime.
    ///
    /// # Errors
    ///
    /// Returns an error if the plan, packet budget or runtime cannot be built.
    pub fn spawn_with_registry_policy(
        plan: &XhttpPlan,
        cancellation: CancellationToken,
        registry_policy: XhttpSessionRegistryPolicy,
    ) -> Result<Self, XhttpH3ApplicationRouterBuildError> {
        let router = XhttpH2ApplicationRouter::spawn_with_registry_policy(
            plan,
            cancellation,
            registry_policy,
        )?;
        Ok(Self {
            application: router.application_clone(),
        })
    }

    /// Number of sessions. Must reach zero at shutdown.
    #[must_use]
    pub fn session_count(&self) -> usize {
        self.application.registry().session_count()
    }

    /// Closes the registry during shutdown.
    pub fn close(&self) {
        self.application.registry().close_all();
    }

    /// Routes a parsed H3 request including headers and the aggregated body.
    pub async fn route(
        &self,
        _method: Method,
        uri: http::Uri,
        headers: HeaderMap,
        body: Vec<u8>,
    ) -> XhttpH3RouterResponse {
        let metadata = match self.metadata(&uri, &headers) {
            Ok(metadata) => metadata,
            Err(status) => return XhttpH3RouterResponse::finite(status, HeaderMap::new()),
        };
        let response_headers = HeaderMap::new();
        if metadata.session_id.is_empty() || metadata.sequence.is_empty() {
            return XhttpH3RouterResponse::finite(StatusCode::BAD_REQUEST, response_headers);
        }
        self.route_packet(&headers, &body, metadata, response_headers, None, None).await
    }

    fn metadata(&self, uri: &http::Uri, headers: &HeaderMap) -> Result<ExtractedMetadata, StatusCode> {
        let metadata = self.application.plan().extract_metadata(uri, headers).map_err(|error| match error {
            MetadataExtractionError::PathMismatch => StatusCode::NOT_FOUND,
            MetadataExtractionError::Malformed => StatusCode::BAD_REQUEST,
        })?;
        if self.application.plan().mode == XhttpMode::PacketUp && metadata.session_id.is_empty() {
            return Err(StatusCode::BAD_REQUEST);
        }
        Ok(metadata)
    }

    async fn route_packet(
        &self,
        headers: &HeaderMap,
        body: &[u8],
        metadata: ExtractedMetadata,
        response_headers: HeaderMap,
        peer: Option<SocketAddr>,
        lifetime: Option<crate::xhttp_h2_packet_backpressure::PacketAdmissionWaitContext<'_>>,
    ) -> XhttpH3RouterResponse {
        let payload = match self.application.plan().finite_packet(headers, body) {
            Ok(payload) => payload,
            Err(PacketPayloadError::Malformed) => {
                return XhttpH3RouterResponse::finite(StatusCode::BAD_REQUEST, response_headers);
            }
            Err(PacketPayloadError::TooLarge) => {
                return XhttpH3RouterResponse::finite(
                    StatusCode::PAYLOAD_TOO_LARGE,
                    response_headers,
                );
            }
            Err(PacketPayloadError::AllocationFailed) => {
                return XhttpH3RouterResponse::finite(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    response_headers,
                );
            }
        };
        let mut response = self
            .application
            .admit_packet_up_with_wait(metadata, payload, response_headers, lifetime, peer)
            .await;
        let turn = response.take_turn();
        let (status, headers, _) = response.into_parts();
        XhttpH3RouterResponse { status, headers, turn }
    }
}

/// Finite response returned by the H3 router.
pub struct XhttpH3RouterResponse {
    status: StatusCode,
    headers: HeaderMap,
    turn: Option<crate::xhttp_packet_up_server::ResponseTurn>,
}

impl XhttpH3RouterResponse {
    fn finite(status: StatusCode, headers: HeaderMap) -> Self {
        Self { status, headers, turn: None }
    }
}

/// H3 application router construction failed.
#[derive(Debug)]
pub enum XhttpH3ApplicationRouterBuildError {
    /// Construction failed in the shared H2 router.
    Router(crate::XhttpH2ApplicationRouterBuildError),
}

impl fmt::Display for XhttpH3ApplicationRouterBuildError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Router(error) => write!(formatter, "H3 application router build failed: {error}"),
        }
    }
}

impl Error for XhttpH3ApplicationRouterBuildError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Router(error) => Some(error),
        }
    }
}

impl From<crate::XhttpH2ApplicationRouterBuildError> for XhttpH3ApplicationRouterBuildError {
    fn from(error: crate::XhttpH2ApplicationRouterBuildError) -> Self {
        Self::Router(error)
    }
}

/// Final report for the H3 packet-up server endpoint.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct XhttpH3PacketEndpointReport {
    live_sessions: usize,
    transport: Snapshot,
    accepted_connections: usize,
    accepted_requests: usize,
    failed_requests: usize,
    failed_connections: usize,
    request_failures_dropped: usize,
    #[cfg(feature = "transport-xhttp-h3")]
    modes: inbound::XhttpH3RequestCounts,
}

impl XhttpH3PacketEndpointReport {
    #[cfg(feature = "transport-xhttp-h3")]
    #[must_use]
    pub fn merge(self, other: Self) -> Self {
        let tail = other.transport;
        let transport = Snapshot {
            endpoints: self.transport.endpoints.saturating_add(tail.endpoints),
            connections: self.transport.connections.saturating_add(tail.connections),
            requests: self.transport.requests.saturating_add(tail.requests),
            tasks: self.transport.tasks.saturating_add(tail.tasks),
            listeners: self.transport.listeners.saturating_add(tail.listeners),
        };
        let modes = inbound::XhttpH3RequestCounts {
            packet_up: self.modes.packet_up.saturating_add(other.modes.packet_up),
            stream_up: self.modes.stream_up.saturating_add(other.modes.stream_up),
            stream_one: self.modes.stream_one.saturating_add(other.modes.stream_one),
            stream_down: self.modes.stream_down.saturating_add(other.modes.stream_down),
        };
        Self {
            live_sessions: self.live_sessions.max(other.live_sessions),
            transport,
            accepted_connections: self.accepted_connections.saturating_add(other.accepted_connections),
            accepted_requests: self.accepted_requests.saturating_add(other.accepted_requests),
            failed_requests: self.failed_requests.saturating_add(other.failed_requests),
            failed_connections: self.failed_connections.saturating_add(other.failed_connections),
            request_failures_dropped: self.request_failures_dropped.saturating_add(other.request_failures_dropped),
            modes,
        }
    }

    /// Live registry sessions. Must reach zero at shutdown.
    #[must_use]
    pub const fn live_sessions(&self) -> usize {
        self.live_sessions
    }

    /// Snapshot of the five transport counters, all zero at shutdown.
    #[must_use]
    pub const fn transport(&self) -> Snapshot {
        self.transport
    }

    #[must_use]
    pub const fn accepted_connections(&self) -> usize {
        self.accepted_connections
    }

    #[must_use]
    pub const fn accepted_requests(&self) -> usize {
        self.accepted_requests
    }

    /// Request work errors retained separately from actual endpoint cleanup.
    #[must_use]
    pub const fn failed_requests(&self) -> usize {
        self.failed_requests
    }

    /// Connections closed after an isolated request work failure.
    #[must_use]
    pub const fn failed_connections(&self) -> usize {
        self.failed_connections
    }

    /// Missing failure metadata; the total failure counters remain complete.
    #[must_use]
    pub const fn request_failures_dropped(&self) -> usize {
        self.request_failures_dropped
    }

    /// Admitted config-driven requests by XHTTP role.
    #[cfg(feature = "transport-xhttp-h3")]
    #[must_use]
    pub const fn request_counts(&self) -> inbound::XhttpH3RequestCounts {
        self.modes
    }
}

/// Serve upload POST and download GET concurrently on one QUIC connection.
pub struct XhttpH3PacketServerEndpoint {
    router: XhttpH3PacketApplicationRouter,
    local_address: SocketAddr,
    stop: CancellationToken,
    terminal: Arc<Mutex<Option<Result<XhttpH3PacketEndpointReport, String>>>>,
    observations: Arc<Mutex<Vec<H3RequestObservation>>>,
    live_quic: Arc<Mutex<Vec<weneed_h3_transport::quinn::Connection>>>,
    observer: XhttpH3PacketEndpointObserver,
    thread: Option<JoinHandle<()>>,
}

/// Debug builds can use about 1 MiB of stack for the aws-lc-rs QUIC TLS
/// handshake with hybrid ML-KEM. Accept and H3 driver frames can push usage
/// past the default 2 MiB and trigger `STATUS_STACK_BUFFER_OVERRUN`. Size the
/// full server stack separately from the 512 KiB ACK worker.
pub const SERVER_THREAD_STACK_BYTES: usize = 8 * 1024 * 1024;

/// Bounds only establishment work, not the lifetime or total of H3 parents.
pub const MAX_PENDING_H3_ADMISSIONS: usize = 32;

struct ServerApplicationPlan {
    plan: XhttpPlan,
}

impl ServerApplicationPlan {
    fn spawn_router(self) -> Result<XhttpH3PacketApplicationRouter, String> {
        XhttpH3PacketApplicationRouter::spawn(&self.plan, CancellationToken::new())
            .map_err(|error| format!("application router build failed: {error}"))
    }
}

impl XhttpH3PacketServerEndpoint {
    /// Binds the address and starts the endpoint with the given XHTTP plan and H3 TLS settings.
    ///
    /// # Errors
    ///
    /// Returns typed TLS, bind, router or thread creation errors.
    pub fn spawn(
        bind: SocketAddr,
        plan: &XhttpPlan,
        server_config: weneed_h3_transport::quinn::ServerConfig,
    ) -> Result<Self, XhttpH3PacketEndpointBuildError> {
        Self::spawn_with_application_plan(
            bind,
            ServerApplicationPlan { plan: plan.clone() },
            server_config,
        )
    }

    fn spawn_with_application_plan(
        bind: SocketAddr,
        plan: ServerApplicationPlan,
        server_config: weneed_h3_transport::quinn::ServerConfig,
    ) -> Result<Self, XhttpH3PacketEndpointBuildError> {
        let (ready_tx, ready_rx) = mpsc::channel();
        let terminal = Arc::new(Mutex::new(None));
        let stop = CancellationToken::new();
        let thread_terminal = Arc::clone(&terminal);
        let thread_stop = stop.clone();
        let observations = Arc::new(Mutex::new(Vec::new()));
        let observer = XhttpH3PacketEndpointObserver::new(
            Arc::new(LiveCounts::default()),
            Arc::clone(&observations),
        );
        let thread_observer = observer.clone();
        let live_quic = Arc::new(Mutex::new(Vec::new()));
        let thread_live_quic = Arc::clone(&live_quic);
        let thread = thread::Builder::new()
            .name("xhttp-h3-server".to_owned())
            .stack_size(SERVER_THREAD_STACK_BYTES)
            .spawn(move || {
                let runtime = match tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                {
                    Ok(runtime) => runtime,
                    Err(error) => {
                        let _ = ready_tx.send(Err(format!("server island build failed: {error}")));
                        return;
                    }
                };
                let result = runtime.block_on(server_main(
                    ready_tx,
                    plan,
                    server_config,
                    thread_stop,
                    bind,
                    thread_observer,
                    thread_live_quic,
                ));
                *thread_terminal
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(result);
            })
            .map_err(XhttpH3PacketEndpointBuildError::Thread)?;
        let ready = ready_rx.recv().map_err(|_| {
            XhttpH3PacketEndpointBuildError::Startup(
                "server startup channel closed before readiness".to_owned(),
            )
        })?;
        let (local_address, router) = ready.map_err(XhttpH3PacketEndpointBuildError::Startup)?;
        Ok(Self {
            router,
            local_address,
            stop,
            terminal,
            observations,
            live_quic,
            observer,
            thread: Some(thread),
        })
    }

    /// Local listening address of the endpoint.
    #[must_use]
    pub const fn local_address(&self) -> SocketAddr {
        self.local_address
    }

    /// Observations outlive the endpoint, including an unsuccessful shutdown.
    #[must_use]
    pub fn observer(&self) -> XhttpH3PacketEndpointObserver {
        self.observer.clone()
    }

    /// Current session count.
    #[must_use]
    pub fn session_count(&self) -> usize {
        self.router.session_count()
    }

    /// Snapshot of observed server requests.
    #[must_use]
    pub fn observations(&self) -> Vec<H3RequestObservation> {
        self.observations
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    /// Close all live QUIC connections immediately. The process interop harness
    /// uses this to simulate parent loss and trigger fenced retries in batch F.
    pub fn close_connections_abrupt(&self, error_code: u32, reason: &[u8]) {
        let live = self
            .live_quic
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        for connection in live.iter() {
            connection.close(error_code.into(), reason);
        }
    }

    /// Stop accepting, close the registry, send GOAWAY and drain connections.
    /// Verify five zero counters and immediate rebinding, then return the final report.
    ///
    /// # Errors
    ///
    /// Returns an error if the server thread panics or shutdown fails.
    pub fn shutdown(
        self,
    ) -> Result<XhttpH3PacketEndpointReport, XhttpH3PacketEndpointShutdownError> {
        self.shutdown_with_deadline(Instant::now() + NORMAL_SHUTDOWN_BUDGET)
    }

    /// Uses the caller's shared absolute normal deadline for every close phase.
    ///
    /// # Errors
    ///
    /// Returns close or budget failure after owned cleanup, never a forced success.
    pub fn shutdown_with_deadline(
        mut self,
        deadline: Instant,
    ) -> Result<XhttpH3PacketEndpointReport, XhttpH3PacketEndpointShutdownError> {
        self.observer.begin_shutdown(deadline);
        self.stop.cancel();
        let Some(thread) = self.thread.take() else {
            return Err(XhttpH3PacketEndpointShutdownError::AlreadyStopped);
        };
        if thread.join().is_err() {
            return Err(XhttpH3PacketEndpointShutdownError::ThreadPanicked);
        }
        let terminal = self
            .terminal
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take();
        match terminal {
            Some(Ok(report)) if Instant::now() <= deadline => Ok(report),
            Some(Ok(_)) => Err(XhttpH3PacketEndpointShutdownError::Terminal(
                "normal shutdown deadline exceeded after cleanup".to_owned(),
            )),
            Some(Err(message)) => Err(XhttpH3PacketEndpointShutdownError::Terminal(message)),
            None => Err(XhttpH3PacketEndpointShutdownError::Terminal(
                "server thread produced no terminal report".to_owned(),
            )),
        }
    }
}

impl Drop for XhttpH3PacketServerEndpoint {
    fn drop(&mut self) {
        if self.thread.is_some() {
            self.observer
                .begin_shutdown(Instant::now() + NORMAL_SHUTDOWN_BUDGET);
            self.stop.cancel();
            if let Some(thread) = self.thread.take() {
                let _ = thread.join();
            }
        }
    }
}

/// H3 endpoint construction failed.
#[derive(Debug)]
pub enum XhttpH3PacketEndpointBuildError {
    /// The server thread could not start.
    Thread(std::io::Error),
    /// TLS setup, binding or router construction failed during startup.
    Startup(String),
}

impl fmt::Display for XhttpH3PacketEndpointBuildError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Thread(error) => write!(formatter, "H3 server thread spawn failed: {error}"),
            Self::Startup(message) => write!(formatter, "H3 server startup failed: {message}"),
        }
    }
}

impl Error for XhttpH3PacketEndpointBuildError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Thread(error) => Some(error),
            Self::Startup(_) => None,
        }
    }
}

/// H3 endpoint shutdown failed.
#[derive(Debug)]
pub enum XhttpH3PacketEndpointShutdownError {
    /// The endpoint was already closed.
    AlreadyStopped,
    /// The server thread panicked.
    ThreadPanicked,
    /// The shutdown sequence failed.
    Terminal(String),
}

impl fmt::Display for XhttpH3PacketEndpointShutdownError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::AlreadyStopped => formatter.write_str("H3 server endpoint is already stopped"),
            Self::ThreadPanicked => formatter.write_str("H3 server thread panicked"),
            Self::Terminal(message) => {
                write!(formatter, "H3 server terminal sequence failed: {message}")
            }
        }
    }
}

impl Error for XhttpH3PacketEndpointShutdownError {}

pub type PerConnectionQuicServerConfig = Arc<
    dyn Fn(
            SocketAddr,
            Option<std::net::IpAddr>,
        ) -> Option<Arc<weneed_h3_transport::quinn::ServerConfig>>
        + Send
        + Sync,
>;

pub type AsyncPerConnectionQuicServerConfig = Arc<
    dyn Fn(
            SocketAddr,
            Option<std::net::IpAddr>,
            Vec<u8>,
        ) -> std::pin::Pin<
            Box<
                dyn std::future::Future<
                        Output = Option<Arc<weneed_h3_transport::quinn::ServerConfig>>,
                    > + Send,
            >,
        > + Send
        + Sync,
>;

pub type H3ClientAdmissionFn = Arc<
    dyn Fn(
            &weneed_h3_transport::quinn::Connection,
        ) -> Result<
            weneed_tls_certs::tls_client_auth::ClientCertificateAdmission,
            weneed_tls_certs::tls_client_auth::ClientCertRejected,
        >
        + Send
        + Sync,
>;

pub struct ServerShared {
    counts: Arc<LiveCounts>,
    router: XhttpH3PacketApplicationRouter,
    stop: CancellationToken,
    accepted_connections: std::sync::atomic::AtomicUsize,
    accepted_requests: std::sync::atomic::AtomicUsize,
    connection_join_failed: std::sync::atomic::AtomicBool,
    observations: Arc<Mutex<Vec<H3RequestObservation>>>,
    live_quic: Arc<Mutex<Vec<weneed_h3_transport::quinn::Connection>>>,
    observer: XhttpH3PacketEndpointObserver,
    per_conn_server_config: Option<PerConnectionQuicServerConfig>,
    per_conn_server_config_async: Option<AsyncPerConnectionQuicServerConfig>,
    client_admission: Option<H3ClientAdmissionFn>,
    access_control: Option<Arc<weneed_config_adapter::InboundAccessControl>>,
    #[cfg(feature = "transport-xhttp-h3")]
    core: Option<inbound::CoreRequests>,
}

impl ServerShared {
    async fn close_registry(&self) -> Result<(), String> {
        let close = || async {
            self.router.close();
            Ok(())
        };
        #[cfg(feature = "transport-xhttp-h3")]
        if let Some(group) = self.core.as_ref().and_then(|core| core.group.as_ref()) {
            return group.registry_closed.get_or_init(close).await.clone();
        }
        close().await
    }

    pub fn new(
        router: XhttpH3PacketApplicationRouter,
        stop: CancellationToken,
        observer: XhttpH3PacketEndpointObserver,
        live_quic: Arc<Mutex<Vec<weneed_h3_transport::quinn::Connection>>>,
        #[cfg(feature = "transport-xhttp-h3")] core: Option<inbound::CoreRequests>,
    ) -> Self {
        Self {
            counts: observer.counts(),
            router,
            stop,
            accepted_connections: std::sync::atomic::AtomicUsize::default(),
            accepted_requests: std::sync::atomic::AtomicUsize::default(),
            connection_join_failed: std::sync::atomic::AtomicBool::default(),
            observations: observer.observation_store(),
            live_quic,
            observer,
            per_conn_server_config: None,
            per_conn_server_config_async: None,
            client_admission: None,
            access_control: None,
            #[cfg(feature = "transport-xhttp-h3")]
            core,
        }
    }

    #[must_use]
    pub fn with_per_connection_server_config(
        mut self,
        builder: Option<PerConnectionQuicServerConfig>,
    ) -> Self {
        self.per_conn_server_config = builder;
        self
    }

    #[must_use]
    pub fn with_per_connection_server_config_async(
        mut self,
        builder: Option<AsyncPerConnectionQuicServerConfig>,
    ) -> Self {
        self.per_conn_server_config_async = builder;
        self
    }

    #[must_use]
    pub fn with_client_admission(mut self, admission: Option<H3ClientAdmissionFn>) -> Self {
        self.client_admission = admission;
        self
    }

    #[must_use]
    pub fn with_access_control(
        mut self,
        access_control: Option<Arc<weneed_config_adapter::InboundAccessControl>>,
    ) -> Self {
        self.access_control = access_control;
        self
    }

    fn max_connections(&self) -> usize {
        #[cfg(not(feature = "transport-xhttp-h3"))]
        let _ = self;
        #[cfg(feature = "transport-xhttp-h3")]
        if let Some(core) = &self.core {
            return core.max_connections;
        }
        usize::MAX
    }

    fn max_pending_admissions(&self) -> usize {
        #[cfg(not(feature = "transport-xhttp-h3"))]
        let _ = self;
        #[cfg(feature = "transport-xhttp-h3")]
        if let Some(core) = &self.core {
            return core.max_pending_admissions;
        }
        MAX_PENDING_H3_ADMISSIONS
    }

    fn admission_pool(&self) -> (Arc<tokio::sync::Semaphore>, bool) {
        #[cfg(feature = "transport-xhttp-h3")]
        if let Some(group) = self.core.as_ref().and_then(|core| core.group.as_ref()) {
            return (Arc::clone(&group.admissions), true);
        }
        (Arc::new(tokio::sync::Semaphore::new(self.max_pending_admissions())), false)
    }

    fn max_requests_per_connection(&self) -> usize {
        #[cfg(not(feature = "transport-xhttp-h3"))]
        let _ = self;
        #[cfg(feature = "transport-xhttp-h3")]
        if let Some(core) = &self.core {
            return core.max_requests_per_connection;
        }
        usize::MAX
    }

    fn admission_limits(&self) -> (Option<u64>, Option<Duration>) {
        #[cfg(not(feature = "transport-xhttp-h3"))]
        let _ = self;
        #[cfg(feature = "transport-xhttp-h3")]
        if let Some(core) = &self.core {
            return (Some(core.header_limit), Some(core.establishment_timeout));
        }
        (None, None)
    }
}

struct RequestCompletion(XhttpH3PacketEndpointObserver);

impl Drop for RequestCompletion {
    fn drop(&mut self) {
        self.0.completed_request();
    }
}

struct ConnectionCompletion {
    observer: XhttpH3PacketEndpointObserver,
    live_quic: Arc<Mutex<Vec<weneed_h3_transport::quinn::Connection>>>,
    identity: usize,
}

impl Drop for ConnectionCompletion {
    fn drop(&mut self) {
        self.live_quic
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .retain(|candidate| candidate.stable_id() != self.identity);
        self.observer.completed_connection();
    }
}

/// Observed request method, URI and session metadata.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct H3RequestObservation {
    request_index: usize,
    connection_generation: usize,
    connection_id: usize,
    remote_address: SocketAddr,
    stream_id: u64,
    session_id: Option<String>,
    sequence: Option<String>,
    role: &'static str,
    method: String,
    uri: String,
    sequence_present: bool,
}

impl H3RequestObservation {
    /// Monotonic endpoint-local identity, independent of pointer reuse and log caps.
    #[must_use]
    pub const fn request_index(&self) -> usize {
        self.request_index
    }

    /// Endpoint-local ordinal captured from the existing accepted-connection
    /// counter. Unlike the raw Quinn allocation ID, it identifies this accepted
    /// parent in retained observations after that allocation is retired.
    #[must_use]
    pub const fn connection_generation(&self) -> usize {
        self.connection_generation
    }

    /// Raw Quinn stable ID, fixed only for the lifetime of its connection.
    #[must_use]
    pub const fn connection_id(&self) -> usize {
        self.connection_id
    }

    #[must_use]
    pub const fn remote_address(&self) -> SocketAddr {
        self.remote_address
    }

    #[must_use]
    pub const fn stream_id(&self) -> u64 {
        self.stream_id
    }

    #[must_use]
    pub fn session_id(&self) -> Option<&str> {
        self.session_id.as_deref()
    }

    #[must_use]
    pub fn sequence(&self) -> Option<&str> {
        self.sequence.as_deref()
    }

    #[must_use]
    pub const fn role(&self) -> &'static str {
        self.role
    }

    #[must_use]
    pub fn method(&self) -> &str {
        &self.method
    }

    #[must_use]
    pub fn uri(&self) -> &str {
        &self.uri
    }

    #[must_use]
    pub const fn sequence_present(&self) -> bool {
        self.sequence_present
    }
}

/// Stop recording when the bounded observation buffer fills.
const OBSERVATION_CAP: usize = 4096;

fn observe_request(
    request: &H3Request,
    request_index: usize,
    connection_generation: usize,
    connection: &weneed_h3_transport::quinn::Connection,
    shared: &ServerShared,
) -> H3RequestObservation {
    let head = request.request();
    let headers = head.headers();
    let method = head.method();
    let uri = head.uri();
    let metadata = shared
        .router
        .application
        .plan()
        .extract_metadata(uri, headers)
        .ok();
    let role = if metadata
        .as_ref()
        .is_some_and(|metadata| !metadata.sequence.is_empty())
    {
        "packet"
    } else if *method == Method::GET
        && metadata
            .as_ref()
            .is_some_and(|metadata| !metadata.session_id.is_empty())
    {
        "stream_down"
    } else {
        "other"
    };
    H3RequestObservation {
        request_index,
        connection_generation,
        connection_id: connection.stable_id(),
        remote_address: connection.remote_address(),
        stream_id: request.stream_id(),
        session_id: metadata
            .as_ref()
            .map(|metadata| metadata.session_id.clone()),
        sequence: metadata.as_ref().map(|metadata| metadata.sequence.clone()),
        role,
        method: method.to_string(),
        uri: uri.to_string(),
        sequence_present: uri
            .path()
            .rsplit('/')
            .next()
            .is_some_and(|last| last.bytes().all(|byte| byte.is_ascii_digit()) && !last.is_empty()),
    }
}

async fn server_main(
    ready_tx: mpsc::Sender<Result<(SocketAddr, XhttpH3PacketApplicationRouter), String>>,
    plan: ServerApplicationPlan,
    server_config: weneed_h3_transport::quinn::ServerConfig,
    stop: CancellationToken,
    bind: SocketAddr,
    observer: XhttpH3PacketEndpointObserver,
    live_quic: Arc<Mutex<Vec<weneed_h3_transport::quinn::Connection>>>,
) -> Result<XhttpH3PacketEndpointReport, String> {
    let counts = observer.counts();
    let tracked = Arc::new(TrackedRuntime::new(Arc::clone(&counts.tasks)));
    let socket = std::net::UdpSocket::bind(bind)
        .map_err(|error| format!("server UDP bind failed: {error}"))?;
    tune_server_udp_socket(&socket, &observer);
    let owner = H3EndpointOwner::server_with_socket(socket, server_config, &counts, &tracked)
        .map_err(|error| format!("server endpoint build failed: {error}"))?;
    let local_address = owner
        .local_addr()
        .map_err(|error| format!("server local address failed: {error}"))?;
    let router = plan.spawn_router()?;
    let shared = Arc::new(ServerShared::new(
        router.clone(),
        stop.clone(),
        observer,
        live_quic,
        #[cfg(feature = "transport-xhttp-h3")]
        None,
    ));
    let _ = ready_tx.send(Ok((local_address, router)));
    let (report, result) = serve_endpoint(owner, shared, &tracked, local_address, &stop, None, None).await;
    result.map(|()| report)
}

pub async fn serve_endpoint(
    owner: H3EndpointOwner,
    shared: Arc<ServerShared>,
    tracked: &TrackedRuntime,
    local_address: SocketAddr,
    stop_accept: &CancellationToken,
    protocol_shutdown_budget: Option<std::time::Duration>,
    admission_stop: Option<&CancellationToken>,
) -> (XhttpH3PacketEndpointReport, Result<(), String>) {
    let observer = &shared.observer;
    // Drain buffered events before closing the transport.
    // 1. Stop accepting connections.
    // 2. Send GOAWAY on live connections and stop admitting requests.
    // 3. Close the registry. Sinks finish or close and pumps drain buffered events.
    // 4. Join connection tasks after QUIC delivers the buffered stream data.
    // 5. Drain the endpoint, rebind and verify all five counters are zero.
    let mut connections = tokio::task::JoinSet::new();
    let run = run_accept_loop(
        &owner, Arc::clone(&shared), &mut connections, stop_accept, admission_stop,
    ).await;
    if let Some(budget) = protocol_shutdown_budget {
        observer.begin_protocol_shutdown(Instant::now() + budget);
    }
    shared.stop.cancel();
    owner.endpoint().set_server_config(None);
    observer.finish_stage("stop_accept", None, run.is_ok());
    observer.start_stage("registry_close", None);
    let registry_close = terminal_step(
        "server registry close",
        observer,
        shared.close_registry(),
    )
    .await
    .map_err(|error| error.to_string())
    .and_then(std::convert::identity);
    observer.finish_stage("registry_close", None, registry_close.is_ok());
    if registry_close.is_err() {
        shared.router.close();
    }
    observer.start_stage("connection_join", None);
    let mut connection_error = None;
    while let Some(result) = connections.join_next().await {
        if result.is_err() {
            shared.connection_join_failed.store(true, Ordering::Release);
        }
        let result = result
            .map_err(|error| format!("server connection task join failed: {error}"))
            .and_then(std::convert::identity);
        if let Err(error) = result {
            connection_error.get_or_insert(error);
        }
    }
    observer.finish_stage(
        "connection_join",
        None,
        !shared.connection_join_failed.load(Ordering::Acquire),
    );
    let idle_deadline = server_idle_deadline(
        &owner,
        observer,
        run.is_ok() && registry_close.is_ok() && connection_error.is_none(),
    );
    let drained = owner
        .close_and_drain_until(idle_deadline, |stage, completed, connections| {
            if stage == "wait_idle" {
                observer.internal_connections(completed.is_none(), connections);
            }
            if let Some((_, succeeded)) = completed {
                observer.finish_stage(stage, None, succeeded);
            } else {
                observer.start_stage(stage, None);
            }
        })
        .await;
    observer.terminal(shared.router.session_count());
    let rebound = if shared.counts.snapshot().tasks != 0 {
        Err("server terminal cleanup left owned transport tasks".to_owned())
    } else if protocol_shutdown_budget.is_some() {
        // The host may already be rebinding after the transport releases the
        // socket. Only the standalone harness performs an extra bind itself.
        Ok(())
    } else {
        observer.start_stage("rebind", None);
        let result = immediate_rebind(local_address);
        observer.finish_stage("rebind", None, result.is_ok());
        result.map_err(|error| format!("server immediate rebind failed: {error}"))
    };
    observer.terminal(shared.router.session_count());
    let snapshot = shared.counts.snapshot();
    tracked.print_diagnostics("server_terminal");
    let report = endpoint_report(&shared, observer, snapshot);
    let result = run
        .and(registry_close)
        .and(connection_error.map_or(Ok(()), Err))
        .and(drained.map_err(|error| format!("server terminal drain failed: {error}")))
        .and(rebound);
    (report, result)
}

fn endpoint_report(
    shared: &ServerShared,
    observer: &XhttpH3PacketEndpointObserver,
    transport: Snapshot,
) -> XhttpH3PacketEndpointReport {
    let lifecycle = observer.snapshot();
    XhttpH3PacketEndpointReport {
        live_sessions: shared.router.session_count(),
        transport,
        accepted_connections: shared.accepted_connections.load(Ordering::Acquire),
        accepted_requests: shared.accepted_requests.load(Ordering::Acquire),
        failed_requests: lifecycle.failed_requests,
        failed_connections: lifecycle.failed_connections,
        request_failures_dropped: lifecycle.request_failures_dropped,
        #[cfg(feature = "transport-xhttp-h3")]
        modes: shared.core.as_ref().map_or_else(Default::default, inbound::CoreRequests::counts),
    }
}

pub fn tune_server_udp_socket(
    socket: &std::net::UdpSocket,
    observer: &XhttpH3PacketEndpointObserver,
) {
    // One server socket receives all QUIC parents. Use the bounded 2 MiB
    // queue requested by the pinned Quinn performance tool, not a per-parent
    // allocation. Preserve a larger existing queue and record platform clamps.
    const RECEIVE_BUFFER_MINIMUM: usize = 2 * 1024 * 1024;
    let reference = socket2::SockRef::from(socket);
    let before = reference.recv_buffer_size().ok();
    let mut error = None;
    if before.is_none_or(|bytes| bytes < RECEIVE_BUFFER_MINIMUM) {
        error = reference
            .set_recv_buffer_size(RECEIVE_BUFFER_MINIMUM)
            .err()
            .map(|error| format!("receive buffer request: {error}"));
    }
    let actual = match reference.recv_buffer_size() {
        Ok(bytes) => Some(bytes),
        Err(read_error) => {
            error = Some(format!(
                "{error:?}; receive buffer observation: {read_error}"
            ));
            None
        }
    };
    observer.udp_receive_buffer(before, RECEIVE_BUFFER_MINIMUM, actual, error);
}

fn server_idle_deadline(
    owner: &H3EndpointOwner,
    observer: &XhttpH3PacketEndpointObserver,
    owned_shutdown_ok: bool,
) -> Instant {
    let snapshot = observer.snapshot();
    let quic_stats = owner.endpoint().stats();
    observer.accepted_handshakes(quic_stats.accepted_handshakes);
    let coverage_complete = owned_shutdown_ok
        && snapshot.completed_connections == snapshot.accepted_connections
        && snapshot.observed_closed_connections == snapshot.accepted_connections
        && u64::try_from(snapshot.accepted_connections).ok()
            == Some(quic_stats.accepted_handshakes)
        && quic_stats.outgoing_handshakes == 0;
    let known_close_deadline = coverage_complete
        .then(|| observer.close_deadline())
        .flatten();
    let idle_deadline = observer.protocol_deadline().map_or_else(
        || protocol_drain_deadline(known_close_deadline, Instant::now() + STEP_TIMEOUT),
        |deadline| protocol_idle_deadline(known_close_deadline, deadline),
    );
    observer.idle_budget(coverage_complete, idle_deadline);
    idle_deadline
}

async fn run_accept_loop(
    owner: &H3EndpointOwner,
    shared: Arc<ServerShared>,
    connections: &mut tokio::task::JoinSet<Result<(), String>>,
    stop_accept: &CancellationToken,
    admission_stop: Option<&CancellationToken>,
) -> Result<(), String> {
    let mut admission_id = 0;
    let (permits, after_socket) = shared.admission_pool();
    'admission: loop {
        admission_id += 1;
        let accepted = {
            let admission =
                next_pending_incoming(owner, Arc::clone(&permits), &shared.observer, admission_id, after_socket);
            tokio::pin!(admission);
            loop {
                tokio::select! {
                    biased;
                    () = stop_accept.cancelled() => {
                        shared.observer.admission_cancelled(
                            admission_id,
                            owner.endpoint().stats().accepted_handshakes,
                        );
                        return Ok(());
                    },
                    () = async {
                        match admission_stop {
                            Some(stop) => stop.cancelled().await,
                            None => std::future::pending().await,
                        }
                    } => {
                        shared.observer.admission_cancelled(
                            admission_id,
                            owner.endpoint().stats().accepted_handshakes,
                        );
                        break 'admission;
                    }
                    joined = connections.join_next(), if !connections.is_empty() => {
                        if let Some(result) = joined {
                            if result.is_err() {
                                shared.connection_join_failed.store(true, Ordering::Release);
                            }
                            let result = result
                                .map_err(|error| format!("server connection task join failed: {error}"))
                                .and_then(std::convert::identity);
                            if let Err(error) = result {
                                shared.observer.admission_cancelled(
                                    admission_id,
                                    owner.endpoint().stats().accepted_handshakes,
                                );
                                return Err(error);
                            }
                        }
                        // Preserve both the permit wait and Incoming admission.
                    }
                    accepted = &mut admission, if connections.len() < shared.max_connections() => break accepted,
                }
            }
        };
        match accepted {
            Ok((incoming, permit)) => {
                let pending = PendingAdmission::new(
                    admission_id,
                    permit,
                    owner.endpoint().clone(),
                    shared.observer.clone(),
                );
                let task_guard =
                    weneed_h3_transport::task_runtime::LiveCounts::guard(&shared.counts.tasks);
                connections.spawn(run_pending_admission(
                    incoming,
                    pending,
                    Arc::clone(&shared),
                    task_guard,
                ));
            }
            // Batch E isolates handshake, ALPN and session setup failures to their connection.
            // Keep accepting other connections and propagate only endpoint failures.
            Err(H3Error::Connection(_) | H3Error::H3Connection(_) | H3Error::Timeout(_)) => {}
            Err(error) => return Err(format!("server accept failed: {error}")),
        }
    }
    // Turn off new QUIC parents; do not run GOAWAY/registry shutdown until the session stop.
    owner.endpoint().set_server_config(None);
    stop_accept.cancelled().await;
    Ok(())
}

fn listener_admission_progress(
    owner: &H3EndpointOwner,
    observer: &XhttpH3PacketEndpointObserver,
    admission_id: usize,
    stage: &'static str,
    result: Option<Result<(), String>>,
) {
    observer.admission_progress(
        admission_id,
        H3AdmissionProgress {
            stage,
            remote_address: None,
            connection_id: None,
            result,
        },
        owner.endpoint().stats().accepted_handshakes,
    );
}

async fn next_pending_incoming(
    owner: &H3EndpointOwner,
    permits: Arc<tokio::sync::Semaphore>,
    observer: &XhttpH3PacketEndpointObserver,
    admission_id: usize,
    after_socket: bool,
) -> Result<
    (
        weneed_h3_transport::quinn::Incoming,
        tokio::sync::OwnedSemaphorePermit,
    ),
    H3Error,
> {
    let reserve = reserve_pending_admission(owner, permits, observer, admission_id);
    let accept = wait_for_incoming(owner, observer, admission_id);
    // Idle sockets do not hold capacity in a shared listener group.
    if after_socket {
        let incoming = accept.await?;
        Ok((incoming, reserve.await?))
    } else {
        let permit = reserve.await?;
        Ok((accept.await?, permit))
    }
}

async fn reserve_pending_admission(
    owner: &H3EndpointOwner,
    permits: Arc<tokio::sync::Semaphore>,
    observer: &XhttpH3PacketEndpointObserver,
    admission_id: usize,
) -> Result<tokio::sync::OwnedSemaphorePermit, H3Error> {
    listener_admission_progress(owner, observer, admission_id, "admission_capacity", None);
    // Capacity waits are cancelled by the outer stop select. The existing
    // ten-second socket-admission budget still wraps only Endpoint::accept.
    let permit = permits
        .acquire_owned()
        .await
        .map_err(|error| H3Error::Protocol(format!("server admission capacity closed: {error}")));
    listener_admission_progress(
        owner,
        observer,
        admission_id,
        "admission_capacity",
        Some(
            permit
                .as_ref()
                .map(|_| ())
                .map_err(|error| format!("{error:?}")),
        ),
    );
    permit
}

async fn wait_for_incoming(
    owner: &H3EndpointOwner,
    observer: &XhttpH3PacketEndpointObserver,
    admission_id: usize,
) -> Result<weneed_h3_transport::quinn::Incoming, H3Error> {
    listener_admission_progress(owner, observer, admission_id, "incoming", None);
    let incoming = weneed_h3_transport::endpoint::bounded(
        "server connection admission",
        owner.endpoint().accept(),
    )
    .await
    .and_then(|incoming| {
        incoming
            .ok_or_else(|| H3Error::Protocol("server endpoint closed before admission".to_owned()))
    });
    listener_admission_progress(
        owner,
        observer,
        admission_id,
        "incoming",
        Some(
            incoming
                .as_ref()
                .map(|_| ())
                .map_err(|error| format!("{error:?}")),
        ),
    );
    incoming
}

struct PendingAdmission {
    id: usize,
    _permit: tokio::sync::OwnedSemaphorePermit,
    endpoint: weneed_h3_transport::quinn::Endpoint,
    observer: XhttpH3PacketEndpointObserver,
}

impl PendingAdmission {
    fn new(
        id: usize,
        permit: tokio::sync::OwnedSemaphorePermit,
        endpoint: weneed_h3_transport::quinn::Endpoint,
        observer: XhttpH3PacketEndpointObserver,
    ) -> Self {
        observer.admission_task_started();
        Self {
            id,
            _permit: permit,
            endpoint,
            observer,
        }
    }
}

impl Drop for PendingAdmission {
    fn drop(&mut self) {
        self.observer
            .admission_task_finished(self.id, self.endpoint.stats().accepted_handshakes);
    }
}

#[allow(
    clippy::too_many_lines,
    reason = "Keep QUIC incoming handshake, listener/memory/outer-budget admission, and H3 connection handoff together"
)]
async fn run_pending_admission(
    incoming: weneed_h3_transport::quinn::Incoming,
    pending: PendingAdmission,
    shared: Arc<ServerShared>,
    task_guard: weneed_h3_transport::task_runtime::LiveGuard,
) -> Result<(), String> {
    let accepted = {
        let (header_limit, establishment_timeout) = shared.admission_limits();
        let remote_address = incoming.remote_address();
        let local_ip = incoming.local_ip().map(|ip| ip.to_canonical());
        let orig_dst_cid = incoming.orig_dst_cid().to_vec();
        let admission = async {
            let per_conn_cfg = if let Some(builder) = shared.per_conn_server_config_async.as_ref() {
                builder(remote_address, local_ip, orig_dst_cid).await
            } else if let Some(builder) = shared.per_conn_server_config.as_ref() {
                builder(remote_address, local_ip)
            } else {
                None
            };
            if let Some(per_conn_cfg) = per_conn_cfg {
                let connecting = incoming
                    .accept_with(per_conn_cfg)
                    .map_err(weneed_h3_transport::error::H3Error::Connection)?;
                H3ServerConnection::accept_connecting_with_limits(
                    connecting,
                    remote_address,
                    &shared.counts,
                    header_limit,
                    establishment_timeout,
                    |progress| {
                        shared.observer.admission_progress(
                            pending.id,
                            progress,
                            pending.endpoint.stats().accepted_handshakes,
                        );
                    },
                )
                .await
            } else {
                H3ServerConnection::accept_incoming_with_limits(
                    incoming,
                    &shared.counts,
                    header_limit,
                    establishment_timeout,
                    |progress| {
                        shared.observer.admission_progress(
                            pending.id,
                            progress,
                            pending.endpoint.stats().accepted_handshakes,
                        );
                    },
                )
                .await
            }
        };
        tokio::pin!(admission);
        tokio::select! {
            biased;
            () = shared.stop.cancelled() => None,
            accepted = &mut admission => Some(accepted),
        }
    };
    // First drop the pending handshake/setup future, then release its permit
    // and diagnostic Endpoint clone on success, error, or normal cancellation.
    drop(pending);
    match accepted {
        None => Ok(()),
        Some(Ok(connection)) => {
            #[cfg(feature = "transport-xhttp-h3")]
            let _connection_permit = if let Some(group) = shared.core.as_ref().and_then(|core| core.group.as_ref()) {
                let Ok(permit) = Arc::clone(&group.connections).try_acquire_owned() else {
                    connection.close_abrupt(0x107, b"listener capacity reached");
                    return Ok(());
                };
                Some(permit)
            } else {
                None
            };
            #[cfg(feature = "transport-xhttp-h3")]
            let _memory_guard = if let Some((budget, cost)) = shared
                .core
                .as_ref()
                .and_then(|core| core.memory_budget.as_ref())
            {
                let listener = shared.core.as_ref().and_then(|core| core.listener_budget.as_deref());
                let Some(guard) = budget.admit_inbound(*cost, "xhttp-h3", listener) else {
                    connection.close_abrupt(0x107, b"quic memory limit reached");
                    return Ok(());
                };
                Some(guard)
            } else {
                None
            };
            #[cfg(feature = "transport-xhttp-h3")]
            let outer_permit = if let Some((local_addr, budgets, listener_budget)) =
                shared.core.as_ref().and_then(|core| {
                    core.resource_budgets
                        .as_ref()
                        .zip(core.listener_budget.as_ref())
                        .map(|(budgets, listener_budget)| (core.local_addr, budgets, listener_budget))
                })
            {
                let eff_ip = weneed_stream_transport::proxy_protocol::effective_udp_peer_ip(
                    local_addr,
                    connection.quic_handle().remote_address(),
                );
                let Some(permit) = budgets.admit_outer_inbound(listener_budget, eff_ip) else {
                    connection.close_abrupt(0x107, b"connection limit reached");
                    return Ok(());
                };
                Some(permit)
            } else {
                None
            };
            #[cfg(feature = "transport-xhttp-h3")]
            if let Some(core) = &shared.core {
                core.connection_accepted();
            }
            let connection_generation = shared.accepted_connections.fetch_add(1, Ordering::AcqRel);
            shared
                .live_quic
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .push(connection.quic_handle());
            shared.observer.accepted_connection();
            // A concurrent stop must still enter the original connection
            // terminal path, including its completion guard and GOAWAY drain.
            run_connection(
                connection,
                shared,
                task_guard,
                connection_generation,
                #[cfg(feature = "transport-xhttp-h3")]
                outer_permit,
            )
            .await
        }
        Some(Err(H3Error::Connection(_) | H3Error::H3Connection(_) | H3Error::Timeout(_))) => {
            Ok(())
        }
        Some(Err(error)) => Err(format!("server accept failed: {error}")),
    }
}

async fn terminal_step<F: std::future::Future>(
    name: &'static str,
    observer: &XhttpH3PacketEndpointObserver,
    future: F,
) -> Result<F::Output, H3Error> {
    let now = Instant::now();
    let ordinary = now + STEP_TIMEOUT;
    let deadline = observer.protocol_deadline().map_or(ordinary, |deadline| deadline.min(ordinary));
    tokio::time::timeout_at(tokio::time::Instant::from_std(deadline), future)
        .await
        .map_err(|_| H3Error::Timeout(name))
}

type RequestTaskResult = Result<(), Arc<H3RequestFailureObservation>>;
type RequestTasks = tokio::task::JoinSet<RequestTaskResult>;

#[derive(Default)]
struct ConnectionWork {
    failed: bool,
    join_failed: bool,
    fatal: Option<String>,
}

impl ConnectionWork {
    fn close_failed_connection(
        &mut self,
        shared: &ServerShared,
        quic: &weneed_h3_transport::quinn::Connection,
    ) {
        if self.failed {
            return;
        }
        self.failed = true;
        shared.observer.connection_failed();
        let connection_id = Some(quic.stable_id());
        shared
            .observer
            .start_stage("connection_failure_close", connection_id);
        if quic.close_reason().is_none() {
            quic.close(0x102_u32.into(), b"server request work failed");
        }
        shared.observer.finish_stage(
            "connection_failure_close",
            connection_id,
            quic.close_reason().is_some(),
        );
    }

    fn joined_request(
        &mut self,
        joined: Result<RequestTaskResult, tokio::task::JoinError>,
        shared: &ServerShared,
        quic: &weneed_h3_transport::quinn::Connection,
    ) {
        match joined {
            Ok(Ok(())) => {}
            Ok(Err(failure)) if failure.scope == H3RequestFailureScope::Request => {
                // The typed failure was retained and its stream reset before
                // this join. Physical connection termination remains owned by
                // the connection driver; this request cannot prove it healthy.
            }
            Ok(Err(failure)) => {
                if failure.scope == H3RequestFailureScope::Endpoint {
                    self.fatal.get_or_insert_with(|| {
                        format!("server {:?} failed: {}", failure.operation, failure.error)
                    });
                }
                // The exact request failure was recorded before its owner was
                // dropped. Close only this QUIC connection and wake its siblings.
                self.close_failed_connection(shared, quic);
            }
            Err(error) => {
                self.join_failed = true;
                self.fatal
                    .get_or_insert_with(|| format!("server request task join failed: {error}"));
                self.close_failed_connection(shared, quic);
            }
        }
    }
}

enum H3RecvOutcome<R> {
    Request(R),
    MtlsInvalidated(weneed_tls_certs::tls_client_auth::ClientAuthStatus),
    Stop,
}

struct H3ConnectionAdmission<'a> {
    connection: &'a mut H3ServerConnection,
    shared: &'a Arc<ServerShared>,
    connection_generation: usize,
    quic: &'a weneed_h3_transport::quinn::Connection,
    requests: &'a mut RequestTasks,
    work: &'a mut ConnectionWork,
    mtls_admission: Option<&'a weneed_tls_certs::tls_client_auth::ClientCertificateAdmission>,
    #[cfg(feature = "transport-xhttp-h3")]
    outer_permit: Option<weneed_platform_net::connection_budget::InboundSessionPermit>,
}

#[allow(
    clippy::too_many_lines,
    reason = "Keep H3 connection request admission, mTLS drain, and GOAWAY transitions in one loop"
)]
async fn admit_connection_requests(admission: H3ConnectionAdmission<'_>) -> bool {
    let H3ConnectionAdmission {
        connection,
        shared,
        connection_generation,
        quic,
        requests,
        work,
        mtls_admission,
        #[cfg(feature = "transport-xhttp-h3")]
        mut outer_permit,
    } = admission;
    let max_requests = shared.max_requests_per_connection();
    let mtls_monitoring = mtls_admission
        .is_some_and(weneed_tls_certs::tls_client_auth::ClientCertificateAdmission::needs_monitoring);
    let mut mtls_draining = false;
    let mut goaway_sent = false;
    let mtls_drain_cap = weneed_tls_certs::tls_client_auth::mtls_drain_timeout(None);
    let mtls_drain_timer = tokio::time::sleep(Duration::ZERO);
    tokio::pin!(mtls_drain_timer);
    let mtls_wait_adm = mtls_admission.cloned();
    let mtls_wait = async move {
        match mtls_wait_adm {
            Some(adm) if adm.needs_monitoring() => adm.wait_invalidated().await,
            _ => {
                std::future::pending::<weneed_tls_certs::tls_client_auth::ClientAuthStatus>().await
            }
        }
    };
    tokio::pin!(mtls_wait);
    loop {
        while requests.len() >= max_requests {
            tokio::select! {
                biased;
                () = shared.stop.cancelled() => return goaway_sent,
                () = &mut mtls_drain_timer, if mtls_draining => {
                    requests.abort_all();
                    return goaway_sent;
                }
                mtls_status = &mut mtls_wait, if mtls_monitoring && !mtls_draining => {
                    mtls_draining = true;
                    goaway_sent = true;
                    let _ = terminal_step("server GOAWAY", &shared.observer, connection.send_goaway()).await;
                    if matches!(
                        mtls_status,
                        weneed_tls_certs::tls_client_auth::ClientAuthStatus::GenerationRotated {
                            still_verified: false
                        }
                    ) {
                        requests.abort_all();
                        connection.close_abrupt(0x10c, b"client certificate revoked");
                        work.failed = true;
                        return goaway_sent;
                    }
                    mtls_drain_timer
                        .as_mut()
                        .reset(tokio::time::Instant::now() + mtls_drain_cap);
                }
                joined = requests.join_next() => {
                    if let Some(result) = joined {
                        work.joined_request(result, shared, quic);
                        if work.failed { return goaway_sent; }
                    }
                    if mtls_draining && requests.is_empty() {
                        return goaway_sent;
                    }
                }
            }
        }
        let outcome = {
            let receive = connection.recv_request_observed(&shared.counts, || {
                shared.observer.request_resolver_started();
            });
            tokio::pin!(receive);
            loop {
                tokio::select! {
                    biased;
                    () = shared.stop.cancelled() => break H3RecvOutcome::Stop,
                    () = &mut mtls_drain_timer, if mtls_draining => {
                        requests.abort_all();
                        break H3RecvOutcome::Stop;
                    }
                    mtls_status = &mut mtls_wait, if mtls_monitoring && !mtls_draining => {
                        break H3RecvOutcome::MtlsInvalidated(mtls_status);
                    }
                    joined = requests.join_next(), if !requests.is_empty() => {
                        if let Some(result) = joined {
                            work.joined_request(result, shared, quic);
                            if work.failed {
                                break H3RecvOutcome::Stop;
                            }
                        }
                        if mtls_draining && requests.is_empty() {
                            break H3RecvOutcome::Stop;
                        }
                        // This resolver may already own a partial request head.
                    }
                    request = &mut receive => break H3RecvOutcome::Request(request),
                }
            }
        };
        let request = match outcome {
            H3RecvOutcome::MtlsInvalidated(mtls_status) => {
                mtls_draining = true;
                goaway_sent = true;
                let _ = terminal_step("server GOAWAY", &shared.observer, connection.send_goaway())
                    .await;
                if matches!(
                    mtls_status,
                    weneed_tls_certs::tls_client_auth::ClientAuthStatus::GenerationRotated {
                        still_verified: false
                    }
                ) {
                    requests.abort_all();
                    connection.close_abrupt(0x10c, b"client certificate revoked");
                    work.failed = true;
                    return goaway_sent;
                }
                if requests.is_empty() {
                    return goaway_sent;
                }
                mtls_drain_timer
                    .as_mut()
                    .reset(tokio::time::Instant::now() + mtls_drain_cap);
                continue;
            }
            H3RecvOutcome::Request(Ok(request)) => request,
            H3RecvOutcome::Request(Err(H3Error::Timeout(_))) => continue,
            // A resolution outcome owned by the incoming stream alone retires
            // only that stream; the healthy connection keeps admitting.
            H3RecvOutcome::Request(Err(error)) if is_resolving_stream_local_end(&error) => continue,
            H3RecvOutcome::Stop | H3RecvOutcome::Request(Err(_)) => return goaway_sent,
        };
        if mtls_draining || mtls_admission.is_some_and(|adm| !adm.allows_request()) {
            // Stream-level 403 Forbidden for late/racing post-invalidation H3 streams without
            // interrupting already-admitted draining streams on this connection.
            if let Ok(resp) = http::Response::builder()
                .status(StatusCode::FORBIDDEN)
                .header(http::header::CACHE_CONTROL, "no-store")
                .body(())
            {
                let _ = request.respond(resp, Bytes::new()).await;
            }
            if !mtls_draining {
                mtls_draining = true;
                goaway_sent = true;
                let _ = terminal_step("server GOAWAY", &shared.observer, connection.send_goaway()).await;
                if mtls_admission.is_some_and(
                    weneed_tls_certs::tls_client_auth::ClientCertificateAdmission::is_explicitly_revoked,
                ) {
                    requests.abort_all();
                    connection.close_abrupt(0x10c, b"client certificate revoked");
                    work.failed = true;
                    return goaway_sent;
                }
                if requests.is_empty() {
                    return goaway_sent;
                }
                mtls_drain_timer
                    .as_mut()
                    .reset(tokio::time::Instant::now() + mtls_drain_cap);
            }
            continue;
        }
        #[cfg(feature = "transport-xhttp-h3")]
        if shared.access_control.is_some() || outer_permit.is_some() {
            let eff_ip = shared.core.as_ref().map_or_else(
                || Some(quic.remote_address().ip().to_canonical()),
                |core| {
                    weneed_stream_transport::proxy_protocol::effective_udp_peer_ip(
                        core.local_addr,
                        quic.remote_address(),
                    )
                },
            );
            if shared
                .access_control
                .as_ref()
                .is_some_and(|acl| !eff_ip.is_some_and(|ip| acl.allows(ip)))
            {
                connection.close_abrupt(0x10c, b"acl blocked migrated path");
                return goaway_sent;
            }
            if let (Some(permit), Some(ip)) = (outer_permit.as_mut(), eff_ip)
                && !permit.try_migrate_ip(ip)
            {
                connection.close_abrupt(0x107, b"per-ip limit reached");
                return goaway_sent;
            }
        }
        let request_index = shared.accepted_requests.fetch_add(1, Ordering::AcqRel);
        let observation = observe_request(
            &request,
            request_index,
            connection_generation,
            quic,
            shared,
        );
        let task_guard = weneed_h3_transport::task_runtime::LiveCounts::guard(&shared.counts.tasks);
        shared.observer.accepted_request();
        let req_mtls = mtls_admission
            .filter(|adm| adm.has_client_auth_policy())
            .map(|adm| {
                crate::xhttp_mtls_auth::XhttpMtlsRequestAuth::from_admission(adm)
                    .with_inflight_permit()
            });
        let shared_c = Arc::clone(shared);
        requests.spawn(async move {
            let fut = handle_request(request, shared_c, task_guard, observation);
            if let Some(auth) = req_mtls {
                crate::xhttp_mtls_auth::scope_xhttp_mtls_auth(auth, fut).await
            } else {
                fut.await
            }
        });
    }
}

async fn join_connection_requests(
    requests: &mut RequestTasks,
    work: &mut ConnectionWork,
    shared: &ServerShared,
    quic: &weneed_h3_transport::quinn::Connection,
) {
    let connection_id = Some(quic.stable_id());
    shared.observer.start_stage("request_join", connection_id);
    let joined = terminal_step("server request join", &shared.observer, async {
        while let Some(result) = requests.join_next().await {
            work.joined_request(result, shared, quic);
        }
    })
    .await;
    if let Err(error) = joined {
        work.join_failed = true;
        work.fatal.get_or_insert_with(|| error.to_string());
        work.close_failed_connection(shared, quic);
        // An actual join timeout stays an endpoint failure after owned cleanup.
        requests.shutdown().await;
    }
    shared
        .observer
        .finish_stage("request_join", connection_id, !work.join_failed);
}

async fn run_connection(
    mut connection: H3ServerConnection,
    shared: Arc<ServerShared>,
    task_guard: weneed_h3_transport::task_runtime::LiveGuard,
    connection_generation: usize,
    #[cfg(feature = "transport-xhttp-h3")] outer_permit: Option<
        weneed_platform_net::connection_budget::InboundSessionPermit,
    >,
) -> Result<(), String> {
    let _task_guard = task_guard;
    let quic = connection.quic_handle();
    let connection_id = Some(quic.stable_id());
    let _completion = ConnectionCompletion {
        observer: shared.observer.clone(),
        live_quic: Arc::clone(&shared.live_quic),
        identity: quic.stable_id(),
    };
    let mtls_admission = if let Some(admit_fn) = shared.client_admission.as_ref() {
        let Ok(adm) = admit_fn(&quic) else {
            connection.close_abrupt(0x10c, b"client certificate admission failed");
            return Ok(());
        };
        Some(adm)
    } else {
        None
    };
    let mut requests = RequestTasks::new();
    let mut work = ConnectionWork::default();
    let goaway_already_sent = admit_connection_requests(H3ConnectionAdmission {
        connection: &mut connection,
        shared: &shared,
        connection_generation,
        quic: &quic,
        requests: &mut requests,
        work: &mut work,
        mtls_admission: mtls_admission.as_ref(),
        #[cfg(feature = "transport-xhttp-h3")]
        outer_permit,
    })
    .await;
    if !work.failed && !goaway_already_sent {
        let goaway = terminal_step("server GOAWAY", &shared.observer, connection.send_goaway())
            .await
            .and_then(std::convert::identity);
        if let Err(error) = goaway
            && !is_request_local_transport_end(&error)
        {
            record_connection_shutdown_failure(&mut work, &shared, &quic, &error);
        }
    }
    join_connection_requests(&mut requests, &mut work, &shared, &quic).await;
    let mut h3_shutdown_error = None;
    if work.failed {
        drop(connection);
    } else {
        // Request tasks have drained. Responses were acknowledged, closed by the peer,
        // or reset on cancellation. Close locally without waiting for peer GOAWAY or CLOSE.
        shared.observer.start_stage("h3_close", connection_id);
        let closed = terminal_step("server H3 close", &shared.observer, connection.shutdown())
            .await
            .and_then(std::convert::identity);
        h3_shutdown_error = observe_h3_shutdown(&shared.observer, connection_id, &closed);
        if let Err(error) = closed
            && !is_request_local_transport_end(&error)
        {
            record_connection_shutdown_failure(&mut work, &shared, &quic, &error);
        }
    }
    observe_connection_close(&shared.observer, &quic, h3_shutdown_error);
    // Contained request failures remain in the report/observer. The owner has
    // completed normally, so this does not stop independent listener admission.
    work.fatal.map_or(Ok(()), Err)
}

fn record_connection_shutdown_failure(
    work: &mut ConnectionWork,
    shared: &ServerShared,
    quic: &weneed_h3_transport::quinn::Connection,
    error: &H3Error,
) {
    work.close_failed_connection(shared, quic);
    #[cfg(feature = "transport-xhttp-h3")]
    if shared.core.is_some() && matches!(error, H3Error::Connection(_) | H3Error::H3Connection(_)) {
        return;
    }
    work.fatal.get_or_insert_with(|| error.to_string());
}

fn observe_h3_shutdown(
    observer: &XhttpH3PacketEndpointObserver,
    connection_id: Option<usize>,
    closed: &Result<(), H3Error>,
) -> Option<String> {
    let error = closed.as_ref().err().map(|error| format!("{error:?}"));
    observer.finish_stage("h3_close", connection_id, closed.is_ok());
    error
}

fn observe_connection_close(
    observer: &XhttpH3PacketEndpointObserver,
    quic: &weneed_h3_transport::quinn::Connection,
    h3_shutdown_error: Option<String>,
) {
    let stats = quic.stats();
    let close_deadline = quic.close_deadline();
    observer.connection_close_stats(
        stats.path.rtt,
        stats.frame_rx.connection_close > 0,
        quic.close_reason().is_some(),
        close_deadline,
    );
    observer.connection_close_detail(
        quic.stable_id(),
        stats.path.rtt,
        close_deadline.map(|deadline| deadline.saturating_duration_since(Instant::now())),
        quic.close_reason().map(|error| format!("{error:?}")),
        h3_shutdown_error,
    );
}

async fn handle_request(
    mut request: H3Request,
    shared: Arc<ServerShared>,
    task_guard: weneed_h3_transport::task_runtime::LiveGuard,
    observation: H3RequestObservation,
) -> RequestTaskResult {
    let _completion = RequestCompletion(shared.observer.clone());
    let _task_guard = task_guard;
    let started = Instant::now();
    {
        let mut observations = shared
            .observations
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if observations.len() < OBSERVATION_CAP {
            observations.push(observation.clone());
        } else {
            shared.observer.dropped_observation();
        }
    }
    let result = match execute_request(&mut request, &shared, &observation).await {
        Ok(()) => Ok(()),
        Err(failure) => {
            let scope = request_failure_scope(&failure.error);
            #[cfg(feature = "transport-xhttp-h3")]
            let scope = if shared.core.is_some()
                && failure.operation == H3RequestOperation::RequestBody
                && matches!(failure.error, H3Error::Protocol(_))
            {
                // An invalid request body must not fail independent listeners.
                H3RequestFailureScope::Request
            } else {
                scope
            };
            let failure = Arc::new(H3RequestFailureObservation {
                request: observation,
                operation: failure.operation,
                finish_phase: request.response_finish_phase(),
                scope,
                elapsed: started.elapsed(),
                error: Arc::new(failure.error),
            });
            // Keep the original typed error and phase before dropping/resetting
            // this request or closing its QUIC connection changes their state.
            shared.observer.request_failed(Arc::clone(&failure));
            Err(failure)
        }
    };
    // Release the stream and its transport guards before the completion guard
    // publishes the request's terminal counters to waiting observers.
    drop(request);
    result
}

pub struct RequestOperationError {
    operation: H3RequestOperation,
    pub error: H3Error,
}

fn request_failure_scope(error: &H3Error) -> H3RequestFailureScope {
    match error {
        H3Error::Timeout(_) | H3Error::Io(_) => H3RequestFailureScope::Connection,
        _ => H3RequestFailureScope::Endpoint,
    }
}

pub fn request_operation_error(operation: H3RequestOperation, error: H3Error) -> RequestOperationError {
    RequestOperationError { operation, error }
}

fn response_failure(
    operation: H3RequestOperation,
    error: H3Error,
) -> Result<(), RequestOperationError> {
    if is_request_local_transport_end(&error) {
        Ok(())
    } else {
        Err(request_operation_error(operation, error))
    }
}

async fn execute_request(
    request: &mut H3Request,
    shared: &ServerShared,
    observation: &H3RequestObservation,
) -> Result<(), RequestOperationError> {
    #[cfg(feature = "transport-xhttp-h3")]
    if let Some(core) = &shared.core {
        return Box::pin(core.execute(request, shared)).await;
    }
    let head = request.request();
    let method = head.method().clone();
    let uri = head.uri().clone();
    let headers = head.headers().clone();
    let payload_cap = shared
        .router
        .application
        .plan()
        .max_payload_bytes
        .saturating_add(1);
    let body = match recv_capped_body(request, payload_cap).await {
        Ok(body) => body,
        // The peer may reset or close during an upload on cancellation, replacement
        // or session termination. Batch D treats this as a normal request termination.
        Err(error) if is_request_local_transport_end(&error) => return Ok(()),
        Err(error) => {
            return Err(request_operation_error(
                H3RequestOperation::RequestBody,
                error,
            ));
        }
    };
    let response = shared.router.route(method, uri, headers, body).await;
    let _ = observation;
    write_response(request, response, &shared.observer).await
}

async fn write_response(
    request: &mut H3Request,
    response: XhttpH3RouterResponse,
    observer: &XhttpH3PacketEndpointObserver,
) -> Result<(), RequestOperationError> {
    // The standalone packet router has no independently driven application.
    drop(response.turn);
    let mut head = http::Response::new(());
    *head.status_mut() = response.status;
    *head.headers_mut() = response.headers;
    write_finite_response(request, head, observer).await
}

/// # Errors
///
/// Returns `RequestOperationError` if validation, state transition, or transport execution fails.
pub async fn write_finite_response(
    request: &mut H3Request,
    head: http::Response<()>,
    observer: &XhttpH3PacketEndpointObserver,
) -> Result<(), RequestOperationError> {
    if let Err(error) = request.send_response_head(head).await {
        return response_failure(H3RequestOperation::ResponseHeaders, error);
    }
    if let Err(error) = request.send_data(Bytes::new()).await {
        return response_failure(H3RequestOperation::ResponseData, error);
    }
    let _ = observer;
    match request.finish().await {
        Ok(()) => Ok(()),
        Err(error) => response_failure(H3RequestOperation::ResponseFinish, error),
    }
}

/// A resolution outcome produced while accepting one request stream head and
/// owned by that stream alone: the peer reset/stopped it, its head was
/// incomplete or malformed, or it exceeded the field-section cap. The QUIC
/// connection and H3 state stay usable, so admission continues with the next
/// stream. Connection-level, closing, internal and unknown errors keep ending
/// admission instead; a cached connection error would otherwise busy-spin.
fn is_resolving_stream_local_end(error: &H3Error) -> bool {
    use weneed_h3_transport::h3::error::{Code, StreamError};
    match error {
        H3Error::H3Stream(
            StreamError::RemoteTerminate { .. } | StreamError::HeaderTooBig { .. },
        ) => true,
        H3Error::H3Stream(StreamError::StreamError { code, .. }) => {
            matches!(*code, Code::H3_REQUEST_INCOMPLETE | Code::H3_MESSAGE_ERROR)
        }
        _ => false,
    }
}

/// Known stream/connection termination and explicit peer protocol rejection.
/// This does not imply delivery. Internal and unrecognized errors stay failures.
pub fn is_request_local_transport_end(error: &H3Error) -> bool {
    use weneed_h3_transport::h3::{error::StreamError, quic::StreamErrorIncoming};
    match error {
        H3Error::Connection(error) => is_known_quic_end(error),
        H3Error::H3Connection(error) => is_known_h3_connection_end(error),
        H3Error::H3Stream(error) => match error {
            StreamError::RemoteTerminate { .. }
            | StreamError::RemoteClosing { .. }
            | StreamError::HeaderTooBig { .. } => true,
            StreamError::ConnectionError { 0: error, .. } => is_known_h3_connection_end(error),
            StreamError::StreamError { code, .. } => is_known_h3_end_code(*code),
            _ => false,
        },
        H3Error::H3SendCompletion(error) => match error {
            StreamErrorIncoming::StreamTerminated { .. } => true,
            StreamErrorIncoming::ConnectionErrorIncoming { connection_error } => {
                is_known_incoming_connection_end(connection_error)
            }
            StreamErrorIncoming::Unknown(_) => false,
        },
        _ => false,
    }
}

fn is_known_h3_connection_end(error: &weneed_h3_transport::h3::error::ConnectionError) -> bool {
    use weneed_h3_transport::h3::error::{ConnectionError, LocalError};
    match error {
        ConnectionError::Remote { 0: error, .. } => is_known_incoming_connection_end(error),
        ConnectionError::Local { error, .. } => match error {
            LocalError::Application { code, .. } => is_known_h3_end_code(*code),
            LocalError::Closing { .. } => true,
            _ => false,
        },
        // This is the QUIC idle timeout, not a local bounded-operation timeout.
        ConnectionError::Timeout { .. } => true,
        _ => false,
    }
}

fn is_known_incoming_connection_end(
    error: &weneed_h3_transport::h3::quic::ConnectionErrorIncoming,
) -> bool {
    use weneed_h3_transport::h3::quic::ConnectionErrorIncoming;
    match error {
        ConnectionErrorIncoming::ApplicationClose { .. } | ConnectionErrorIncoming::Timeout => true,
        // h3-quinn preserves other Quinn errors behind this concrete type.
        // A different/unknown boxed error must not inherit its classification.
        ConnectionErrorIncoming::Undefined(error) => error
            .downcast_ref::<weneed_h3_transport::quinn::ConnectionError>()
            .is_some_and(is_known_quic_end),
        ConnectionErrorIncoming::InternalError(_) => false,
    }
}

fn is_known_quic_end(error: &weneed_h3_transport::quinn::ConnectionError) -> bool {
    use weneed_h3_transport::quinn::ConnectionError;
    match error {
        ConnectionError::ApplicationClosed(_)
        | ConnectionError::ConnectionClosed(_)
        | ConnectionError::Reset
        | ConnectionError::TimedOut
        | ConnectionError::LocallyClosed
        | ConnectionError::VersionMismatch => true,
        ConnectionError::TransportError(error) => is_known_quic_end_code(error.code),
        ConnectionError::CidsExhausted => false,
    }
}

fn is_known_quic_end_code(code: weneed_h3_transport::quinn::TransportErrorCode) -> bool {
    use weneed_h3_transport::quinn::TransportErrorCode as Code;
    matches!(
        code,
        Code::NO_ERROR
            | Code::CONNECTION_REFUSED
            | Code::FLOW_CONTROL_ERROR
            | Code::STREAM_LIMIT_ERROR
            | Code::STREAM_STATE_ERROR
            | Code::FINAL_SIZE_ERROR
            | Code::FRAME_ENCODING_ERROR
            | Code::TRANSPORT_PARAMETER_ERROR
            | Code::CONNECTION_ID_LIMIT_ERROR
            | Code::PROTOCOL_VIOLATION
            | Code::INVALID_TOKEN
            | Code::APPLICATION_ERROR
            | Code::CRYPTO_BUFFER_EXCEEDED
            | Code::KEY_UPDATE_ERROR
            | Code::AEAD_LIMIT_REACHED
            | Code::NO_VIABLE_PATH
    ) || ((0x100..0x200).contains(&u64::from(code)) && u64::from(code) != 0x150)
    // TLS internal_error (alert 80), like QUIC INTERNAL_ERROR, is not a proven
    // peer protocol fault. Preserve it rather than hiding an implementation fault.
}

fn is_known_h3_end_code(code: weneed_h3_transport::h3::error::Code) -> bool {
    use weneed_h3_transport::h3::error::Code;
    matches!(
        code,
        Code::H3_NO_ERROR
            | Code::H3_GENERAL_PROTOCOL_ERROR
            | Code::H3_STREAM_CREATION_ERROR
            | Code::H3_FRAME_UNEXPECTED
            | Code::H3_FRAME_ERROR
            | Code::H3_EXCESSIVE_LOAD
            | Code::H3_ID_ERROR
            | Code::H3_SETTINGS_ERROR
            | Code::H3_MISSING_SETTINGS
            | Code::H3_REQUEST_REJECTED
            | Code::H3_REQUEST_CANCELLED
            | Code::H3_REQUEST_INCOMPLETE
            | Code::H3_MESSAGE_ERROR
            | Code::QPACK_DECOMPRESSION_FAILED
            | Code::QPACK_ENCODER_STREAM_ERROR
            | Code::QPACK_DECODER_STREAM_ERROR
    )
    // H3_CLOSED_CRITICAL_STREAM can also wrap an Unknown backend write error in
    // this h3 version. Its code alone does not prove a remote termination.
}

/// Aggregate the request body up to the byte limit. Return a truncated body
/// for the router's `finite_packet` check to classify as `TooLarge`.
async fn recv_capped_body(request: &mut H3Request, cap: usize) -> Result<Vec<u8>, H3Error> {
    let mut body = Vec::new();
    loop {
        let Some(chunk) = request.stream_recv_chunk().await? else {
            break;
        };
        if body.len().saturating_add(chunk.len()) > cap {
            // Keep the bounded prefix and drain the remaining frames to avoid connection errors.
            let keep = cap.saturating_sub(body.len());
            if let Some(prefix) = chunk.get(..keep) {
                body.extend_from_slice(prefix);
            }
            request.drain_remaining().await?;
            break;
        }
        body.extend_from_slice(&chunk);
    }
    Ok(body)
}

#[cfg(all(test, feature = "transport-xhttp-h3"))]
mod xhttp_h3_server_edge_tests {
    use super::*;
    use std::net::{IpAddr, Ipv4Addr};
    use std::sync::atomic::{AtomicBool, Ordering};

    #[tokio::test(flavor = "current_thread")]
    async fn a20_and_b06_server_shared_builders_wire_acl_and_async_per_conn_hook() {
        let json = r#"{
            "general": {"schema": {"major": 1, "minor": 0}},
            "inbound": [{
                "tag": "xhttp-h3-test",
                "protocol": "vless",
                "listen": {
                    "address": "127.0.0.1",
                    "port": 18443,
                    "accessControl": {"denyIps": ["127.0.0.0/8"]}
                },
                "transport": {"type": "xhttp", "settings": {"path": "/x"}},
                "settings": {"users": [{"uuid": "11111111-1111-1111-1111-111111111111"}]}
            }],
            "outbound": [{"tag": "direct", "protocol": "direct"}],
            "route": {"final": "direct"}
        }"#;
        let parsed = weneed_config_adapter::parse_native_config_json(json).unwrap();
        let plan = parsed.inbounds()[0].stream().unwrap().xhttp().unwrap().clone();
        let app = crate::XhttpH2RequestEnvelope::spawn_listener(
            &plan,
            CancellationToken::new(),
            crate::XhttpSessionRegistryPolicy::default(),
        )
        .unwrap()
        .packet_application();
        let router = XhttpH3PacketApplicationRouter { application: app };
        let observer = XhttpH3PacketEndpointObserver::new(
            Arc::new(weneed_h3_transport::task_runtime::LiveCounts::default()),
            Arc::default(),
        );
        let acl = parsed.inbounds()[0].access_control().cloned().unwrap();
        let invoked = Arc::new(AtomicBool::new(false));
        let invoked_c = Arc::clone(&invoked);
        let async_hook: AsyncPerConnectionQuicServerConfig = Arc::new(move |_peer, _local, cid| {
            let invoked_c = Arc::clone(&invoked_c);
            Box::pin(async move {
                if cid == b"cid-test" {
                    invoked_c.store(true, Ordering::SeqCst);
                }
                None
            })
        });

        let shared = ServerShared::new(
            router,
            CancellationToken::new(),
            observer,
            Arc::default(),
            None,
        )
        .with_access_control(Some(Arc::clone(&acl)))
        .with_per_connection_server_config_async(Some(async_hook));

        assert!(shared.access_control.is_some());
        assert!(
            !shared
                .access_control
                .as_ref()
                .unwrap()
                .allows(IpAddr::V4(Ipv4Addr::LOCALHOST)),
            "deny ACL must reject migrated loopback IP"
        );
        assert!(
            shared
                .access_control
                .as_ref()
                .unwrap()
                .allows(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1))),
            "deny ACL must allow non-blocked IP"
        );
        let hook = shared.per_conn_server_config_async.as_ref().unwrap();
        let res = hook(
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 443),
            None,
            b"cid-test".to_vec(),
        )
        .await;
        assert!(res.is_none());
        assert!(invoked.load(Ordering::SeqCst));
    }
}
