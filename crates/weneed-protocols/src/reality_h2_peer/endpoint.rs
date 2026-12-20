// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Bounded application owner for the REALITY/H2 interoperability tests.

use std::any::Any;
use std::error::Error;
use std::fmt;
use std::future::Future;
use std::io;
use std::net::TcpStream;
use std::sync::{Arc, mpsc as std_mpsc};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use weneed_stream_transport::reality_async::EstablishedRealityAsyncStream;
use rustls::ServerConnection;
use std::pin::Pin;
use std::task::{Context, Poll};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::runtime::{Builder, Handle};
use tokio::sync::mpsc;
use tokio::task::{JoinError, JoinSet};
use tokio::time::{sleep, timeout};
use weneed_config_adapter::XhttpPlan;
use weneed_reality_server_runtime::{DeadlineError, RuntimeError};
use weneed_routing_core::{AddressSelector, Dialer, Resolver};

use weneed_xhttp::xhttp_h2_legacy::{
    XhttpH2LegacyApplication, XhttpH2LegacyApplicationDispatcher, XhttpH2LegacyDispatchError,
    XhttpH2LegacyExecutor,
};
use crate::{
    CancellationAwareAuthenticatedSession, CancellationToken, VlessTcpService,
    XhttpH2ConnectionError, XhttpH2ConnectionReport, XhttpH2ConnectionService,
    XhttpH2ConnectionServiceBuildError, XhttpVlessApplicationTermination,
};

const MAX_RECORDED_FAILURE_BYTES: usize = 4_096;

/// Local resource limits for one persistent Reality/XHTTP H2 endpoint owner.
///
/// These values are process guards, not public JSON fields or wire
/// extensions. They bound the handoff queue and logical VLESS work after an H2
/// parent has transferred application ownership.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RealityXhttpH2EndpointPolicy {
    application_queue_capacity: usize,
    max_concurrent_applications: usize,
    cancellation_poll_interval: Duration,
    shutdown_timeout: Duration,
}

impl RealityXhttpH2EndpointPolicy {
    /// Builds validated local endpoint limits.
    ///
    /// # Errors
    ///
    /// Rejects zero capacities, zero durations, and durations outside the
    /// monotonic clock range.
    pub fn new(
        application_queue_capacity: usize,
        max_concurrent_applications: usize,
        cancellation_poll_interval: Duration,
        shutdown_timeout: Duration,
    ) -> Result<Self, RealityXhttpH2EndpointPolicyError> {
        if application_queue_capacity == 0 {
            return Err(RealityXhttpH2EndpointPolicyError::ZeroApplicationQueue);
        }
        if max_concurrent_applications == 0 {
            return Err(RealityXhttpH2EndpointPolicyError::ZeroApplicationConcurrency);
        }
        validate_duration(
            cancellation_poll_interval,
            RealityXhttpH2EndpointPolicyError::ZeroCancellationPoll,
            RealityXhttpH2EndpointPolicyError::CancellationPollOutOfRange,
        )?;
        validate_duration(
            shutdown_timeout,
            RealityXhttpH2EndpointPolicyError::ZeroShutdownTimeout,
            RealityXhttpH2EndpointPolicyError::ShutdownTimeoutOutOfRange,
        )?;
        Ok(Self {
            application_queue_capacity,
            max_concurrent_applications,
            cancellation_poll_interval,
            shutdown_timeout,
        })
    }

    #[must_use]
    pub const fn application_queue_capacity(self) -> usize {
        self.application_queue_capacity
    }

    #[must_use]
    pub const fn max_concurrent_applications(self) -> usize {
        self.max_concurrent_applications
    }

    #[must_use]
    pub const fn cancellation_poll_interval(self) -> Duration {
        self.cancellation_poll_interval
    }

    #[must_use]
    pub const fn shutdown_timeout(self) -> Duration {
        self.shutdown_timeout
    }
}

/// Invalid local endpoint resource policy.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RealityXhttpH2EndpointPolicyError {
    ZeroApplicationQueue,
    ZeroApplicationConcurrency,
    ZeroCancellationPoll,
    CancellationPollOutOfRange,
    ZeroShutdownTimeout,
    ShutdownTimeoutOutOfRange,
}

impl fmt::Display for RealityXhttpH2EndpointPolicyError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ZeroApplicationQueue => {
                formatter.write_str("XHTTP application queue capacity must be non-zero")
            }
            Self::ZeroApplicationConcurrency => {
                formatter.write_str("XHTTP application concurrency must be non-zero")
            }
            Self::ZeroCancellationPoll => {
                formatter.write_str("XHTTP endpoint cancellation poll must be non-zero")
            }
            Self::CancellationPollOutOfRange => formatter
                .write_str("XHTTP endpoint cancellation poll exceeds the monotonic clock range"),
            Self::ZeroShutdownTimeout => {
                formatter.write_str("XHTTP endpoint shutdown timeout must be non-zero")
            }
            Self::ShutdownTimeoutOutOfRange => formatter
                .write_str("XHTTP endpoint shutdown timeout exceeds the monotonic clock range"),
        }
    }
}

impl Error for RealityXhttpH2EndpointPolicyError {}

/// Terminal accounting for the persistent logical-application owner.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct RealityXhttpH2EndpointReport {
    h2_packet_backpressure: Option<crate::H2PacketBackpressureSnapshot>,
    #[cfg(any(test, feature = "test-support"))]
    test_peer_reset_errors: Vec<crate::h2_legacy_reset_test_proof::LegacyResetIo>,
    applications_received: usize,
    applications_started: usize,
    applications_end_of_stream: usize,
    applications_cancelled: usize,
    applications_blocked: usize,
    application_failures: usize,
    application_panics: usize,
    applications_retired_before_start: usize,
    application_cleanup_failures: usize,
    applications_aborted_on_shutdown: usize,
    max_active_applications: usize,
    input_channel_closed: bool,
    shutdown_timed_out: bool,
    first_failure: Option<Box<str>>,
}

macro_rules! endpoint_report_getter {
    ($name:ident, $field:ident) => {
        #[must_use]
        pub const fn $name(&self) -> usize {
            self.$field
        }
    };
}

impl RealityXhttpH2EndpointReport {
    #[must_use]
    pub fn h2_packet_backpressure(&self) -> Option<crate::H2PacketBackpressureSnapshot> {
        self.h2_packet_backpressure
    }

    #[cfg(any(test, feature = "test-support"))]
    #[must_use]
    pub const fn test_establishment_response_closed(&self) -> usize {
        0
    }
    endpoint_report_getter!(applications_received, applications_received);
    endpoint_report_getter!(applications_started, applications_started);
    endpoint_report_getter!(applications_end_of_stream, applications_end_of_stream);
    endpoint_report_getter!(applications_cancelled, applications_cancelled);
    endpoint_report_getter!(applications_blocked, applications_blocked);
    endpoint_report_getter!(application_failures, application_failures);
    endpoint_report_getter!(application_panics, application_panics);
    endpoint_report_getter!(
        applications_retired_before_start,
        applications_retired_before_start
    );
    endpoint_report_getter!(application_cleanup_failures, application_cleanup_failures);
    endpoint_report_getter!(
        applications_aborted_on_shutdown,
        applications_aborted_on_shutdown
    );
    endpoint_report_getter!(max_active_applications, max_active_applications);

    #[must_use]
    pub const fn input_channel_closed(&self) -> bool {
        self.input_channel_closed
    }

    #[must_use]
    pub const fn shutdown_timed_out(&self) -> bool {
        self.shutdown_timed_out
    }

    #[must_use]
    pub fn first_failure(&self) -> Option<&str> {
        self.first_failure.as_deref()
    }

    /// Removes free-form application diagnostics before this report crosses a
    /// configuration-driven public owner boundary. Numeric accounting is
    /// preserved exactly.
    #[must_use]
    pub fn redact_diagnostics(mut self) -> Self {
        self.first_failure = None;
        self
    }

    fn record_failure(&mut self, message: impl fmt::Display) {
        if self.first_failure.is_none() {
            self.first_failure = Some(bounded_message(message.to_string()));
        }
    }
}

/// Failure while transferring one authenticated Reality session into H2.
#[derive(Debug)]
pub enum RealityXhttpH2ConnectionError {
    /// A blocking handler tried to start beneath an existing Tokio runtime.
    NestedTokioRuntime,
    /// Clearing temporary Reality application deadlines failed.
    Handoff(RuntimeError),
    /// Registering the authenticated socket with Tokio failed.
    AsyncIo(io::Error),
    /// The physical H2 parent failed after successful ownership transfer.
    H2(XhttpH2ConnectionError),
}

impl RealityXhttpH2ConnectionError {
    /// Returns request accounting when the underlying H2 failure has it.
    #[must_use]
    pub fn report(&self) -> Option<&XhttpH2ConnectionReport> {
        match self {
            Self::H2(error) => error.report(),
            Self::NestedTokioRuntime | Self::Handoff(_) | Self::AsyncIo(_) => None,
        }
    }

    /// Returns true only when the typed error, rather than a later token
    /// sample, proves that cancellation ended this physical parent.
    #[must_use]
    pub const fn is_cancellation(&self) -> bool {
        matches!(
            self,
            Self::Handoff(RuntimeError::Deadline(DeadlineError::Cancelled { .. }))
                | Self::H2(XhttpH2ConnectionError::CancelledDuringHandshake)
        )
    }
}

impl fmt::Display for RealityXhttpH2ConnectionError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NestedTokioRuntime => formatter
                .write_str("Reality XHTTP H2 blocking handler cannot run inside a Tokio runtime"),
            Self::Handoff(error) => write!(formatter, "preparing Reality H2 handoff: {error}"),
            Self::AsyncIo(error) => write!(formatter, "registering Reality H2 socket: {error}"),
            Self::H2(error) => write!(formatter, "serving Reality H2 connection: {error}"),
        }
    }
}

impl Error for RealityXhttpH2ConnectionError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::NestedTokioRuntime => None,
            Self::Handoff(error) => Some(error),
            Self::AsyncIo(error) => Some(error),
            Self::H2(error) => Some(error),
        }
    }
}

// Only the Reality H2 service selects strict TLS+TCP EOF after write close.
// H1 and ordinary RustlsAsyncStream::poll_read retain their original behavior.
struct H2ServerIo(EstablishedRealityAsyncStream<ServerConnection>);
impl AsyncRead for H2ServerIo {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        self.0.poll_read_native_h2(cx, buf)
    }
}
impl weneed_platform_net::RecordPlaintextBudget for H2ServerIo {
    fn effective_max_plaintext(&self) -> Option<usize> {
        weneed_platform_net::RecordPlaintextBudget::effective_max_plaintext(&self.0)
    }

    fn preferred_write_chunk(&self) -> Option<usize> {
        weneed_platform_net::RecordPlaintextBudget::preferred_write_chunk(&self.0)
    }
}
impl AsyncWrite for H2ServerIo {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.0).poll_write(cx, buf)
    }
    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.0).poll_write_vectored(cx, bufs)
    }
    fn is_write_vectored(&self) -> bool {
        self.0.is_write_vectored()
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_shutdown(cx)
    }
}

/// Each physical parent uses the fixture owner's existing I/O and timer drivers.
#[derive(Clone)]
pub struct RealityXhttpH2EndpointHandle {
    runtime: Handle,
    connection: XhttpH2ConnectionService,
    legacy: XhttpH2LegacyExecutor,
}

impl RealityXhttpH2EndpointHandle {
    /// Hands an authenticated socket to the async H2 service.
    ///
    /// # Errors
    /// Returns a typed handoff, registration or H2 session failure.
    pub fn serve(
        &self,
        session: CancellationAwareAuthenticatedSession,
    ) -> Result<XhttpH2ConnectionReport, RealityXhttpH2ConnectionError> {
        if Handle::try_current().is_ok() {
            return Err(RealityXhttpH2ConnectionError::NestedTokioRuntime);
        }
        let handoff = session
            .into_relay_handoff()
            .map_err(RealityXhttpH2ConnectionError::Handoff)?;
        let legacy = self.legacy.clone();
        self.runtime.block_on(async {
            let (io, stop, poll) =
                EstablishedRealityAsyncStream::<ServerConnection>::from_authenticated_handoff(
                    handoff,
                )
                .map_err(RealityXhttpH2ConnectionError::AsyncIo)?;
            let effective_max_plaintext =
                weneed_platform_net::RecordPlaintextBudget::effective_max_plaintext(&io);
            self.connection
                .clone()
                .with_normal_peer_close()
                .serve_with_connection_cancellation_endpoint_mtls_and_budget(
                    H2ServerIo(io),
                    move |request| {
                        let legacy = legacy.clone();
                        async move { legacy.handle(request).await }
                    },
                    (stop, poll),
                    None,
                    None,
                    effective_max_plaintext,
                )
                .await
                .map_err(RealityXhttpH2ConnectionError::H2)
        })
    }
}

impl fmt::Debug for RealityXhttpH2EndpointHandle {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("RealityXhttpH2EndpointHandle")
            .field("legacy", &self.legacy)
            .finish_non_exhaustive()
    }
}

/// Persistent process-level owner for Reality/H2 XHTTP applications.
///
/// Construction creates a dedicated current-thread Tokio runtime on a named
/// OS thread. Its handle also drives the physical parents, so a caller may
/// drop the runtime that launched the fixture without stopping the registry.
/// Dropping or explicitly shutting down this value cancels the supplied
/// process token and performs bounded owner/runtime teardown.
///
/// For graceful process shutdown, cancel the shared process token and join the
/// Reality listener and its physical-connection workers before calling
/// [`Self::shutdown`]. The endpoint cannot join workers owned by the listener;
/// shutting it down first may therefore make those workers observe a closed
/// application handoff while they are still draining H2.
pub struct RealityXhttpH2Endpoint {
    handle: RealityXhttpH2EndpointHandle,
    cancellation: CancellationToken,
    owner: Option<JoinHandle<RealityXhttpH2EndpointReport>>,
}

impl RealityXhttpH2Endpoint {
    /// Current value-only accounting of original H2 packet capacity waits.
    pub fn h2_packet_backpressure_snapshot(&self) -> crate::H2PacketBackpressureSnapshot {
        self.handle
            .connection
            .packet_backpressure_observer()
            .snapshot()
    }

    /// Starts one persistent endpoint around a validated XHTTP plan and VLESS
    /// application service.
    ///
    /// This may be called from synchronous code or from inside another Tokio
    /// runtime; endpoint state is always constructed on its own owner thread.
    ///
    /// # Errors
    ///
    /// Returns a thread, runtime, or XHTTP service startup failure.
    pub fn spawn<R, D, S>(
        plan: &XhttpPlan,
        vless: Arc<VlessTcpService<R, D, S>>,
        cancellation: CancellationToken,
        policy: RealityXhttpH2EndpointPolicy,
    ) -> Result<Self, RealityXhttpH2EndpointBuildError>
    where
        R: Resolver + 'static,
        D: Dialer<Connection = TcpStream> + 'static,
        S: AddressSelector + 'static,
    {
        let application_handler = move |application| {
            let vless = Arc::clone(&vless);
            async move { vless.handle_xhttp_legacy_application(application).await }
        };
        let cleanup = |application: XhttpH2LegacyApplication| async move {
            application.close();
            Ok::<(), &'static str>(())
        };
        spawn_endpoint_owner(plan, cancellation, policy, application_handler, cleanup)
    }

    /// Starts one persistent endpoint while forwarding application completions to `completion`.
    ///
    /// # Errors
    /// Returns a thread, runtime, or XHTTP service startup failure.
    #[cfg(any(test, feature = "test-support"))]
    pub fn spawn_observed<R, D, S>(
        plan: &XhttpPlan,
        vless: Arc<VlessTcpService<R, D, S>>,
        cancellation: CancellationToken,
        policy: RealityXhttpH2EndpointPolicy,
        completion: std_mpsc::Sender<XhttpVlessApplicationTermination>,
    ) -> Result<Self, RealityXhttpH2EndpointBuildError>
    where
        R: Resolver + 'static,
        D: Dialer<Connection = TcpStream> + 'static,
        S: AddressSelector + 'static,
    {
        let application_handler = move |application| {
            let vless = Arc::clone(&vless);
            let completion = completion.clone();
            async move {
                let result = vless.handle_xhttp_legacy_application(application).await;
                if let Ok(termination) = result.as_ref() {
                    let _ = completion.send(*termination);
                }
                result
            }
        };
        let cleanup = |application: XhttpH2LegacyApplication| async move {
            application.close();
            Ok::<(), &'static str>(())
        };
        spawn_endpoint_owner(plan, cancellation, policy, application_handler, cleanup)
    }

    /// Returns a connection-facing handle for a blocking Reality listener.
    #[must_use]
    pub fn handle(&self) -> RealityXhttpH2EndpointHandle {
        self.handle.clone()
    }

    /// Cancels the shared process scope and waits for bounded logical/runtime
    /// teardown.
    ///
    /// Physical Reality connection workers are owned by the listener and are
    /// not joined here. Callers that need graceful H2 drain should cancel the
    /// shared token and join those workers before invoking this method.
    ///
    /// # Errors
    ///
    /// Returns an error only if the persistent owner thread panicked.
    pub fn shutdown(
        mut self,
    ) -> Result<RealityXhttpH2EndpointReport, RealityXhttpH2EndpointShutdownError> {
        self.stop_and_join()
    }

    fn stop_and_join(
        &mut self,
    ) -> Result<RealityXhttpH2EndpointReport, RealityXhttpH2EndpointShutdownError> {
        self.cancellation.cancel();
        let Some(owner) = self.owner.take() else {
            return Ok(RealityXhttpH2EndpointReport::default());
        };
        owner.join().map_err(|panic| {
            RealityXhttpH2EndpointShutdownError::OwnerPanicked(panic_message(panic.as_ref()))
        })
    }
}

impl fmt::Debug for RealityXhttpH2Endpoint {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("RealityXhttpH2Endpoint")
            .field("running", &self.owner.is_some())
            .field("cancelled", &self.cancellation.is_cancelled())
            .finish_non_exhaustive()
    }
}

impl Drop for RealityXhttpH2Endpoint {
    fn drop(&mut self) {
        let _ = self.stop_and_join();
    }
}

/// Failure before a persistent endpoint publishes its connection handle.
#[derive(Debug)]
pub enum RealityXhttpH2EndpointBuildError {
    OwnerThread(io::Error),
    Runtime(io::Error),
    ConnectionService(XhttpH2ConnectionServiceBuildError),
    StartupChannelClosed,
    OwnerPanicked(Box<str>),
}

impl fmt::Display for RealityXhttpH2EndpointBuildError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::OwnerThread(error) => write!(formatter, "starting XHTTP endpoint owner: {error}"),
            Self::Runtime(error) => write!(formatter, "building XHTTP endpoint runtime: {error}"),
            Self::ConnectionService(error) => {
                write!(
                    formatter,
                    "building XHTTP endpoint connection service: {error}"
                )
            }
            Self::StartupChannelClosed => {
                formatter.write_str("XHTTP endpoint owner exited before publishing startup state")
            }
            Self::OwnerPanicked(message) => {
                write!(
                    formatter,
                    "XHTTP endpoint owner panicked during startup: {message}"
                )
            }
        }
    }
}

impl Error for RealityXhttpH2EndpointBuildError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::OwnerThread(error) | Self::Runtime(error) => Some(error),
            Self::ConnectionService(error) => Some(error),
            Self::StartupChannelClosed | Self::OwnerPanicked(_) => None,
        }
    }
}

/// Failure while joining the persistent endpoint owner.
#[derive(Debug)]
pub enum RealityXhttpH2EndpointShutdownError {
    OwnerPanicked(Box<str>),
}

impl fmt::Display for RealityXhttpH2EndpointShutdownError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::OwnerPanicked(message) => {
                write!(formatter, "XHTTP endpoint owner panicked: {message}")
            }
        }
    }
}

impl Error for RealityXhttpH2EndpointShutdownError {}

fn spawn_endpoint_owner<H, HF, C, CF, E, CE>(
    plan: &XhttpPlan,
    cancellation: CancellationToken,
    policy: RealityXhttpH2EndpointPolicy,
    application_handler: H,
    cleanup: C,
) -> Result<RealityXhttpH2Endpoint, RealityXhttpH2EndpointBuildError>
where
    H: Fn(XhttpH2LegacyApplication) -> HF + Send + 'static,
    HF: Future<Output = Result<XhttpVlessApplicationTermination, E>> + Send + 'static,
    C: Fn(XhttpH2LegacyApplication) -> CF + Send + 'static,
    CF: Future<Output = Result<(), CE>> + Send + 'static,
    E: fmt::Display + Send + 'static,
    CE: fmt::Display + Send + 'static,
{
    let plan = plan.clone();
    let owner_cancellation = cancellation.clone();
    let (startup, ready) = std_mpsc::sync_channel(1);
    let owner = thread::Builder::new()
        .name("weneed-reality-xhttp-h2-endpoint".to_owned())
        .spawn(move || {
            endpoint_owner_thread(
                plan,
                owner_cancellation,
                policy,
                application_handler,
                cleanup,
                startup,
            )
        })
        .map_err(RealityXhttpH2EndpointBuildError::OwnerThread)?;

    match ready.recv() {
        Ok(Ok(handle)) => Ok(RealityXhttpH2Endpoint {
            handle,
            cancellation,
            owner: Some(owner),
        }),
        Ok(Err(error)) => {
            let _ = owner.join();
            Err(error)
        }
        Err(_) => match owner.join() {
            Ok(_) => Err(RealityXhttpH2EndpointBuildError::StartupChannelClosed),
            Err(panic) => Err(RealityXhttpH2EndpointBuildError::OwnerPanicked(
                panic_message(panic.as_ref()),
            )),
        },
    }
}

fn endpoint_owner_thread<H, HF, C, CF, E, CE>(
    plan: XhttpPlan,
    cancellation: CancellationToken,
    policy: RealityXhttpH2EndpointPolicy,
    application_handler: H,
    cleanup: C,
    startup: std_mpsc::SyncSender<
        Result<RealityXhttpH2EndpointHandle, RealityXhttpH2EndpointBuildError>,
    >,
) -> RealityXhttpH2EndpointReport
where
    H: Fn(XhttpH2LegacyApplication) -> HF + Send + 'static,
    HF: Future<Output = Result<XhttpVlessApplicationTermination, E>> + Send + 'static,
    C: Fn(XhttpH2LegacyApplication) -> CF + Send + 'static,
    CF: Future<Output = Result<(), CE>> + Send + 'static,
    E: fmt::Display + Send + 'static,
    CE: fmt::Display + Send + 'static,
{
    let runtime = match Builder::new_current_thread()
        .enable_io()
        .enable_time()
        .build()
    {
        Ok(runtime) => runtime,
        Err(error) => {
            let _ = startup.send(Err(RealityXhttpH2EndpointBuildError::Runtime(error)));
            return RealityXhttpH2EndpointReport::default();
        }
    };

    let report = runtime.block_on(async move {
        let connection = match XhttpH2ConnectionService::spawn(&plan, cancellation.clone()) {
            Ok(connection) => connection,
            Err(error) => {
                let _ = startup.send(Err(RealityXhttpH2EndpointBuildError::ConnectionService(
                    error,
                )));
                return RealityXhttpH2EndpointReport::default();
            }
        };
        let (applications, receiver) = mpsc::channel(policy.application_queue_capacity());
        let legacy_dispatcher = XhttpH2LegacyApplicationDispatcher::new(move |application| {
            match applications.try_send(application) {
                Ok(()) => Ok(()),
                Err(mpsc::error::TrySendError::Full(_)) => Err(XhttpH2LegacyDispatchError::Full),
                Err(mpsc::error::TrySendError::Closed(_)) => {
                    Err(XhttpH2LegacyDispatchError::Closed)
                }
            }
        });
        let packet_backpressure = connection.packet_backpressure_observer();
        let application_registry = connection.application_registry();
        let legacy = XhttpH2LegacyExecutor::spawn(
            &plan,
            application_registry,
            legacy_dispatcher,
            cancellation.clone(),
            policy.cancellation_poll_interval(),
        );
        let handle = RealityXhttpH2EndpointHandle {
            runtime: Handle::current(),
            connection,
            legacy: legacy.clone(),
        };
        if startup.send(Ok(handle)).is_err() {
            cancellation.cancel();
            legacy.close();
            return RealityXhttpH2EndpointReport::default();
        }

        let mut report = ApplicationOwnerLoop {
            receiver,
            application_handler,
            cleanup,
            cancellation,
            policy,
        }
        .run()
        .await;
        legacy.close();
        report.h2_packet_backpressure = Some(packet_backpressure.snapshot());
        report
    });
    runtime.shutdown_timeout(policy.shutdown_timeout());
    report
}

struct ApplicationOwnerLoop<T, H, C> {
    receiver: mpsc::Receiver<T>,
    application_handler: H,
    cleanup: C,
    cancellation: CancellationToken,
    policy: RealityXhttpH2EndpointPolicy,
}

impl<T, H, C> ApplicationOwnerLoop<T, H, C>
where
    T: Send + 'static,
{
    async fn run<HF, CF, E, CE>(mut self) -> RealityXhttpH2EndpointReport
    where
        H: Fn(T) -> HF,
        HF: Future<Output = Result<XhttpVlessApplicationTermination, E>> + Send + 'static,
        C: Fn(T) -> CF,
        CF: Future<Output = Result<(), CE>>,
        E: fmt::Display + Send + 'static,
        CE: fmt::Display,
    {
        let mut report = RealityXhttpH2EndpointReport::default();
        let mut applications = JoinSet::new();

        loop {
            if self.cancellation.is_cancelled() {
                break;
            }
            let poll = sleep(self.policy.cancellation_poll_interval());
            tokio::pin!(poll);
            if applications.len() >= self.policy.max_concurrent_applications() {
                tokio::select! {
                    completion = applications.join_next() => {
                        record_application_completion(&mut report, completion);
                    }
                    () = &mut poll => {}
                }
                continue;
            }

            tokio::select! {
                application = self.receiver.recv() => {
                    let Some(application) = application else {
                        report.input_channel_closed = true;
                        break;
                    };
                    report.applications_received += 1;
                    report.applications_started += 1;
                    applications.spawn((self.application_handler)(application));
                    report.max_active_applications = report
                        .max_active_applications
                        .max(applications.len());
                }
                completion = applications.join_next(), if !applications.is_empty() => {
                    record_application_completion(&mut report, completion);
                }
                () = &mut poll => {}
            }
        }

        self.receiver.close();
        let now = Instant::now();
        let shutdown_deadline = now
            .checked_add(self.policy.shutdown_timeout())
            .unwrap_or(now);
        retire_queued_applications(&mut self, &mut report, shutdown_deadline).await;
        finish_active_applications(&mut applications, &mut report, shutdown_deadline).await;
        report
    }
}

async fn retire_queued_applications<T, H, C, CF, CE>(
    owner: &mut ApplicationOwnerLoop<T, H, C>,
    report: &mut RealityXhttpH2EndpointReport,
    deadline: Instant,
) where
    C: Fn(T) -> CF,
    CF: Future<Output = Result<(), CE>>,
    CE: fmt::Display,
{
    while let Ok(application) = owner.receiver.try_recv() {
        report.applications_received += 1;
        report.applications_retired_before_start += 1;
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            report.shutdown_timed_out = true;
            drop(application);
            drain_queued_without_wait(owner, report);
            return;
        }
        match timeout(remaining, (owner.cleanup)(application)).await {
            Ok(Ok(())) => {}
            Ok(Err(error)) => {
                report.application_cleanup_failures += 1;
                report.record_failure(format_args!("retiring queued XHTTP application: {error}"));
            }
            Err(_) => {
                report.shutdown_timed_out = true;
                drain_queued_without_wait(owner, report);
                return;
            }
        }
    }
}

fn drain_queued_without_wait<T, H, C>(
    owner: &mut ApplicationOwnerLoop<T, H, C>,
    report: &mut RealityXhttpH2EndpointReport,
) {
    while let Ok(application) = owner.receiver.try_recv() {
        report.applications_received += 1;
        report.applications_retired_before_start += 1;
        drop(application);
    }
}

async fn finish_active_applications<E>(
    applications: &mut JoinSet<Result<XhttpVlessApplicationTermination, E>>,
    report: &mut RealityXhttpH2EndpointReport,
    deadline: Instant,
) where
    E: fmt::Display + Send + 'static,
{
    while !applications.is_empty() {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            break;
        }
        match timeout(remaining, applications.join_next()).await {
            Ok(completion) => record_application_completion(report, completion),
            Err(_) => break,
        }
    }
    if applications.is_empty() {
        return;
    }
    report.shutdown_timed_out = true;
    report.applications_aborted_on_shutdown += applications.len();
    applications.shutdown().await;
}

fn record_application_completion<E>(
    report: &mut RealityXhttpH2EndpointReport,
    completion: Option<Result<Result<XhttpVlessApplicationTermination, E>, JoinError>>,
) where
    E: fmt::Display + 'static,
{
    match completion {
        Some(Ok(Ok(XhttpVlessApplicationTermination::EndOfStream))) => {
            report.applications_end_of_stream += 1;
        }
        Some(Ok(Ok(XhttpVlessApplicationTermination::Cancelled))) => {
            report.applications_cancelled += 1;
        }
        Some(Ok(Ok(XhttpVlessApplicationTermination::Blocked))) => {
            report.applications_blocked += 1;
        }
        Some(Ok(Err(error))) => {
            report.application_failures += 1;
            observe_application_failure(report.application_failures, &error);
            #[cfg(any(test, feature = "test-support"))]
            if let Some(proof) = crate::h2_legacy_reset_test_proof::exact_application_proof(&error)
            {
                report.test_peer_reset_errors.push(proof);
            }
            #[cfg(any(test, feature = "test-support"))]
            let trace_application_failure =
                std::env::var_os("WENEED_H2_FIXTURE_APPLICATION_FAILURE_TRACE").as_deref()
                    == Some(std::ffi::OsStr::new("1"));
            #[cfg(any(test, feature = "test-support"))]
            if trace_application_failure
                && let Some(typed) =
                    (&error as &dyn Any).downcast_ref::<crate::XhttpVlessApplicationError>()
            {
                eprintln!(
                    "H2_TEST_APPLICATION_TYPED_FAILURE|index={}|error={typed:?}",
                    report.application_failures
                );
            }
            report.record_failure(error);
            #[cfg(any(test, feature = "test-support"))]
            if std::env::var_os("WENEED_H2_FIXTURE_APPLICATION_FAILURE_TRACE").as_deref()
                == Some(std::ffi::OsStr::new("1"))
            {
                // Explicit fixture-only evidence before the existing public
                // report redaction. The already bounded original diagnostic
                // is retained; counters and classification are unchanged.
                eprintln!(
                    "H2_TEST_APPLICATION_FAILURE|failures={}|first_failure={:?}",
                    report.application_failures,
                    report.first_failure()
                );
            }
        }
        Some(Err(error)) => {
            report.application_panics += 1;
            report.record_failure(error);
        }
        None => {}
    }
}

// Failure-only diagnostic: borrowed typed error, no new owner or network work.
// The existing observer gate/cap controls whether formatting is performed.
fn observe_application_failure<E: fmt::Display + 'static>(index: usize, error: &E) {
    crate::h2_diag_observe::note_lifecycle_event("server:application_error", || {
        use std::fmt::Write;

        const MAX_DETAIL_BYTES: usize = 1_024;
        struct BoundedDetail(String);
        impl fmt::Write for BoundedDetail {
            fn write_str(&mut self, text: &str) -> fmt::Result {
                let remaining = MAX_DETAIL_BYTES.saturating_sub(self.0.len());
                let mut end = text.len().min(remaining);
                while !text.is_char_boundary(end) {
                    end -= 1;
                }
                self.0.push_str(&text[..end]);
                if end < text.len() {
                    Err(fmt::Error)
                } else {
                    Ok(())
                }
            }
        }
        let mut detail = BoundedDetail(String::with_capacity(MAX_DETAIL_BYTES));
        let result = if let Some(typed) =
            (error as &dyn Any).downcast_ref::<crate::XhttpVlessApplicationError>()
        {
            write!(detail, "index={index};typed={typed:?}")
        } else {
            write!(detail, "index={index};untyped={error}")
        };
        if result.is_err() {
            // Reserve the suffix inside the same bounded detail, at UTF-8 edges.
            const SUFFIX: &str = "...[truncated]";
            let mut end = detail.0.len().min(MAX_DETAIL_BYTES - SUFFIX.len());
            while !detail.0.is_char_boundary(end) {
                end -= 1;
            }
            detail.0.truncate(end);
            detail.0.push_str(SUFFIX);
        }
        detail.0
    });
}

fn validate_duration(
    duration: Duration,
    zero: RealityXhttpH2EndpointPolicyError,
    out_of_range: RealityXhttpH2EndpointPolicyError,
) -> Result<(), RealityXhttpH2EndpointPolicyError> {
    if duration.is_zero() {
        return Err(zero);
    }
    if Instant::now().checked_add(duration).is_none() {
        return Err(out_of_range);
    }
    Ok(())
}

fn bounded_message(mut message: String) -> Box<str> {
    if message.len() > MAX_RECORDED_FAILURE_BYTES {
        let mut end = MAX_RECORDED_FAILURE_BYTES;
        while !message.is_char_boundary(end) {
            end -= 1;
        }
        message.truncate(end);
    }
    message.into_boxed_str()
}

fn panic_message(panic: &(dyn Any + Send + 'static)) -> Box<str> {
    if let Some(message) = panic.downcast_ref::<&str>() {
        return (*message).into();
    }
    if let Some(message) = panic.downcast_ref::<String>() {
        return message.clone().into_boxed_str();
    }
    "non-string panic payload".into()
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use tokio::sync::mpsc::error::TrySendError;

    use super::*;

    fn policy(queue: usize, active: usize) -> RealityXhttpH2EndpointPolicy {
        RealityXhttpH2EndpointPolicy::new(
            queue,
            active,
            Duration::from_millis(1),
            Duration::from_millis(250),
        )
        .unwrap()
    }

    #[test]
    fn endpoint_policy_rejects_zero_local_limits() {
        assert_eq!(
            RealityXhttpH2EndpointPolicy::new(
                0,
                1,
                Duration::from_millis(1),
                Duration::from_secs(1),
            ),
            Err(RealityXhttpH2EndpointPolicyError::ZeroApplicationQueue)
        );
        assert_eq!(
            RealityXhttpH2EndpointPolicy::new(
                1,
                0,
                Duration::from_millis(1),
                Duration::from_secs(1),
            ),
            Err(RealityXhttpH2EndpointPolicyError::ZeroApplicationConcurrency)
        );
    }

    #[tokio::test(flavor = "current_thread")]
    async fn bounded_owner_stops_admission_and_retires_queued_work() {
        let cancellation = CancellationToken::new();
        let handler_cancellation = cancellation.clone();
        let active = Arc::new(AtomicUsize::new(0));
        let max_active = Arc::new(AtomicUsize::new(0));
        let cleaned = Arc::new(AtomicUsize::new(0));
        let handler_active = Arc::clone(&active);
        let handler_max = Arc::clone(&max_active);
        let cleanup_count = Arc::clone(&cleaned);
        let (sender, receiver) = mpsc::channel(1);
        let owner = tokio::spawn(
            ApplicationOwnerLoop {
                receiver,
                application_handler: move |_application: usize| {
                    let cancellation = handler_cancellation.clone();
                    let active = Arc::clone(&handler_active);
                    let max_active = Arc::clone(&handler_max);
                    async move {
                        let current = active.fetch_add(1, Ordering::SeqCst) + 1;
                        max_active.fetch_max(current, Ordering::SeqCst);
                        while !cancellation.is_cancelled() {
                            sleep(Duration::from_millis(1)).await;
                        }
                        active.fetch_sub(1, Ordering::SeqCst);
                        Ok::<_, &'static str>(XhttpVlessApplicationTermination::Cancelled)
                    }
                },
                cleanup: move |_application: usize| {
                    let cleaned = Arc::clone(&cleanup_count);
                    async move {
                        cleaned.fetch_add(1, Ordering::SeqCst);
                        Ok::<(), &'static str>(())
                    }
                },
                cancellation: cancellation.clone(),
                policy: policy(1, 1),
            }
            .run(),
        );

        sender.send(1).await.unwrap();
        while active.load(Ordering::SeqCst) != 1 {
            sleep(Duration::from_millis(1)).await;
        }
        sender.try_send(2).unwrap();
        assert!(matches!(sender.try_send(3), Err(TrySendError::Full(3))));
        cancellation.cancel();

        let report = owner.await.unwrap();
        assert_eq!(report.applications_received(), 2);
        assert_eq!(report.applications_started(), 1);
        assert_eq!(report.applications_cancelled(), 1);
        assert_eq!(report.applications_retired_before_start(), 1);
        assert_eq!(report.max_active_applications(), 1);
        assert_eq!(max_active.load(Ordering::SeqCst), 1);
        assert_eq!(cleaned.load(Ordering::SeqCst), 1);
        assert!(!report.shutdown_timed_out());
    }

    #[tokio::test(flavor = "current_thread")]
    async fn application_failure_does_not_hide_an_independent_completion() {
        let cancellation = CancellationToken::new();
        let (sender, receiver) = mpsc::channel(2);
        let owner = tokio::spawn(
            ApplicationOwnerLoop {
                receiver,
                application_handler: |application: usize| async move {
                    if application == 1 {
                        Err("injected application failure")
                    } else {
                        Ok(XhttpVlessApplicationTermination::EndOfStream)
                    }
                },
                cleanup: |_application: usize| async { Ok::<(), &'static str>(()) },
                cancellation,
                policy: policy(2, 2),
            }
            .run(),
        );
        sender.send(1).await.unwrap();
        sender.send(2).await.unwrap();
        drop(sender);

        let report = owner.await.unwrap();
        assert_eq!(report.applications_received(), 2);
        assert_eq!(report.applications_started(), 2);
        assert_eq!(report.application_failures(), 1);
        assert_eq!(report.applications_end_of_stream(), 1);
        assert!(report.input_channel_closed());
        assert_eq!(report.first_failure(), Some("injected application failure"));
    }

    #[tokio::test(flavor = "current_thread")]
    async fn bounded_owner_aborts_an_application_that_ignores_cancellation() {
        let cancellation = CancellationToken::new();
        let started = Arc::new(AtomicUsize::new(0));
        let handler_started = Arc::clone(&started);
        let (sender, receiver) = mpsc::channel(1);
        let owner = tokio::spawn(
            ApplicationOwnerLoop {
                receiver,
                application_handler: move |_application: usize| {
                    handler_started.fetch_add(1, Ordering::SeqCst);
                    std::future::pending::<Result<XhttpVlessApplicationTermination, &'static str>>()
                },
                cleanup: |_application: usize| async { Ok::<(), &'static str>(()) },
                cancellation: cancellation.clone(),
                policy: RealityXhttpH2EndpointPolicy::new(
                    1,
                    1,
                    Duration::from_millis(1),
                    Duration::from_millis(20),
                )
                .unwrap(),
            }
            .run(),
        );

        sender.send(1).await.unwrap();
        while started.load(Ordering::SeqCst) != 1 {
            sleep(Duration::from_millis(1)).await;
        }
        cancellation.cancel();

        let report = timeout(Duration::from_secs(1), owner)
            .await
            .expect("endpoint owner exceeded its bounded shutdown")
            .unwrap();
        assert_eq!(report.applications_received(), 1);
        assert_eq!(report.applications_started(), 1);
        assert_eq!(report.applications_aborted_on_shutdown(), 1);
        assert!(report.shutdown_timed_out());
    }
}
#[test]
fn configuration_owner_redaction_preserves_counts_and_removes_diagnostic() {
    let mut report = RealityXhttpH2EndpointReport {
        application_failures: 2,
        ..RealityXhttpH2EndpointReport::default()
    };
    report.record_failure("secret application target");

    let report = report.redact_diagnostics();
    assert_eq!(report.application_failures(), 2);
    assert!(report.first_failure().is_none());
}
