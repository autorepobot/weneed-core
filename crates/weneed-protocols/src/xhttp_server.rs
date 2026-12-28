// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Core-owned HTTP parents and VLESS application tasks for one XHTTP inbound.

use std::io;
use std::net::{SocketAddr, TcpStream};
use std::num::{NonZeroU32, NonZeroUsize};
use std::sync::Arc;
use std::time::{Duration, Instant};

use bytes::Bytes;
use rustls::ServerConfig;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite};
use tokio::sync::{OwnedSemaphorePermit, Semaphore, mpsc};
use tokio::task::{JoinError, JoinSet};
use weneed_config_adapter::{NativeXhttpPlan, XhttpHttpVersion, XhttpPlan};
use weneed_reality_server_flight::CancellationToken;
use weneed_reality_server_runtime::{
    DeadlineError, RealityServerRuntime, RuntimeError,
};
use weneed_routing_core::{AddressSelector, Dialer, Resolver};

use crate::plain_vless_server::PlainVlessServerPolicy;
use crate::plain_vless_tcp::VlessTcpService;
use weneed_platform_net::prefixed_io::PrefixedIo;
use crate::raw_server_async::{
    RawAsyncServeFatal, RawServerEngine, run_raw_servers, serve_owned_with_worker_stack,
};
use crate::raw_server_async_observe::{ObservedAsyncIo, RawServerAsyncObserver};
use crate::raw_server_async_session::{
    ApplicationOutcome, RawSessionContext, SessionTaskGuard, encrypted_session_outcome, is_raw_async_cancellation,
    select_establishment,
};
use crate::reality_server_async_cpu::RealityCpuOwner;
use crate::reality_server_async_handshake::{
    RealityAsyncHandshakeContext, RealityAsyncHandshakeOutcome, RealityAsyncTargetEndpoint,
    handshake_accepted,
};
use crate::reality_server_async_observe::RealityServerAsyncObserver;
use crate::reality_server_async_session::run_observed_fallback_relay;
use crate::server_network::ServerNetwork;
use crate::inbound_listener::TcpInboundListener;
use crate::vless_stream_server::{self, StreamOwner};
use weneed_xhttp::xhttp_h2_connection::XhttpH2ApplicationDispatchError;
use weneed_xhttp::xhttp_h2_legacy::{
    XhttpH2LegacyApplicationDispatcher, XhttpH2LegacyDispatchError, XhttpH2LegacyExecutor,
};
use crate::xhttp_stream_io::XhttpStreamIo;
use crate::{
    H1CodecLimits, H1ServerPolicy, H1ServerTimeouts, XhttpH1PacketApplicationRouter,
    XhttpH2ConnectionPolicy, XhttpH2ConnectionService,
};

pub enum Security {
    Plain,
    PlainH2,
    PlainBoth,
    Tls(Arc<ServerConfig>),
    Reality {
        runtime: Arc<RealityServerRuntime>,
        network: Arc<ServerNetwork>,
        target_endpoint: RealityAsyncTargetEndpoint,
    },
}

/// Peeks the HTTP/2 connection preface and returns whether it matched along with the consumed prefix.
///
/// # Errors
///
/// Returns any I/O error encountered while reading the connection preface bytes.
pub async fn read_http_preface(io: &mut (impl AsyncRead + Unpin)) -> io::Result<(bool, Bytes)> {
    const H2_PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
    let mut prefix = Vec::with_capacity(H2_PREFACE.len());
    for expected in H2_PREFACE {
        let byte = io.read_u8().await?;
        prefix.push(byte);
        if byte != *expected {
            return Ok((false, Bytes::from(prefix)));
        }
    }
    Ok((true, Bytes::from(prefix)))
}

pub(crate) fn accepts_reality_alpn(alpn: Option<&[u8]>, has_h1: bool, allows_h2: bool) -> bool {
    match alpn {
        None | Some(b"") => has_h1 || allows_h2,
        Some(b"http/1.1") => has_h1,
        Some(b"h2") => allows_h2,
        _ => false,
    }
}

// REALITY usually negotiates no ALPN. In that case the preface can select
// only an enabled protocol. An explicit H1 ALPN cannot be upgraded by bytes.
pub(crate) async fn read_reality_preface(
    io: &mut (impl AsyncRead + Unpin),
    alpn: Option<&[u8]>,
    has_h1: bool,
    allows_h2: bool,
) -> io::Result<(bool, Bytes)> {
    if !accepts_reality_alpn(alpn, has_h1, allows_h2) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "XHTTP REALITY has no compatible ALPN",
        ));
    }
    if !has_h1 || alpn == Some(b"h2") {
        return Ok((true, Bytes::new()));
    }
    let (is_h2, prefix) = read_http_preface(io).await?;
    if is_h2 && (!allows_h2 || alpn == Some(b"http/1.1")) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "XHTTP REALITY cannot accept an HTTP/2 preface on HTTP/1.1",
        ));
    }
    Ok((is_h2, prefix))
}

pub struct Options {
    pub plan: XhttpPlan,
    pub limits: PlainVlessServerPolicy,
    pub parent_limits: PlainVlessServerPolicy,
    pub handshake: Duration,
    pub drain: Duration,
    pub h1: H1ServerPolicy,
    pub has_h1: bool,
    pub allows_h2: bool,
    pub h2: XhttpH2ConnectionPolicy,
    #[cfg(feature = "transport-xhttp-h3")]
    pub h3: Vec<crate::xhttp_h3_server::inbound::Listener>,
    pub trusted_proxies: Option<Arc<weneed_config_adapter::SourceList>>,
}

const DEFAULT_H2_MAX_REQUESTS_PER_CONNECTION: NonZeroU32 = NonZeroU32::MIN.saturating_add(99);

impl Options {
    /// Builds validated listener options for an XHTTP server from its transport plan and limits.
    ///
    /// # Errors
    ///
    /// Returns a static error message if the XHTTP listener, codec, timeout, or admission limits are invalid.
    pub fn new(
        plan: &XhttpPlan,
        limits: PlainVlessServerPolicy,
        fallback_h1: bool,
        handshake: Duration,
        drain: Duration,
    ) -> Result<Self, &'static str> {
        XhttpH2ConnectionService::validate_config(plan)
            .map_err(|_| "invalid XHTTP listener settings")?;
        // Native versions override mode and security defaults for every inbound.
        let (has_h1, allows_h2) = match plan.native() {
            Some(NativeXhttpPlan::Inbound { versions, .. }) => {
                let tcp = versions.tcp_versions();
                (
                    tcp.is_some_and(|v| v.includes(XhttpHttpVersion::H1)),
                    tcp.is_some_and(|v| v.includes(XhttpHttpVersion::H2)),
                )
            }
            _ => (fallback_h1, true),
        };
        // An H1 downlink reserves its physical connection for the whole
        // response. Leave connection capacity for the independent uploads.
        let parents = limits
            .max_active_connections()
            .checked_mul(if has_h1 { 2 } else { 1 })
            .filter(|count| *count <= Semaphore::MAX_PERMITS)
            .ok_or("XHTTP parent capacity exceeds the runtime limit")?;
        let parent_limits = PlainVlessServerPolicy::new(
            parents,
            limits.max_pending_handshakes(),
            limits.cancellation_poll(),
        )
        .map_err(|_| "invalid XHTTP parent limits")?;
        let (request, _) =
            weneed_xhttp::xhttp_application_request::XhttpApplicationRequestPlan::from_config(plan)
                .map_err(|_| "invalid XHTTP packet settings")?;
        let codec = H1CodecLimits::default();
        let head = if let Some(limits) = plan.native_header_limits() {
            usize::try_from(limits.protocol)
                .map_err(|_| "XHTTP HTTP/1.1 header limit exceeds the backend width")?
        } else if plan.server_max_header_bytes() > 0 {
            usize::try_from(plan.server_max_header_bytes())
                .map_err(|_| "XHTTP HTTP/1.1 header limit exceeds the backend width")?
        } else {
            codec.max_head_bytes()
        };
        let codec = H1CodecLimits::new(
            head,
            codec.max_headers(),
            request.max_payload_bytes,
            codec.max_chunk_line_bytes(),
            codec.max_trailer_bytes(),
            codec.max_trailers(),
        )
        .map_err(|_| "invalid XHTTP HTTP/1.1 codec limits")?;
        let timeouts = H1ServerTimeouts::default();
        let timeouts = H1ServerTimeouts::new(
            timeouts.idle(),
            handshake,
            timeouts.max_lifetime(),
            drain,
            timeouts.force_abort(),
            timeouts.report_threshold(),
        )
        .map_err(|_| "invalid XHTTP HTTP/1.1 deadlines")?;
        let h1 = H1ServerPolicy::new(
            parents,
            H1ServerPolicy::default().max_requests_per_connection(),
            timeouts,
            codec,
        )
        .map_err(|_| "invalid XHTTP HTTP/1.1 admission limits")?
        .watch_streaming_peer()
        .with_application_lifetime();
        // The H1 loop owns one request at a time, independent of lifetime totals.
        let h1 = if matches!(
            plan.native(),
            Some(NativeXhttpPlan::Inbound { versions, .. }) if versions.includes(XhttpHttpVersion::H1)
        ) {
            h1.without_total_request_limit()
        } else {
            h1
        };
        let h2 = XhttpH2ConnectionPolicy::new(
            match plan.native() {
                Some(NativeXhttpPlan::Inbound {
                    versions,
                    max_requests_per_connection,
                    ..
                }) if versions.includes(XhttpHttpVersion::H2) => max_requests_per_connection,
                _ => DEFAULT_H2_MAX_REQUESTS_PER_CONNECTION,
            },
            handshake,
            XhttpH2ConnectionPolicy::default().first_settings_timeout(),
            drain,
            limits.cancellation_poll(),
        )
        .map_err(|_| "invalid XHTTP HTTP/2 limits")?;
        Ok(Self {
            plan: plan.clone(),
            limits,
            parent_limits,
            handshake,
            drain,
            h1,
            has_h1,
            allows_h2,
            h2,
            #[cfg(feature = "transport-xhttp-h3")]
            h3: Vec::new(),
            trusted_proxies: None,
        })
    }

    #[must_use]
    pub fn with_trusted_proxies(
        mut self,
        trusted_proxies: Option<Arc<weneed_config_adapter::SourceList>>,
    ) -> Self {
        self.trusted_proxies = trusted_proxies;
        self
    }

    #[must_use]
    pub const fn parent_limits(&self) -> PlainVlessServerPolicy {
        self.parent_limits
    }

    #[cfg(feature = "transport-xhttp-h3")]
    #[must_use]
    pub fn with_h3(mut self, listeners: Vec<crate::xhttp_h3_server::inbound::Listener>) -> Self {
        self.h3 = listeners;
        self
    }
}

pub struct Server {
    security: Security,
    listener_tcp_no_delay: bool,
    h1: Option<Arc<XhttpH1PacketApplicationRouter>>,
    h1_policy: H1ServerPolicy,
    allows_h2: bool,
    h2: XhttpH2ConnectionService,
    legacy: XhttpH2LegacyExecutor,
    reality: RealityServerAsyncObserver,
    cpu: Option<crate::reality_server_async_cpu::RealityCpuHandle>,
    handshake: Duration,
    drain: Duration,
}

#[allow(
    clippy::pub_underscore_fields,
    reason = "Public permit guard preserves active connection ownership for queue callers"
)]
pub struct QueuedApplication {
    pub io: XhttpStreamIo,
    pub admitted_at: Instant,
    pub _permit: OwnedSemaphorePermit,
    pub handshake: OwnedSemaphorePermit,
}

impl QueuedApplication {
    /// Pair each admitted application with one result guard and a private
    /// cancellation token, even on the standalone VLESS entry points.
    pub(crate) async fn supervise<F>(
        mut self,
        stop: &CancellationToken,
        handler: impl FnOnce(Self, CancellationToken) -> F,
    ) where
        F: std::future::Future<Output = ApplicationOutcome>,
    {
        let boundary = self.io.upload_boundary();
        if stop.is_cancelled() || boundary.response_aborted().is_cancelled() {
            return;
        }
        let outcome = self.io.begin_application();
        let session = CancellationToken::new();
        let work = handler(self, session.clone());
        tokio::pin!(work);
        let exit = tokio::select! {
            biased;
            () = stop.cancelled() => None,
            () = boundary.response_aborted().cancelled() => None,
            result = &mut work => Some(result),
        };
        let result = if let Some(result) = exit {
            result
        } else {
            session.cancel();
            work.await
        };
        // A withdrawn GET can still have a complete, consumed POST. Its
        // independent request owner validates both facts before sending FIN.
        if result == ApplicationOutcome::Complete
            || (result == ApplicationOutcome::Cancelled && boundary.response_aborted().is_cancelled())
        {
            outcome.complete();
        }
    }
}

pub use weneed_xhttp::hooks::DuplexDispatcher;

pub struct ApplicationDispatchers {
    pub legacy: XhttpH2LegacyApplicationDispatcher,
    pub duplex: DuplexDispatcher,
}

#[must_use]
pub fn application_queue(
    limits: PlainVlessServerPolicy,
    stop: CancellationToken,
) -> (ApplicationDispatchers, mpsc::Receiver<QueuedApplication>) {
    let capacity = limits.max_active_connections();
    let permits = Arc::new(Semaphore::new(capacity));
    let pending = Arc::new(Semaphore::new(limits.max_pending_handshakes()));
    let (tx, rx) = mpsc::channel(capacity);
    let dispatch = move |io: XhttpStreamIo| {
        // Publish rejection before the writer or the session control drops.
        // Another HTTP request may already be waiting to acknowledge this upload.
        let reject = |error| {
            io.upload_boundary().reject_response();
            error
        };
        if stop.is_cancelled() {
            return Err(reject(XhttpH2ApplicationDispatchError::Closed));
        }
        let permit = Arc::clone(&permits)
            .try_acquire_owned()
            .map_err(|_| reject(XhttpH2ApplicationDispatchError::Full))?;
        let handshake = Arc::clone(&pending)
            .try_acquire_owned()
            .map_err(|_| reject(XhttpH2ApplicationDispatchError::Full))?;
        let slot = tx.try_reserve().map_err(|error| reject(match error {
            mpsc::error::TrySendError::Full(()) => XhttpH2ApplicationDispatchError::Full,
            mpsc::error::TrySendError::Closed(()) => XhttpH2ApplicationDispatchError::Closed,
        }))?;
        io.upload_boundary().enqueue_application();
        slot.send(QueuedApplication {
            io,
            admitted_at: Instant::now(),
            _permit: permit,
            handshake,
        });
        Ok(())
    };
    let legacy = {
        let dispatch = dispatch.clone();
        XhttpH2LegacyApplicationDispatcher::new(move |session| {
            dispatch(XhttpStreamIo::legacy(session)).map_err(|error| match error {
                XhttpH2ApplicationDispatchError::Full => XhttpH2LegacyDispatchError::Full,
                XhttpH2ApplicationDispatchError::Closed => XhttpH2LegacyDispatchError::Closed,
            })
        })
    };
    let duplex = Arc::new(move |stream, boundary, peer, preferred_write_chunk| {
        dispatch(XhttpStreamIo::tracked_duplex(
            stream,
            boundary,
            peer,
            preferred_write_chunk,
        ))
    });
    (ApplicationDispatchers { legacy, duplex }, rx)
}

fn start_reality_cpu(
    security: &Security,
    limits: PlainVlessServerPolicy,
    stop: &CancellationToken,
    observer: &RawServerAsyncObserver,
    reality: &RealityServerAsyncObserver,
) -> Result<Option<RealityCpuOwner>, RawAsyncServeFatal> {
    let Security::Reality { runtime, .. } = security else {
        return Ok(None);
    };
    reality.configure_fallback_limit(
        runtime.fallback_limits().max_connections,
        limits.max_active_connections(),
    );
    let cpu = RealityCpuOwner::start(limits.max_pending_handshakes(), stop.clone())
        .map_err(RawAsyncServeFatal::WorkerSpawn)?;
    reality.install_cpu(cpu.state());
    observer.install_reality(reality.clone());
    Ok(Some(cpu))
}

pub(crate) fn build_http_server(
    security: Security,
    options: &Options,
    listener_tcp_no_delay: bool,
    reality: RealityServerAsyncObserver,
    cpu: Option<crate::reality_server_async_cpu::RealityCpuHandle>,
    unix_error_log: Option<(Arc<crate::LogRuntime>, Box<str>)>,
    owner_stop: &CancellationToken,
) -> io::Result<(Arc<Server>, mpsc::Receiver<QueuedApplication>)> {
    let limits = options.limits;
    let capacity = limits.max_active_connections();
    let (dispatch, rx) = application_queue(limits, owner_stop.clone());
    let ApplicationDispatchers {
        legacy: legacy_dispatch,
        duplex,
    } = dispatch;
    let fallback_max_sessions = NonZeroUsize::new(capacity.saturating_mul(2)).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "XHTTP connection capacity must be positive",
        )
    })?;
    let (registry_policy, _) =
        weneed_xhttp::xhttp_session_registry::xhttp_registry_and_transition_policy(
            &options.plan,
            fallback_max_sessions,
        );
    let h2 = XhttpH2ConnectionService::spawn_listener(
        &options.plan,
        owner_stop.clone(),
        options.h2,
        registry_policy,
    )
    .map_err(io::Error::other)?
    .with_trusted_proxies(options.trusted_proxies.clone(), unix_error_log);
    let legacy = XhttpH2LegacyExecutor::spawn(
        &options.plan,
        h2.application_registry(),
        legacy_dispatch.clone(),
        owner_stop.clone(),
        limits.cancellation_poll(),
    );
    let h1 = options.has_h1.then(|| {
        Arc::new(XhttpH1PacketApplicationRouter::for_listener(
            &options.plan,
            h2.envelope().clone(),
            legacy_dispatch.clone(),
            Arc::clone(&duplex),
            legacy.clone(),
        ))
    });
    let server = Arc::new(Server {
        security,
        listener_tcp_no_delay,
        h1,
        h1_policy: options.h1,
        allows_h2: options.allows_h2,
        h2,
        legacy,
        reality,
        cpu,
        handshake: options.handshake,
        drain: options.drain,
    });
    Ok((server, rx))
}

/// Runs the XHTTP inbound TCP (and optional H3) listeners and VLESS application worker loop.
///
/// # Errors
///
/// Returns a fatal serve error if listener setup, worker spawning, or graceful drain fails.
pub fn serve<R, D, S>(
    listeners: Vec<TcpInboundListener>,
    service: Arc<VlessTcpService<R, D, S>>,
    security: Security,
    #[cfg(feature = "transport-xhttp-h3")] mut options: Options,
    #[cfg(not(feature = "transport-xhttp-h3"))] options: Options,
    stop: &CancellationToken,
    observer: &RawServerAsyncObserver,
    #[cfg(feature = "transport-xhttp-h3")] h3_report: &mut Option<
        crate::XhttpH3PacketEndpointReport,
    >,
) -> Result<(), RawAsyncServeFatal>
where
    R: Resolver + Send + Sync + 'static,
    D: Dialer<Connection = TcpStream> + Send + Sync + 'static,
    S: AddressSelector + Send + Sync + 'static,
{
    for listener in &listeners {
        listener
            .socket
            .set_nonblocking(true)
            .map_err(RawAsyncServeFatal::Listener)?;
    }
    let limits = options.limits;
    let parent_limits = options.parent_limits;
    let handshake = options.handshake;
    let drain = options.drain;
    let reality = RealityServerAsyncObserver::default();
    let cpu = start_reality_cpu(&security, limits, stop, observer, &reality)?;
    let cpu_handle = cpu.as_ref().map(RealityCpuOwner::handle);
    let owner_stop = stop.clone();
    let owner_observer = observer.clone();
    #[cfg(feature = "transport-xhttp-h3")]
    let h3_listeners = std::mem::take(&mut options.h3);
    #[cfg(feature = "transport-xhttp-h3")]
    let worker_stack =
        (!h3_listeners.is_empty()).then_some(crate::xhttp_h3_server::SERVER_THREAD_STACK_BYTES);
    #[cfg(not(feature = "transport-xhttp-h3"))]
    let worker_stack = None;
    let result = serve_owned_with_worker_stack(
        limits,
        true,
        stop,
        observer,
        worker_stack,
        move |bridge| async move {
            let result = async {
                let listeners = listeners
                    .into_iter()
                    .map(TcpInboundListener::into_async)
                    .collect::<io::Result<Vec<_>>>()?;
                let unix_error_log = service
                    .log_runtime()
                    .cloned()
                    .map(|log| (log, Box::<str>::from(service.inbound_tag())));
                let (server, rx) = build_http_server(
                    security,
                    &options,
                    service.listener_tcp_no_delay(),
                    reality,
                    cpu_handle,
                    unix_error_log,
                    &owner_stop,
                )?;
                #[cfg(feature = "transport-xhttp-h3")]
                let h3 = crate::xhttp_h3_server::inbound::start_listeners(
                    h3_listeners,
                    server.h2.envelope().clone(),
                    server.legacy.clone(),
                    CancellationToken::new(),
                    &owner_observer,
                )?;
                let engine = RawServerEngine::Xhttp {
                    server: Arc::clone(&server),
                    policy: parent_limits,
                };
                let owner = StreamOwner {
                    cancel: owner_stop.clone(),
                    observer: owner_observer.clone(),
                    bridge: bridge.clone(),
                    peer: None.into(),
                };
                let tcp = run_raw_servers::<R, D, S>(
                    listeners,
                    engine,
                    drain,
                    owner_stop.clone(),
                    owner_observer,
                    bridge,
                );
                let applications = run_applications(rx, service, owner, handshake, drain);
                #[cfg(not(feature = "transport-xhttp-h3"))]
                let (result, applications) = tokio::join!(tcp, applications);
                #[cfg(feature = "transport-xhttp-h3")]
                let (result, applications) = {
                    let udp = async {
                        let (report, result) =
                            crate::xhttp_h3_server::inbound::serve_listeners(h3, &owner_stop).await;
                        *h3_report = report;
                        result.err().map(io::Error::other)
                    };
                    let (tcp, applications, udp) = tokio::join!(tcp, applications, udp);
                    (tcp.or(udp), applications)
                };
                server.legacy.close();
                Ok::<_, io::Error>(result.or_else(|| applications.err()))
            }
            .await;
            result.unwrap_or_else(Some)
        },
    );
    let joined = cpu
        .map_or(Ok(()), |cpu| cpu.shutdown().map(|_| ()))
        .map_err(RawAsyncServeFatal::WorkerSpawn);
    result.and(joined)
}

/// Runs queued XHTTP VLESS application tasks until cancellation and bounded drain completion.
///
/// # Errors
///
/// Returns `io::ErrorKind::TimedOut` if active application tasks do not drain within `drain`.
pub async fn run_applications<R, D, S>(
    mut queue: mpsc::Receiver<QueuedApplication>,
    service: Arc<VlessTcpService<R, D, S>>,
    owner: StreamOwner,
    handshake: Duration,
    drain: Duration,
) -> io::Result<()>
where
    R: Resolver + Send + Sync + 'static,
    D: Dialer<Connection = TcpStream> + Send + Sync + 'static,
    S: AddressSelector + Send + Sync + 'static,
{
    let mut tasks = JoinSet::new();
    loop {
        tokio::select! {
            biased;
            () = owner.cancel.cancelled() => break,
            joined = tasks.join_next(), if !tasks.is_empty() => {
                if let Some(joined) = joined {
                    observe_application_join(joined, &owner.observer);
                }
            }
            Some(application) = queue.recv() => {
                let service = Arc::clone(&service);
                let mut owner = owner.clone();
                owner.observer.task_started();
                let task = SessionTaskGuard::new(&owner.observer);
                let stop = owner.cancel.clone();
                tasks.spawn(async move {
                    let _task = task;
                    application.supervise(&stop, async move |application, cancel| {
                        let QueuedApplication { io, admitted_at, _permit, handshake: pending } = application;
                        if cancel.is_cancelled() {
                            return ApplicationOutcome::Failed;
                        }
                        owner.cancel = cancel;
                        owner.peer = io.application_peer();
                        let Some(deadline) = admitted_at.checked_add(handshake) else {
                            owner.observer.handshake_failure("XHTTP application deadline overflow".to_owned());
                            return ApplicationOutcome::Failed;
                        };
                        let established = || {
                            drop(pending);
                            owner.observer.vless_response_flushed();
                        };
                        if let Some(encryption) = service.server_encryption() {
                            Box::pin(encrypted_session_outcome(
                                io, encryption, &service, owner.peer.clone(), Some(deadline), established,
                                &owner.cancel, &owner.observer, &owner.bridge,
                                #[cfg(feature = "transport-ws")]
                                None,
                                #[cfg(feature = "transport-grpc")]
                                false,
                                #[cfg(feature = "transport-grpc")]
                                None,
                                #[cfg(feature = "transport-grpc")]
                                None,
                            )).await
                        } else {
                            let boundary = io.upload_boundary();
                            Box::pin(vless_stream_server::run_with_outcome(
                                io, &service, &owner, deadline, drain, established, Some(boundary),
                            )).await
                        }
                    }).await;
                });
            }
        }
    }
    // Dropping the receiver also retires every queued application and permit.
    drop(queue);
    if tokio::time::timeout(drain, join_applications(&mut tasks, &owner.observer))
        .await
        .is_ok()
    {
        return Ok(());
    }
    owner.observer.frontend_drain_timed_out();
    tasks.abort_all();
    let aborted = join_applications(&mut tasks, &owner.observer).await;
    Err(io::Error::new(
        io::ErrorKind::TimedOut,
        format!("XHTTP application drain timed out (forced task cancellations: {aborted})"),
    ))
}

async fn join_applications(tasks: &mut JoinSet<()>, observer: &RawServerAsyncObserver) -> usize {
    let mut aborted = 0;
    while let Some(joined) = tasks.join_next().await {
        aborted += usize::from(observe_application_join(joined, observer));
    }
    aborted
}

fn observe_application_join(
    joined: Result<(), JoinError>,
    observer: &RawServerAsyncObserver,
) -> bool {
    let aborted = joined.as_ref().is_err_and(JoinError::is_cancelled);
    if let Err(error) = &joined
        && !aborted
    {
        observer.relay_failure(format!("XHTTP application task: {error}"));
    }
    observer.task_joined(joined);
    aborted
}

struct RealityConfig<'a> {
    runtime: &'a Arc<RealityServerRuntime>,
    network: &'a Arc<ServerNetwork>,
    target_endpoint: &'a RealityAsyncTargetEndpoint,
}

impl Server {
    pub async fn run(&self, socket: tokio::net::TcpStream, mut context: RawSessionContext) {
        if !context.configure_accepted_tcp(&socket, self.listener_tcp_no_delay) {
            return;
        }
        let conn_local_addr = socket.local_addr().ok().unwrap_or_else(|| {
            SocketAddr::new(std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST), 0)
        });
        let conn_endpoint = context
            .peer
            .map(|addr| weneed_stream_transport::proxy_protocol::InboundEndpointContext::direct_tcp(conn_local_addr, addr));
        match &self.security {
            Security::Plain => {
                context.permits.release_handshake();
                self.run_h1(
                    ObservedAsyncIo::client(socket, &context.observer),
                    &context,
                    conn_endpoint,
                )
                .await;
            }
            Security::PlainH2 => {
                context.permits.release_handshake();
                self.run_h2(
                    ObservedAsyncIo::client(socket, &context.observer),
                    &context,
                    conn_endpoint,
                )
                .await;
            }
            Security::PlainBoth => {
                self.run_plain_both(socket, context, conn_endpoint).await;
            }
            Security::Tls(config) => {
                Box::pin(self.run_tls(socket, config, context, conn_endpoint)).await;
            }
            Security::Reality {
                runtime,
                network,
                target_endpoint,
            } => {
                Box::pin(self.run_reality(
                    socket,
                    RealityConfig {
                        runtime,
                        network,
                        target_endpoint,
                    },
                    context,
                    conn_endpoint,
                ))
                .await;
            }
        }
    }

    async fn run_plain_both(
        &self,
        socket: tokio::net::TcpStream,
        mut context: RawSessionContext,
        conn_endpoint: Option<weneed_stream_transport::proxy_protocol::InboundEndpointContext>,
    ) {
        let Some(deadline) = context.accepted_at.checked_add(self.handshake) else {
            context
                .observer
                .handshake_failure("XHTTP preface deadline overflow".to_owned());
            return;
        };
        let mut io = ObservedAsyncIo::client(socket, &context.observer);
        let (h2, prefix) = match select_establishment(
            read_http_preface(&mut io),
            Some(deadline),
            &context.cancellation,
        )
        .await
        {
            Ok(preface) => preface,
            Err(error) if is_raw_async_cancellation(&error) => {
                context.observer.handshakes_cancelled();
                return;
            }
            Err(error) => {
                context.observer.handshake_failure(error.to_string());
                return;
            }
        };
        context.permits.release_handshake();
        let io = PrefixedIo { io, prefix };
        if h2 {
            self.run_h2(io, &context, conn_endpoint).await;
        } else {
            self.run_h1(io, &context, conn_endpoint).await;
        }
    }

    async fn run_tls(
        &self,
        socket: tokio::net::TcpStream,
        config: &Arc<ServerConfig>,
        mut context: RawSessionContext,
        conn_endpoint: Option<weneed_stream_transport::proxy_protocol::InboundEndpointContext>,
    ) {
        let deadline = context.accepted_at.checked_add(self.handshake);
        let local_addr = socket.local_addr().ok();
        let local_ip = local_addr.map(|addr| addr.ip());
        let peer_ip = socket.peer_addr().ok().map(|addr| addr.ip());
        let (socket, _) = ObservedAsyncIo::client_tls(socket, &context.observer);
        let established = Box::pin(select_establishment(
            crate::tls_bridge::accept_server_tls_for_config_async(
                socket, config, peer_ip, local_ip, local_addr,
            ),
            deadline,
            &context.cancellation,
        ))
        .await;
        let tls = match established {
            Ok(crate::tls_bridge::AcceptServerTlsOutcome::Established(tls)) => tls,
            Ok(crate::tls_bridge::AcceptServerTlsOutcome::AcmeChallengeServed) => {
                context.permits.release_handshake();
                return;
            }
            Err(error) if is_raw_async_cancellation(&error) => {
                context.observer.handshakes_cancelled();
                return;
            }
            Err(error) => {
                context.observer.tls_handshake_failure();
                context.observer.handshake_failure(error.to_string());
                return;
            }
        };
        let Ok(mtls_admission) = weneed_tls_certs::raw_tls_config::client_admission_for_server_config(
            config,
            tls.peer_certificates(),
        ) else {
            context.observer.tls_handshake_failure();
            context
                .observer
                .handshake_failure("XHTTP TLS client certificate rejected".to_owned());
            return;
        };
        context.observer.tls_handshake_completed_with_version(
            tls.negotiated_protocol_version() == Some(rustls::ProtocolVersion::TLSv1_3),
        );
        context.observer.record_alpn(tls.negotiated_server_alpn());
        context.permits.release_handshake();
        match tls.negotiated_server_alpn() {
            Some(b"h2") if self.allows_h2 => {
                self.run_h2_with_mtls(tls, &context, conn_endpoint, Some(mtls_admission))
                    .await;
            }
            Some(b"http/1.1") | None if self.h1.is_some() => {
                let mut tls = tls;
                tls.enable_explicit_flush();
                self.run_h1_with_mtls(tls, &context, conn_endpoint, Some(mtls_admission))
                    .await;
            }
            _ => context
                .observer
                .handshake_failure("XHTTP TLS has no compatible ALPN".to_owned()),
        }
    }

    async fn run_reality(
        &self,
        socket: tokio::net::TcpStream,
        reality: RealityConfig<'_>,
        mut context: RawSessionContext,
        conn_endpoint: Option<weneed_stream_transport::proxy_protocol::InboundEndpointContext>,
    ) {
        let Some(cpu) = self.cpu.clone() else {
            context
                .observer
                .handshake_failure("XHTTP REALITY CPU owner unavailable".to_owned());
            return;
        };
        let proxy_endpoints = socket
            .local_addr()
            .ok()
            .map(|local| (context.peer.or_else(|| socket.peer_addr().ok()), local));
        let authentication = RealityAsyncHandshakeContext::new(
            Arc::clone(reality.runtime),
            Arc::clone(reality.network),
            cpu,
            context.cancellation.clone(),
            context.observer.clone(),
            self.reality.buffers(),
        )
        .with_target_endpoint(reality.target_endpoint.clone())
        .with_proxy_endpoints(proxy_endpoints);
        let outcome = match handshake_accepted(socket, &[], context.accepted_at, authentication).await {
            Ok(outcome) => outcome,
            Err(RuntimeError::Deadline(DeadlineError::Cancelled { .. })) => {
                context.observer.handshakes_cancelled();
                return;
            }
            Err(error) => {
                context.observer.handshake_failure(error.to_string());
                return;
            }
        };
        match outcome {
            RealityAsyncHandshakeOutcome::Authenticated(handoff) => {
                context.permits.release_handshake();
                Box::pin(self.run_reality_authenticated(handoff, &context, conn_endpoint))
                    .await;
            }
            RealityAsyncHandshakeOutcome::Fallback(handoff) => {
                Box::pin(run_observed_fallback_relay(handoff, &self.reality, || {
                    context.permits.release_handshake();
                }))
                .await;
            }
        }
    }

    async fn run_reality_authenticated(
        &self,
        handoff: crate::reality_server_async_handshake::RealityAuthenticatedAsyncHandoff,
        context: &RawSessionContext,
        conn_endpoint: Option<weneed_stream_transport::proxy_protocol::InboundEndpointContext>,
    ) {
        let (mut tls, _, _, _) = handoff.into_parts();
        context.observer.tls_handshake_completed();
        let alpn = tls.negotiated_server_alpn().map(<[u8]>::to_vec);
        context.observer.record_alpn(alpn.as_deref());
        let preface = select_establishment(
            read_reality_preface(&mut tls, alpn.as_deref(), self.h1.is_some(), self.allows_h2),
            context.accepted_at.checked_add(self.handshake),
            &context.cancellation,
        )
        .await;
        match preface {
            Ok((true, prefix)) => {
                self.run_h2(PrefixedIo { io: tls, prefix }, context, conn_endpoint)
                    .await;
            }
            Ok((false, prefix)) => {
                self.run_h1(PrefixedIo { io: tls, prefix }, context, conn_endpoint)
                    .await;
            }
            Err(error) if is_raw_async_cancellation(&error) => {
                context.observer.handshakes_cancelled();
            }
            Err(error) => context.observer.handshake_failure(error.to_string()),
        }
    }

    async fn run_h1<IO>(
        &self,
        io: IO,
        context: &RawSessionContext,
        conn_endpoint: Option<weneed_stream_transport::proxy_protocol::InboundEndpointContext>,
    ) where
        IO: AsyncRead + AsyncWrite + weneed_platform_net::RecordPlaintextBudget + Unpin + Send,
    {
        self.run_h1_with_mtls(io, context, conn_endpoint, None).await;
    }

    async fn run_h1_with_mtls<IO>(
        &self,
        mut io: IO,
        context: &RawSessionContext,
        conn_endpoint: Option<weneed_stream_transport::proxy_protocol::InboundEndpointContext>,
        mtls_admission: Option<weneed_tls_certs::tls_client_auth::ClientCertificateAdmission>,
    ) where
        IO: AsyncRead + AsyncWrite + weneed_platform_net::RecordPlaintextBudget + Unpin + Send,
    {
        use crate::xhttp_h1_close::{PEER_GRACE, Shutdown};
        use weneed_xhttp::xhttp_h1_server::{H1ServerConnectionEnd, H1StreamShutdown};

        let Some(router) = self.h1.as_ref() else {
            context
                .observer
                .handshake_failure("XHTTP HTTP/1.1 router unavailable".to_owned());
            return;
        };
        let effective_max_plaintext = io.effective_max_plaintext();
        let budget = self.drain.min(PEER_GRACE);
        let tls = matches!(self.security, Security::Tls(_));
        let mut streaming = H1StreamShutdown::new(budget);
        let report = Box::pin(
            weneed_xhttp::xhttp_h1_server::serve_h1_connection_with_stream_shutdown(
                &mut io,
                Arc::clone(router),
                context.cancellation.clone(),
                context.cancellation.clone(),
                self.h1_policy.with_tls_datagram_end(tls),
                weneed_xhttp::xhttp_h1_server::H1EndpointPeerContext {
                    peer: context.peer,
                    endpoint: conn_endpoint,
                    mtls_admission,
                    effective_max_plaintext,
                },
                tls.then_some(&mut streaming),
            ),
        )
        .await;
        let observe = tls && matches!(report.end(),
            H1ServerConnectionEnd::RequestClose | H1ServerConnectionEnd::ResponseClose);
        let mut close = Shutdown::new(budget, observe);
        let result = close.finish_server(&mut io, streaming, &context.cancellation).await;
        if !context.cancellation.is_cancelled() {
            match result {
                Ok(peer) => peer.observe("standalone"),
                Err(error) => context.observer.relay_failure(
                    format!("HTTP/1.1 connection retirement: {:?}", error.kind()),
                ),
            }
        }
    }

    async fn run_h2<IO>(
        &self,
        io: IO,
        context: &RawSessionContext,
        conn_endpoint: Option<weneed_stream_transport::proxy_protocol::InboundEndpointContext>,
    ) where
        IO: AsyncRead
            + AsyncWrite
            + weneed_platform_net::RecordPlaintextBudget
            + Unpin
            + Send
            + 'static,
    {
        self.run_h2_with_mtls(io, context, conn_endpoint, None).await;
    }

    async fn run_h2_with_mtls<IO>(
        &self,
        io: IO,
        context: &RawSessionContext,
        conn_endpoint: Option<weneed_stream_transport::proxy_protocol::InboundEndpointContext>,
        mtls_admission: Option<weneed_tls_certs::tls_client_auth::ClientCertificateAdmission>,
    ) where
        IO: AsyncRead
            + AsyncWrite
            + weneed_platform_net::RecordPlaintextBudget
            + Unpin
            + Send
            + 'static,
    {
        let effective_max_plaintext = io.effective_max_plaintext();
        let legacy = self.legacy.clone();
        let result = self
            .h2
            .serve_with_connection_cancellation_endpoint_mtls_and_budget(
                io,
                move |request| {
                    let legacy = legacy.clone();
                    async move { legacy.handle(request).await }
                },
                (
                    context.cancellation.clone(),
                    self.h2.policy().cancellation_poll_interval(),
                ),
                conn_endpoint,
                mtls_admission,
                effective_max_plaintext,
            )
            .await;
        if let Err(error) = result
            && !context.cancellation.is_cancelled()
            && !error.is_cancellation()
        {
            if error.report().is_some() {
                context.observer.relay_failure(error.to_string());
            } else {
                context.observer.handshake_failure(error.to_string());
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn reality_preface_respects_listener_versions_and_explicit_alpn() {
        const H2: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
        const H1: &[u8] = b"POST / HTTP/1.1\r\n";
        for alpn in [None, Some(b"".as_slice()), Some(b"http/1.1".as_slice())] {
            let mut input = H1;
            let (h2, prefix) = read_reality_preface(&mut input, alpn, true, false).await.unwrap();
            assert!(!h2);
            assert_eq!([prefix.as_ref(), input].concat(), H1);
            let mut input = H2;
            let err = read_reality_preface(&mut input, alpn, true, false).await.unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        }
        // The shared gate must reject a forbidden ALPN before it reads any bytes.
        for alpn in [b"h2".as_slice(), b"h3", b"unknown"] {
            let mut input = H1;
            let err = read_reality_preface(&mut input, Some(alpn), true, false).await.unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::InvalidData);
            assert_eq!(input, H1);
        }
        let mut input = H2;
        let (h2, prefix) = read_reality_preface(&mut input, None, true, true).await.unwrap();
        assert!(h2);
        assert_eq!(prefix, H2);
        assert_eq!(input, b"".as_slice());
        assert!(!accepts_reality_alpn(Some(b"http/1.1"), false, true));
        assert!(accepts_reality_alpn(Some(b"h2"), false, true));
        assert!(accepts_reality_alpn(None, false, true));
    }
}
