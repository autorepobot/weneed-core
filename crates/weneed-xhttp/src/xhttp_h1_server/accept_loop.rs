// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::{
    Arc, AsyncRead, AsyncWrite, Builder, CancellationToken, Duration, Future, H1Header,
    H1ResponseToEncode, H1ServerConnectionEnd, H1ServerConnectionReport,
    H1ServerEndpointBuildError, H1ServerEndpointReport, H1ServerHandler, H1ServerLifecycle,
    H1ServerPolicy, H1ServerRequest, H1ServerResponse, H1ServerResponseStream,
    H1StreamingResponseToEncode, HTTP1_ALPN, Handle, Instant, JoinError, JoinSet, SocketAddr,
    TcpListener, TcpStream, encode_h1_response, encode_h1_streaming_response_head, std_mpsc,
    timeout,
};
#[cfg(any(test, feature = "test-support"))]
use super::{ConnectionDiagnosticGuard, H1ServerConnectionDiagnosticPhase};
#[cfg(feature = "transport-xhttp")]
use super::{H1BodyFraming, H1DuplexResponse, H1RequestHead, H1UploadOwner};
use super::connection_io::{
    H1ServerReadContext, read_server_request, write_server_response,
    write_server_streaming_body,
};
#[cfg(feature = "transport-xhttp")]
use super::connection_io::{H1DuplexIo, read_duplex_request, write_duplex_body};
use super::endpoint::{H1ServerObserver, H1ServerTransport};
use super::types_and_policy::H1ServerResponseBody;

pub(super) trait H1ServerIo: AsyncRead + AsyncWrite + Unpin + Send {
    fn as_read_mut(&mut self) -> &mut (dyn AsyncRead + Unpin + Send);
    fn as_write_mut(&mut self) -> &mut (dyn AsyncWrite + Unpin + Send);
}

impl<T: AsyncRead + AsyncWrite + Unpin + Send> H1ServerIo for T {
    fn as_read_mut(&mut self) -> &mut (dyn AsyncRead + Unpin + Send) {
        self
    }

    fn as_write_mut(&mut self) -> &mut (dyn AsyncWrite + Unpin + Send) {
        self
    }
}

pub(super) trait DynH1ServerHandler: Send + Sync + 'static {
    #[cfg(feature = "transport-xhttp")]
    fn dyn_open_duplex_from_endpoint(
        &self,
        head: &H1RequestHead,
        peer: Option<SocketAddr>,
        endpoint: Option<&weneed_stream_transport::proxy_protocol::InboundEndpointContext>,
        effective_max_plaintext: Option<usize>,
    ) -> Option<H1DuplexResponse>;

    fn dyn_handle_with_lifetime(
        &self,
        request: H1ServerRequest,
        deadline: Instant,
        forced: CancellationToken,
        effective_max_plaintext: Option<usize>,
    ) -> std::pin::Pin<Box<dyn Future<Output = H1ServerResponse> + Send + 'static>>;

    fn dyn_shutdown(&self);
}

impl<H: H1ServerHandler> DynH1ServerHandler for H {
    #[cfg(feature = "transport-xhttp")]
    fn dyn_open_duplex_from_endpoint(
        &self,
        head: &H1RequestHead,
        peer: Option<SocketAddr>,
        endpoint: Option<&weneed_stream_transport::proxy_protocol::InboundEndpointContext>,
        effective_max_plaintext: Option<usize>,
    ) -> Option<H1DuplexResponse> {
        H1ServerHandler::open_duplex_from_endpoint_with_record_budget(
            self,
            head,
            peer,
            endpoint,
            effective_max_plaintext,
        )
    }

    fn dyn_handle_with_lifetime(
        &self,
        request: H1ServerRequest,
        deadline: Instant,
        forced: CancellationToken,
        effective_max_plaintext: Option<usize>,
    ) -> std::pin::Pin<Box<dyn Future<Output = H1ServerResponse> + Send + 'static>> {
        Box::pin(H1ServerHandler::handle_with_lifetime_and_record_budget(
            self,
            request,
            deadline,
            forced,
            effective_max_plaintext,
        ))
    }

    fn dyn_shutdown(&self) {
        H1ServerHandler::shutdown(self);
    }
}

pub(super) struct H1ServerOwnerContext {
    pub(super) policy: H1ServerPolicy,
    pub(super) transport: H1ServerTransport,
    pub(super) draining: CancellationToken,
    pub(super) forced: CancellationToken,
    pub(super) observer: Arc<H1ServerObserver>,
    pub(super) resource_budgets: Option<Arc<weneed_platform_net::connection_budget::CoreResourceBudgets>>,
    pub(super) inbound_budget: Option<Arc<weneed_platform_net::connection_budget::ConnectionBudget>>,
}

pub(super) fn h1_server_owner<F, H>(
    address: SocketAddr,
    handler_factory: F,
    context: H1ServerOwnerContext,
    startup: &std_mpsc::SyncSender<Result<SocketAddr, H1ServerEndpointBuildError>>,
) -> H1ServerEndpointReport
where
    F: FnOnce(Handle, CancellationToken) -> H,
    H: H1ServerHandler,
{
    let H1ServerOwnerContext {
        policy,
        transport,
        draining,
        forced,
        observer,
        resource_budgets,
        inbound_budget,
    } = context;
    let runtime = match Builder::new_current_thread()
        .enable_io()
        .enable_time()
        .build()
    {
        Ok(runtime) => runtime,
        Err(error) => {
            observer.close();
            let _ = startup.send(Err(H1ServerEndpointBuildError::Runtime(error)));
            return endpoint_report(&observer, Duration::ZERO, false, policy);
        }
    };
    let listener = match runtime.block_on(TcpListener::bind(address)) {
        Ok(listener) => listener,
        Err(error) => {
            observer.close();
            let _ = startup.send(Err(H1ServerEndpointBuildError::Bind(error)));
            return endpoint_report(&observer, Duration::ZERO, false, policy);
        }
    };
    let local_address = match listener.local_addr() {
        Ok(address) => address,
        Err(error) => {
            observer.close();
            let _ = startup.send(Err(H1ServerEndpointBuildError::Bind(error)));
            return endpoint_report(&observer, Duration::ZERO, false, policy);
        }
    };
    let handler: Arc<dyn DynH1ServerHandler> =
        Arc::new(handler_factory(runtime.handle().clone(), forced.clone()));
    if startup.send(Ok(local_address)).is_err() {
        draining.cancel();
        forced.cancel();
    }
    let report = runtime.block_on(run_h1_endpoint(H1EndpointRunParams {
        listener,
        handler,
        policy,
        transport,
        draining,
        forced,
        observer: Arc::clone(&observer),
        resource_budgets,
        inbound_budget,
    }));
    runtime.shutdown_timeout(policy.timeouts.force_abort);
    report
}

pub(super) struct H1EndpointRunParams {
    pub(super) listener: TcpListener,
    pub(super) handler: Arc<dyn DynH1ServerHandler>,
    pub(super) policy: H1ServerPolicy,
    pub(super) transport: H1ServerTransport,
    pub(super) draining: CancellationToken,
    pub(super) forced: CancellationToken,
    pub(super) observer: Arc<H1ServerObserver>,
    pub(super) resource_budgets: Option<Arc<weneed_platform_net::connection_budget::CoreResourceBudgets>>,
    pub(super) inbound_budget: Option<Arc<weneed_platform_net::connection_budget::ConnectionBudget>>,
}

pub(super) struct H1ServeOptions {
    pub(super) draining: CancellationToken,
    pub(super) forced: CancellationToken,
    pub(super) policy: H1ServerPolicy,
    pub(super) peer: Option<SocketAddr>,
    pub(super) endpoint: Option<weneed_stream_transport::proxy_protocol::InboundEndpointContext>,
    pub(super) observer: Option<Arc<H1ServerObserver>>,
    pub(super) mtls_admission: Option<weneed_tls_certs::tls_client_auth::ClientCertificateAdmission>,
    pub(super) effective_max_plaintext: Option<usize>,
    #[cfg(any(test, feature = "test-support"))]
    pub(super) diagnostic: Option<Box<ConnectionDiagnosticGuard>>,
}

#[allow(
    clippy::too_many_lines,
    reason = "Keep accepted-future ownership and endpoint drain together with optional terminal guards"
)]
pub(super) async fn run_h1_endpoint(params: H1EndpointRunParams) -> H1ServerEndpointReport {
    let H1EndpointRunParams {
        listener,
        handler,
        policy,
        transport,
        draining,
        forced,
        observer,
        resource_budgets,
        inbound_budget,
    } = params;
    let mut connections = JoinSet::new();
    loop {
        while let Some(completion) = connections.try_join_next() {
            record_connection_completion(&observer, completion);
        }
        if draining.is_cancelled() || forced.is_cancelled() {
            break;
        }
        if connections.len() >= policy.max_connections {
            tokio::select! {
                () = draining.cancelled() => {}
                () = forced.cancelled() => {}
                completion = connections.join_next() => {
                    if let Some(completion) = completion {
                        record_connection_completion(&observer, completion);
                    }
                }
            }
            continue;
        }

        tokio::select! {
            () = draining.cancelled() => {}
            () = forced.cancelled() => {}
            completion = connections.join_next(), if !connections.is_empty() => {
                if let Some(completion) = completion {
                    record_connection_completion(&observer, completion);
                }
            }
            accepted = listener.accept() => {
                if let Ok((stream, peer)) = accepted {
                    let outer_permit = match (&resource_budgets, &inbound_budget) {
                        (Some(budgets), Some(per_inbound)) => {
                            let Some(permit) = budgets.admit_outer_inbound(per_inbound, Some(peer.ip())) else {
                                continue;
                            };
                            Some(permit)
                        }
                        _ => None,
                    };
                    #[cfg(not(any(test, feature = "test-support")))]
                    let _ = peer;
                    let gauge = observer.open_connection();
                    let connection_handler = Arc::clone(&handler);
                    let connection_draining = draining.clone();
                    let connection_forced = forced.clone();
                    let connection_observer = Arc::clone(&observer);
                    let connection_transport = transport.clone();
                    #[cfg(any(test, feature = "test-support"))]
                    let diagnostic = {
                        let sink = observer.lock().connection_diagnostics.clone();
                        sink.and_then(|sink| {
                            sink.start(
                                stream.local_addr().ok(),
                                Some(peer),
                                connection_forced.clone(),
                                connection_draining.clone(),
                            )
                        })
                    };
                    connections.spawn(async move {
                        let _gauge = gauge;
                        let _outer_permit = outer_permit;
                        if stream.set_nodelay(true).is_err() {
                            return finish_observed_connection_report(H1ServerConnectionReport {
                                end: H1ServerConnectionEnd::Io,
                                requests: 0,
                                bytes_read: 0,
                                bytes_written: 0,
                            },
                            #[cfg(any(test, feature = "test-support"))]
                            diagnostic,
                            );
                        }
                        Box::pin(serve_h1_transport_connection(
                            stream,
                            connection_transport,
                            connection_handler,
                            H1ServeOptions {
                                draining: connection_draining,
                                forced: connection_forced,
                                policy,
                                peer: None,
                                endpoint: None,
                                observer: Some(connection_observer),
                                mtls_admission: None,
                                effective_max_plaintext: None,
                                #[cfg(any(test, feature = "test-support"))]
                                diagnostic,
                            },
                        ))
                        .await
                    });
                } else {
                    observer.record_accept_failure();
                    break;
                }
            }
        }
    }
    drop(listener);
    observer.set_lifecycle(H1ServerLifecycle::Draining);
    let shutdown_started = Instant::now();
    let drain_deadline = shutdown_started.checked_add(policy.timeouts.drain);
    let drained = match drain_deadline {
        Some(deadline) if !forced.is_cancelled() => {
            join_connections_until(&mut connections, &observer, deadline, &forced).await
        }
        _ => connections.is_empty(),
    };
    let drain_timed_out = !drained;
    if !connections.is_empty() {
        forced.cancel();
        if let Some(deadline) = Instant::now().checked_add(policy.timeouts.force_abort) {
            let _ = join_connections_until(&mut connections, &observer, deadline, &forced).await;
        }
    }
    if !connections.is_empty() {
        observer.record_forced_aborts(connections.len());
        connections.shutdown().await;
    }
    forced.cancel();
    handler.dyn_shutdown();
    observer.close();
    endpoint_report(
        &observer,
        shutdown_started.elapsed(),
        drain_timed_out,
        policy,
    )
}

#[allow(
    clippy::too_many_lines,
    reason = "Keep plain/TLS transport accept, handshake timeout, mTLS extraction, and diagnostics together"
)]
pub(super) async fn serve_h1_transport_connection(
    mut stream: TcpStream,
    transport: H1ServerTransport,
    handler: Arc<dyn DynH1ServerHandler>,
    mut options: H1ServeOptions,
) -> H1ServerConnectionReport {
    let peer = stream.peer_addr().ok();
    options.peer = peer;
    match transport {
        H1ServerTransport::Plain => {
            serve_h1_connection_observed_dyn(&mut stream, handler, options, None).await
        }
        H1ServerTransport::Tls {
            config,
            handshake_timeout,
        } => {
            #[cfg(any(test, feature = "test-support"))]
            if let Some(diagnostic) = options.diagnostic.as_deref_mut() {
                diagnostic.phase(H1ServerConnectionDiagnosticPhase::TlsHandshake);
            }
            let local_addr = stream.local_addr().ok();
            let local_ip = local_addr.map(|a| a.ip());
            let peer_ip = peer.map(|a| a.ip());
            let handshake = tokio::select! {
                () = options.forced.cancelled() => {
                    return finish_observed_connection_report(
                        connection_report(H1ServerConnectionEnd::Cancelled, 0, 0, 0),
                        #[cfg(any(test, feature = "test-support"))]
                        options.diagnostic,
                    );
                }
                () = options.draining.cancelled() => {
                    return finish_observed_connection_report(
                        connection_report(H1ServerConnectionEnd::Draining, 0, 0, 0),
                        #[cfg(any(test, feature = "test-support"))]
                        options.diagnostic,
                    );
                }
                handshake = timeout(
                    handshake_timeout,
                    weneed_stream_transport::hooks::accept_server_tls_for_config_async(
                        stream,
                        &config,
                        peer_ip,
                        local_ip,
                        local_addr,
                    ),
                ) => {
                    handshake
                }
            };
            let mut secure = match handshake {
                Ok(Ok(weneed_stream_transport::hooks::AcceptServerTlsOutcome::Established(secure))) => secure,
                Ok(Ok(weneed_stream_transport::hooks::AcceptServerTlsOutcome::AcmeChallengeServed)) => {
                    return finish_observed_connection_report(
                        connection_report(H1ServerConnectionEnd::PeerClosed, 0, 0, 0),
                        #[cfg(any(test, feature = "test-support"))]
                        options.diagnostic,
                    );
                }
                _ => {
                    return finish_observed_connection_report(
                        connection_report(H1ServerConnectionEnd::TlsHandshake, 0, 0, 0),
                        #[cfg(any(test, feature = "test-support"))]
                        options.diagnostic,
                    );
                }
            };
            if !h1_server_alpn_is_compatible(secure.negotiated_server_alpn()) {
                return finish_observed_connection_report(
                    connection_report(H1ServerConnectionEnd::AlpnMismatch, 0, 0, 0),
                    #[cfg(any(test, feature = "test-support"))]
                    options.diagnostic,
                );
            }
            let Ok(mtls_admission) = weneed_tls_certs::raw_tls_config::client_admission_for_server_config(
                &config,
                secure.peer_certificates(),
            ) else {
                return finish_observed_connection_report(
                    connection_report(H1ServerConnectionEnd::TlsHandshake, 0, 0, 0),
                    #[cfg(any(test, feature = "test-support"))]
                    options.diagnostic,
                );
            };
            options.mtls_admission = Some(mtls_admission);
            options.effective_max_plaintext = secure.effective_max_plaintext();
            serve_h1_connection_observed_dyn(&mut secure, handler, options, None).await
        }
    }
}

pub(super) fn h1_server_alpn_is_compatible(protocol: Option<&[u8]>) -> bool {
    protocol.is_none_or(|protocol| protocol == HTTP1_ALPN)
}

pub(super) async fn join_connections_until(
    connections: &mut JoinSet<H1ServerConnectionReport>,
    observer: &H1ServerObserver,
    deadline: Instant,
    forced: &CancellationToken,
) -> bool {
    while !connections.is_empty() {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return false;
        }
        let completion = if forced.is_cancelled() {
            timeout(remaining, connections.join_next()).await
        } else {
            tokio::select! {
                () = forced.cancelled() => return false,
                completion = timeout(remaining, connections.join_next()) => completion,
            }
        };
        match completion {
            Ok(Some(completion)) => record_connection_completion(observer, completion),
            Ok(None) => return true,
            Err(_) => return false,
        }
    }
    true
}

pub(super) fn record_connection_completion(
    observer: &H1ServerObserver,
    completion: Result<H1ServerConnectionReport, JoinError>,
) {
    match completion {
        Ok(report) => observer.record_connection(report),
        Err(error) => observer.record_join_error(&error),
    }
}

pub(super) fn endpoint_report(
    observer: &H1ServerObserver,
    shutdown_duration: Duration,
    drain_timed_out: bool,
    policy: H1ServerPolicy,
) -> H1ServerEndpointReport {
    H1ServerEndpointReport {
        snapshot: observer.snapshot(),
        shutdown_duration,
        drain_timed_out,
        report_threshold_exceeded: shutdown_duration >= policy.timeouts.report_threshold,
    }
}

pub(super) struct H1ParsedServerRequest {
    pub(super) request: H1ServerRequest,
    pub(super) keep_alive: bool,
    pub(super) deadline: Instant,
    pub(super) timeout_end: H1ServerConnectionEnd,
    #[cfg(feature = "transport-xhttp")]
    pub(super) duplex: Option<H1DuplexResponse>,
}

/// Serves one already-established H1 stream without spawning a task. The
/// caller owns the stream future and must retain/join any task used to poll it.
pub async fn serve_h1_connection<I, H>(
    io: I,
    handler: Arc<H>,
    draining: CancellationToken,
    forced: CancellationToken,
    policy: H1ServerPolicy,
) -> H1ServerConnectionReport
where
    I: AsyncRead + AsyncWrite + Unpin + Send,
    H: H1ServerHandler,
{
    serve_h1_connection_from(io, handler, draining, forced, policy, None).await
}

pub async fn serve_h1_connection_from<I, H>(
    io: I,
    handler: Arc<H>,
    draining: CancellationToken,
    forced: CancellationToken,
    policy: H1ServerPolicy,
    peer: Option<SocketAddr>,
) -> H1ServerConnectionReport
where
    I: AsyncRead + AsyncWrite + Unpin + Send,
    H: H1ServerHandler,
{
    serve_h1_connection_from_endpoint(io, handler, draining, forced, policy, peer, None).await
}

pub async fn serve_h1_connection_from_endpoint<I, H>(
    io: I,
    handler: Arc<H>,
    draining: CancellationToken,
    forced: CancellationToken,
    policy: H1ServerPolicy,
    peer: Option<SocketAddr>,
    endpoint: Option<weneed_stream_transport::proxy_protocol::InboundEndpointContext>,
) -> H1ServerConnectionReport
where
    I: AsyncRead + AsyncWrite + Unpin + Send,
    H: H1ServerHandler,
{
    serve_h1_connection_from_endpoint_with_mtls(
        io,
        handler,
        draining,
        forced,
        policy,
        H1EndpointPeerContext {
            peer,
            endpoint,
            mtls_admission: None,
            effective_max_plaintext: None,
        },
    )
    .await
}

/// Peer address, optional PROXY-protocol endpoint, and optional mTLS admission for an H1 server connection.
pub struct H1EndpointPeerContext {
    pub peer: Option<SocketAddr>,
    pub endpoint: Option<weneed_stream_transport::proxy_protocol::InboundEndpointContext>,
    pub mtls_admission: Option<weneed_tls_certs::tls_client_auth::ClientCertificateAdmission>,
    pub effective_max_plaintext: Option<usize>,
}

pub async fn serve_h1_connection_from_endpoint_with_mtls<I, H>(
    io: I,
    handler: Arc<H>,
    draining: CancellationToken,
    forced: CancellationToken,
    policy: H1ServerPolicy,
    peer_context: H1EndpointPeerContext,
) -> H1ServerConnectionReport
where
    I: AsyncRead + AsyncWrite + Unpin + Send,
    H: H1ServerHandler,
{
    serve_h1_connection_with_stream_shutdown(
        io, handler, draining, forced, policy, peer_context, None,
    ).await
}

/// A dedicated streaming response may submit its final chunk with a
/// transport shutdown. Finite responses and duplex uploads remain separate.
pub async fn serve_h1_connection_with_stream_shutdown<I, H>(
    mut io: I,
    handler: Arc<H>,
    draining: CancellationToken,
    forced: CancellationToken,
    policy: H1ServerPolicy,
    peer_context: H1EndpointPeerContext,
    stream_shutdown: Option<&mut super::H1StreamShutdown>,
) -> H1ServerConnectionReport
where
    I: AsyncRead + AsyncWrite + Unpin + Send,
    H: H1ServerHandler,
{
    serve_h1_connection_observed_dyn(
        &mut io,
        handler,
        H1ServeOptions {
            draining,
            forced,
            policy,
            peer: peer_context.peer,
            endpoint: peer_context.endpoint,
            observer: None,
            mtls_admission: peer_context.mtls_admission,
            effective_max_plaintext: peer_context.effective_max_plaintext,
            #[cfg(any(test, feature = "test-support"))]
            diagnostic: None,
        },
        stream_shutdown,
    )
    .await
}

#[cfg(test)]
pub(super) async fn serve_h1_connection_observed<I, H>(
    mut io: I,
    handler: Arc<H>,
    options: H1ServeOptions,
) -> H1ServerConnectionReport
where
    I: AsyncRead + AsyncWrite + Unpin + Send,
    H: H1ServerHandler,
{
    let handler: Arc<dyn DynH1ServerHandler> = handler;
    serve_h1_connection_observed_dyn(&mut io, handler, options, None).await
}

pub(super) async fn serve_h1_connection_observed_dyn(
    io: &mut dyn H1ServerIo,
    handler: Arc<dyn DynH1ServerHandler>,
    options: H1ServeOptions,
    stream_shutdown: Option<&mut super::H1StreamShutdown>,
) -> H1ServerConnectionReport {
    let H1ServeOptions {
        draining,
        forced,
        policy,
        peer,
        endpoint,
        observer,
        mtls_admission,
        effective_max_plaintext,
        #[cfg(any(test, feature = "test-support"))]
        mut diagnostic,
    } = options;
    let born = Instant::now();
    let lifetime_deadline = born.checked_add(policy.timeouts.max_lifetime);
    #[cfg(any(test, feature = "test-support"))]
    if let Some(diagnostic) = diagnostic.as_deref_mut() {
        diagnostic.begin_h1(born, lifetime_deadline);
    }
    let Some(lifetime_deadline) = lifetime_deadline else {
        return finish_observed_connection_report(
            connection_report(H1ServerConnectionEnd::MaxLifetime, 0, 0, 0),
            #[cfg(any(test, feature = "test-support"))]
            diagnostic,
        );
    };
    let (eff_draining, eff_forced, _mtls_watch_guard) =
        spawn_mtls_watch(mtls_admission.as_ref(), draining, forced, policy.timeouts.idle);
    H1ConnectionExecution {
        io,
        stream_shutdown,
        handler,
        draining: eff_draining,
        forced: eff_forced,
        policy,
        peer,
        endpoint,
        observer,
        mtls_admission,
        effective_max_plaintext,
        #[cfg(any(test, feature = "test-support"))]
        diagnostic,
        lifetime_deadline,
        last_used: born,
        buffer: Vec::new(),
        requests: 0,
        bytes_read: 0,
        bytes_written: 0,
    }
    .run()
    .await
}

pub(super) struct H1ConnectionExecution<'a> {
    pub(super) io: &'a mut dyn H1ServerIo,
    pub(super) stream_shutdown: Option<&'a mut super::H1StreamShutdown>,
    pub(super) handler: Arc<dyn DynH1ServerHandler>,
    pub(super) draining: CancellationToken,
    pub(super) forced: CancellationToken,
    pub(super) policy: H1ServerPolicy,
    pub(super) peer: Option<SocketAddr>,
    pub(super) endpoint: Option<weneed_stream_transport::proxy_protocol::InboundEndpointContext>,
    pub(super) observer: Option<Arc<H1ServerObserver>>,
    pub(super) mtls_admission: Option<weneed_tls_certs::tls_client_auth::ClientCertificateAdmission>,
    pub(super) effective_max_plaintext: Option<usize>,
    #[cfg(any(test, feature = "test-support"))]
    pub(super) diagnostic: Option<Box<ConnectionDiagnosticGuard>>,
    pub(super) lifetime_deadline: Instant,
    pub(super) last_used: Instant,
    pub(super) buffer: Vec<u8>,
    pub(super) requests: usize,
    pub(super) bytes_read: u64,
    pub(super) bytes_written: u64,
}

impl H1ConnectionExecution<'_> {
    pub(super) async fn run(mut self) -> H1ServerConnectionReport {
        loop {
            if self.forced.is_cancelled() {
                return self.report(H1ServerConnectionEnd::Cancelled);
            }
            if self.draining.is_cancelled()
                || self.mtls_admission.as_ref().is_some_and(|adm| !adm.allows_request())
            {
                return self.report(H1ServerConnectionEnd::Draining);
            }
            if self.policy.request_limit_reached(self.requests) {
                return self.report(H1ServerConnectionEnd::RequestLimit);
            }
            let parsed = {
                let mut context = H1ServerReadContext {
                    lifetime_deadline: self.lifetime_deadline,
                    draining: &self.draining,
                    forced: &self.forced,
                    policy: self.policy,
                    peer: self.peer,
                    endpoint: self.endpoint.as_ref(),
                    #[cfg(feature = "transport-xhttp")]
                    effective_max_plaintext: self.effective_max_plaintext,
                    bytes_read: &mut self.bytes_read,
                    #[cfg(any(test, feature = "test-support"))]
                    diagnostic: self.diagnostic.as_deref_mut(),
                };
                read_server_request(
                    self.io.as_read_mut(), &mut self.buffer, self.last_used, &mut context,
                    self.handler.as_ref(),
                ).await
            };
            let parsed = match parsed {
                Ok(Some(parsed)) => parsed,
                Ok(None) => return self.report(H1ServerConnectionEnd::PeerClosed),
                Err(end) => return self.report(end),
            };
            let req_mtls = self
                .mtls_admission
                .as_ref()
                .filter(|adm| adm.has_client_auth_policy())
                .map(|adm| {
                    crate::xhttp_mtls_auth::XhttpMtlsRequestAuth::from_admission(adm)
                        .with_inflight_permit()
                });
            let res = if let Some(auth) = req_mtls {
                crate::xhttp_mtls_auth::scope_xhttp_mtls_auth(auth, self.process_request(parsed))
                    .await
            } else {
                self.process_request(parsed).await
            };
            match res {
                Ok(None) => {}
                Ok(Some(end)) | Err(end) => return self.report(end),
            }
        }
    }

    #[allow(
        clippy::too_many_lines,
        reason = "Keep the original request and response order together with optional phase observations"
    )]
    pub(super) async fn process_request(
        &mut self,
        parsed: H1ParsedServerRequest,
    ) -> Result<Option<H1ServerConnectionEnd>, H1ServerConnectionEnd> {
        let H1ParsedServerRequest {
            request,
            keep_alive,
            deadline,
            timeout_end,
            #[cfg(feature = "transport-xhttp")]
            duplex,
        } = parsed;
        self.requests = self.requests.saturating_add(1);
        #[cfg(any(test, feature = "test-support"))]
        if let Some(diagnostic) = self.diagnostic.as_deref_mut() {
            diagnostic.request_started(self.requests);
        }
        let request_gauge = self.observer.as_ref().map(H1ServerObserver::open_request);
        #[cfg(feature = "transport-xhttp")]
        let framing = request.head().framing();
        let forced = self.forced.clone();
        let handled = run_handler_until(
            Arc::clone(&self.handler),
            request,
            deadline,
            timeout_end,
            &forced,
            self.effective_max_plaintext,
        );
        #[cfg(feature = "transport-xhttp")]
        let response = match duplex {
            Some(H1DuplexResponse::Accepted { headers, connection, upload_owner }) => {
                self.write_duplex_response(headers, connection, upload_owner, framing, deadline, timeout_end).await?;
                return Ok(Some(H1ServerConnectionEnd::ResponseClose));
            }
            Some(H1DuplexResponse::Rejected(mut response)) => {
                response.close = true;
                response
            }
            None => handled.await?,
        };
        #[cfg(not(feature = "transport-xhttp"))]
        let response = handled.await?;
        let H1ServerResponse {
            status,
            headers,
            body,
            close,
        } = response;
        #[cfg(any(test, feature = "test-support"))]
        if let Some(diagnostic) = self.diagnostic.as_deref_mut() {
            diagnostic.phase(H1ServerConnectionDiagnosticPhase::ResponseHead);
        }
        let now = Instant::now();
        let request_limit = self.policy.request_limit_reached(self.requests);
        let lifetime_expired = self.policy.retire_after_response(now, self.lifetime_deadline);
        let streaming = matches!(&body, H1ServerResponseBody::Streaming(_));
        let force_close = streaming
            || close
            || !keep_alive
            || request_limit
            || lifetime_expired
            || self.draining.is_cancelled();
        match body {
            H1ServerResponseBody::Finite(body) => {
                #[cfg(any(test, feature = "test-support"))]
                if let Some(diagnostic) = self.diagnostic.as_deref_mut() {
                    diagnostic.phase(H1ServerConnectionDiagnosticPhase::FiniteResponse);
                }
                self.write_finite_response(
                    H1ResponseToEncode::new(status, &headers, &body, force_close),
                    deadline,
                    timeout_end,
                )
                .await?;
            }
            H1ServerResponseBody::Streaming(body) => {
                self.write_streaming_response(status, &headers, body, deadline, timeout_end)
                    .await?;
            }
        }
        #[cfg(any(test, feature = "test-support"))]
        if let Some(diagnostic) = self.diagnostic.as_deref_mut() {
            diagnostic.phase(H1ServerConnectionDiagnosticPhase::ResponseComplete);
        }
        drop(request_gauge);
        self.last_used = Instant::now();
        let close_end = match (close, keep_alive, request_limit, lifetime_expired) {
            (true, ..) => H1ServerConnectionEnd::ResponseClose,
            (_, false, ..) => H1ServerConnectionEnd::RequestClose,
            (_, _, true, _) => H1ServerConnectionEnd::RequestLimit,
            (_, _, _, true) => H1ServerConnectionEnd::MaxLifetime,
            _ => H1ServerConnectionEnd::Draining,
        };
        Ok(force_close.then_some(close_end))
    }

    pub(super) async fn write_streaming_response(
        &mut self,
        status: u16,
        headers: &[H1Header],
        mut body: H1ServerResponseStream,
        deadline: Instant,
        timeout_end: H1ServerConnectionEnd,
    ) -> Result<(), H1ServerConnectionEnd> {
        let encoded = match encode_h1_streaming_response_head(
            H1StreamingResponseToEncode::new(status, headers, true),
            self.policy.codec,
        ) {
            Ok(encoded) => encoded,
            Err(error) => {
                self.write_internal_error(deadline, timeout_end).await;
                return Err(H1ServerConnectionEnd::InvalidResponse(error));
            }
        };
        write_server_response(
            self.io.as_write_mut(),
            &encoded,
            deadline,
            timeout_end,
            &self.forced,
            &mut self.bytes_written,
            #[cfg(any(test, feature = "test-support"))]
            self.diagnostic.as_deref_mut(),
        )
        .await?;
        #[cfg(any(test, feature = "test-support"))]
        if let Some(diagnostic) = self.diagnostic.as_deref_mut() {
            diagnostic.begin_stream_body();
        }
        let max_chunk_body = self
            .effective_max_plaintext
            .map(super::max_h1_chunk_body_for_record);
        // Subscribe once per GET. A failed POST must also interrupt an
        // in-flight socket write, even if the application never writes again.
        #[cfg(feature = "transport-xhttp")]
        let aborted = body.aborted.take();
        let transfer = write_server_streaming_body(
            self.io,
            &mut body,
            self.policy.body_lifetime(self.lifetime_deadline),
            &self.forced,
            &mut self.bytes_written,
            self.policy.watch_streaming_peer,
            max_chunk_body,
            self.stream_shutdown.as_deref_mut(),
            #[cfg(any(test, feature = "test-support"))]
            self.diagnostic.as_deref_mut(),
        );
        #[cfg(feature = "transport-xhttp")]
        if let Some(aborted) = aborted {
            return tokio::select! {
                biased;
                () = aborted.cancelled() => Err(H1ServerConnectionEnd::StreamingAborted),
                result = transfer => result,
            };
        }
        transfer.await
    }

    #[cfg(feature = "transport-xhttp")]
    pub(super) async fn write_duplex_response(
        &mut self,
        headers: Vec<H1Header>,
        connection: tokio::io::DuplexStream,
        upload_owner: H1UploadOwner,
        framing: H1BodyFraming,
        deadline: Instant,
        timeout_end: H1ServerConnectionEnd,
    ) -> Result<(), H1ServerConnectionEnd> {
        let encoded = encode_h1_streaming_response_head(
            H1StreamingResponseToEncode::new(200, &headers, true),
            self.policy.codec,
        ).map_err(H1ServerConnectionEnd::InvalidResponse)?;
        write_server_response(
            self.io.as_write_mut(), &encoded, deadline, timeout_end, &self.forced, &mut self.bytes_written,
            #[cfg(any(test, feature = "test-support"))]
            self.diagnostic.as_deref_mut(),
        ).await?;
        let (mut read, mut write) = tokio::io::split(&mut *self.io);
        let (mut download, mut upload) = tokio::io::split(connection);
        let lifetime = self.policy.body_lifetime(self.lifetime_deadline);
        let stop = &self.forced;
        let tls_datagram_end = self.policy.tls_datagram_end;
        let H1UploadOwner { boundary, upload_finished, on_first_payload, response_owner } = upload_owner;
        let context = H1DuplexIo {
            lifetime,
            forced: stop,
            limits: self.policy.codec,
            upload_finished: upload_finished.as_deref(),
            boundary: &boundary,
            max_chunk_body: self
                .effective_max_plaintext
                .map_or(super::SERVER_IO_CHUNK_BYTES, super::max_h1_chunk_body_for_record),
        };
        let transfer = async {
            let hold = async {
                if let Some(owner) = response_owner {
                    owner.await.map_err(|_| H1ServerConnectionEnd::StreamingAborted)?;
                }
                Ok(())
            };
            let request = async {
                let body = read_duplex_request(
                    &mut read, &mut upload, &mut self.buffer, framing,
                    &mut self.bytes_read, &context, on_first_payload,
                );
                let count = boundary.request_body(body, upload_finished.is_none()).await?;
                Ok::<_, H1ServerConnectionEnd>((count, read))
            };
            let submitted = {
                let response = write_duplex_body(
                    &mut download, &mut write, &mut self.bytes_written, context,
                );
                // Keep the request decoder off the listener's stack. Both
                // paths share one allocation per streaming HTTP/1 request.
                let mut request = Box::pin(request);
                tokio::pin!(response);
                if upload_finished.is_none() {
                    super::connection_io::single_response(
                        request.as_mut(), response.as_mut(), &boundary, tls_datagram_end,
                    ).await?
                } else {
                    let ((count, _), (), ()) = tokio::try_join!(request.as_mut(), response.as_mut(), hold)?;
                    count
                }
            };
            if boundary.discarded(submitted) {
                return Err(H1ServerConnectionEnd::IncompleteUpload(std::io::ErrorKind::InvalidData));
            }
            if boundary.response_failed() {
                return Err(H1ServerConnectionEnd::StreamingAborted);
            }
            // The split POST acknowledges a checked request. Its GET has
            // its own response and may have ended while uploads were live.
            if upload_finished.is_some() {
                if !boundary.confirm_post(submitted, stop).await {
                    boundary.abort_response();
                    return Err(H1ServerConnectionEnd::StreamingAborted);
                }
                let (deadline, timeout_end) = lifetime.write_deadline()?;
                write_server_response(
                    &mut write, b"0\r\n\r\n", deadline, timeout_end,
                    stop, &mut self.bytes_written,
                    #[cfg(any(test, feature = "test-support"))]
                    None,
                ).await?;
            }
            Ok(())
        };
        tokio::select! {
            biased;
            () = stop.cancelled() => Err(H1ServerConnectionEnd::Cancelled),
            () = lifetime.expired() => Err(H1ServerConnectionEnd::MaxLifetime),
            result = transfer => result,
        }
    }

    pub(super) async fn write_finite_response(
        &mut self,
        response: H1ResponseToEncode<'_>,
        deadline: Instant,
        timeout_end: H1ServerConnectionEnd,
    ) -> Result<(), H1ServerConnectionEnd> {
        let encoded = match encode_h1_response(response, self.policy.codec) {
            Ok(encoded) => encoded,
            Err(error) => {
                self.write_internal_error(deadline, timeout_end).await;
                return Err(H1ServerConnectionEnd::InvalidResponse(error));
            }
        };
        write_server_response(
            self.io.as_write_mut(),
            &encoded,
            deadline,
            timeout_end,
            &self.forced,
            &mut self.bytes_written,
            #[cfg(any(test, feature = "test-support"))]
            self.diagnostic.as_deref_mut(),
        )
        .await
    }

    pub(super) async fn write_internal_error(
        &mut self,
        deadline: Instant,
        timeout_end: H1ServerConnectionEnd,
    ) {
        let Ok(fallback) = encode_h1_response(
            H1ResponseToEncode::new(500, &[], &[], true),
            self.policy.codec,
        ) else {
            return;
        };
        let _ = write_server_response(
            self.io.as_write_mut(),
            &fallback,
            deadline,
            timeout_end,
            &self.forced,
            &mut self.bytes_written,
            #[cfg(any(test, feature = "test-support"))]
            self.diagnostic.as_deref_mut(),
        )
        .await;
    }

    pub(super) fn report(&mut self, end: H1ServerConnectionEnd) -> H1ServerConnectionReport {
        finish_observed_connection_report(
            connection_report(end, self.requests, self.bytes_read, self.bytes_written),
            #[cfg(any(test, feature = "test-support"))]
            self.diagnostic.take(),
        )
    }
}

pub(super) fn finish_observed_connection_report(
    report: H1ServerConnectionReport,
    #[cfg(any(test, feature = "test-support"))] mut diagnostic: Option<
        Box<ConnectionDiagnosticGuard>,
    >,
) -> H1ServerConnectionReport {
    #[cfg(any(test, feature = "test-support"))]
    if let Some(diagnostic) = diagnostic.as_deref_mut() {
        diagnostic.finish(report);
    }
    report
}

pub(super) async fn run_handler_until(
    handler: Arc<dyn DynH1ServerHandler>,
    request: H1ServerRequest,
    deadline: Instant,
    timeout_end: H1ServerConnectionEnd,
    forced: &CancellationToken,
    effective_max_plaintext: Option<usize>,
) -> Result<H1ServerResponse, H1ServerConnectionEnd> {
    let remaining = deadline.saturating_duration_since(Instant::now());
    if remaining.is_zero() {
        return Err(timeout_end);
    }
    tokio::select! {
        () = forced.cancelled() => Err(H1ServerConnectionEnd::Cancelled),
        response = timeout(
            remaining,
            handler.dyn_handle_with_lifetime(request, deadline, forced.clone(), effective_max_plaintext),
        ) => {
            response.map_err(|_| timeout_end)
        }
    }
}

pub(super) fn connection_report(
    end: H1ServerConnectionEnd,
    requests: usize,
    bytes_read: u64,
    bytes_written: u64,
) -> H1ServerConnectionReport {
    H1ServerConnectionReport {
        end,
        requests,
        bytes_read,
        bytes_written,
    }
}

struct AbortOnDrop(tokio::task::JoinHandle<()>);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

// Bind mTLS rotation/expiry monitoring into H1 draining & forced tokens:
// - On rotation or expiry, immediately cancel `draining` so idle keep-alive closes at once and
//   an in-flight response stops accepting further requests (Connection: close).
// - If explicitly revoked, cancel `forced` immediately; otherwise cap in-flight drain at
//   `mtls_drain_timeout` (minNonZero(connIdleTimeoutSecs, 30s)).
fn spawn_mtls_watch(
    mtls_admission: Option<&weneed_tls_certs::tls_client_auth::ClientCertificateAdmission>,
    draining: CancellationToken,
    forced: CancellationToken,
    idle_timeout: Duration,
) -> (CancellationToken, CancellationToken, Option<AbortOnDrop>) {
    let Some(adm) = mtls_admission.filter(|adm| adm.needs_monitoring()) else {
        return (draining, forced, None);
    };
    let child_drain = CancellationToken::new();
    let child_force = CancellationToken::new();
    if draining.is_cancelled() {
        child_drain.cancel();
    }
    if forced.is_cancelled() {
        child_force.cancel();
    }
    let drain_cap = weneed_tls_certs::tls_client_auth::mtls_drain_timeout(Some(idle_timeout));
    let cd = child_drain.clone();
    let cf = child_force.clone();
    let adm_bg = adm.clone();
    let handle = tokio::spawn(async move {
        let status = loop {
            tokio::select! {
                biased;
                () = cf.cancelled() => return,
                () = forced.cancelled() => {
                    cd.cancel();
                    cf.cancel();
                    return;
                }
                () = draining.cancelled(), if !cd.is_cancelled() => {
                    cd.cancel();
                }
                st = adm_bg.wait_invalidated() => break st,
            }
        };
        cd.cancel();
        if matches!(
            status,
            weneed_tls_certs::tls_client_auth::ClientAuthStatus::GenerationRotated {
                still_verified: false
            }
        ) {
            cf.cancel();
        } else {
            tokio::select! {
                biased;
                () = cf.cancelled() => {}
                () = forced.cancelled() => {
                    cf.cancel();
                }
                () = adm_bg.wait_explicit_revocation() => {
                    cf.cancel();
                }
                () = tokio::time::sleep(drain_cap) => {
                    cf.cancel();
                }
            }
        }
    });
    (child_drain, child_force, Some(AbortOnDrop(handle)))
}

#[cfg(test)]
#[path = "mtls_watch_tests.rs"]
mod mtls_watch_tests;
