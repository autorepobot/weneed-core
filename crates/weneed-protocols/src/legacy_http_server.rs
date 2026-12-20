// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! VLESS HTTP listener sessions on the existing raw server owner and bridge.

use std::future::poll_fn;
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpStream};
use std::sync::Arc;
use std::time::{Duration, Instant};

use bytes::Bytes;
use http::{Request, Response, StatusCode};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tokio::task::JoinSet;
use weneed_config_adapter::{LegacyHttpPlan, LegacyHttpVersions};
use weneed_reality_server_flight::CancellationToken;
use weneed_reality_server_runtime::{
    DeadlineError, RealityServerRuntime, RuntimeError,
};
use weneed_routing_core::{AddressSelector, Dialer, Resolver};

use crate::legacy_http::{
    accept_h1_with_xff, build_h2_ok_response, h2_idle_timeout, h2_stream::BodyIo,
    peek_is_h2c_preface, validate_h2_request, wait_h2_idle,
};
use crate::plain_vless_server::PlainVlessServerPolicy;
use crate::plain_vless_tcp::VlessTcpService;
use crate::raw_server_async_observe::{ObservedAsyncIo, RawServerAsyncObserver};
use crate::raw_server_async_session::{
    RawSessionContext, RawSessionPermits, is_raw_async_cancellation, run_plain_encrypted_session,
    select_establishment,
};
use crate::tls_bridge::{AcceptServerTlsOutcome, accept_server_tls_async};
use weneed_tls_certs::raw_tls_config::PreparedServerTls;
use crate::reality_server_async_cpu::RealityCpuHandle;
use crate::reality_server_async_handshake::{
    RealityAsyncHandshakeContext, RealityAsyncHandshakeOutcome, RealityAsyncTargetEndpoint,
    handshake,
};
use crate::reality_server_async_observe::RealityServerAsyncObserver;
use crate::server_network::ServerNetwork;
use crate::vless_stream_server::{self, StreamOwner};

pub enum LegacyHttpSecurity {
    Plain,
    Tls {
        tls: PreparedServerTls,
        reject_unknown_sni: bool,
    },
    Reality {
        runtime: Arc<RealityServerRuntime>,
        network: Arc<ServerNetwork>,
        target_endpoint: RealityAsyncTargetEndpoint,
    },
}

pub struct Server {
    plan: LegacyHttpPlan,
    trusted_proxies: Option<Arc<weneed_config_adapter::SourceList>>,
    security: LegacyHttpSecurity,
    limits: PlainVlessServerPolicy,
    close_budget: Duration,
    active: Arc<Semaphore>,
    handshakes: Arc<Semaphore>,
}

impl Server {
    pub fn new(
        plan: LegacyHttpPlan,
        security: LegacyHttpSecurity,
        limits: PlainVlessServerPolicy,
        close_budget: Duration,
    ) -> Self {
        Self {
            plan,
            trusted_proxies: None,
            security,
            limits,
            close_budget,
            active: Arc::new(Semaphore::new(limits.max_active_connections())),
            handshakes: Arc::new(Semaphore::new(limits.max_pending_handshakes())),
        }
    }

    #[must_use]
    pub fn with_trusted_proxies(
        mut self,
        trusted_proxies: Option<Arc<weneed_config_adapter::SourceList>>,
    ) -> Self {
        self.trusted_proxies = trusted_proxies;
        self
    }

    pub fn is_reality(&self) -> bool {
        matches!(self.security, LegacyHttpSecurity::Reality { .. })
    }

    #[must_use]
    pub fn reality_fallback_max_connections(&self) -> Option<u32> {
        match &self.security {
            LegacyHttpSecurity::Reality { runtime, .. } => runtime.fallback_limits().max_connections,
            LegacyHttpSecurity::Plain | LegacyHttpSecurity::Tls { .. } => None,
        }
    }

    fn deadline(&self, now: Instant) -> Option<Instant> {
        self.limits
            .handshake_timeout()
            .and_then(|budget| now.checked_add(budget))
    }

    fn try_admit(&self) -> Option<(OwnedSemaphorePermit, OwnedSemaphorePermit)> {
        let active = Arc::clone(&self.active).try_acquire_owned().ok()?;
        let handshake = Arc::clone(&self.handshakes).try_acquire_owned().ok()?;
        Some((active, handshake))
    }
}

fn record_handshake_error(observer: &RawServerAsyncObserver, error: &io::Error) {
    if is_raw_async_cancellation(error) {
        observer.handshakes_cancelled();
    } else {
        observer.handshake_failure(error.to_string());
    }
}

#[allow(
    clippy::too_many_lines,
    reason = "One session owns Plain/TLS/REALITY establishment and HTTP/1.1 or HTTP/2 dispatch"
)]
pub async fn run<R, D, S>(
    socket: tokio::net::TcpStream,
    server: Arc<Server>,
    service: Arc<VlessTcpService<R, D, S>>,
    context: RawSessionContext,
    cpu: Option<RealityCpuHandle>,
    reality: Option<RealityServerAsyncObserver>,
) where
    R: Resolver + Send + Sync + 'static,
    D: Dialer<Connection = TcpStream> + Send + Sync + 'static,
    S: AddressSelector + Send + Sync + 'static,
{
    let RawSessionContext {
        mut permits,
        accepted_at,
        peer,
        cancellation,
        observer,
        bridge,
    } = context;
    let owner = StreamOwner {
        cancel: cancellation,
        observer,
        bridge,
        peer: peer.into(),
    };
    let Some(deadline) = server.deadline(accepted_at) else {
        owner
            .observer
            .handshake_failure("invalid legacy HTTP establishment budget".to_owned());
        return;
    };
    let conn_local_addr = socket.local_addr().ok().unwrap_or_else(|| {
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0)
    });
    match &server.security {
        LegacyHttpSecurity::Plain => {
            let io = ObservedAsyncIo::client(socket, &owner.observer);
            serve_transport_io(
                io,
                None,
                true,
                TransportSession {
                    conn_local_addr,
                    server,
                    service,
                    owner,
                    deadline,
                    permits,
                },
            )
            .await;
        }
        LegacyHttpSecurity::Tls {
            tls,
            reject_unknown_sni,
        } => {
            let local_addr = socket.local_addr().ok();
            let local_ip = local_addr.map(|a| a.ip());
            let peer_ip = socket.peer_addr().ok().map(|a| a.ip());
            let (socket, _) = ObservedAsyncIo::client_tls(socket, &owner.observer);
            let outcome = match Box::pin(select_establishment(
                accept_server_tls_async(
                    socket,
                    &tls.endpoint(),
                    peer_ip,
                    local_ip,
                    local_addr,
                ),
                Some(deadline),
                &owner.cancel,
            ))
            .await
            {
                Ok(outcome) => outcome,
                Err(error) => {
                    if is_raw_async_cancellation(&error) {
                        owner.observer.tls_handshakes_cancelled();
                        owner.observer.handshakes_cancelled();
                    } else {
                        owner.observer.tls_handshake_failure();
                        owner.observer.handshake_failure(error.to_string());
                    }
                    return;
                }
            };
            let tls_stream = match outcome {
                AcceptServerTlsOutcome::Established(stream) => stream,
                AcceptServerTlsOutcome::AcmeChallengeServed => return,
            };
            let Ok(mtls_admission) = tls.client_admission(tls_stream.peer_certificates()) else {
                owner.observer.tls_handshake_failure();
                owner
                    .observer
                    .handshake_failure("legacy HTTP TLS client rejected".to_owned());
                return;
            };
            if *reject_unknown_sni
                && !crate::tls_bridge::sni_or_local_ip_matches_cert(
                    tls,
                    tls_stream.requested_server_name(),
                    local_ip,
                )
            {
                owner.observer.tls_handshake_failure();
                owner
                    .observer
                    .handshake_failure("legacy HTTP TLS client rejected".to_owned());
                return;
            }
            let alpn = tls_stream.negotiated_server_alpn();
            let valid_alpn = match server.plan.versions() {
                LegacyHttpVersions::H1Only => {
                    alpn.is_none_or(|v| v.is_empty() || v == b"http/1.1")
                }
                LegacyHttpVersions::H2Only => alpn == Some(b"h2"),
                LegacyHttpVersions::H1AndH2 => {
                    alpn.is_none_or(|v| v.is_empty() || v == b"http/1.1" || v == b"h2")
                }
            };
            if !valid_alpn {
                owner.observer.tls_handshake_failure();
                owner
                    .observer
                    .handshake_failure("legacy HTTP TLS negotiated unsupported ALPN".to_owned());
                return;
            }
            let (mtls_cancel, _mtls_guard) =
                weneed_tls_certs::tls_client_auth::bind_mtls_cancellation(&owner.cancel, &mtls_admission);
            let mut owner = owner;
            owner.cancel = mtls_cancel;
            owner.observer.tls_handshake_completed();
            owner.observer.record_alpn(alpn);
            let use_h2 = alpn == Some(b"h2");
            serve_transport_io(
                tls_stream,
                Some(use_h2),
                false,
                TransportSession {
                    conn_local_addr,
                    server,
                    service,
                    owner,
                    deadline,
                    permits,
                },
            )
            .await;
        }
        LegacyHttpSecurity::Reality {
            runtime,
            network,
            target_endpoint,
        } => {
            let (Some(cpu), Some(reality)) = (cpu, reality) else {
                owner
                    .observer
                    .handshake_failure("legacy HTTP REALITY owner missing".to_owned());
                return;
            };
            let proxy_endpoints = socket
                .local_addr()
                .ok()
                .map(|local| (socket.peer_addr().ok(), local));
            let hs_context = RealityAsyncHandshakeContext::new(
                Arc::clone(runtime),
                Arc::clone(network),
                cpu,
                owner.cancel.clone(),
                owner.observer.clone(),
                reality.buffers(),
            )
            .with_target_endpoint(target_endpoint.clone())
            .with_proxy_endpoints(proxy_endpoints);
            let outcome = tokio::select! {
                biased;
                () = owner.cancel.cancelled() => {
                    owner.observer.handshakes_cancelled();
                    return;
                }
                () = tokio::time::sleep_until(deadline.into()) => {
                    owner
                        .observer
                        .handshake_failure("legacy HTTP REALITY establishment deadline expired".to_owned());
                    return;
                }
                outcome = handshake(socket, accepted_at, hs_context) => outcome,
            };
            let outcome = match outcome {
                Ok(outcome) => outcome,
                Err(RuntimeError::Deadline(DeadlineError::Cancelled { .. })) => {
                    owner.observer.handshakes_cancelled();
                    return;
                }
                Err(error) => {
                    owner.observer.handshake_failure(error.to_string());
                    return;
                }
            };
            match outcome {
                RealityAsyncHandshakeOutcome::Authenticated(handoff) => {
                    let (stream, _, _proof, _boundary) = handoff.into_parts();
                    owner.observer.record_alpn(stream.negotiated_server_alpn());
                    serve_transport_io(
                        stream,
                        None,
                        false,
                        TransportSession {
                            conn_local_addr,
                            server,
                            service,
                            owner,
                            deadline,
                            permits,
                        },
                    )
                    .await;
                }
                RealityAsyncHandshakeOutcome::Fallback(handoff) => {
                    Box::pin(crate::reality_server_async_session::run_observed_fallback_relay(
                        handoff,
                        &reality,
                        || permits.release_handshake(),
                    ))
                    .await;
                }
            }
        }
    }
}

struct TransportSession<R, D, S> {
    conn_local_addr: SocketAddr,
    server: Arc<Server>,
    service: Arc<VlessTcpService<R, D, S>>,
    owner: StreamOwner,
    deadline: Instant,
    permits: RawSessionPermits,
}

async fn serve_transport_io<R, D, S, IO>(
    io: IO,
    negotiated_h2_alpn: Option<bool>,
    is_plain: bool,
    session: TransportSession<R, D, S>,
) where
    R: Resolver + Send + Sync + 'static,
    D: Dialer<Connection = TcpStream> + Send + Sync + 'static,
    S: AddressSelector + Send + Sync + 'static,
    IO: AsyncRead + AsyncWrite + weneed_platform_net::RecordPlaintextBudget + Unpin + Send,
{
    let TransportSession {
        conn_local_addr,
        server,
        service,
        owner,
        deadline,
        mut permits,
    } = session;
    match server.plan.versions() {
        LegacyHttpVersions::H1Only => {
            serve_h1_io(io, conn_local_addr, server, service, owner, deadline, permits).await;
        }
        LegacyHttpVersions::H2Only => {
            match select_establishment(accept_h2(io, &server), Some(deadline), &owner.cancel).await
            {
                Ok((connection, max_data_frame)) => {
                    permits.release_handshake();
                    run_h2(
                        connection,
                        max_data_frame,
                        conn_local_addr,
                        server,
                        service,
                        owner,
                        is_plain,
                    )
                    .await;
                }
                Err(error) => record_handshake_error(&owner.observer, &error),
            }
        }
        LegacyHttpVersions::H1AndH2 => {
            if let Some(use_h2) = negotiated_h2_alpn {
                if use_h2 {
                    match select_establishment(
                        accept_h2(io, &server),
                        Some(deadline),
                        &owner.cancel,
                    )
                    .await
                    {
                        Ok((connection, max_data_frame)) => {
                            permits.release_handshake();
                            run_h2(
                                connection,
                                max_data_frame,
                                conn_local_addr,
                                server,
                                service,
                                owner,
                                is_plain,
                            )
                            .await;
                        }
                        Err(error) => record_handshake_error(&owner.observer, &error),
                    }
                } else {
                    serve_h1_io(io, conn_local_addr, server, service, owner, deadline, permits)
                        .await;
                }
                return;
            }
            match select_establishment(
                peek_is_h2c_preface(io),
                Some(deadline),
                &owner.cancel,
            )
            .await
            {
                Ok((true, prefixed)) => {
                    match select_establishment(
                        accept_h2(prefixed, &server),
                        Some(deadline),
                        &owner.cancel,
                    )
                    .await
                    {
                        Ok((connection, max_data_frame)) => {
                            permits.release_handshake();
                            run_h2(
                                connection,
                                max_data_frame,
                                conn_local_addr,
                                server,
                                service,
                                owner,
                                is_plain,
                            )
                            .await;
                        }
                        Err(error) => record_handshake_error(&owner.observer, &error),
                    }
                }
                Ok((false, prefixed)) => {
                    serve_h1_io(
                        prefixed,
                        conn_local_addr,
                        server,
                        service,
                        owner,
                        deadline,
                        permits,
                    )
                    .await;
                }
                Err(error) => record_handshake_error(&owner.observer, &error),
            }
        }
    }
}

async fn serve_h1_io<R, D, S, IO>(
    io: IO,
    conn_local_addr: SocketAddr,
    server: Arc<Server>,
    service: Arc<VlessTcpService<R, D, S>>,
    mut owner: StreamOwner,
    deadline: Instant,
    mut permits: RawSessionPermits,
) where
    R: Resolver + Send + Sync + 'static,
    D: Dialer<Connection = TcpStream> + Send + Sync + 'static,
    S: AddressSelector + Send + Sync + 'static,
    IO: AsyncRead + AsyncWrite + weneed_platform_net::RecordPlaintextBudget + Unpin + Send,
{
    match select_establishment(
        accept_h1_with_xff(io, &server.plan),
        Some(deadline),
        &owner.cancel,
    )
    .await
    {
        Ok((io, xff)) => {
            owner.peer = owner
                .peer
                .address()
                .and_then(|addr| {
                    weneed_stream_transport::proxy_protocol::InboundEndpointContext::direct_tcp(
                        conn_local_addr,
                        addr,
                    )
                    .with_resolved_http_xff(
                        server.trusted_proxies.as_deref(),
                        xff.iter().map(String::as_bytes),
                        None,
                    )
                    .verified_client()
                })
                .into();
            run_legacy_vless_session(
                io,
                &service,
                &owner,
                deadline,
                server.close_budget,
                || permits.release_handshake(),
            )
            .await;
        }
        Err(error) => record_handshake_error(&owner.observer, &error),
    }
}

async fn accept_h2<IO>(
    io: IO,
    server: &Server,
) -> io::Result<(h2::server::Connection<IO, Bytes>, Option<usize>)>
where
    IO: AsyncRead + AsyncWrite + weneed_platform_net::RecordPlaintextBudget + Unpin,
{
    let streams = u32::try_from(server.limits.max_active_connections())
        .unwrap_or(u32::MAX)
        .min(64);
    let outer_plaintext = io.effective_max_plaintext();
    let max_data_frame = crate::h2_receive_windows::h2_aligned_data_payload(outer_plaintext);
    let mut builder = h2::server::Builder::new();
    crate::h2_receive_windows::configure_data_plane_server(&mut builder)
        .max_concurrent_streams(streams)
        .max_header_list_size(16 * 1024);
    if let Some(cap) =
        crate::h2_receive_windows::h2_max_send_frame_for_record_budget(outer_plaintext)
    {
        builder.max_send_frame_size(cap);
    }
    let connection = builder
        .handshake(io)
        .await
        .map_err(crate::legacy_http::h2_stream::h2_error)?;
    Ok((connection, max_data_frame))
}

async fn run_h2<R, D, S, IO>(
    mut connection: h2::server::Connection<IO, Bytes>,
    max_data_frame: Option<usize>,
    conn_local_addr: SocketAddr,
    server: Arc<Server>,
    service: Arc<VlessTcpService<R, D, S>>,
    owner: StreamOwner,
    is_plain_security: bool,
) where
    R: Resolver + Send + Sync + 'static,
    D: Dialer<Connection = TcpStream> + Send + Sync + 'static,
    S: AddressSelector + Send + Sync + 'static,
    IO: AsyncRead + AsyncWrite + Unpin,
{
    let base_ep = owner.peer.address().map(|addr| {
        weneed_stream_transport::proxy_protocol::InboundEndpointContext::direct_tcp(conn_local_addr, addr)
    });
    let session = StreamOwner {
        cancel: CancellationToken::new(),
        ..owner.clone()
    };
    let idle_timeout = h2_idle_timeout(&server.plan);
    let mut tasks = JoinSet::new();
    let graceful = loop {
        tokio::select! {
            biased;
            () = owner.cancel.cancelled() => break true,
            joined = tasks.join_next(), if !tasks.is_empty() => {
                report_join(joined, &owner.observer);
            }
            request = connection.accept() => match request {
                Some(Ok((request, mut send))) => {
                    let Some(deadline) = server.deadline(Instant::now()) else {
                        owner.observer.handshake_failure("invalid legacy HTTP establishment budget".to_owned());
                        send.send_reset(h2::Reason::INTERNAL_ERROR);
                        continue;
                    };
                    let stream_peer = base_ep.as_ref().and_then(|ep| {
                        ep.with_resolved_header_map_xff(
                            server.trusted_proxies.as_deref(),
                            request.headers(),
                            None,
                        )
                        .verified_client()
                    });
                    if let Some((io, active, handshake)) = negotiate_stream(
                        &server,
                        request,
                        send,
                        &owner.observer,
                        is_plain_security,
                        max_data_frame,
                    ) {
                        let service = Arc::clone(&service);
                        let server = Arc::clone(&server);
                        let mut session = session.clone();
                        session.peer = stream_peer.into();
                        tasks.spawn(async move {
                            let _active = active;
                            run_legacy_vless_session(
                                io,
                                &service,
                                &session,
                                deadline,
                                server.close_budget,
                                || drop(handshake),
                            )
                            .await;
                        });
                    }
                }
                Some(Err(error)) => {
                    owner.observer.relay_failure(error.to_string());
                    break false;
                }
                None => break false,
            },
            () = wait_h2_idle(idle_timeout), if tasks.is_empty() && idle_timeout.is_some() => break true,
        }
    };
    session.cancel.cancel();
    if graceful {
        connection.abrupt_shutdown(h2::Reason::NO_ERROR);
        let _ = tokio::time::timeout(
            Duration::from_millis(250),
            poll_fn(|cx| connection.poll_closed(cx)),
        )
        .await;
    }
    drop(connection);
    while let Some(joined) = tasks.join_next().await {
        report_join(Some(joined), &owner.observer);
    }
}

async fn run_legacy_vless_session<R, D, S, IO, F>(
    io: IO,
    service: &Arc<VlessTcpService<R, D, S>>,
    owner: &StreamOwner,
    deadline: Instant,
    close_budget: Duration,
    on_established: F,
) where
    R: Resolver + Send + Sync + 'static,
    D: Dialer<Connection = TcpStream> + Send + Sync + 'static,
    S: AddressSelector + Send + Sync + 'static,
    IO: AsyncRead + AsyncWrite + weneed_platform_net::RecordPlaintextBudget + Unpin + Send,
    F: FnOnce() + Send,
{
    if let Some(encryption) = service.server_encryption() {
        Box::pin(run_plain_encrypted_session(
            io,
            encryption,
            service,
            owner.peer.clone(),
            Some(deadline),
            on_established,
            &owner.cancel,
            &owner.observer,
            &owner.bridge,
            #[cfg(feature = "transport-ws")]
            None,
            #[cfg(feature = "transport-grpc")]
            false,
            #[cfg(feature = "transport-grpc")]
            None,
            #[cfg(feature = "transport-grpc")]
            None,
        ))
        .await;
    } else {
        Box::pin(vless_stream_server::run(
            io,
            service,
            owner,
            deadline,
            close_budget,
            on_established,
        ))
        .await;
    }
}

fn report_join(
    result: Option<Result<(), tokio::task::JoinError>>,
    observer: &RawServerAsyncObserver,
) {
    if let Some(Err(error)) = result {
        observer.relay_failure(format!("legacy HTTP/2 stream task failed: {error}"));
    }
}

fn negotiate_stream(
    server: &Server,
    request: Request<h2::RecvStream>,
    mut response: h2::server::SendResponse<Bytes>,
    observer: &RawServerAsyncObserver,
    is_plain_security: bool,
    max_data_frame: Option<usize>,
) -> Option<(BodyIo, OwnedSemaphorePermit, OwnedSemaphorePermit)> {
    let status = validate_h2_request(&server.plan, &request, is_plain_security);
    if status != StatusCode::OK {
        let mut headers = Response::new(());
        *headers.status_mut() = status;
        let _ = response.send_response(headers, true);
        observer.handshake_failure(format!("legacy HTTP/2 rejected request: {status}"));
        return None;
    }
    let Some((active, handshake)) = server.try_admit() else {
        response.send_reset(h2::Reason::REFUSED_STREAM);
        return None;
    };
    let headers = build_h2_ok_response(&server.plan);
    match response.send_response(headers, false) {
        Ok(send) => Some((
            BodyIo::server_with_max_frame(request.into_body(), send, max_data_frame),
            active,
            handshake,
        )),
        Err(error) => {
            observer.handshake_failure(error.to_string());
            None
        }
    }
}
