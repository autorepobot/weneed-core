// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Instant;
use bytes::Bytes;
use tokio::io::{AsyncRead, AsyncWrite};
use weneed_reality_server_flight::CancellationToken;
use weneed_reality_server_runtime::{DeadlineError, RuntimeError};
use crate::connection_budget::StreamBudget;
use crate::native_socks_transport::{NativeFrontendReport, NativeSocksDispatcher};
use crate::raw_server_async_session::select_establishment;
use crate::raw_tls_config::{AcceptServerTlsOutcome, accept_server_tls_async};
use crate::reality_server_async_handshake::{RealityAsyncHandshakeContext, RealityAsyncHandshakeOutcome, handshake_with_prefix};
use crate::reality_server_async_session::run_observed_fallback_relay;
use crate::sni_router::{HandshakeDropGuard, SniRouterServices};
use crate::socks_async_session::{AsyncSocksSessionError, AsyncSocksSessionEvent, AsyncSocksSessionObserver};
use crate::socks_raw_async_session::{AsyncRawSocksSessionReport, AsyncRawSocksSessionTermination, RawUploadReady};
use crate::socks_session::{SocksSessionError, SocksSessionPolicy};
use crate::{SocksHandshakeIoError, TcpDispatchError};
use super::prepare::{BareTcpRstIo, ShadowsocksInboundSecurity, ShadowsocksInboundCarrier, PreparedShadowsocksInbound};
#[cfg(feature = "transport-grpc")]
use super::transports::run_shadowsocks_grpc_h2;
#[cfg(feature = "transport-legacy-http")]
use super::transports::run_shadowsocks_legacy_http_h2;
#[cfg(feature = "transport-xhttp")]
use super::transports::{run_shadowsocks_xhttp_h1, run_shadowsocks_xhttp_h2};
use super::wire_tcp::serve_shadowsocks_wire_io;

#[cfg(any(
    feature = "transport-legacy-http",
    feature = "transport-grpc",
    feature = "transport-xhttp",
    feature = "transport-quic",
    feature = "transport-mkcp"
))]
pub(super) struct RegisteredShadowsocksObserver(pub(super) crate::outbound_mux_pool::MuxRegistryGuard);

#[cfg(any(
    feature = "transport-legacy-http",
    feature = "transport-grpc",
    feature = "transport-xhttp",
    feature = "transport-quic",
    feature = "transport-mkcp"
))]
impl AsyncSocksSessionObserver for RegisteredShadowsocksObserver {
    fn core_session_id(&self) -> Option<usize> {
        Some(self.0.id)
    }

    fn observe(&self, _event: AsyncSocksSessionEvent, _at: Instant) {}
}

pub(super) fn handshake_read_err(kind: io::ErrorKind) -> AsyncSocksSessionError {
    SocksSessionError::Handshake(SocksHandshakeIoError::Read { kind }).into()
}

pub(super) fn observe_cancel<O: AsyncSocksSessionObserver + ?Sized>(
    report: &mut AsyncRawSocksSessionReport,
    observer: &O,
    admitted_at: Instant,
) -> AsyncRawSocksSessionTermination {
    let at = Instant::now();
    observer.observe(AsyncSocksSessionEvent::CancellationObserved, at);
    NativeFrontendReport::observe(
        report,
        AsyncSocksSessionEvent::CancellationObserved,
        at,
        admitted_at,
    );
    AsyncRawSocksSessionTermination::Cancelled
}

/// Serves an accepted TCP stream (or decrypted outer TLS stream via `sniRouter` / `vlessReverse`).
///
/// # Errors
/// Returns `AsyncSocksSessionError` if establishment deadlines overflow, outer TLS/REALITY or
/// carrier handshakes fail, or downstream SOCKS/protocol dispatch returns a fatal error.
#[allow(
    clippy::too_many_arguments,
    clippy::too_many_lines,
    reason = "public direct listener entry point preserves flat runtime parameters and dispatches Plain/TLS/REALITY security"
)]
pub async fn serve_shadowsocks_direct_listener<D, O>(
    socket: crate::listener_socket::InboundStreamIo,
    prebuf: Vec<u8>,
    endpoint: crate::proxy_protocol::InboundEndpointContext,
    prepared: &Arc<PreparedShadowsocksInbound>,
    services: &Arc<SniRouterServices>,
    dispatcher: &D,
    admitted_at: Instant,
    session_policy: SocksSessionPolicy,
    cancellation: &CancellationToken,
    observer: &O,
    streams: &StreamBudget,
    report: &mut AsyncRawSocksSessionReport,
    handshake_guard: HandshakeDropGuard<'_, O>,
) -> Result<AsyncRawSocksSessionTermination, AsyncSocksSessionError>
where
    D: NativeSocksDispatcher<Session = RawUploadReady> + ?Sized,
    O: AsyncSocksSessionObserver + ?Sized,
{
    let verified_client = endpoint.verified_client();
    let verified_ip = endpoint.verified_client_ip();
    let route_local = endpoint.route_local();
    let socket_local = endpoint.socket_local();
    let hs_timeout = dispatcher
        .inbound_handshake_timeout(Some(&prepared.tag))
        .unwrap_or_else(|| {
            prepared
                .establishment_timeout
                .max(session_policy.establishment_timeout())
                .max(session_policy.handshake().timeout())
        });
    let Some(hs_deadline) = admitted_at.checked_add(hs_timeout) else {
        drop(handshake_guard);
        return Err(SocksSessionError::EstablishmentDeadlineOverflow.into());
    };
    let Some(deadline) = admitted_at.checked_add(
        prepared
            .establishment_timeout
            .max(session_policy.establishment_timeout())
            .max(hs_timeout),
    ) else {
        drop(handshake_guard);
        return Err(SocksSessionError::EstablishmentDeadlineOverflow.into());
    };
    match &prepared.security {
        ShadowsocksInboundSecurity::None => match socket {
            crate::listener_socket::InboundStreamIo::Tcp(tcp) if prepared.is_pure_tcp => {
                let bare_io = BareTcpRstIo::with_prefix(tcp, prebuf);
                let mut rst_holder = None;
                let res = Box::pin(serve_shadowsocks_wire_io(
                    bare_io,
                    true,
                    Some(&mut rst_holder),
                    endpoint,
                    route_local,
                    deadline,
                    prepared,
                    services,
                    dispatcher,
                    admitted_at,
                    cancellation,
                    observer,
                    streams,
                    report,
                    Some(handshake_guard),
                ))
                .await;
                let _ = rst_holder;
                res
            }
            other => {
                let prefixed = crate::prefixed_io::PrefixedIo {
                    io: other,
                    prefix: Bytes::from(prebuf),
                };
                Box::pin(serve_shadowsocks_carrier_stream(
                    prefixed,
                    String::new(),
                    String::new(),
                    endpoint,
                    route_local,
                    deadline,
                    prepared,
                    services,
                    dispatcher,
                    admitted_at,
                    cancellation,
                    observer,
                    streams,
                    report,
                    Some(handshake_guard),
                ))
                .await
            }
        },
        ShadowsocksInboundSecurity::Tls {
            tls,
            reject_unknown_sni,
        } => {
            let prefixed = crate::prefixed_io::PrefixedIo {
                io: socket,
                prefix: Bytes::from(prebuf),
            };
            let tls_endpoint = tls.endpoint();
            let outcome = match Box::pin(select_establishment(
                accept_server_tls_async(
                    prefixed,
                    &tls_endpoint,
                    verified_ip,
                    Some(socket_local.ip()),
                    Some(socket_local),
                ),
                Some(hs_deadline),
                cancellation,
            ))
            .await
            {
                Ok(outcome) => outcome,
                Err(err) => {
                    drop(handshake_guard);
                    if cancellation.is_cancelled() {
                        return Ok(observe_cancel(report, observer, admitted_at));
                    }
                    return Err(handshake_read_err(err.kind()));
                }
            };
            let tls_stream = match outcome {
                AcceptServerTlsOutcome::Established(stream) => stream,
                AcceptServerTlsOutcome::AcmeChallengeServed => {
                    drop(handshake_guard);
                    return Ok(AsyncRawSocksSessionTermination::DirectionsClosed);
                }
            };
            let Ok(mtls_admission) = tls.client_admission(tls_stream.peer_certificates()) else {
                drop(handshake_guard);
                return Err(handshake_read_err(io::ErrorKind::PermissionDenied));
            };
            if *reject_unknown_sni
                && !crate::api_runtime::sni_or_local_ip_matches_cert(
                    tls,
                    tls_stream.requested_server_name(),
                    Some(socket_local.ip()),
                )
            {
                drop(handshake_guard);
                return Err(handshake_read_err(io::ErrorKind::PermissionDenied));
            }
            let (mtls_cancel, _mtls_guard) =
                crate::tls_client_auth::bind_mtls_cancellation(cancellation, &mtls_admission);
            let conn_sni = tls_stream
                .requested_server_name()
                .unwrap_or_default()
                .to_owned();
            let conn_alpn = tls_stream
                .negotiated_server_alpn()
                .map_or_else(String::new, |raw| String::from_utf8_lossy(raw).into_owned());
            Box::pin(serve_shadowsocks_carrier_stream(
                tls_stream,
                conn_sni,
                conn_alpn,
                endpoint,
                route_local,
                deadline,
                prepared,
                services,
                dispatcher,
                admitted_at,
                &mtls_cancel,
                observer,
                streams,
                report,
                Some(handshake_guard),
            ))
            .await
        }
        ShadowsocksInboundSecurity::Reality(slot) => {
            let Some(live) = slot.live.get() else {
                drop(handshake_guard);
                return Err(SocksSessionError::Dispatch(TcpDispatchError::Internal).into());
            };
            let tcp = match socket.into_tcp_or_loopback_bridge().await {
                Ok(tcp) => tcp,
                Err(err) => {
                    drop(handshake_guard);
                    return Err(handshake_read_err(err.kind()));
                }
            };
            let ctx = RealityAsyncHandshakeContext::new(
                Arc::clone(&live.runtime),
                Arc::clone(&live.network),
                live.cpu.clone(),
                cancellation.clone(),
                live.raw_observer.clone(),
                live.reality_observer.buffers(),
            )
            .with_target_endpoint(live.target_endpoint.clone())
            .with_proxy_endpoints(Some((verified_client, route_local)));
            let outcome = tokio::select! {
                biased;
                () = cancellation.cancelled() => {
                    drop(handshake_guard);
                    return Ok(observe_cancel(report, observer, admitted_at));
                }
                () = tokio::time::sleep_until(hs_deadline.into()) => {
                    drop(handshake_guard);
                    return Err(handshake_read_err(io::ErrorKind::TimedOut));
                }
                res = Box::pin(handshake_with_prefix(tcp, &prebuf, admitted_at, ctx)) => match res {
                    Ok(outcome) => outcome,
                    Err(RuntimeError::Deadline(DeadlineError::Cancelled { .. }))
                        if cancellation.is_cancelled() =>
                    {
                        drop(handshake_guard);
                        return Ok(observe_cancel(report, observer, admitted_at));
                    }
                    Err(_) => {
                        drop(handshake_guard);
                        return Err(handshake_read_err(io::ErrorKind::InvalidData));
                    }
                },
            };
            match outcome {
                RealityAsyncHandshakeOutcome::Fallback(handoff) => {
                    Box::pin(run_observed_fallback_relay(
                        handoff,
                        &live.reality_observer,
                        || drop(handshake_guard),
                    ))
                    .await;
                    Ok(AsyncRawSocksSessionTermination::DirectionsClosed)
                }
                RealityAsyncHandshakeOutcome::Authenticated(handoff) => {
                    let (tls_stream, _, _, _) = handoff.into_parts();
                    let conn_sni = tls_stream
                        .requested_server_name()
                        .unwrap_or_default()
                        .to_owned();
                    let conn_alpn = tls_stream
                        .negotiated_server_alpn()
                        .map_or_else(String::new, |raw| String::from_utf8_lossy(raw).into_owned());
                    Box::pin(serve_shadowsocks_carrier_stream(
                        tls_stream,
                        conn_sni,
                        conn_alpn,
                        endpoint,
                        route_local,
                        deadline,
                        prepared,
                        services,
                        dispatcher,
                        admitted_at,
                        cancellation,
                        observer,
                        streams,
                        report,
                        Some(handshake_guard),
                    ))
                    .await
                }
            }
        }
    }
}

#[allow(
    clippy::too_many_arguments,
    reason = "generic carrier shim forwards unpacked inbound session context to dyn dispatcher"
)]
pub(super) async fn serve_shadowsocks_carrier_stream<IO, D, O>(
    io: IO,
    conn_sni: String,
    conn_alpn: String,
    endpoint: crate::proxy_protocol::InboundEndpointContext,
    local_addr: SocketAddr,
    deadline: Instant,
    prepared: &Arc<PreparedShadowsocksInbound>,
    services: &Arc<SniRouterServices>,
    dispatcher: &D,
    admitted_at: Instant,
    cancellation: &CancellationToken,
    observer: &O,
    streams: &StreamBudget,
    report: &mut AsyncRawSocksSessionReport,
    handshake_guard: Option<HandshakeDropGuard<'_, O>>,
) -> Result<AsyncRawSocksSessionTermination, AsyncSocksSessionError>
where
    IO: AsyncRead + AsyncWrite + Unpin + Send + Sync + 'static,
    D: NativeSocksDispatcher<Session = RawUploadReady> + ?Sized,
    O: AsyncSocksSessionObserver + ?Sized,
{
    serve_shadowsocks_carrier_stream_dyn(
        Box::new(io),
        conn_sni,
        conn_alpn,
        endpoint,
        local_addr,
        deadline,
        prepared,
        services,
        &dispatcher,
        admitted_at,
        cancellation,
        observer.as_dyn_observer(),
        streams,
        report,
        handshake_guard.map(HandshakeDropGuard::into_dyn),
    )
    .await
}

#[allow(
    clippy::too_many_arguments,
    clippy::too_many_lines,
    reason = "centralizes all 8 Shadowsocks transport carrier upgrades and ALPN validation in one dispatch function"
)]
async fn serve_shadowsocks_carrier_stream_dyn(
    io: Box<dyn crate::hooks::BoxedSyncAsyncIo>,
    conn_sni: String,
    conn_alpn: String,
    endpoint: crate::proxy_protocol::InboundEndpointContext,
    local_addr: SocketAddr,
    deadline: Instant,
    prepared: &Arc<PreparedShadowsocksInbound>,
    services: &Arc<SniRouterServices>,
    dispatcher: &dyn NativeSocksDispatcher<Session = RawUploadReady>,
    admitted_at: Instant,
    cancellation: &CancellationToken,
    observer: &dyn AsyncSocksSessionObserver,
    streams: &StreamBudget,
    report: &mut AsyncRawSocksSessionReport,
    handshake_guard: Option<crate::sni_router::DynHandshakeDropGuard<'_>>,
) -> Result<AsyncRawSocksSessionTermination, AsyncSocksSessionError> {
    let is_tls = !matches!(prepared.security, ShadowsocksInboundSecurity::None);
    let is_reality = matches!(prepared.security, ShadowsocksInboundSecurity::Reality(_));
    let _ = (&conn_sni, &conn_alpn, is_tls, is_reality);
    match &prepared.carrier {
        ShadowsocksInboundCarrier::Tcp(Some(tcp_header)) => {
            let io = match select_establishment(
                crate::tcp_http_header::accept_server(io, tcp_header),
                Some(deadline),
                cancellation,
            )
            .await
            {
                Ok(stream) => stream,
                Err(_) if cancellation.is_cancelled() => {
                    drop(handshake_guard);
                    return Ok(observe_cancel(report, observer, admitted_at));
                }
                Err(err) => {
                    drop(handshake_guard);
                    return Err(handshake_read_err(err.kind()));
                }
            };
            Box::pin(serve_shadowsocks_wire_io(
                io,
                false,
                None,
                endpoint,
                local_addr,
                deadline,
                prepared,
                services,
                dispatcher,
                admitted_at,
                cancellation,
                observer,
                streams,
                report,
                handshake_guard,
            ))
            .await
        }
        ShadowsocksInboundCarrier::Tcp(None) => Box::pin(serve_shadowsocks_wire_io(
            io,
            false,
            None,
            endpoint,
            local_addr,
            deadline,
            prepared,
            services,
            dispatcher,
            admitted_at,
            cancellation,
            observer,
            streams,
            report,
            handshake_guard,
        ))
        .await,
        #[cfg(feature = "transport-ws")]
        ShadowsocksInboundCarrier::Ws(ws_opts) => {
            if is_tls && !conn_alpn.is_empty() && conn_alpn != "http/1.1" {
                drop(handshake_guard);
                return Err(handshake_read_err(io::ErrorKind::InvalidData));
            }
            if let Some(g) = handshake_guard {
                drop(g);
            }
            let Ok(ws_stream) = Box::pin(crate::ws_transport::server_upgrade(
                io,
                ws_opts.clone(),
                deadline,
                cancellation.clone(),
            ))
            .await
            else {
                if cancellation.is_cancelled() {
                    return Ok(observe_cancel(report, observer, admitted_at));
                }
                return Err(handshake_read_err(io::ErrorKind::InvalidData));
            };
            let endpoint = endpoint.with_resolved_http_xff(
                prepared.trusted_proxies.as_deref(),
                ws_stream.xff_headers().iter().map(String::as_bytes),
                Some((services.log_runtime.as_ref(), prepared.tag.as_ref())),
            );
            let (shared, maintenance) = crate::ws_transport::shared_with_maintenance(ws_stream);
            let mut serve_fut = Box::pin(serve_shadowsocks_wire_io(
                shared,
                false,
                None,
                endpoint,
                local_addr,
                deadline,
                prepared,
                services,
                dispatcher,
                admitted_at,
                cancellation,
                observer,
                streams,
                report,
                None,
            ));
            tokio::pin!(maintenance);
            let res = tokio::select! {
                biased;
                res = &mut serve_fut => res,
                () = &mut maintenance => Err(handshake_read_err(io::ErrorKind::ConnectionAborted)),
            };
            let _ = maintenance.as_mut().get_mut().join_retirement().await;
            res
        }
        #[cfg(feature = "transport-httpupgrade")]
        ShadowsocksInboundCarrier::HttpUpgrade(hu_plan) => {
            if is_tls && !conn_alpn.is_empty() && conn_alpn != "http/1.1" {
                drop(handshake_guard);
                return Err(handshake_read_err(io::ErrorKind::InvalidData));
            }
            if let Some(g) = handshake_guard {
                drop(g);
            }
            let Ok((upgraded, xff_headers)) = select_establishment(
                crate::http_upgrade::accept_with_xff(io, hu_plan),
                Some(deadline),
                cancellation,
            )
            .await
            else {
                if cancellation.is_cancelled() {
                    return Ok(observe_cancel(report, observer, admitted_at));
                }
                return Err(handshake_read_err(io::ErrorKind::InvalidData));
            };
            let endpoint = endpoint.with_resolved_http_xff(
                prepared.trusted_proxies.as_deref(),
                xff_headers.iter().map(String::as_bytes),
                Some((services.log_runtime.as_ref(), prepared.tag.as_ref())),
            );
            Box::pin(serve_shadowsocks_wire_io(
                upgraded,
                false,
                None,
                endpoint,
                local_addr,
                deadline,
                prepared,
                services,
                dispatcher,
                admitted_at,
                cancellation,
                observer,
                streams,
                report,
                None,
            ))
            .await
        }
        #[cfg(feature = "transport-legacy-http")]
        ShadowsocksInboundCarrier::LegacyHttp(http_plan) => {
            use weneed_config_adapter::LegacyHttpVersions;
            if let Some(g) = handshake_guard {
                drop(g);
            }
            let versions = http_plan.versions();
            let is_ordinary_tls = !is_reality
                && matches!(prepared.security, ShadowsocksInboundSecurity::Tls { .. });
            if is_ordinary_tls {
                let valid = match versions {
                    LegacyHttpVersions::H1Only => conn_alpn.is_empty() || conn_alpn == "http/1.1",
                    LegacyHttpVersions::H2Only => conn_alpn == "h2",
                    LegacyHttpVersions::H1AndH2 => {
                        conn_alpn.is_empty() || conn_alpn == "http/1.1" || conn_alpn == "h2"
                    }
                };
                if !valid {
                    return Err(handshake_read_err(io::ErrorKind::InvalidData));
                }
            }
            let use_h2 = match versions {
                LegacyHttpVersions::H1Only => false,
                LegacyHttpVersions::H2Only => true,
                LegacyHttpVersions::H1AndH2 if is_ordinary_tls => conn_alpn == "h2",
                LegacyHttpVersions::H1AndH2 => {
                    let Ok((is_h2, prefixed)) = select_establishment(
                        crate::legacy_http::peek_is_h2c_preface(io),
                        Some(deadline),
                        cancellation,
                    )
                    .await
                    else {
                        if cancellation.is_cancelled() {
                            return Ok(observe_cancel(report, observer, admitted_at));
                        }
                        return Err(handshake_read_err(io::ErrorKind::InvalidData));
                    };
                    if is_h2 {
                        Box::pin(run_shadowsocks_legacy_http_h2(
                            prefixed,
                            conn_sni,
                            conn_alpn,
                            endpoint,
                            local_addr,
                            prepared,
                            services,
                            streams,
                            cancellation,
                        ))
                        .await;
                        return Ok(AsyncRawSocksSessionTermination::DirectionsClosed);
                    }
                    let Ok((h1_io, xff_headers)) = select_establishment(
                        crate::legacy_http::accept_h1_with_xff(prefixed, http_plan),
                        Some(deadline),
                        cancellation,
                    )
                    .await
                    else {
                        if cancellation.is_cancelled() {
                            return Ok(observe_cancel(report, observer, admitted_at));
                        }
                        return Err(handshake_read_err(io::ErrorKind::InvalidData));
                    };
                    let endpoint = endpoint.with_resolved_http_xff(
                        prepared.trusted_proxies.as_deref(),
                        xff_headers.iter().map(String::as_bytes),
                        Some((services.log_runtime.as_ref(), prepared.tag.as_ref())),
                    );
                    return Box::pin(serve_shadowsocks_wire_io(
                        h1_io,
                        false,
                        None,
                        endpoint,
                        local_addr,
                        deadline,
                        prepared,
                        services,
                        dispatcher,
                        admitted_at,
                        cancellation,
                        observer,
                        streams,
                        report,
                        None,
                    ))
                    .await;
                }
            };
            if use_h2 {
                Box::pin(run_shadowsocks_legacy_http_h2(
                    io,
                    conn_sni,
                    conn_alpn,
                    endpoint,
                    local_addr,
                    prepared,
                    services,
                    streams,
                    cancellation,
                ))
                .await;
                return Ok(AsyncRawSocksSessionTermination::DirectionsClosed);
            }
            let Ok((h1_io, xff_headers)) = select_establishment(
                crate::legacy_http::accept_h1_with_xff(io, http_plan),
                Some(deadline),
                cancellation,
            )
            .await
            else {
                if cancellation.is_cancelled() {
                    return Ok(observe_cancel(report, observer, admitted_at));
                }
                return Err(handshake_read_err(io::ErrorKind::InvalidData));
            };
            let endpoint = endpoint.with_resolved_http_xff(
                prepared.trusted_proxies.as_deref(),
                xff_headers.iter().map(String::as_bytes),
                Some((services.log_runtime.as_ref(), prepared.tag.as_ref())),
            );
            Box::pin(serve_shadowsocks_wire_io(
                h1_io,
                false,
                None,
                endpoint,
                local_addr,
                deadline,
                prepared,
                services,
                dispatcher,
                admitted_at,
                cancellation,
                observer,
                streams,
                report,
                None,
            ))
            .await
        }
        #[cfg(feature = "transport-grpc")]
        ShadowsocksInboundCarrier::Grpc(grpc_cfg) => {
            if let Some(g) = handshake_guard {
                drop(g);
            }
            if is_reality {
                if !crate::grpc_policy::grpc_carrier_alpn_is_compatible(
                    crate::VlessRawSecurity::Reality,
                    (!conn_alpn.is_empty()).then_some(conn_alpn.as_bytes()),
                ) {
                    return Err(handshake_read_err(io::ErrorKind::InvalidData));
                }
            } else if !matches!(prepared.security, ShadowsocksInboundSecurity::None)
                && conn_alpn != "h2"
            {
                return Err(handshake_read_err(io::ErrorKind::InvalidData));
            }
            Box::pin(run_shadowsocks_grpc_h2(
                io,
                grpc_cfg,
                endpoint,
                local_addr,
                prepared,
                services,
                streams,
                cancellation,
            ))
            .await;
            Ok(AsyncRawSocksSessionTermination::DirectionsClosed)
        }
        #[cfg(feature = "transport-xhttp")]
        ShadowsocksInboundCarrier::Xhttp(slot) => {
            if let Some(g) = handshake_guard {
                drop(g);
            }
            let Some(xhttp_rt) = slot.live.get() else {
                return Err(SocksSessionError::Dispatch(TcpDispatchError::Internal).into());
            };
            if matches!(prepared.security, ShadowsocksInboundSecurity::None) {
                let mut io = io;
                if xhttp_rt.allows_h2 && xhttp_rt.has_h1 {
                    let (is_h2, preface_bytes) = select_establishment(
                        crate::xhttp_server::read_http_preface(&mut io),
                        Some(deadline),
                        cancellation,
                    )
                    .await
                    .map_err(|e| handshake_read_err(e.kind()))?;
                    let prefixed = crate::prefixed_io::PrefixedIo {
                        io,
                        prefix: preface_bytes,
                    };
                    if is_h2 {
                        Box::pin(run_shadowsocks_xhttp_h2(
                            prefixed,
                            xhttp_rt,
                            endpoint,
                            cancellation,
                        ))
                        .await;
                    } else {
                        Box::pin(run_shadowsocks_xhttp_h1(
                            prefixed,
                            xhttp_rt,
                            endpoint,
                            cancellation,
                            prepared.shutdown_timeout,
                        ))
                        .await;
                    }
                } else if xhttp_rt.allows_h2 {
                    Box::pin(run_shadowsocks_xhttp_h2(
                        io,
                        xhttp_rt,
                        endpoint,
                        cancellation,
                    ))
                    .await;
                } else if xhttp_rt.has_h1 {
                    Box::pin(run_shadowsocks_xhttp_h1(
                        io,
                        xhttp_rt,
                        endpoint,
                        cancellation,
                        prepared.shutdown_timeout,
                    ))
                    .await;
                } else {
                    return Err(handshake_read_err(io::ErrorKind::InvalidData));
                }
            } else if is_reality {
                let mut io = io;
                let (is_h2, prefix) = match select_establishment(
                    crate::xhttp_server::read_reality_preface(
                        &mut io,
                        Some(conn_alpn.as_bytes()),
                        xhttp_rt.has_h1,
                        xhttp_rt.allows_h2,
                    ),
                    Some(deadline),
                    cancellation,
                )
                .await
                {
                    Ok(preface) => preface,
                    Err(_) if cancellation.is_cancelled() => {
                        return Ok(observe_cancel(report, observer, admitted_at));
                    }
                    Err(err) => return Err(handshake_read_err(err.kind())),
                };
                let io = crate::prefixed_io::PrefixedIo { io, prefix };
                if is_h2 {
                    Box::pin(run_shadowsocks_xhttp_h2(io, xhttp_rt, endpoint, cancellation)).await;
                } else {
                    Box::pin(run_shadowsocks_xhttp_h1(
                        io,
                        xhttp_rt,
                        endpoint,
                        cancellation,
                        prepared.shutdown_timeout,
                    ))
                    .await;
                }
            } else {
                match conn_alpn.as_str() {
                    "h2" if xhttp_rt.allows_h2 => {
                        Box::pin(run_shadowsocks_xhttp_h2(
                            io,
                            xhttp_rt,
                            endpoint,
                            cancellation,
                        ))
                        .await;
                    }
                    "http/1.1" | "" if xhttp_rt.has_h1 => {
                        Box::pin(run_shadowsocks_xhttp_h1(
                            io,
                            xhttp_rt,
                            endpoint,
                            cancellation,
                            prepared.shutdown_timeout,
                        ))
                        .await;
                    }
                    _ => return Err(handshake_read_err(io::ErrorKind::InvalidData)),
                }
            }
            if cancellation.is_cancelled() {
                Ok(observe_cancel(report, observer, admitted_at))
            } else {
                Ok(AsyncRawSocksSessionTermination::DirectionsClosed)
            }
        }
        #[cfg(feature = "transport-quic")]
        ShadowsocksInboundCarrier::Quic(_) => {
            Err(SocksSessionError::Dispatch(TcpDispatchError::Internal).into())
        }
        #[cfg(feature = "transport-mkcp")]
        ShadowsocksInboundCarrier::Mkcp(_) => {
            Err(SocksSessionError::Dispatch(TcpDispatchError::Internal).into())
        }
    }
}

