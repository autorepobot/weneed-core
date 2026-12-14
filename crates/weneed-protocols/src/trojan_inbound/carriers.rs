// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Instant;
use bytes::Bytes;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite};
use weneed_reality_server_flight::CancellationToken;
use weneed_reality_server_runtime::{DeadlineError, RuntimeError};
use crate::connection_budget::StreamBudget;
use crate::native_socks_transport::{NativeFrontendReport, NativeSocksDispatcher};
use crate::prefixed_io::PrefixedIo;
use crate::raw_server_async_session::select_establishment;
use crate::raw_tls_config::{AcceptServerTlsOutcome, accept_server_tls_async_with_vision};
use crate::reality_direct::RealityDirectControl;
use crate::reality_server_async_handshake::{RealityAsyncHandshakeContext, RealityAsyncHandshakeOutcome, handshake_with_prefix};
use crate::reality_server_async_session::run_observed_fallback_relay;
use crate::sni_router::{HandshakeDropGuard, SniRouterServices};
use crate::socks_async_session::{AsyncSocksSessionError, AsyncSocksSessionEvent, AsyncSocksSessionObserver};
use crate::socks_handshake::SocksHandshakeIoError;
use crate::socks_raw_async_session::{AsyncRawSocksSessionReport, AsyncRawSocksSessionTermination, RawUploadReady};
use crate::socks_session::{SocksSessionError, SocksSessionPolicy};
use crate::TcpDispatchError;
#[cfg(feature = "transport-grpc")]
use super::transports::run_trojan_grpc_h2;
#[cfg(feature = "transport-legacy-http")]
use super::transports::run_trojan_legacy_http_h2;
#[cfg(feature = "transport-xhttp")]
use super::transports::{run_trojan_xhttp_h1, run_trojan_xhttp_h2};
use super::wire_session::serve_trojan_established_io;
use super::prepare::{TrojanInboundSecurity, TrojanInboundCarrier, PreparedTrojanInbound};

#[cfg(any(
    feature = "transport-legacy-http",
    feature = "transport-grpc",
    feature = "transport-xhttp",
    feature = "transport-quic",
    feature = "transport-mkcp"
))]
pub(super) struct RegisteredTrojanObserver(pub(super) crate::outbound_mux_pool::MuxRegistryGuard);

#[cfg(any(
    feature = "transport-legacy-http",
    feature = "transport-grpc",
    feature = "transport-xhttp",
    feature = "transport-quic",
    feature = "transport-mkcp"
))]
impl AsyncSocksSessionObserver for RegisteredTrojanObserver {
    fn core_session_id(&self) -> Option<usize> {
        Some(self.0.id)
    }

    fn observe(&self, _event: AsyncSocksSessionEvent, _at: Instant) {}
}

pub(super) fn handshake_read_err(kind: io::ErrorKind) -> AsyncSocksSessionError {
    SocksSessionError::Handshake(SocksHandshakeIoError::Read { kind }).into()
}

pub(super) fn handshake_eof_err() -> AsyncSocksSessionError {
    SocksSessionError::Handshake(SocksHandshakeIoError::UnexpectedEof).into()
}

/// Validates the mandatory initial 16-byte Trojan Vision sync marker before dialing any target.
pub(super) async fn verify_vision_sync_marker_pre_dial(
    io: &mut (dyn AsyncRead + Unpin + Send),
    trailing_prefix: &mut Vec<u8>,
    expected_marker: &[u8; 16],
    deadline: Instant,
    cancellation: &CancellationToken,
) -> Result<(), AsyncSocksSessionError> {
    while trailing_prefix.len() < 16 {
        let mut chunk = [0u8; 16];
        let need = 16 - trailing_prefix.len();
        let Some(dst) = chunk.get_mut(..need) else {
            return Err(handshake_read_err(io::ErrorKind::InvalidData));
        };
        let read_res = tokio::select! {
            biased;
            () = cancellation.cancelled() => {
                return Err(handshake_read_err(io::ErrorKind::Interrupted));
            }
            () = tokio::time::sleep_until(deadline.into()) => {
                return Err(handshake_read_err(io::ErrorKind::TimedOut));
            }
            res = io.read(dst) => res,
        };
        let n = read_res.map_err(|err| handshake_read_err(err.kind()))?;
        if n == 0 {
            return Err(handshake_eof_err());
        }
        let Some(read_slice) = chunk.get(..n) else {
            return Err(handshake_read_err(io::ErrorKind::InvalidData));
        };
        trailing_prefix.extend_from_slice(read_slice);
    }
    let Some(prefix_marker) = trailing_prefix.get(..16) else {
        return Err(handshake_read_err(io::ErrorKind::InvalidData));
    };
    if aws_lc_rs::constant_time::verify_slices_are_equal(prefix_marker, expected_marker).is_err() {
        return Err(handshake_read_err(io::ErrorKind::InvalidData));
    }
    Ok(())
}

pub(super) fn observe_cancel<O: AsyncSocksSessionObserver + ?Sized>(
    report: &mut AsyncRawSocksSessionReport,
    observer: &O,
    admitted_at: Instant,
) -> AsyncRawSocksSessionTermination {
    let at = Instant::now();
    observer.observe(AsyncSocksSessionEvent::CancellationObserved, at);
    NativeFrontendReport::observe(report, AsyncSocksSessionEvent::CancellationObserved, at, admitted_at);
    AsyncRawSocksSessionTermination::Cancelled
}

/// Serves one accepted TCP socket (directly or via `sniRouter` `ClientHello` prefix) on a Trojan inbound.
///
/// # Errors
///
/// Returns an `AsyncSocksSessionError` if establishment deadline overflows, TLS/REALITY handshake fails,
/// or carrier/session dispatch fails.
#[allow(
    clippy::too_many_arguments,
    clippy::too_many_lines,
    reason = "public direct-listener entrypoint matches sniRouter dispatch signature and handles Plain/TLS/REALITY branches"
)]
pub async fn serve_trojan_direct_listener<D, O>(
    socket: crate::listener_socket::InboundStreamIo,
    wire_buf: Vec<u8>,
    endpoint: crate::proxy_protocol::InboundEndpointContext,
    prepared: &Arc<PreparedTrojanInbound>,
    services: &Arc<SniRouterServices>,
    dispatcher: &D,
    admitted_at: Instant,
    policy: SocksSessionPolicy,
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
        .unwrap_or_else(|| policy.handshake().timeout());
    let Some(deadline) = admitted_at.checked_add(policy.establishment_timeout().max(hs_timeout))
    else {
        drop(handshake_guard);
        return Err(SocksSessionError::EstablishmentDeadlineOverflow.into());
    };

    let _ = socket.set_nodelay(true);

    match &prepared.security {
        TrojanInboundSecurity::None => {
            let io = PrefixedIo {
                io: socket,
                prefix: Bytes::from(wire_buf),
            };
            Box::pin(serve_trojan_carrier_stream(
                io,
                false,
                None,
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
        TrojanInboundSecurity::Tls {
            tls,
            reject_unknown_sni,
        } => {
            let prefixed = PrefixedIo {
                io: socket,
                prefix: Bytes::from(wire_buf),
            };
            let tls_endpoint = tls.endpoint();
            let has_vision_users = prepared.runtime.has_vision_users();
            let hs = match Box::pin(select_establishment(
                accept_server_tls_async_with_vision(
                    prefixed,
                    &tls_endpoint,
                    verified_ip,
                    Some(socket_local.ip()),
                    Some(socket_local),
                    has_vision_users,
                ),
                Some(deadline),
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
            let mut tls_stream = match hs {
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
            let outer_tls13 = tls_stream.negotiated_protocol_version()
                == Some(rustls::ProtocolVersion::TLSv1_3);
            let reality_direct = if outer_tls13
                && prepared.is_pure_tcp
                && prepared.plan.shadowsocks().is_none()
            {
                match tls_stream.tls_server_direct_control() {
                    Ok(ctrl) => Some(ctrl),
                    Err(err) => {
                        if has_vision_users {
                            drop(handshake_guard);
                            return Err(handshake_read_err(err.kind()));
                        }
                        None
                    }
                }
            } else {
                None
            };
            let conn_sni = tls_stream
                .requested_server_name()
                .unwrap_or_default()
                .to_owned();
            let conn_alpn = tls_stream
                .negotiated_server_alpn()
                .map_or_else(String::new, |raw| String::from_utf8_lossy(raw).into_owned());
            Box::pin(serve_trojan_carrier_stream(
                tls_stream,
                outer_tls13,
                reality_direct,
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
        TrojanInboundSecurity::Reality(slot) => {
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
            let has_vision_users = prepared.runtime.has_vision_users();
            let hs_ctx = RealityAsyncHandshakeContext::new(
                Arc::clone(&live.runtime),
                Arc::clone(&live.network),
                live.cpu.clone(),
                cancellation.clone(),
                live.raw_observer.clone(),
                live.reality_observer.buffers(),
            )
            .with_target_endpoint(live.target_endpoint.clone())
            .with_proxy_endpoints(Some((verified_client, route_local)))
            .with_vision_flow_override(has_vision_users);
            let outcome = match Box::pin(handshake_with_prefix(
                tcp,
                &wire_buf,
                admitted_at,
                hs_ctx,
            ))
            .await
            {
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
                    let (mut tls_stream, _, proof, _) = handoff.into_parts();
                    let reality_direct = if prepared.is_pure_tcp
                        && prepared.plan.shadowsocks().is_none()
                    {
                        match tls_stream.server_direct_control(proof) {
                            Ok(ctrl) => Some(ctrl),
                            Err(err) => {
                                if has_vision_users {
                                    drop(handshake_guard);
                                    return Err(handshake_read_err(err.kind()));
                                }
                                None
                            }
                        }
                    } else {
                        None
                    };
                    let conn_sni = tls_stream
                        .requested_server_name()
                        .unwrap_or_default()
                        .to_owned();
                    let conn_alpn = tls_stream
                        .negotiated_server_alpn()
                        .map_or_else(String::new, |raw| {
                            String::from_utf8_lossy(raw).into_owned()
                        });
                    Box::pin(serve_trojan_carrier_stream(
                        tls_stream,
                        true,
                        reality_direct,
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

/// Dispatches an outer `None`/`TLS`/`REALITY` stream across TCP-stream carriers (`tcp`, `ws`, `httpupgrade`, `http`, `grpc`, `xhttp`).
#[allow(
    clippy::too_many_arguments,
    reason = "generic trampoline forwards direct-listener session context into dyn-erased carrier dispatch"
)]
pub(super) async fn serve_trojan_carrier_stream<IO, D, O>(
    io: IO,
    outer_is_tls13_or_reality: bool,
    reality_direct: Option<RealityDirectControl>,
    conn_sni: String,
    conn_alpn: String,
    endpoint: crate::proxy_protocol::InboundEndpointContext,
    local_addr: SocketAddr,
    deadline: Instant,
    prepared: &Arc<PreparedTrojanInbound>,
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
    serve_trojan_carrier_stream_dyn(
        Box::new(io),
        outer_is_tls13_or_reality,
        reality_direct,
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
    reason = "dyn-erased Trojan carrier dispatch shares session context across all stream transports"
)]
async fn serve_trojan_carrier_stream_dyn(
    io: Box<dyn crate::hooks::BoxedSyncAsyncIo>,
    outer_is_tls13_or_reality: bool,
    reality_direct: Option<RealityDirectControl>,
    conn_sni: String,
    conn_alpn: String,
    endpoint: crate::proxy_protocol::InboundEndpointContext,
    local_addr: SocketAddr,
    deadline: Instant,
    prepared: &Arc<PreparedTrojanInbound>,
    services: &Arc<SniRouterServices>,
    dispatcher: &dyn NativeSocksDispatcher<Session = RawUploadReady>,
    admitted_at: Instant,
    cancellation: &CancellationToken,
    observer: &dyn AsyncSocksSessionObserver,
    streams: &StreamBudget,
    report: &mut AsyncRawSocksSessionReport,
    handshake_guard: Option<crate::sni_router::DynHandshakeDropGuard<'_>>,
) -> Result<AsyncRawSocksSessionTermination, AsyncSocksSessionError> {
    let is_tls = !matches!(prepared.security, TrojanInboundSecurity::None);
    let is_reality = matches!(prepared.security, TrojanInboundSecurity::Reality(_));
    let _ = (is_tls, is_reality);

    match &prepared.carrier {
        TrojanInboundCarrier::Tcp(Some(tcp_header)) => {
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
            Box::pin(serve_trojan_established_io(
                io,
                false,
                None,
                conn_sni,
                conn_alpn,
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
        TrojanInboundCarrier::Tcp(None) => {
            Box::pin(serve_trojan_established_io(
                io,
                outer_is_tls13_or_reality,
                reality_direct,
                conn_sni,
                conn_alpn,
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
        #[cfg(feature = "transport-ws")]
        TrojanInboundCarrier::Ws(ws_opts) => {
            if is_tls && !conn_alpn.is_empty() && conn_alpn != "http/1.1" {
                drop(handshake_guard);
                return Err(handshake_read_err(io::ErrorKind::InvalidData));
            }
            let ws_stream = match Box::pin(crate::ws_transport::server_upgrade(
                io,
                ws_opts.clone(),
                deadline,
                cancellation.clone(),
            ))
            .await
            {
                Ok(s) => s,
                Err(_) if cancellation.is_cancelled() => {
                    drop(handshake_guard);
                    return Ok(observe_cancel(report, observer, admitted_at));
                }
                Err(err) => {
                    drop(handshake_guard);
                    return Err(handshake_read_err(err.kind()));
                }
            };
            let endpoint = endpoint.with_resolved_http_xff(
                prepared.trusted_proxies.as_deref(),
                ws_stream.xff_headers().iter().map(String::as_bytes),
                Some((services.log_runtime.as_ref(), prepared.tag.as_ref())),
            );
            let (shared, maintenance) = crate::ws_transport::shared_with_maintenance(ws_stream);
            let mut serve_fut = Box::pin(serve_trojan_established_io(
                shared,
                false,
                None,
                conn_sni,
                conn_alpn,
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
            ));
            tokio::pin!(maintenance);
            let res = tokio::select! {
                biased;
                res = &mut serve_fut => res,
                () = &mut maintenance => Err(handshake_read_err(io::ErrorKind::BrokenPipe)),
            };
            let _ = maintenance.as_mut().get_mut().join_retirement().await;
            res
        }
        #[cfg(feature = "transport-httpupgrade")]
        TrojanInboundCarrier::HttpUpgrade(hu_plan) => {
            if is_tls && !conn_alpn.is_empty() && conn_alpn != "http/1.1" {
                drop(handshake_guard);
                return Err(handshake_read_err(io::ErrorKind::InvalidData));
            }
            let (upgraded, xff_headers) = match select_establishment(
                crate::http_upgrade::accept_with_xff(io, hu_plan),
                Some(deadline),
                cancellation,
            )
            .await
            {
                Ok(accepted) => accepted,
                Err(err) => {
                    drop(handshake_guard);
                    if cancellation.is_cancelled() {
                        return Ok(observe_cancel(report, observer, admitted_at));
                    }
                    return Err(handshake_read_err(err.kind()));
                }
            };
            let endpoint = endpoint.with_resolved_http_xff(
                prepared.trusted_proxies.as_deref(),
                xff_headers.iter().map(String::as_bytes),
                Some((services.log_runtime.as_ref(), prepared.tag.as_ref())),
            );
            Box::pin(serve_trojan_established_io(
                upgraded,
                false,
                None,
                conn_sni,
                conn_alpn,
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
        #[cfg(feature = "transport-legacy-http")]
        TrojanInboundCarrier::LegacyHttp(http_plan) => {
            use weneed_config_adapter::LegacyHttpVersions;
            let versions = http_plan.versions();
            let is_ordinary_tls = matches!(prepared.security, TrojanInboundSecurity::Tls { .. });
            if is_ordinary_tls {
                let valid = match versions {
                    LegacyHttpVersions::H1Only => conn_alpn.is_empty() || conn_alpn == "http/1.1",
                    LegacyHttpVersions::H2Only => conn_alpn == "h2",
                    LegacyHttpVersions::H1AndH2 => {
                        conn_alpn.is_empty() || conn_alpn == "http/1.1" || conn_alpn == "h2"
                    }
                };
                if !valid {
                    drop(handshake_guard);
                    return Err(handshake_read_err(io::ErrorKind::InvalidData));
                }
            }
            let use_h2 = match versions {
                LegacyHttpVersions::H1Only => false,
                LegacyHttpVersions::H2Only => true,
                LegacyHttpVersions::H1AndH2 if is_ordinary_tls => conn_alpn == "h2",
                LegacyHttpVersions::H1AndH2 => {
                    let (is_h2, prefixed) = match select_establishment(
                        crate::legacy_http::peek_is_h2c_preface(io),
                        Some(deadline),
                        cancellation,
                    )
                    .await
                    {
                        Ok(res) => res,
                        Err(err) => {
                            drop(handshake_guard);
                            if cancellation.is_cancelled() {
                                return Ok(observe_cancel(report, observer, admitted_at));
                            }
                            return Err(handshake_read_err(err.kind()));
                        }
                    };
                    if is_h2 {
                        let max_streams = u32::try_from(prepared.limits.max_active_connections().min(64))
                            .unwrap_or(64);
                        let h2_conn = match select_establishment(
                            async {
                                h2::server::Builder::new()
                                    .max_concurrent_streams(max_streams)
                                    .max_header_list_size(16 * 1024)
                                    .handshake::<_, Bytes>(prefixed)
                                    .await
                                    .map_err(io::Error::other)
                            },
                            Some(deadline),
                            cancellation,
                        )
                        .await
                        {
                            Ok(c) => c,
                            Err(_) if cancellation.is_cancelled() => {
                                drop(handshake_guard);
                                return Ok(observe_cancel(report, observer, admitted_at));
                            }
                            Err(_) => {
                                drop(handshake_guard);
                                return Err(handshake_read_err(io::ErrorKind::InvalidData));
                            }
                        };
                        drop(handshake_guard);
                        return Box::pin(run_trojan_legacy_http_h2(
                            h2_conn,
                            http_plan,
                            &conn_sni,
                            &conn_alpn,
                            endpoint,
                            local_addr,
                            prepared,
                            services,
                            cancellation,
                            streams,
                        ))
                        .await;
                    }
                    let (h1_io, xff_headers) = match select_establishment(
                        crate::legacy_http::accept_h1_with_xff(prefixed, http_plan),
                        Some(deadline),
                        cancellation,
                    )
                    .await
                    {
                        Ok(accepted) => accepted,
                        Err(err) => {
                            drop(handshake_guard);
                            if cancellation.is_cancelled() {
                                return Ok(observe_cancel(report, observer, admitted_at));
                            }
                            return Err(handshake_read_err(err.kind()));
                        }
                    };
                    let endpoint = endpoint.with_resolved_http_xff(
                        prepared.trusted_proxies.as_deref(),
                        xff_headers.iter().map(String::as_bytes),
                        Some((services.log_runtime.as_ref(), prepared.tag.as_ref())),
                    );
                    return Box::pin(serve_trojan_established_io(
                        h1_io,
                        false,
                        None,
                        conn_sni,
                        conn_alpn,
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
                    .await;
                }
            };
            if !use_h2 {
                let (h1_io, xff_headers) = match select_establishment(
                    crate::legacy_http::accept_h1_with_xff(io, http_plan),
                    Some(deadline),
                    cancellation,
                )
                .await
                {
                    Ok(accepted) => accepted,
                    Err(err) => {
                        drop(handshake_guard);
                        if cancellation.is_cancelled() {
                            return Ok(observe_cancel(report, observer, admitted_at));
                        }
                        return Err(handshake_read_err(err.kind()));
                    }
                };
                let endpoint = endpoint.with_resolved_http_xff(
                    prepared.trusted_proxies.as_deref(),
                    xff_headers.iter().map(String::as_bytes),
                    Some((services.log_runtime.as_ref(), prepared.tag.as_ref())),
                );
                return Box::pin(serve_trojan_established_io(
                    h1_io,
                    false,
                    None,
                    conn_sni,
                    conn_alpn,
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
                .await;
            }
            let max_streams = u32::try_from(prepared.limits.max_active_connections().min(64))
                .unwrap_or(64);
            let h2_conn = match select_establishment(
                async {
                    h2::server::Builder::new()
                        .max_concurrent_streams(max_streams)
                        .max_header_list_size(16 * 1024)
                        .handshake::<_, Bytes>(io)
                        .await
                        .map_err(io::Error::other)
                },
                Some(deadline),
                cancellation,
            )
            .await
            {
                Ok(c) => c,
                Err(_) if cancellation.is_cancelled() => {
                    drop(handshake_guard);
                    return Ok(observe_cancel(report, observer, admitted_at));
                }
                Err(_) => {
                    drop(handshake_guard);
                    return Err(handshake_read_err(io::ErrorKind::InvalidData));
                }
            };
            drop(handshake_guard);
            Box::pin(run_trojan_legacy_http_h2(
                h2_conn,
                http_plan,
                &conn_sni,
                &conn_alpn,
                endpoint,
                local_addr,
                prepared,
                services,
                cancellation,
                streams,
            ))
            .await
        }
        #[cfg(feature = "transport-grpc")]
        TrojanInboundCarrier::Grpc(grpc_cfg) => {
            if is_tls && conn_alpn != "h2" {
                drop(handshake_guard);
                return Err(handshake_read_err(io::ErrorKind::InvalidData));
            }
            if is_reality
                && !crate::grpc_policy::grpc_carrier_alpn_is_compatible(
                    crate::VlessRawSecurity::Reality,
                    (!conn_alpn.is_empty()).then_some(conn_alpn.as_bytes()),
                )
            {
                drop(handshake_guard);
                return Err(handshake_read_err(io::ErrorKind::InvalidData));
            }
            let (act_io, activity) = crate::grpc_activity::H2ActivityIo::new(
                io,
                crate::grpc_activity::H2ReadRole::Server,
            );
            let max_streams = if services.max_streams_per_connection > 0 {
                services.max_streams_per_connection
            } else {
                grpc_cfg.max_streams_per_parent
            };
            let mut builder = h2::server::Builder::new();
            builder
                .max_concurrent_streams(max_streams.max(1))
                .max_header_list_size(16 * 1024)
                .max_send_buffer_size(64 * 1024);
            let mut h2_conn = match select_establishment(
                async {
                    builder
                        .handshake::<_, Bytes>(act_io)
                        .await
                        .map_err(io::Error::other)
                },
                Some(deadline),
                cancellation,
            )
            .await
            {
                Ok(c) => c,
                Err(_) if cancellation.is_cancelled() => {
                    drop(handshake_guard);
                    return Ok(observe_cancel(report, observer, admitted_at));
                }
                Err(_) => {
                    drop(handshake_guard);
                    return Err(handshake_read_err(io::ErrorKind::InvalidData));
                }
            };
            let Some(ping) = h2_conn.ping_pong() else {
                drop(handshake_guard);
                return Err(SocksSessionError::Dispatch(TcpDispatchError::Internal).into());
            };
            let Ok(keepalive) = crate::grpc_activity::H2Keepalive::new(
                ping,
                activity,
                grpc_cfg.keepalive,
                grpc_cfg.ping_timeout,
            ) else {
                drop(handshake_guard);
                return Err(SocksSessionError::Dispatch(TcpDispatchError::Internal).into());
            };
            drop(handshake_guard);
            Box::pin(run_trojan_grpc_h2(
                h2_conn,
                keepalive,
                grpc_cfg,
                &conn_sni,
                &conn_alpn,
                endpoint,
                local_addr,
                prepared,
                services,
                cancellation,
                streams,
            ))
            .await
        }
        #[cfg(feature = "transport-xhttp")]
        TrojanInboundCarrier::Xhttp(slot) => {
            let Some(xhttp_rt) = slot.live.get().cloned() else {
                drop(handshake_guard);
                return Err(SocksSessionError::Dispatch(TcpDispatchError::Internal).into());
            };
            drop(handshake_guard);
            if !is_tls && !is_reality {
                if xhttp_rt.has_h1 && xhttp_rt.allows_h2 {
                    let mut io = io;
                    let (is_h2, prefix) = match select_establishment(
                        crate::xhttp_server::read_http_preface(&mut io),
                        Some(deadline),
                        cancellation,
                    )
                    .await
                    {
                        Ok(res) => res,
                        Err(err) => {
                            if cancellation.is_cancelled() {
                                return Ok(observe_cancel(report, observer, admitted_at));
                            }
                            return Err(handshake_read_err(err.kind()));
                        }
                    };
                    let prefixed = PrefixedIo { io, prefix };
                    if is_h2 {
                        Box::pin(run_trojan_xhttp_h2(prefixed, &xhttp_rt, endpoint, cancellation)).await;
                    } else {
                        Box::pin(run_trojan_xhttp_h1(prefixed, &xhttp_rt, endpoint, cancellation, prepared.shutdown_timeout)).await;
                    }
                } else if xhttp_rt.allows_h2 {
                    Box::pin(run_trojan_xhttp_h2(io, &xhttp_rt, endpoint, cancellation)).await;
                } else if xhttp_rt.has_h1 {
                    Box::pin(run_trojan_xhttp_h1(io, &xhttp_rt, endpoint, cancellation, prepared.shutdown_timeout)).await;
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
                let io = PrefixedIo { io, prefix };
                if is_h2 {
                    Box::pin(run_trojan_xhttp_h2(io, &xhttp_rt, endpoint, cancellation)).await;
                } else {
                    Box::pin(run_trojan_xhttp_h1(
                        io,
                        &xhttp_rt,
                        endpoint,
                        cancellation,
                        prepared.shutdown_timeout,
                    ))
                    .await;
                }
            } else {
                match conn_alpn.as_str() {
                    "h2" if xhttp_rt.allows_h2 => {
                        Box::pin(run_trojan_xhttp_h2(io, &xhttp_rt, endpoint, cancellation)).await;
                    }
                    "http/1.1" | "" if xhttp_rt.has_h1 => {
                        Box::pin(run_trojan_xhttp_h1(io, &xhttp_rt, endpoint, cancellation, prepared.shutdown_timeout)).await;
                    }
                    _ => return Err(handshake_read_err(io::ErrorKind::InvalidData)),
                }
            }
            if cancellation.is_cancelled() {
                Ok(AsyncRawSocksSessionTermination::Cancelled)
            } else {
                Ok(AsyncRawSocksSessionTermination::DirectionsClosed)
            }
        }
        #[cfg(feature = "transport-quic")]
        TrojanInboundCarrier::Quic(_) => {
            drop(handshake_guard);
            Err(SocksSessionError::Dispatch(TcpDispatchError::Internal).into())
        }
        #[cfg(feature = "transport-mkcp")]
        TrojanInboundCarrier::Mkcp(_) => {
            drop(handshake_guard);
            Err(SocksSessionError::Dispatch(TcpDispatchError::Internal).into())
        }
    }
}

