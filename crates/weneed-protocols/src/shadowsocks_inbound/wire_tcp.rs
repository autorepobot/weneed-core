// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt};
use tokio::task::JoinHandle;
use weneed_config_adapter::ShadowsocksMethod;
use weneed_reality_server_flight::CancellationToken;
use weneed_platform_net::connection_budget::StreamBudget;
use crate::connection_policy::AdmittedPolicySession;
use crate::native_socks_transport::{
    NativeDispatch, NativeFrontendReport, NativeTcpDispatcher, NativeUploadReady,
};
use crate::hooks::{InboundMuxDispatchContext, serve_inbound_sing_mux_io};
use crate::shadowsocks_accounts::ShadowsocksAuthenticatedAccount;
use crate::shadowsocks_stream::{ServerHandshakeError, ServerHandshakeOutcome, ServerStreamReader, ServerStreamWriter, deterministic_legacy_drain, is_forbidden_mux_cool_domain, is_sing_mux_domain, is_sing_uot_domain, read_server_handshake, server_bridge};
use crate::inbound::{HandshakeDropGuard, InboundServices};
use crate::socks_async_session::{AsyncSocksSessionError, AsyncSocksSessionEvent, AsyncSocksSessionObserver};
use crate::socks_handshake::{PendingSocksConnect, SocksConnectHost, SocksReplyVersion};
use crate::socks_raw_async_session::{AsyncRawSocksSessionReport, AsyncRawSocksSessionTermination, RawUploadReady};
use crate::socks_session::SocksSessionError;
use crate::stats_hooks::NewConnectionMetadata;
use crate::TcpDispatchError;
use super::prepare::{BareTcpRstIo, address_plan_to_socks_host, host_to_socks_host, legacy_drain_secret, ss_mux_user_id, PreparedShadowsocksInbound};
use super::carriers::{handshake_read_err, observe_cancel};
#[cfg(feature = "udp-relay")]
use super::uot;

#[cfg(feature = "transport-mkcp")]
impl crate::inbound::transport::MkcpHandler for PreparedShadowsocksInbound {}

#[cfg(any(feature = "transport-xhttp", feature = "transport-quic", feature = "transport-mkcp"))]
impl<IO: crate::hooks::BoxedAsyncIo> crate::inbound::transport::StreamHandler<IO> for PreparedShadowsocksInbound {
    fn serve<'a>(&'a self, app: crate::inbound::transport::StreamRequest<'a, IO>)
        -> crate::inbound::transport::SessionFuture<'a>
    {
        Box::pin(serve_shadowsocks_wire_io(
            app.io, false, None,
            app.endpoint, app.local_addr, app.deadline, self,
            app.services, app.services.tcp_dispatcher.as_ref(),
            app.admitted_at, app.cancellation, app.observer,
            &app.services.resource_budgets.streams, app.report, Some(app.guard),
        ))
    }
}

/// Core protocol-layer handler after outer `TLS` / `REALITY` / `WS` / `HTTPUpgrade` / `gRPC` / `XHTTP` / `QUIC` / `mKCP` carrier completes.
#[allow(
    clippy::too_many_arguments,
    reason = "generic wire shim forwards unpacked inbound context to dyn wire handler"
)]
pub(super) async fn serve_shadowsocks_wire_io<IO, D, O>(
    io: IO,
    is_bare_tcp: bool,
    rst_arm_slot: Option<&mut Option<()>>,
    endpoint: weneed_stream_transport::proxy_protocol::InboundEndpointContext,
    local_addr: SocketAddr,
    deadline: Instant,
    prepared: &PreparedShadowsocksInbound,
    services: &InboundServices,
    dispatcher: &D,
    admitted_at: Instant,
    cancellation: &CancellationToken,
    observer: &O,
    streams: &StreamBudget,
    report: &mut AsyncRawSocksSessionReport,
    handshake_guard: Option<HandshakeDropGuard<'_, O>>,
) -> Result<AsyncRawSocksSessionTermination, AsyncSocksSessionError>
where
    IO: AsyncRead + AsyncWrite + weneed_platform_net::RecordPlaintextBudget + Unpin + Send + 'static,
    D: NativeTcpDispatcher<Session = RawUploadReady> + ?Sized,
    O: AsyncSocksSessionObserver + ?Sized,
{
    let bare_tcp_rst = if is_bare_tcp {
        let any: &dyn std::any::Any = &io;
        any.downcast_ref::<BareTcpRstIo>().map(BareTcpRstIo::rst_handle)
    } else {
        None
    };
    serve_shadowsocks_wire_dyn(
        Box::new(io),
        is_bare_tcp,
        bare_tcp_rst,
        rst_arm_slot,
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
    reason = "core Shadowsocks TCP, SIP023 relay, sing-UoT, and sing-mux handshake/dispatch state machine"
)]
async fn serve_shadowsocks_wire_dyn(
    mut io: Box<dyn crate::hooks::BoxedAsyncIo>,
    is_bare_tcp: bool,
    bare_tcp_rst: Option<Arc<std::sync::atomic::AtomicBool>>,
    mut rst_arm_slot: Option<&mut Option<()>>,
    endpoint: weneed_stream_transport::proxy_protocol::InboundEndpointContext,
    local_addr: SocketAddr,
    deadline: Instant,
    prepared: &PreparedShadowsocksInbound,
    services: &InboundServices,
    dispatcher: &dyn NativeTcpDispatcher<Session = RawUploadReady>,
    admitted_at: Instant,
    cancellation: &CancellationToken,
    observer: &dyn AsyncSocksSessionObserver,
    streams: &StreamBudget,
    report: &mut AsyncRawSocksSessionReport,
    handshake_guard: Option<crate::inbound::DynHandshakeDropGuard<'_>>,
) -> Result<AsyncRawSocksSessionTermination, AsyncSocksSessionError> {
    let verified_peer = endpoint.verified_client();
    let method = prepared.runtime.method();
    let legacy_candidates = if method.is_legacy_aead() || method == ShadowsocksMethod::None || !prepared.runtime.is_eih_multi_user() {
        prepared.runtime.active_candidates()
    } else {
        Vec::new()
    };
    let server_psk = prepared.runtime.server_psk();
    let eih_lookup = prepared
        .runtime
        .is_eih_multi_user()
        .then_some(&prepared.runtime as &dyn crate::shadowsocks_stream::ServerEihLookup);
    let relay_lookup = prepared
        .runtime
        .is_relay()
        .then_some(&prepared.runtime as &dyn crate::shadowsocks_stream::ServerRelayLookup);

    let hs_future = read_server_handshake(
        &mut io,
        method,
        &legacy_candidates,
        server_psk.as_ref().map(|z| z.as_slice()),
        eih_lookup,
        relay_lookup,
        prepared.runtime.salt_cache(),
        prepared.runtime.legacy_bloom(),
    );

    let hs_deadline = dispatcher
        .inbound_handshake_timeout(Some(&prepared.tag))
        .and_then(|d| admitted_at.checked_add(d))
        .unwrap_or(deadline);
    let handshake = tokio::select! {
        biased;
        () = cancellation.cancelled() => {
            if let Some(g) = handshake_guard { drop(g); }
            return Ok(observe_cancel(report, observer, admitted_at));
        }
        () = tokio::time::sleep_until(hs_deadline.into()) => {
            if let Some(g) = handshake_guard { drop(g); }
            if is_bare_tcp && method.is_2022() {
                if let Some(arm) = &bare_tcp_rst {
                    arm.store(true, std::sync::atomic::Ordering::Release);
                }
            } else if !is_bare_tcp {
                let _ = tokio::time::timeout(Duration::from_millis(250), io.shutdown()).await;
            }
            return Err(handshake_read_err(io::ErrorKind::TimedOut));
        }
        res = hs_future => res,
    };

    let outcome = match handshake {
        Ok(outcome) => outcome,
        Err(ServerHandshakeError::AuthFailed { seen_prefix }) => {
            if let Some(g) = handshake_guard { drop(g); }
            if is_bare_tcp {
                if method.is_2022() {
                    if let Some(arm) = &bare_tcp_rst {
                        arm.store(true, std::sync::atomic::Ordering::Release);
                    }
                    let _ = rst_arm_slot.take();
                } else if method.is_legacy_aead() {
                    let secret = legacy_drain_secret(&legacy_candidates);
                    deterministic_legacy_drain(
                        &mut io,
                        &secret,
                        &seen_prefix,
                        Duration::from_secs(3),
                    )
                    .await;
                }
            } else {
                let _ = tokio::time::timeout(Duration::from_millis(250), io.shutdown()).await;
            }
            return Err(handshake_read_err(io::ErrorKind::InvalidData));
        }
        Err(ServerHandshakeError::ReplayOrRateLimit(_) | ServerHandshakeError::InvalidRequest(_)) => {
            if let Some(g) = handshake_guard { drop(g); }
            if is_bare_tcp && method.is_2022() {
                if let Some(arm) = &bare_tcp_rst {
                    arm.store(true, std::sync::atomic::Ordering::Release);
                }
            } else if !is_bare_tcp {
                let _ = tokio::time::timeout(Duration::from_millis(250), io.shutdown()).await;
            }
            return Err(handshake_read_err(io::ErrorKind::InvalidData));
        }
        Err(ServerHandshakeError::Io(err)) => {
            if let Some(g) = handshake_guard { drop(g); }
            return Err(handshake_read_err(err.kind()));
        }
    };

    if let Some(g) = handshake_guard {
        drop(g);
    }
    NativeFrontendReport::observe(
        report,
        AsyncSocksSessionEvent::HandshakeFinished,
        Instant::now(),
        admitted_at,
    );

    match outcome {
        ServerHandshakeOutcome::Relay {
            destination_account_id,
            destination_name,
            forward_address,
            forward_port,
            request_salt,
        } => {
            let Some(auth_user) = prepared
                .runtime
                .authenticate_by_account_id(&destination_account_id)
            else {
                return Ok(AsyncRawSocksSessionTermination::Blocked);
            };
            let Ok(admitted_policy) = dispatcher.admit_socks_policy(
                Some(&prepared.tag),
                Some((&auth_user.account_id, &auth_user.control)),
                verified_peer.map(|p| p.ip()),
            ) else {
                return Ok(AsyncRawSocksSessionTermination::Blocked);
            };
            let stats_kick = CancellationToken::new();
            let session_cancel = CancellationToken::new();
            let watcher_stop = CancellationToken::new();
            let policy_watch = admitted_policy.as_ref().map(AdmittedPolicySession::watch);
            let expires_dur = auth_user.control.expires_at_unix_ms.map(|exp_ms| {
                let now_ms = prepared.runtime.now_unix_ms();
                Duration::from_millis(
                    u64::try_from(exp_ms.saturating_sub(now_ms).max(0)).unwrap_or(0),
                )
            });
            let watcher_handle = spawn_ss_revocation_watcher(
                cancellation.clone(),
                auth_user.cancel.clone(),
                stats_kick.clone(),
                policy_watch,
                expires_dur,
                session_cancel.clone(),
                watcher_stop.clone(),
            );
            let pending = PendingSocksConnect::for_inbound(
                address_plan_to_socks_host(&forward_address),
                forward_port,
                request_salt,
                Some(Arc::clone(&prepared.identity)),
                weneed_routing_core::InboundPrincipal::authenticated(
                    weneed_routing_core::OwnedInboundUser::Account {
                        protocol: weneed_routing_core::AccountProtocol::Shadowsocks,
                        account_id: auth_user.account_id.clone(),
                        name: destination_name,
                    },
                ),
            )
            .with_endpoint_context(endpoint);
            let res = Box::pin(serve_ss_raw_forward(
                io,
                pending,
                &auth_user,
                admitted_policy,
                &stats_kick,
                verified_peer,
                local_addr,
                deadline,
                prepared,
                services,
                dispatcher,
                admitted_at,
                &session_cancel,
                observer,
                streams,
                report,
            ))
            .await;
            watcher_stop.cancel();
            let _ = watcher_handle.await;
            res
        }
        ServerHandshakeOutcome::Session {
            account_id,
            user_key,
            request_salt,
            target,
            initial_payload,
            read_cipher,
            ..
        } => {
            let Some(auth_user) = prepared.runtime.authenticate_by_account_id(&account_id) else {
                return Ok(AsyncRawSocksSessionTermination::Blocked);
            };
            let is_mux_carrier = is_sing_mux_domain(&target.destination)
                && prepared.plan.multiplex().is_some_and(|m| m.enabled);
            let policy_res = if is_mux_carrier {
                dispatcher.admit_mux_carrier_policy(
                    Some(&prepared.tag),
                    Some((&auth_user.account_id, &auth_user.control)),
                    verified_peer.map(|p| p.ip()),
                )
            } else {
                dispatcher.admit_socks_policy(
                    Some(&prepared.tag),
                    Some((&auth_user.account_id, &auth_user.control)),
                    verified_peer.map(|p| p.ip()),
                )
            };
            let Ok(admitted_policy) = policy_res else {
                return Ok(AsyncRawSocksSessionTermination::Blocked);
            };
            let stats_kick = CancellationToken::new();
            let session_cancel = CancellationToken::new();
            let watcher_stop = CancellationToken::new();
            let policy_watch = admitted_policy.as_ref().map(AdmittedPolicySession::watch);
            let expires_dur = auth_user.control.expires_at_unix_ms.map(|exp_ms| {
                let now_ms = prepared.runtime.now_unix_ms();
                Duration::from_millis(
                    u64::try_from(exp_ms.saturating_sub(now_ms).max(0)).unwrap_or(0),
                )
            });
            let watcher_handle = spawn_ss_revocation_watcher(
                cancellation.clone(),
                auth_user.cancel.clone(),
                stats_kick.clone(),
                policy_watch,
                expires_dur,
                session_cancel.clone(),
                watcher_stop.clone(),
            );
            if !prepared.runtime.is_user_still_active(&auth_user.account_id) {
                session_cancel.cancel();
                watcher_stop.cancel();
                let _ = watcher_handle.await;
                return Ok(AsyncRawSocksSessionTermination::Cancelled);
            }

            let res = if is_forbidden_mux_cool_domain(&target.destination) {
                Err(handshake_read_err(io::ErrorKind::PermissionDenied))
            } else if let Some(is_v2) = is_sing_uot_domain(&target.destination) {
                if prepared.plan.udp_relay() {
                    #[cfg(not(feature = "udp-relay"))]
                    {
                        let _ = is_v2;
                        Err(handshake_read_err(io::ErrorKind::Unsupported))
                    }
                    #[cfg(feature = "udp-relay")]
                    {
                        let _active_conn = services.stats.open_connection_with_cancel(
                            NewConnectionMetadata {
                                inbound_tag: Some(prepared.tag.clone()),
                                outbound_tag: None,
                                network: if is_v2 {
                                    "shadowsocks-sing-uot-v2"
                                } else {
                                    "shadowsocks-sing-uot-v1"
                                },
                                source: verified_peer,
                                target: if is_v2 {
                                    "sp.v2.udp-over-tcp.arpa:0".into()
                                } else {
                                    "sp.udp-over-tcp.arpa:0".into()
                                },
                                account_id: Some(auth_user.account_id.clone()),
                                account_name: (!auth_user.name.is_empty())
                                    .then(|| auth_user.name.clone()),
                                matched_asn: None,
                            },
                            Some(stats_kick.clone()),
                        );
                        let (rd, wr) = tokio::io::split(io);
                        let ss_rd = ServerStreamReader::new(rd, method, read_cipher, initial_payload);
                        let ss_wr = ServerStreamWriter::new(
                            wr,
                            method,
                            user_key,
                            request_salt,
                            prepared.runtime.clock_arc(),
                        );
                        let context = crate::framed_udp::Context {
                            services,
                            dispatcher,
                            streams,
                            observer,
                            admitted_at,
                            deadline,
                            cancellation: &session_cancel,
                            account_cancel: Some(&auth_user.cancel),
                            policy: admitted_policy.as_ref(),
                        };
                        Box::pin(uot::serve(
                            ss_rd,
                            ss_wr,
                            is_v2,
                            uot::ingress(&auth_user, &endpoint, prepared),
                            context,
                            report,
                        ))
                        .await
                    }
                } else {
                    Err(handshake_read_err(io::ErrorKind::PermissionDenied))
                }
            } else if is_sing_mux_domain(&target.destination) {
                if prepared.plan.multiplex().is_some_and(|m| m.enabled) {
                    let require_padding = prepared
                        .plan
                        .multiplex()
                        .is_some_and(|m| m.require_padding);
                    let _active_conn = services.stats.open_connection_with_cancel(
                        NewConnectionMetadata {
                            inbound_tag: Some(prepared.tag.clone()),
                            outbound_tag: None,
                            network: "shadowsocks-sing-mux",
                            source: verified_peer,
                            target: "sp.mux.sing-box.arpa:444".into(),
                            account_id: Some(auth_user.account_id.clone()),
                            account_name: (!auth_user.name.is_empty())
                                .then(|| auth_user.name.clone()),
                            matched_asn: None,
                        },
                        Some(stats_kick.clone()),
                    );
                    let (rd, wr) = tokio::io::split(io);
                    let ss_rd = ServerStreamReader::new(rd, method, read_cipher, initial_payload);
                    let ss_wr = ServerStreamWriter::new(
                        wr,
                        method,
                        user_key,
                        request_salt,
                        prepared.runtime.clock_arc(),
                    );
                    let (duplex, bridge) = server_bridge(ss_rd, ss_wr);
                    let duplex = bridge.track_writes(duplex);
                    let parent_policy = admitted_policy.map(Arc::new);
                    let mut mux_ctx = build_shadowsocks_mux_ctx(
                        prepared,
                        services,
                        &auth_user,
                        endpoint,
                        local_addr,
                        streams,
                    );
                    mux_ctx.parent_policy = parent_policy.clone();
                    let service = async {
                        serve_inbound_sing_mux_io(
                            duplex, require_padding, mux_ctx, &session_cancel,
                        )
                        .await?;
                        Ok(AsyncRawSocksSessionTermination::DirectionsClosed)
                    };
                    let outcome = bridge.serve(service, &session_cancel, services.establishment_timeout).await;
                    drop(parent_policy);
                    outcome
                } else {
                    Err(handshake_read_err(io::ErrorKind::PermissionDenied))
                }
            } else if target.destination.port() == 0 {
                Err(handshake_read_err(io::ErrorKind::InvalidInput))
            } else {
                let (rd, wr) = tokio::io::split(io);
                let ss_rd = ServerStreamReader::new(rd, method, read_cipher, initial_payload);
                let ss_wr = ServerStreamWriter::new(
                    wr,
                    method,
                    user_key,
                    request_salt,
                    prepared.runtime.clock_arc(),
                );
                let (duplex, bridge) = server_bridge(ss_rd, ss_wr);
                let duplex = bridge.track_writes(duplex);
                let pending = PendingSocksConnect::for_inbound(
                    host_to_socks_host(target.destination.host()),
                    target.destination.port(),
                    Vec::new(),
                    Some(Arc::clone(&prepared.identity)),
                    weneed_routing_core::InboundPrincipal::authenticated(
                        weneed_routing_core::OwnedInboundUser::Account {
                            protocol: weneed_routing_core::AccountProtocol::Shadowsocks,
                            account_id: auth_user.account_id.clone(),
                            name: auth_user.name.clone(),
                        },
                    ),
                )
                .with_endpoint_context(endpoint);
                let service = serve_ss_raw_forward(
                    Box::new(duplex),
                    pending,
                    &auth_user,
                    admitted_policy,
                    &stats_kick,
                    verified_peer,
                    local_addr,
                    deadline,
                    prepared,
                    services,
                    dispatcher,
                    admitted_at,
                    &session_cancel,
                    observer,
                    streams,
                    report,
                );
                bridge.serve(service, &session_cancel, services.establishment_timeout).await
            };

            watcher_stop.cancel();
            let _ = watcher_handle.await;
            res
        }
    }
}

pub(super) fn spawn_ss_revocation_watcher(
    parent_cancel: CancellationToken,
    account_cancel: CancellationToken,
    stats_kick: CancellationToken,
    policy_watch: Option<crate::connection_policy::AdmittedPolicyWatch>,
    expires_in: Option<Duration>,
    session_cancel: CancellationToken,
    watcher_stop: CancellationToken,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        let sleep_fut = async {
            match expires_in {
                Some(dur) => tokio::time::sleep(dur).await,
                None => std::future::pending().await,
            }
        };
        tokio::pin!(sleep_fut);
        tokio::select! {
            biased;
            () = watcher_stop.cancelled() => return,
            () = session_cancel.cancelled() => return,
            () = parent_cancel.cancelled() => {},
            () = account_cancel.cancelled() => {},
            () = stats_kick.cancelled() => {},
            () = async {
                match &policy_watch {
                    Some(w) => w.wait_cancelled_or_expired().await,
                    None => std::future::pending().await,
                }
            } => {},
            () = &mut sleep_fut => {},
        }
        session_cancel.cancel();
    })
}

pub(super) fn build_shadowsocks_mux_ctx(
    prepared: &PreparedShadowsocksInbound,
    services: &InboundServices,
    auth_user: &ShadowsocksAuthenticatedAccount,
    endpoint: weneed_stream_transport::proxy_protocol::InboundEndpointContext,
    local_addr: SocketAddr,
    streams: &StreamBudget,
) -> InboundMuxDispatchContext {
    InboundMuxDispatchContext {
        inbound_tag: prepared.tag.clone(),
        identity: Arc::clone(&prepared.identity),
        peer_addr: endpoint.verified_client(),
        local_addr,
        allow_udp: prepared.plan.udp_relay(),
        tcp_relay: true,
        udp_relay: prepared.plan.udp_relay(),
        udp_nat: prepared.plan.udp_nat(),
        is_vision: false,
        is_trojan: false,
        account_id: Some(auth_user.account_id.clone()),
        principal: weneed_routing_core::InboundPrincipal::authenticated(
            weneed_routing_core::OwnedInboundUser::Account {
                protocol: weneed_routing_core::AccountProtocol::Shadowsocks,
                account_id: auth_user.account_id.clone(),
                name: auth_user.name.clone(),
            },
        ),
        account_control: Some(auth_user.control.clone()),
        account_user_id: ss_mux_user_id(&auth_user.account_id),
        dispatcher: Arc::clone(&services.tcp_dispatcher),
        registry: Arc::clone(&services.registry),
        #[cfg(feature = "udp-relay")]
        udp_dispatcher: services.udp_dispatcher.clone(),
        stats: Arc::clone(&services.stats),
        outbound_tags: Arc::clone(&services.outbound_tags),
        streams: streams.clone(),
        establishment_timeout: services.establishment_timeout,
        max_streams_per_connection: services.max_streams_per_connection,
        xudp_global: Arc::clone(&services.xudp_global),
        resource_budgets: Some(Arc::clone(&services.resource_budgets)),
        endpoint_context: Some(endpoint),
        brutal: prepared.plan.multiplex().and_then(|m| m.brutal),
        parent_policy: None,
    }
}

#[allow(
    clippy::too_many_arguments,
    clippy::too_many_lines,
    reason = "TCP raw forward path keeps route precheck, DNS hijack, sniffing, stats, and relay lifecycle together"
)]
pub(super) async fn serve_ss_raw_forward(
    io: Box<dyn crate::hooks::BoxedAsyncIo>,
    mut pending: PendingSocksConnect,
    auth_user: &ShadowsocksAuthenticatedAccount,
    admitted_policy: Option<AdmittedPolicySession>,
    stats_kick: &CancellationToken,
    verified_peer: Option<SocketAddr>,
    local_addr: SocketAddr,
    deadline: Instant,
    prepared: &PreparedShadowsocksInbound,
    services: &InboundServices,
    dispatcher: &dyn NativeTcpDispatcher<Session = RawUploadReady>,
    admitted_at: Instant,
    session_cancel: &CancellationToken,
    observer: &dyn AsyncSocksSessionObserver,
    streams: &StreamBudget,
    report: &mut AsyncRawSocksSessionReport,
) -> Result<AsyncRawSocksSessionTermination, AsyncSocksSessionError> {
    if !dispatcher.accepts_target(pending.host()) {
        return Ok(AsyncRawSocksSessionTermination::AddressRejected);
    }
    let initial_payload = pending.take_initial_payload();
    let mut precheck_hijack = false;
    match dispatcher.precheck_static_route(&pending, verified_peer, deadline, session_cancel).await {
        Ok(()) => {}
        Err(TcpDispatchError::RouteRejected | TcpDispatchError::RouteDropped) => {
            return Ok(AsyncRawSocksSessionTermination::Blocked);
        }
        Err(TcpDispatchError::DnsIntercept) if dispatcher.dns_hijack().is_some() => {
            precheck_hijack = true;
        }
        Err(e) => return Err(SocksSessionError::Dispatch(e).into()),
    }
    let _stream_permit = streams
        .reserve()
        .map_err(|_| SocksSessionError::Dispatch(TcpDispatchError::LogicalStreamLimit))?;
    let (mut cr, mut cw) = tokio::io::split(io);
    if precheck_hijack {
        let _admitted = admitted_policy;
        let _ = stats_kick;
        return match crate::native_socks_transport::serve_tcp_dns_hijack_split(
            dispatcher.dns_hijack(),
            Arc::clone(&prepared.identity),
            &pending,
            verified_peer,
            None,
            &mut cr,
            &mut cw,
            initial_payload,
            session_cancel,
        )
        .await
        {
            Ok(()) => Ok(AsyncRawSocksSessionTermination::DirectionsClosed),
            Err(_) if session_cancel.is_cancelled() => {
                Ok(observe_cancel(report, observer, admitted_at))
            }
            Err(_) => Err(SocksSessionError::Dispatch(TcpDispatchError::DnsIntercept).into()),
        };
    }

    let mut sniff_source =
        crate::native_socks_transport::BufferedStreamSniffSource::new(&mut cr, initial_payload);
    let outcome = tokio::select! {
        biased;
        () = session_cancel.cancelled() => Err(TcpDispatchError::Cancelled),
        () = tokio::time::sleep_until(deadline.into()) => Err(TcpDispatchError::DeadlineExceeded),
        res = dispatcher.dispatch_tcp(crate::native_socks_transport::TcpDispatchRequest {
            pending: &pending,
            session_id: observer.core_session_id(),
            deadline,
            cancel: session_cancel,
            scope: None,
            source: verified_peer,
            sniff_source: Some(&mut sniff_source),
            report_route_drop: true,
        }) => res,
    };
    let (initial_payload, sniff_protocol) = sniff_source.into_parts();
    let ready = match outcome {
        Ok(NativeDispatch::UploadReady(ready)) => ready,
        Ok(NativeDispatch::Blocked)
        | Err(TcpDispatchError::RouteRejected | TcpDispatchError::RouteDropped) => {
            return Ok(AsyncRawSocksSessionTermination::Blocked);
        }
        Err(TcpDispatchError::DnsIntercept) if dispatcher.dns_hijack().is_some() => {
            let _admitted = admitted_policy;
            let _ = stats_kick;
            return match crate::native_socks_transport::serve_tcp_dns_hijack_split(
                dispatcher.dns_hijack(),
                Arc::clone(&prepared.identity),
                &pending,
                verified_peer,
                sniff_protocol,
                &mut cr,
                &mut cw,
                initial_payload,
                session_cancel,
            )
            .await
            {
                Ok(()) => Ok(AsyncRawSocksSessionTermination::DirectionsClosed),
                Err(_) if session_cancel.is_cancelled() => {
                    Ok(observe_cancel(report, observer, admitted_at))
                }
                Err(_) => Err(SocksSessionError::Dispatch(TcpDispatchError::DnsIntercept).into()),
            };
        }
        Err(TcpDispatchError::Cancelled) if session_cancel.is_cancelled() => {
            return Ok(observe_cancel(report, observer, admitted_at));
        }
        Err(err) => return Err(SocksSessionError::Dispatch(err).into()),
    };

    let selected_outbound = ready.selected_outbound_index();
    let outbound_tag = selected_outbound.and_then(|idx| services.outbound_tags.get(idx).cloned());
    let target_label = match pending.host() {
        SocksConnectHost::Ip(ip) => format!("{ip}:{}", pending.port()),
        SocksConnectHost::Domain(d) => format!("{}:{}", String::from_utf8_lossy(d), pending.port()),
    };
    let active_conn = services.stats.open_connection_with_cancel(
        NewConnectionMetadata {
            inbound_tag: Some(prepared.tag.clone()),
            outbound_tag: outbound_tag.clone(),
            network: "shadowsocks-tcp",
            source: verified_peer,
            target: target_label.into_boxed_str(),
            account_id: Some(auth_user.account_id.clone()),
            account_name: (!auth_user.name.is_empty()).then(|| auth_user.name.clone()),
            matched_asn: None,
        },
        Some(stats_kick.clone()),
    );

    let timeouts = dispatcher
        .effective_stream_timeouts(
            Some(&prepared.tag),
            auth_user.control.policy.as_deref(),
            selected_outbound,
        )
        .map(|timeouts| {
            timeouts.with_live_counters(
                dispatcher
                    .live_conn_counters(observer.core_session_id())
                    .or_else(|| {
                        active_conn
                            .as_ref()
                            .map(crate::stats_hooks::ActiveConnectionGuard::live_counters)
                    }),
            )
        });
    let guarded = ready.with_policy_guard(admitted_policy, timeouts);
    let at = Instant::now();
    observer.observe(AsyncSocksSessionEvent::UploadReady, at);
    report.observe(AsyncSocksSessionEvent::UploadReady, at, admitted_at);

    let res = Box::pin(guarded.serve_ready_split_io(
        &mut cr,
        &mut cw,
        local_addr,
        initial_payload,
        SocksReplyVersion::V5,
        true,
        deadline,
        admitted_at,
        session_cancel,
        observer,
        report,
    ))
    .await;

    let counters = report.counters_mut();
    services.stats.record_bytes(
        Some(&prepared.tag),
        outbound_tag.as_deref(),
        Some(&auth_user.account_id),
        counters.uplink.committed_bytes,
        counters.downlink.committed_bytes,
    );
    res.map_err(Into::into)
}

