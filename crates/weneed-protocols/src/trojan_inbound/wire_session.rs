// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::time::{Duration, Instant};
use bytes::Bytes;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite};
use tokio::task::JoinHandle;
use weneed_config_adapter::VlessFlow;
use weneed_reality_server_flight::CancellationToken;
use weneed_platform_net::connection_budget::StreamBudget;
use crate::connection_policy::AdmittedPolicySession;
use crate::native_socks_transport::{NativeDispatch, NativeFrontendReport, NativeTcpDispatcher, NativeUploadReady};
use crate::hooks::{InboundMuxDispatchContext, VisionMuxCarrierIo, serve_inbound_forward_mux_cool_io, serve_inbound_sing_mux_io};
use weneed_platform_net::prefixed_io::PrefixedIo;
use crate::raw_server_async_session::select_establishment;
use weneed_stream_transport::reality_direct::RealityDirectControl;
use crate::inbound::{HandshakeDropGuard, InboundServices};
use crate::socks_async_session::{AsyncSocksSessionError, AsyncSocksSessionEvent, AsyncSocksSessionObserver};
use crate::socks_handshake::{PendingSocksConnect, SocksReplyVersion};
use crate::socks_raw_async_session::{AsyncRawSocksSessionReport, AsyncRawSocksSessionTermination, RawUploadReady};
use crate::socks_session::SocksSessionError;
use crate::stats_hooks::NewConnectionMetadata;
use crate::trojan_accounts::{TrojanAuthOutcome, TrojanAuthenticatedUser};
use crate::trojan_protocol::{Command as TrojanCommand, DecodeStatus, Destination as TrojanDest, HexPrefixStatus, decode_request_header, validate_hex_prefix_incremental};
use crate::trojan_shadowsocks::ShadowsocksAeadStream;
use crate::{PlatformNetworkPurpose, TcpDispatchError};
use super::carriers::{handshake_eof_err, handshake_read_err, observe_cancel, verify_vision_sync_marker_pre_dial};
use super::prepare::{TROJAN_PREFIX_LEN, is_forbidden_sing_uot_domain, is_mux_cool_trojan_dest, is_sing_mux_trojan_dest, trojan_addr_to_socks_host, trojan_mux_user_id, PreparedTrojanInbound};
use super::udp_mux::serve_trojan_go_mux_session;
#[cfg(feature = "udp-relay")]
use super::datagrams;

#[cfg(feature = "transport-mkcp")]
impl crate::inbound::transport::MkcpHandler for PreparedTrojanInbound {}

#[cfg(any(feature = "transport-xhttp", feature = "transport-quic", feature = "transport-mkcp"))]
impl<IO: crate::hooks::BoxedAsyncIo> crate::inbound::transport::StreamHandler<IO> for PreparedTrojanInbound {
    fn serve<'a>(&'a self, app: crate::inbound::transport::StreamRequest<'a, IO>)
        -> crate::inbound::transport::SessionFuture<'a>
    {
        Box::pin(serve_trojan_established_io(
            app.io, app.negotiated.tls13, None,
            app.negotiated.server_name, app.negotiated.alpn,
            app.endpoint, app.local_addr, app.deadline, self,
            app.services, app.services.tcp_dispatcher.as_ref(),
            app.admitted_at, app.cancellation, app.observer,
            &app.services.resource_budgets.streams, app.report, Some(app.guard),
        ))
    }
}

#[allow(
    clippy::too_many_arguments,
    reason = "generic trampoline forwards established carrier stream context into dyn-erased Trojan session handler"
)]
pub(super) async fn serve_trojan_established_io<IO, D, O>(
    io: IO,
    outer_is_tls13_or_reality: bool,
    reality_direct: Option<RealityDirectControl>,
    conn_sni: String,
    conn_alpn: String,
    endpoint: weneed_stream_transport::proxy_protocol::InboundEndpointContext,
    local_addr: SocketAddr,
    deadline: Instant,
    prepared: &PreparedTrojanInbound,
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
    serve_trojan_established_dyn(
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
    reason = "dyn-erased trampoline optionally wraps Trojan-Go Shadowsocks AEAD layer before wire handling"
)]
async fn serve_trojan_established_dyn(
    io: Box<dyn crate::hooks::BoxedAsyncIo>,
    outer_is_tls13_or_reality: bool,
    reality_direct: Option<RealityDirectControl>,
    conn_sni: String,
    conn_alpn: String,
    endpoint: weneed_stream_transport::proxy_protocol::InboundEndpointContext,
    local_addr: SocketAddr,
    deadline: Instant,
    prepared: &PreparedTrojanInbound,
    services: &InboundServices,
    dispatcher: &dyn NativeTcpDispatcher<Session = RawUploadReady>,
    admitted_at: Instant,
    cancellation: &CancellationToken,
    observer: &dyn AsyncSocksSessionObserver,
    streams: &StreamBudget,
    report: &mut AsyncRawSocksSessionReport,
    handshake_guard: Option<crate::inbound::DynHandshakeDropGuard<'_>>,
) -> Result<AsyncRawSocksSessionTermination, AsyncSocksSessionError> {
    if let Some(ss_plan) = prepared.plan.shadowsocks() {
        let ss_io: Box<dyn crate::hooks::BoxedAsyncIo> =
            Box::new(ShadowsocksAeadStream::new(io, ss_plan));
        Box::pin(serve_trojan_wire_io(
            ss_io,
            false,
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
    } else {
        Box::pin(serve_trojan_wire_io(
            io,
            prepared.is_pure_tcp && !prepared.plan.fallbacks().is_empty(),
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
}

#[allow(
    clippy::too_many_arguments,
    clippy::too_many_lines,
    reason = "Trojan wire session handles incremental prefix fallback, auth, Vision gates, revocation watcher, and command dispatch"
)]
pub(super) async fn serve_trojan_wire_io(
    mut io: Box<dyn crate::hooks::BoxedAsyncIo>,
    can_fallback: bool,
    outer_is_tls13_or_reality: bool,
    reality_direct: Option<RealityDirectControl>,
    conn_sni: String,
    conn_alpn: String,
    endpoint: weneed_stream_transport::proxy_protocol::InboundEndpointContext,
    local_addr: SocketAddr,
    deadline: Instant,
    prepared: &PreparedTrojanInbound,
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
    // Step 1: Incremental byte-by-byte verification of `[0-9a-f]{56}\r\n` so short non-Trojan
    // HTTP probes fail immediately on the first invalid byte without waiting for 58 bytes.
    let mut replay_buf = Vec::with_capacity(TROJAN_PREFIX_LEN + 64);
    let mut byte_buf = [0u8; 1];

    let wire_hash = loop {
        match validate_hex_prefix_incremental(&replay_buf) {
            HexPrefixStatus::ReadyHash(hash) => break hash,
            HexPrefixStatus::InvalidPrefix => {
                if can_fallback && let Some(guard) = handshake_guard {
                    return crate::inbound_fallback::handle_inbound_fallback(
                        io,
                        replay_buf,
                        prepared.plan.fallbacks(),
                        PlatformNetworkPurpose::TrojanRawTcp,
                        &prepared.tag,
                        conn_sni,
                        conn_alpn,
                        verified_peer,
                        deadline,
                        services,
                        cancellation,
                        guard,
                    )
                    .await;
                }
                drop(handshake_guard);
                return Err(handshake_read_err(io::ErrorKind::InvalidData));
            }
            HexPrefixStatus::NeedMore => {}
        }

        let n = match select_establishment(io.read(&mut byte_buf), Some(deadline), cancellation).await
        {
            Ok(n) => n,
            Err(err) => {
                drop(handshake_guard);
                if cancellation.is_cancelled() {
                    return Ok(observe_cancel(report, observer, admitted_at));
                }
                return Err(handshake_read_err(err.kind()));
            }
        };
        if n == 0 {
            if can_fallback && !replay_buf.is_empty() && let Some(guard) = handshake_guard {
                return crate::inbound_fallback::handle_inbound_fallback(
                    io,
                    replay_buf,
                    prepared.plan.fallbacks(),
                    PlatformNetworkPurpose::TrojanRawTcp,
                    &prepared.tag,
                    conn_sni,
                    conn_alpn,
                    verified_peer,
                    deadline,
                    services,
                    cancellation,
                    guard,
                )
                .await;
            }
            drop(handshake_guard);
            return Err(handshake_eof_err());
        }
        replay_buf.push(byte_buf[0]);
    };

    // Step 2: Constant-effort 56-byte wire hash authentication.
    let auth_user = match prepared.runtime.authenticate_wire_hash(&wire_hash) {
        TrojanAuthOutcome::Allowed(user) => user,
        TrojanAuthOutcome::InvalidOrDisabled => {
            if can_fallback && let Some(guard) = handshake_guard {
                return crate::inbound_fallback::handle_inbound_fallback(
                    io,
                    replay_buf,
                    prepared.plan.fallbacks(),
                    PlatformNetworkPurpose::TrojanRawTcp,
                    &prepared.tag,
                    conn_sni,
                    conn_alpn,
                    verified_peer,
                    deadline,
                    services,
                    cancellation,
                    guard,
                )
                .await;
            }
            drop(handshake_guard);
            return Err(handshake_read_err(io::ErrorKind::PermissionDenied));
        }
    };

    // Step 3: Read remainder of Trojan request header (`CMD + ATYP + DST + PORT + CRLF`).
    let mut scratch = [0u8; 512];
    let (header, consumed) = loop {
        match decode_request_header(&replay_buf) {
            Ok(DecodeStatus::Complete { value, consumed }) => break (value, consumed),
            Ok(DecodeStatus::NeedMore { .. }) => {}
            Err(_) => {
                drop(handshake_guard);
                return Err(handshake_read_err(io::ErrorKind::InvalidData));
            }
        }
        let n = match select_establishment(io.read(&mut scratch), Some(deadline), cancellation).await
        {
            Ok(n) => n,
            Err(err) => {
                drop(handshake_guard);
                if cancellation.is_cancelled() {
                    return Ok(observe_cancel(report, observer, admitted_at));
                }
                return Err(handshake_read_err(err.kind()));
            }
        };
        if n == 0 {
            drop(handshake_guard);
            return Err(handshake_eof_err());
        }
        let Some(chunk) = scratch.get(..n) else {
            drop(handshake_guard);
            return Err(handshake_read_err(io::ErrorKind::InvalidData));
        };
        replay_buf.extend_from_slice(chunk);
        if replay_buf.len() > TROJAN_PREFIX_LEN + 512 {
            drop(handshake_guard);
            return Err(handshake_read_err(io::ErrorKind::InvalidData));
        }
    };

    let trailing_prefix = replay_buf.split_off(consumed);

    // Pre-dial per-account Vision enforcement & anti-downgrade gate.
    let is_vision_cmd = matches!(
        header.command,
        TrojanCommand::VisionTcp | TrojanCommand::VisionXudp
    );
    if auth_user.flow == VlessFlow::Vision {
        if !prepared.is_pure_tcp
            || prepared.plan.shadowsocks().is_some()
            || !outer_is_tls13_or_reality
            || !is_vision_cmd
            || (header.command == TrojanCommand::VisionXudp && !prepared.plan.udp_relay())
        {
            drop(handshake_guard);
            return Err(handshake_read_err(io::ErrorKind::PermissionDenied));
        }
    } else if is_vision_cmd {
        drop(handshake_guard);
        return Err(handshake_read_err(io::ErrorKind::PermissionDenied));
    }

    drop(handshake_guard);
    NativeFrontendReport::observe(
        report,
        AsyncSocksSessionEvent::HandshakeFinished,
        Instant::now(),
        admitted_at,
    );

    // Step 4: Policy admission, live kick/expiry/disable watcher, and stats registration.
    let is_mux_carrier = match header.command {
        TrojanCommand::TcpConnect => {
            (is_sing_mux_trojan_dest(&header.destination)
                && prepared.plan.multiplex().is_some_and(|m| m.enabled))
                || is_mux_cool_trojan_dest(&header.destination)
        }
        TrojanCommand::VisionXudp => prepared.plan.udp_relay(),
        TrojanCommand::Mux => prepared.plan.trojan_go_mux(),
        TrojanCommand::UdpAssociate | TrojanCommand::VisionTcp => false,
    };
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
        Duration::from_millis(u64::try_from(exp_ms.saturating_sub(now_ms).max(0)).unwrap_or(0))
    });
    let watcher_handle = spawn_trojan_revocation_watcher(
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

    let result = match header.command {
        TrojanCommand::TcpConnect => {
            if is_forbidden_sing_uot_domain(&header.destination) {
                Err(handshake_read_err(io::ErrorKind::InvalidData))
            } else if is_sing_mux_trojan_dest(&header.destination) {
                if prepared.plan.multiplex().is_some_and(|m| m.enabled) {
                    let require_padding = prepared
                        .plan
                        .multiplex()
                        .is_some_and(|m| m.require_padding);
                    let _active_conn = services.stats.open_connection_with_cancel(
                        NewConnectionMetadata {
                            inbound_tag: Some(prepared.tag.clone()),
                            outbound_tag: None,
                            network: "trojan-sing-mux",
                            source: verified_peer,
                            target: "sp.mux.sing-box.arpa:444".into(),
                            account_id: Some(auth_user.account_id.clone()),
                            account_name: (!auth_user.name.is_empty())
                                .then(|| auth_user.name.clone()),
                            matched_asn: None,
                        },
                        Some(stats_kick.clone()),
                    );
                    let parent_policy = admitted_policy.map(Arc::new);
                    let mut mux_ctx = build_trojan_mux_ctx(
                        prepared,
                        services,
                        &auth_user,
                        endpoint,
                        local_addr,
                        streams,
                        false,
                    );
                    mux_ctx.parent_policy = parent_policy.clone();
                    let prefixed = PrefixedIo {
                        io: AutoFlushIo::new(io),
                        prefix: Bytes::from(trailing_prefix),
                    };
                    let mux_res = serve_inbound_sing_mux_io(
                        prefixed,
                        require_padding,
                        mux_ctx,
                        &session_cancel,
                    )
                    .await
                    .map(|()| {
                        if session_cancel.is_cancelled() {
                            AsyncRawSocksSessionTermination::Cancelled
                        } else {
                            AsyncRawSocksSessionTermination::DirectionsClosed
                        }
                    });
                    drop(parent_policy);
                    mux_res
                } else {
                    Err(handshake_read_err(io::ErrorKind::PermissionDenied))
                }
            } else if is_mux_cool_trojan_dest(&header.destination) {
                let _active_conn = services.stats.open_connection_with_cancel(
                    NewConnectionMetadata {
                        inbound_tag: Some(prepared.tag.clone()),
                        outbound_tag: None,
                        network: "trojan-mux-cool",
                        source: verified_peer,
                        target: format!("v1.mux.cool:{}", header.destination.port).into(),
                        account_id: Some(auth_user.account_id.clone()),
                        account_name: (!auth_user.name.is_empty())
                            .then(|| auth_user.name.clone()),
                        matched_asn: None,
                    },
                    Some(stats_kick.clone()),
                );
                let parent_policy = admitted_policy.map(Arc::new);
                let mut mux_ctx = build_trojan_mux_ctx(
                    prepared,
                    services,
                    &auth_user,
                    endpoint,
                    local_addr,
                    streams,
                    false,
                );
                mux_ctx.parent_policy = parent_policy.clone();
                let prefixed = PrefixedIo {
                    io: AutoFlushIo::new(io),
                    prefix: Bytes::from(trailing_prefix),
                };
                let mux_res =
                    serve_inbound_forward_mux_cool_io(prefixed, mux_ctx, &session_cancel)
                        .await
                        .map(|()| {
                            if session_cancel.is_cancelled() {
                                AsyncRawSocksSessionTermination::Cancelled
                            } else {
                                AsyncRawSocksSessionTermination::DirectionsClosed
                            }
                        });
                drop(parent_policy);
                mux_res
            } else {
                // The ordinary relay flushes on input stalls, rate limiting
                // and close. DNS interception flushes each response itself.
                Box::pin(serve_trojan_tcp_relay(
                    io,
                    header.destination,
                    trailing_prefix,
                    &auth_user,
                    admitted_policy,
                    &stats_kick,
                    endpoint,
                    local_addr,
                    deadline,
                    prepared,
                    dispatcher,
                    admitted_at,
                    &session_cancel,
                    observer,
                    streams,
                    report,
                ))
                .await
            }
        }
        TrojanCommand::UdpAssociate => {
            #[cfg(not(feature = "udp-relay"))]
            {
                let _ = (io, trailing_prefix);
                Ok(AsyncRawSocksSessionTermination::Blocked)
            }
            #[cfg(feature = "udp-relay")]
            {
                if prepared.plan.udp_relay() {
                    let _active_conn = services.stats.open_connection_with_cancel(
                        NewConnectionMetadata {
                            inbound_tag: Some(prepared.tag.clone()),
                            outbound_tag: None,
                            network: "trojan-udp",
                            source: verified_peer,
                            target: "trojan-udp-associate".into(),
                            account_id: Some(auth_user.account_id.clone()),
                            account_name: (!auth_user.name.is_empty())
                                .then(|| auth_user.name.clone()),
                            matched_asn: None,
                        },
                        Some(stats_kick.clone()),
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
                    Box::pin(datagrams::serve(
                        Box::new(AutoFlushIo::new(io)),
                        trailing_prefix,
                        &auth_user,
                        &endpoint,
                        prepared,
                        context,
                        report,
                    ))
                    .await
                } else {
                    Ok(AsyncRawSocksSessionTermination::Blocked)
                }
            }
        }
        TrojanCommand::VisionTcp => {
            let mut io = AutoFlushIo::new(io);
            let mut trailing_prefix = trailing_prefix;
            verify_vision_sync_marker_pre_dial(
                &mut io,
                &mut trailing_prefix,
                &auth_user.vision_sync_marker,
                deadline,
                &session_cancel,
            )
            .await?;
            let (rd, wr) = tokio::io::split(io);
            let vision_io = VisionMuxCarrierIo::new_trojan_tcp(
                rd,
                wr,
                trailing_prefix,
                auth_user.vision_sync_marker,
                crate::trojan_accounts::vision_padding_params(auth_user.vision_padding),
                reality_direct,
            );
            Box::pin(serve_trojan_tcp_relay(
                Box::new(vision_io),
                header.destination,
                Vec::new(),
                &auth_user,
                admitted_policy,
                &stats_kick,
                endpoint,
                local_addr,
                deadline,
                prepared,
                dispatcher,
                admitted_at,
                &session_cancel,
                observer,
                streams,
                report,
            ))
            .await
        }
        TrojanCommand::VisionXudp => {
            if prepared.plan.udp_relay() {
                let mut io = AutoFlushIo::new(io);
                let mut trailing_prefix = trailing_prefix;
                verify_vision_sync_marker_pre_dial(
                    &mut io,
                    &mut trailing_prefix,
                    &auth_user.vision_sync_marker,
                    deadline,
                    &session_cancel,
                )
                .await?;
                let _active_conn = services.stats.open_connection_with_cancel(
                    NewConnectionMetadata {
                        inbound_tag: Some(prepared.tag.clone()),
                        outbound_tag: None,
                        network: "trojan-vision-xudp",
                        source: verified_peer,
                        target: "trojan-vision-xudp".into(),
                        account_id: Some(auth_user.account_id.clone()),
                        account_name: (!auth_user.name.is_empty()).then(|| auth_user.name.clone()),
                        matched_asn: None,
                    },
                    Some(stats_kick.clone()),
                );
                let parent_policy = admitted_policy.map(Arc::new);
                let mut mux_ctx = build_trojan_mux_ctx(
                    prepared,
                    services,
                    &auth_user,
                    endpoint,
                    local_addr,
                    streams,
                    true,
                );
                mux_ctx.parent_policy = parent_policy.clone();
                let (rd, wr) = tokio::io::split(io);
                let vision_io = VisionMuxCarrierIo::new_trojan_xudp(
                    rd,
                    wr,
                    trailing_prefix,
                    auth_user.vision_sync_marker,
                    crate::trojan_accounts::vision_padding_params(auth_user.vision_padding),
                );
                let mux_res =
                    serve_inbound_forward_mux_cool_io(vision_io, mux_ctx, &session_cancel)
                        .await
                        .map(|()| {
                            if session_cancel.is_cancelled() {
                                AsyncRawSocksSessionTermination::Cancelled
                            } else {
                                AsyncRawSocksSessionTermination::DirectionsClosed
                            }
                        });
                drop(parent_policy);
                mux_res
            } else {
                Err(handshake_read_err(io::ErrorKind::PermissionDenied))
            }
        }
        TrojanCommand::Mux => {
            if prepared.plan.trojan_go_mux() {
                let _active_conn = services.stats.open_connection_with_cancel(
                    NewConnectionMetadata {
                        inbound_tag: Some(prepared.tag.clone()),
                        outbound_tag: None,
                        network: "trojan-go-mux",
                        source: verified_peer,
                        target: "trojan-go-smux".into(),
                        account_id: Some(auth_user.account_id.clone()),
                        account_name: (!auth_user.name.is_empty()).then(|| auth_user.name.clone()),
                        matched_asn: None,
                    },
                    Some(stats_kick.clone()),
                );
                let parent_policy = admitted_policy.map(Arc::new);
                let prefixed = PrefixedIo {
                    io: AutoFlushIo::new(io),
                    prefix: Bytes::from(trailing_prefix),
                };
                let mux_res = Box::pin(serve_trojan_go_mux_session(
                    Box::new(prefixed),
                    &auth_user,
                    parent_policy.clone(),
                    endpoint,
                    local_addr,
                    prepared,
                    services,
                    dispatcher,
                    streams,
                    &session_cancel,
                ))
                .await;
                drop(parent_policy);
                mux_res
            } else {
                Err(handshake_read_err(io::ErrorKind::PermissionDenied))
            }
        }
    };

    watcher_stop.cancel();
    let _ = watcher_handle.await;
    result
}

pub struct AutoFlushIo<IO> {
    pub(super) inner: IO,
    flush_error: Option<io::Error>,
    pub(super) needs_flush: bool,
}

impl<IO> AutoFlushIo<IO> {
    pub const fn new(inner: IO) -> Self {
        Self {
            inner,
            flush_error: None,
            needs_flush: false,
        }
    }
}

impl<IO: weneed_platform_net::RecordPlaintextBudget> weneed_platform_net::RecordPlaintextBudget
    for AutoFlushIo<IO>
{
    fn effective_max_plaintext(&self) -> Option<usize> {
        self.inner.effective_max_plaintext()
    }

    fn preferred_write_chunk(&self) -> Option<usize> {
        self.inner.preferred_write_chunk()
    }
}

impl<IO: AsyncRead + Unpin> AsyncRead for AutoFlushIo<IO> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<IO: AsyncWrite + Unpin> AutoFlushIo<IO> {
    fn poll_write_with(
        &mut self,
        cx: &mut std::task::Context<'_>,
        submit: impl FnOnce(
            Pin<&mut IO>,
            &mut std::task::Context<'_>,
        ) -> std::task::Poll<io::Result<usize>>,
    ) -> std::task::Poll<io::Result<usize>> {
        use std::task::{Poll, ready};

        if self.needs_flush {
            ready!(Pin::new(&mut *self).poll_flush(cx))?;
        }
        let count = ready!(submit(Pin::new(&mut self.inner), cx))?;
        if count > 0 {
            // Eagerly flush, but once the inner stream accepts the bytes we
            // owe this caller their count. Only flush state may cross polls.
            self.needs_flush = true;
            match Pin::new(&mut self.inner).poll_flush(cx) {
                Poll::Pending => {}
                Poll::Ready(Ok(())) => self.needs_flush = false,
                Poll::Ready(Err(error)) => self.flush_error = Some(error),
            }
        }
        Poll::Ready(Ok(count))
    }
}

impl<IO: AsyncWrite + Unpin> AsyncWrite for AutoFlushIo<IO> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<io::Result<usize>> {
        if buf.is_empty() {
            return std::task::Poll::Ready(Ok(0));
        }
        self.poll_write_with(cx, |inner, cx| inner.poll_write(cx, buf))
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> std::task::Poll<io::Result<usize>> {
        if bufs.iter().all(|slice| slice.is_empty()) {
            return std::task::Poll::Ready(Ok(0));
        }
        self.poll_write_with(cx, |inner, cx| inner.poll_write_vectored(cx, bufs))
    }

    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }

    fn poll_flush(
        mut self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        if let Some(error) = self.flush_error.take() {
            return std::task::Poll::Ready(Err(error));
        }
        self.needs_flush = true;
        std::task::ready!(Pin::new(&mut self.inner).poll_flush(cx))?;
        self.needs_flush = false;
        std::task::Poll::Ready(Ok(()))
    }

    fn poll_shutdown(
        mut self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        match self.as_mut().poll_flush(cx) {
            std::task::Poll::Pending => std::task::Poll::Pending,
            std::task::Poll::Ready(Err(err)) => std::task::Poll::Ready(Err(err)),
            std::task::Poll::Ready(Ok(())) => Pin::new(&mut self.inner).poll_shutdown(cx),
        }
    }
}

pub(super) fn spawn_trojan_revocation_watcher(
    parent_cancel: CancellationToken,
    account_cancel: CancellationToken,
    stats_kick: CancellationToken,
    policy_watch: Option<crate::connection_policy::AdmittedPolicyWatch>,
    expires_in: Option<Duration>,
    session_cancel: CancellationToken,
    watcher_stop: CancellationToken,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        let sleep_fut: Pin<Box<dyn Future<Output = ()> + Send>> = match expires_in {
            Some(dur) => Box::pin(tokio::time::sleep(dur)),
            None => Box::pin(std::future::pending()),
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

pub(super) fn build_trojan_mux_ctx(
    prepared: &PreparedTrojanInbound,
    services: &InboundServices,
    auth_user: &TrojanAuthenticatedUser,
    endpoint: weneed_stream_transport::proxy_protocol::InboundEndpointContext,
    local_addr: SocketAddr,
    streams: &StreamBudget,
    is_vision: bool,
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
        is_vision,
        is_trojan: true,
        account_id: Some(auth_user.account_id.clone()),
        principal: weneed_routing_core::InboundPrincipal::authenticated(
            weneed_routing_core::OwnedInboundUser::Account {
                protocol: weneed_routing_core::AccountProtocol::Trojan,
                account_id: auth_user.account_id.clone(),
                name: auth_user.name.clone(),
            },
        ),
        account_control: Some(auth_user.control.clone()),
        account_user_id: trojan_mux_user_id(&auth_user.account_id),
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
    reason = "Trojan TCP relay coordinates static route precheck, DNS hijack, sniffing, outbound dial, and byte accounting"
)]
pub(super) async fn serve_trojan_tcp_relay(
    io: Box<dyn crate::hooks::BoxedAsyncIo>,
    dest: TrojanDest,
    initial_payload: Vec<u8>,
    auth_user: &TrojanAuthenticatedUser,
    admitted_policy: Option<AdmittedPolicySession>,
    stats_kick: &CancellationToken,
    endpoint: weneed_stream_transport::proxy_protocol::InboundEndpointContext,
    local_addr: SocketAddr,
    deadline: Instant,
    prepared: &PreparedTrojanInbound,
    dispatcher: &dyn NativeTcpDispatcher<Session = RawUploadReady>,
    admitted_at: Instant,
    session_cancel: &CancellationToken,
    observer: &dyn AsyncSocksSessionObserver,
    streams: &StreamBudget,
    report: &mut AsyncRawSocksSessionReport,
) -> Result<AsyncRawSocksSessionTermination, AsyncSocksSessionError> {
    if dest.port == 0 {
        return Err(SocksSessionError::Dispatch(TcpDispatchError::InvalidDestination).into());
    }
    let verified_peer = endpoint.verified_client();
    let pending = PendingSocksConnect::for_inbound(
        trojan_addr_to_socks_host(&dest.address),
        dest.port,
        Vec::new(),
        Some(Arc::clone(&prepared.identity)),
        weneed_routing_core::InboundPrincipal::authenticated(
            weneed_routing_core::OwnedInboundUser::Account {
                protocol: weneed_routing_core::AccountProtocol::Trojan,
                account_id: auth_user.account_id.clone(),
                name: auth_user.name.clone(),
            },
        ),
    )
    .with_endpoint_context(endpoint);
    if !dispatcher.accepts_target(pending.host()) {
        return Ok(AsyncRawSocksSessionTermination::AddressRejected);
    }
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
    let client_preferred_write_chunk = io.preferred_write_chunk();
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
    let (ready_payload, sniff_protocol) = sniff_source.into_parts();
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
                ready_payload,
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
    let stream_timeouts = dispatcher
        .effective_stream_timeouts(
            Some(&prepared.tag),
            auth_user.control.policy.as_deref(),
            selected_outbound,
        )
        .map(|timeouts| {
            timeouts.with_live_counters(dispatcher.live_conn_counters(observer.core_session_id()))
        });
    let ready = ready.with_policy_guard(admitted_policy, stream_timeouts);
    let _ = stats_kick;

    let initial_payload = ready_payload;
    let at = Instant::now();
    observer.observe(AsyncSocksSessionEvent::UploadReady, at);
    report.observe(AsyncSocksSessionEvent::UploadReady, at, admitted_at);

    let res = Box::pin(ready.serve_ready_split_io_aligned(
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
        client_preferred_write_chunk,
    ))
    .await
    .map_err(Into::into);
    if let Some(stats) = dispatcher.stats_collector() {
        let outbound_tag = selected_outbound.and_then(|idx| dispatcher.outbound_tag(idx));
        let counters = report.counters_mut();
        stats.record_bytes(
            Some(&prepared.tag),
            outbound_tag,
            Some(&auth_user.account_id),
            counters.uplink.committed_bytes,
            counters.downlink.committed_bytes,
        );
    }
    res
}

#[cfg(test)]
mod auto_flush_vectored_tests {
    use super::AutoFlushIo;
    use std::io;
    use std::pin::Pin;
    use std::task::{Context, Poll};
    use tokio::io::{AsyncWrite, AsyncWriteExt};

    struct PendingFlushVectoredSink {
        vectored_slice_lens: Vec<Vec<usize>>,
        captured: Vec<u8>,
        flush_calls: usize,
        pending_once: bool,
    }

    impl AsyncWrite for PendingFlushVectoredSink {
        fn poll_write(
            mut self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            self.captured.extend_from_slice(buf);
            Poll::Ready(Ok(buf.len()))
        }

        fn poll_write_vectored(
            mut self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            bufs: &[io::IoSlice<'_>],
        ) -> Poll<io::Result<usize>> {
            self.vectored_slice_lens
                .push(bufs.iter().map(|s| s.len()).collect());
            let mut total = 0_usize;
            for slice in bufs {
                self.captured.extend_from_slice(slice);
                total += slice.len();
            }
            Poll::Ready(Ok(total))
        }

        fn is_write_vectored(&self) -> bool {
            true
        }

        fn poll_flush(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
        ) -> Poll<io::Result<()>> {
            self.flush_calls += 1;
            if self.pending_once {
                self.pending_once = false;
                cx.waker().wake_by_ref();
                return Poll::Pending;
            }
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    #[tokio::test(flavor = "current_thread")]
    async fn changing_the_buffer_after_a_pending_flush_cannot_replay_an_old_count() {
        for vectored in [true, false] {
            let mut io = AutoFlushIo::new(PendingFlushVectoredSink {
                vectored_slice_lens: Vec::new(),
                captured: Vec::new(),
                flush_calls: 0,
                pending_once: true,
            });
            let admitted = std::future::poll_fn(|cx| {
                let slice = io::IoSlice::new(b"first");
                let result = if vectored {
                    Pin::new(&mut io).poll_write_vectored(cx, &[slice])
                } else {
                    Pin::new(&mut io).poll_write(cx, b"first")
                };
                Poll::Ready(result)
            }).await;
            let n = if vectored {
                io.write(b"!").await
            } else {
                io.write_vectored(&[io::IoSlice::new(b"!")]).await
            }.expect("new input");
            assert_eq!(n, 1, "old input must not count towards a new write");
            assert!(matches!(admitted, Poll::Ready(Ok(5))));
            io.flush().await.expect("complete pending writes");
            assert_eq!(io.inner.captured, b"first!");
        }
    }

    #[tokio::test(flavor = "current_thread")]
    async fn auto_flush_io_forwards_vectored_write_and_handles_pending_flush() {
        let sink = PendingFlushVectoredSink {
            vectored_slice_lens: Vec::new(),
            captured: Vec::new(),
            flush_calls: 0,
            pending_once: true,
        };
        let mut io = AutoFlushIo::new(sink);
        assert!(io.is_write_vectored());

        let header = vec![0x11_u8; 9];
        let payload = vec![0x22_u8; 16_375];
        let slices = [io::IoSlice::new(&header), io::IoSlice::new(&payload)];
        let written = io.write_vectored(&slices).await.expect("vectored write");
        assert_eq!(written, 16_384);
        assert_eq!(io.inner.vectored_slice_lens, vec![vec![9, 16_375]]);
        assert_eq!(io.inner.captured.len(), 16_384);
        assert_eq!(&io.inner.captured[..9], header.as_slice());
        assert_eq!(&io.inner.captured[9..], payload.as_slice());
        assert_eq!(io.inner.flush_calls, 1);
        assert!(io.needs_flush);
        io.flush().await.expect("complete deferred flush");
        assert_eq!(io.inner.flush_calls, 2);
        assert!(!io.needs_flush);
        assert!(io.flush_error.is_none());
    }
}

