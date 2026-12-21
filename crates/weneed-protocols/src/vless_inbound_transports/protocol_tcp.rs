// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::time::{Duration, Instant};

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use weneed_config_adapter::{NativeAccountControl, VlessFlow};
use weneed_reality_server_flight::CancellationToken;

use weneed_platform_net::connection_budget::StreamBudget;
use weneed_stream_transport::encryption_direct::EncryptionDirectControl;
use crate::native_socks_transport::{
    NativeDispatch, NativeFrontendReport, NativeTcpDispatcher, NativeUploadReady,
};
use crate::hooks::{
    InboundMuxDispatchContext, VisionMuxCarrierIo, serve_inbound_forward_mux_cool_io,
    serve_inbound_sing_mux_io,
};
use crate::plain_vless_tcp::PlainVlessTcpServiceError;
use weneed_stream_transport::proxy_protocol::InboundEndpointContext;
use crate::raw_server_async_establish::{
    AcceptedRequest, RawAcceptError, is_incomplete_header, read_and_accept_with,
};
use crate::raw_server_async_session::select_establishment;
use weneed_stream_transport::reality_direct::RealityDirectControl;
use crate::inbound::{HandshakeDropGuard, InboundServices};
use crate::socks_async_session::{
    AsyncSocksSessionError, AsyncSocksSessionEvent, AsyncSocksSessionObserver,
};
use crate::socks_handshake::{
    PendingSocksConnect, SocksConnectHost, SocksHandshakeIoError, SocksReplyVersion,
};
use crate::socks_raw_async_session::{
    AsyncRawSocksSessionReport, AsyncRawSocksSessionTermination, RawUploadReady,
};
use crate::socks_session::SocksSessionError;
use weneed_stream_transport::vless::VlessTransport;
use crate::vless_encryption_server_async::{
    EncryptedServerReader, EncryptedServerWriter, ServerEncryptionHandshakeError,
    encryption_server_handshake, read_encrypted_request_with_options, send_encrypted_response,
    split_encrypted_carrier,
};
use crate::vmess_inbound::{handshake_read_err, observe_cancel};
use crate::{
    AcceptedVlessInbound, DecryptedVlessRequest, PlatformNetworkPurpose, TcpDispatchError,
    VlessBodyMode,
};

use super::listener::{
    BoxVlessCarrierIo, HEADER_READ_CHUNK_BYTES, MAX_VLESS_HEADER_BOUND, PreparedVlessInbound,
};
#[cfg(feature = "udp-relay")]
use super::udp::{VlessUdpDispatchInput, dispatch_encrypted_vless_udp, dispatch_plain_vless_udp};

fn vless_addr_to_connect_host(address: &weneed_vless_wire::Address) -> SocksConnectHost {
    match address {
        weneed_vless_wire::Address::Ipv4(v4) => SocksConnectHost::Ip((*v4).into()),
        weneed_vless_wire::Address::Ipv6(v6) => SocksConnectHost::Ip((*v6).into()),
        weneed_vless_wire::Address::Domain(d) => {
            SocksConnectHost::Domain(d.as_bytes().to_vec().into_boxed_slice())
        }
    }
}

/// Shared inbound runtime handles, budgets, and deadlines for a VLESS protocol session.
pub struct VlessSessionContext<'a, D: ?Sized, O: ?Sized> {
    pub local_addr: SocketAddr,
    pub deadline: Instant,
    pub prepared: &'a PreparedVlessInbound,
    pub services: &'a InboundServices,
    pub dispatcher: &'a D,
    pub admitted_at: Instant,
    pub cancellation: &'a CancellationToken,
    pub observer: &'a O,
    pub streams: &'a StreamBudget,
}

impl<D: ?Sized, O: ?Sized> Clone for VlessSessionContext<'_, D, O> {
    fn clone(&self) -> Self {
        *self
    }
}

impl<D: ?Sized, O: ?Sized> Copy for VlessSessionContext<'_, D, O> {}

/// Outer transport security metadata for one accepted VLESS carrier stream.
pub struct VlessCarrierMeta {
    pub outer_is_tls13_or_reality: bool,
    pub reality_direct: Option<RealityDirectControl>,
    pub conn_sni: String,
    pub conn_alpn: String,
    pub endpoint: InboundEndpointContext,
}

#[derive(Clone, Copy)]
pub(super) struct VlessAuthContext<'a> {
    pub user_id: [u8; 16],
    pub wire_user_id: [u8; 16],
    pub account_id: &'a str,
    pub user_name: &'a str,
    pub account_control: &'a NativeAccountControl,
    pub route_id: Option<u16>,
}

pub(super) struct VlessTcpDispatchInput {
    pub uplink_prefix: Vec<u8>,
    pub body_mode: VlessBodyMode,
    pub wire_dest: weneed_vless_wire::Destination,
    pub admitted_policy: Option<crate::connection_policy::AdmittedPolicySession>,
    pub endpoint_ctx: InboundEndpointContext,
}

/// Core VLESS protocol handler over any established carrier stream (`Plain`, `Vision`,
/// `decryption`, `Command::Tcp`, `Command::Udp` native + `packetAddr`, `Command::Mux`,
/// `sing-mux`, `Command::Reverse`, pure-TCP `fallbacks[]`, and post-auth Vision TLS 1.3 gate).
pub fn serve_vless_protocol_io<'a, IO, D, O>(
    io: IO,
    meta: VlessCarrierMeta,
    ctx: VlessSessionContext<'a, D, O>,
    report: &'a mut AsyncRawSocksSessionReport,
    handshake_guard: HandshakeDropGuard<'a, O>,
) -> Pin<
    Box<dyn Future<Output = Result<AsyncRawSocksSessionTermination, AsyncSocksSessionError>> + Send + 'a>,
>
where
    IO: AsyncRead + AsyncWrite + weneed_platform_net::RecordPlaintextBudget + Unpin + Send + 'static,
    D: NativeTcpDispatcher<Session = RawUploadReady> + ?Sized + 'a,
    O: AsyncSocksSessionObserver + ?Sized + 'a,
{
    serve_with_handoff(io,meta,ctx,report,handshake_guard,None)
}

pub(super) struct ReverseSessionHandoff<'a> {
    pub(super) session: &'a mut Option<crate::vless_reverse::PortalSession>,
    pub(super) cancellation: &'a CancellationToken,
    pub(super) acquire_parent: Option<&'a mut (dyn FnMut() + Send)>,
}

impl ReverseSessionHandoff<'_> {
    fn begin(&mut self) -> CancellationToken {
        if let Some(acquire) = self.acquire_parent.as_mut() {
            acquire();
        }
        self.cancellation.clone()
    }
}

pub(super) fn serve_with_handoff<'a, IO, D, O>(
    io: IO,
    meta: VlessCarrierMeta,
    ctx: VlessSessionContext<'a, D, O>,
    report: &'a mut AsyncRawSocksSessionReport,
    handshake_guard: HandshakeDropGuard<'a, O>,
    reverse: Option<ReverseSessionHandoff<'a>>,
) -> Pin<
    Box<dyn Future<Output = Result<AsyncRawSocksSessionTermination, AsyncSocksSessionError>> + Send + 'a>,
>
where
    IO: AsyncRead + AsyncWrite + weneed_platform_net::RecordPlaintextBudget + Unpin + Send + 'static,
    D: NativeTcpDispatcher<Session = RawUploadReady> + ?Sized + 'a,
    O: AsyncSocksSessionObserver + ?Sized + 'a,
{
    let io: BoxVlessCarrierIo = Box::new(crate::trojan_inbound::AutoFlushIo::new(io));
    Box::pin(async move {
        let state = &ctx.prepared.state;
        let result = serve_vless_protocol_io_inner::<D, O>(
            io, meta, ctx, report, handshake_guard, reverse,
        ).await;
        // Raw REALITY has an additional authenticated boundary and TLS EOF facts.
        if !ctx.prepared.is_pure_tcp || !matches!(ctx.prepared.security, crate::inbound::InboundSecurity::Reality(_)) {
            state.observe_result(&result);
        }
        state.raw.application_bytes_read_add(report.counters.uplink.committed_bytes);
        state.raw.application_bytes_accepted_add(report.counters.downlink.committed_bytes);
        result
    })
}

pub(super) enum UnencryptedReadOutcome<IO> {
    Accepted(AcceptedRequest<IO>),
    Fallback(AsyncRawSocksSessionTermination),
}

#[allow(
    clippy::too_many_lines,
    reason = "Keeps buffered VLESS header parsing and pure-TCP fallback replay in one state loop"
)]
pub(super) async fn read_vless_with_optional_fallback<'g, IO, D, O>(
    mut io: IO,
    conn_sni_alpn: (String, String),
    verified_peer: Option<SocketAddr>,
    ctx: VlessSessionContext<'g, D, O>,
    report: &mut AsyncRawSocksSessionReport,
    handshake_guard: HandshakeDropGuard<'g, O>,
) -> Result<(UnencryptedReadOutcome<IO>, Option<HandshakeDropGuard<'g, O>>), AsyncSocksSessionError>
where
    IO: AsyncRead + AsyncWrite + weneed_platform_net::RecordPlaintextBudget + Unpin + Send + 'static,
    D: ?Sized,
    O: AsyncSocksSessionObserver + ?Sized,
{
    let (conn_sni, conn_alpn) = conn_sni_alpn;
    let VlessSessionContext {
        deadline,
        prepared,
        services,
        admitted_at,
        cancellation,
        observer,
        ..
    } = ctx;
    if !prepared.is_pure_tcp || prepared.fallbacks.is_empty() {
        let accepted = read_and_accept_with(io, Some(deadline), cancellation, |s, buf| {
            prepared
                .runtime
                .accept_buffered_native(s, buf, prepared.udp_relay, true)
                .map_err(|(err, s)| (PlainVlessTcpServiceError::Vless(err), s))
        })
        .await;
        drop(handshake_guard);
        return match accepted {
            Ok(req) => Ok((UnencryptedReadOutcome::Accepted(req), None)),
            Err(RawAcceptError::Io(_) | RawAcceptError::Vless(_))
                if cancellation.is_cancelled() =>
            {
                let term = observe_cancel(report, observer, admitted_at);
                Ok((UnencryptedReadOutcome::Fallback(term), None))
            }
            Err(RawAcceptError::CleanEof) => {
                Err(SocksSessionError::Handshake(SocksHandshakeIoError::UnexpectedEof).into())
            }
            Err(RawAcceptError::Io(e)) => Err(handshake_read_err(e.kind())),
            Err(RawAcceptError::Vless(_)) => Err(handshake_read_err(io::ErrorKind::InvalidData)),
        };
    }

    let mut replay_buf: Vec<u8> = Vec::with_capacity(HEADER_READ_CHUNK_BYTES);
    let mut chunk = [0_u8; HEADER_READ_CHUNK_BYTES];
    loop {
        {
            let mut cursor: &[u8] = &replay_buf;
            match prepared
                .runtime
                .accept_slice_native(&mut cursor, prepared.udp_relay, true)
            {
                Ok((session, body_mode)) => {
                    let consumed = replay_buf.len() - cursor.len();
                    let mut uplink_prefix = replay_buf;
                    uplink_prefix.drain(..consumed);
                    drop(handshake_guard);
                    return Ok((
                        UnencryptedReadOutcome::Accepted(AcceptedRequest {
                            accepted: AcceptedVlessInbound::new_plain(io, session, body_mode),
                            uplink_prefix,
                        }),
                        None,
                    ));
                }
                Err(error) => {
                    let wrapped = PlainVlessTcpServiceError::Vless(error);
                    if !is_incomplete_header(&wrapped) {
                        let term = crate::inbound_fallback::handle_inbound_fallback(
                            io,
                            replay_buf,
                            &prepared.fallbacks,
                            PlatformNetworkPurpose::VlessRawTcp,
                            &prepared.tag,
                            conn_sni,
                            conn_alpn,
                            verified_peer,
                            deadline,
                            services,
                            cancellation,
                            handshake_guard,
                        )
                        .await?;
                        return Ok((UnencryptedReadOutcome::Fallback(term), None));
                    }
                }
            }
        }
        if replay_buf.len() >= MAX_VLESS_HEADER_BOUND {
            let term = crate::inbound_fallback::handle_inbound_fallback(
                io,
                replay_buf,
                &prepared.fallbacks,
                PlatformNetworkPurpose::VlessRawTcp,
                &prepared.tag,
                conn_sni,
                conn_alpn,
                verified_peer,
                deadline,
                services,
                cancellation,
                handshake_guard,
            )
            .await?;
            return Ok((UnencryptedReadOutcome::Fallback(term), None));
        }
        let read = match select_establishment(io.read(&mut chunk), Some(deadline), cancellation).await
        {
            Ok(n) => n,
            Err(err) => {
                drop(handshake_guard);
                if cancellation.is_cancelled() {
                    let term = observe_cancel(report, observer, admitted_at);
                    return Ok((UnencryptedReadOutcome::Fallback(term), None));
                }
                return Err(handshake_read_err(err.kind()));
            }
        };
        if read == 0 {
            if replay_buf.is_empty() {
                drop(handshake_guard);
                return Err(
                    SocksSessionError::Handshake(SocksHandshakeIoError::UnexpectedEof).into(),
                );
            }
            let term = crate::inbound_fallback::handle_inbound_fallback(
                io,
                replay_buf,
                &prepared.fallbacks,
                PlatformNetworkPurpose::VlessRawTcp,
                &prepared.tag,
                conn_sni,
                conn_alpn,
                verified_peer,
                deadline,
                services,
                cancellation,
                handshake_guard,
            )
            .await?;
            return Ok((UnencryptedReadOutcome::Fallback(term), None));
        }
        let Some(bytes) = chunk.get(..read) else {
            drop(handshake_guard);
            return Err(handshake_read_err(io::ErrorKind::InvalidData));
        };
        replay_buf.extend_from_slice(bytes);
    }
}

#[allow(
    clippy::too_many_lines,
    reason = "Handles encrypted and plain VLESS commands (Reverse, Mux, sing-mux, TCP, UDP) in one session owner"
)]
pub(super) async fn serve_vless_protocol_io_inner<D, O>(
    mut io: BoxVlessCarrierIo,
    meta: VlessCarrierMeta,
    ctx: VlessSessionContext<'_, D, O>,
    report: &mut AsyncRawSocksSessionReport,
    handshake_guard: HandshakeDropGuard<'_, O>,
    mut reverse: Option<ReverseSessionHandoff<'_>>,
) -> Result<AsyncRawSocksSessionTermination, AsyncSocksSessionError>
where
    D: NativeTcpDispatcher<Session = RawUploadReady> + ?Sized,
    O: AsyncSocksSessionObserver + ?Sized,
{
    let VlessCarrierMeta {
        outer_is_tls13_or_reality,
        reality_direct,
        conn_sni,
        conn_alpn,
        endpoint: endpoint_ctx,
    } = meta;
    let VlessSessionContext {
        local_addr: _,
        deadline,
        prepared,
        services,
        dispatcher,
        admitted_at,
        cancellation,
        observer,
        streams: _,
    } = ctx;
    let peer_addr = endpoint_ctx.verified_client();
    let peer_ip = endpoint_ctx.verified_client_ip();

    if let Some(server_enc) = prepared.runtime.server_encryption() {
        let enc_buffers = prepared.state.raw.encryption_buffers();
        let (established, mode) = match encryption_server_handshake(
            &mut io,
            server_enc,
            Some(deadline),
            cancellation,
            enc_buffers,
        )
        .await
        {
            Ok(ok) => ok,
            Err(_) if cancellation.is_cancelled() => {
                drop(handshake_guard);
                return Ok(observe_cancel(report, observer, admitted_at));
            }
            Err(err) => {
                drop(handshake_guard);
                let kind = match err {
                    ServerEncryptionHandshakeError::Io(e) => e.kind(),
                    ServerEncryptionHandshakeError::Handshake(error) => {
                        if !matches!(prepared.security, crate::inbound::InboundSecurity::Reality(_)) {
                            prepared.state.raw.record_handshake_cause(error.to_string());
                        }
                        io::ErrorKind::InvalidData
                    }
                };
                return Err(handshake_read_err(kind));
            }
        };
        prepared.state.raw.record_encryption_handshake(mode);
        let mut halves = split_encrypted_carrier(io, established, enc_buffers)
            .map_err(|_| SocksSessionError::Dispatch(TcpDispatchError::Internal))?;
        let decrypted = match read_encrypted_request_with_options(
            &mut halves.reader,
            &prepared.runtime,
            Some(deadline),
            cancellation,
            enc_buffers,
            prepared.udp_relay,
            true,
        )
        .await
        {
            Ok(req) => req,
            Err(RawAcceptError::Io(_) | RawAcceptError::Vless(_))
                if cancellation.is_cancelled() =>
            {
                drop(handshake_guard);
                return Ok(observe_cancel(report, observer, admitted_at));
            }
            Err(RawAcceptError::CleanEof) => {
                drop(handshake_guard);
                return Err(
                    SocksSessionError::Handshake(SocksHandshakeIoError::UnexpectedEof).into(),
                );
            }
            Err(RawAcceptError::Io(e)) => {
                drop(handshake_guard);
                return Err(handshake_read_err(e.kind()));
            }
            Err(RawAcceptError::Vless(_)) => {
                drop(handshake_guard);
                return Err(handshake_read_err(io::ErrorKind::InvalidData));
            }
        };
        drop(handshake_guard);
        report.observe(
            AsyncSocksSessionEvent::HandshakeFinished,
            Instant::now(),
            admitted_at,
        );

        let user_id = decrypted.request.authenticated().account().user_id();
        let wire_user_id = decrypted.request.authenticated().sent_user_id();
        let Some((account_id, user_name, account_control, effective_flow)) =
            prepared.runtime.user_dispatch_meta(&user_id)
        else {
            return Err(handshake_read_err(io::ErrorKind::PermissionDenied));
        };
        let route_id = prepared
            .runtime
            .route_id_from_uuid()
            .then(|| decrypted.request.authenticated().route_token().as_u16());
        let command = decrypted.request.request().command();
        let body_mode = decrypted.request.body_mode();
        let is_mux_carrier = command == weneed_vless_wire::Command::Mux
            || (command == weneed_vless_wire::Command::Tcp
                && body_mode == VlessBodyMode::Plain
                && prepared.multiplex.is_some_and(|m| m.enabled)
                && decrypted
                    .request
                    .request()
                    .destination()
                    .is_some_and(weneed_stream_transport::sing_mux::is_sing_mux_destination));
        let policy_res = if is_mux_carrier {
            dispatcher.admit_mux_carrier_policy(
                Some(&prepared.tag),
                Some((account_id.as_ref(), &account_control)),
                peer_ip,
            )
        } else {
            dispatcher.admit_socks_policy(
                Some(&prepared.tag),
                Some((account_id.as_ref(), &account_control)),
                peer_ip,
            )
        };
        let Ok(admitted_policy) = policy_res else {
            return Ok(AsyncRawSocksSessionTermination::Blocked);
        };

        if command == weneed_vless_wire::Command::Reverse {
            let cancel = reverse.as_mut().map_or_else(|| cancellation.clone(), ReverseSessionHandoff::begin);
            services
                .portal_registry
                .serve_encrypted(
                    &prepared.tag,
                    decrypted,
                    halves,
                    admitted_policy,
                    cancel,
                )
                .map_err(|err| handshake_read_err(err.kind()))?
                .dispatch(reverse.map(|h| h.session));
            return Ok(AsyncRawSocksSessionTermination::DirectionsClosed);
        }

        let is_vision = matches!(body_mode, VlessBodyMode::Vision { .. });
        let mux_tcp_relay = effective_flow != VlessFlow::Vision || is_vision;
        let auth = VlessAuthContext {
            user_id,
            wire_user_id,
            account_id: &account_id,
            user_name: &user_name,
            account_control: &account_control,
            route_id,
        };
        let mut mux_ctx = make_vless_mux_ctx(
            auth,
            &endpoint_ctx,
            peer_addr,
            is_vision,
            mux_tcp_relay,
            ctx,
        );

        if command == weneed_vless_wire::Command::Mux {
            let (req_dec, uplink_prefix, _header_lease) = decrypted.into_parts();
            if send_encrypted_response(&mut halves.writer, req_dec, None, cancellation)
                .await
                .is_err()
            {
                return Err(SocksSessionError::Dispatch(TcpDispatchError::Internal).into());
            }
            let parent_policy = admitted_policy.map(Arc::new);
            mux_ctx.parent_policy = parent_policy.clone();
            let mux_cancel = CancellationToken::new();
            return if is_vision {
                let io_stream = VisionMuxCarrierIo::new_vless_xudp(
                    halves.reader,
                    halves.writer,
                    uplink_prefix,
                    wire_user_id,
                    prepared.runtime.user_vision_padding_params(&user_id),
                );
                run_vless_mux_with_policy_watch(
                    serve_inbound_forward_mux_cool_io(io_stream, mux_ctx, &mux_cancel),
                    parent_policy,
                    cancellation,
                    &mux_cancel,
                )
                .await
            } else {
                let io_stream = tokio::io::join(
                    AsyncReadExt::chain(io::Cursor::new(uplink_prefix), halves.reader),
                    halves.writer,
                );
                run_vless_mux_with_policy_watch(
                    serve_inbound_forward_mux_cool_io(io_stream, mux_ctx, &mux_cancel),
                    parent_policy,
                    cancellation,
                    &mux_cancel,
                )
                .await
            };
        }

        let wire_dest = decrypted
            .request
            .request()
            .destination()
            .cloned()
            .ok_or(SocksSessionError::Dispatch(TcpDispatchError::InvalidDestination))?;

        match command {
            weneed_vless_wire::Command::Tcp => {
                if body_mode == VlessBodyMode::Plain
                    && prepared.multiplex.is_some_and(|m| m.enabled)
                    && weneed_stream_transport::sing_mux::is_sing_mux_destination(&wire_dest)
                {
                    let require_padding =
                        prepared.multiplex.is_some_and(|m| m.require_padding);
                    let (req_dec, uplink_prefix, _header_lease) = decrypted.into_parts();
                    if send_encrypted_response(&mut halves.writer, req_dec, None, cancellation)
                        .await
                        .is_err()
                    {
                        return Err(SocksSessionError::Dispatch(TcpDispatchError::Internal).into());
                    }
                    let io_stream = tokio::io::join(
                        AsyncReadExt::chain(io::Cursor::new(uplink_prefix), halves.reader),
                        halves.writer,
                    );
                    let parent_policy = admitted_policy.map(Arc::new);
                    mux_ctx.parent_policy = parent_policy.clone();
                    let mux_cancel = CancellationToken::new();
                    return run_vless_mux_with_policy_watch(
                        serve_inbound_sing_mux_io(io_stream, require_padding, mux_ctx, &mux_cancel),
                        parent_policy,
                        cancellation,
                        &mux_cancel,
                    )
                    .await;
                }

                let (req_dec, uplink_prefix, _header_lease) = decrypted.into_parts();
                return Box::pin(dispatch_encrypted_vless_tcp(
                    halves.reader,
                    halves.writer,
                    req_dec,
                    VlessTcpDispatchInput {
                        uplink_prefix,
                        body_mode,
                        wire_dest,
                        admitted_policy,
                        endpoint_ctx,
                    },
                    auth,
                    ctx,
                    report,
                ))
                .await;
            }
            #[cfg(feature = "udp-relay")]
            weneed_vless_wire::Command::Udp => {
                let (req_dec, uplink_prefix, _header_lease) = decrypted.into_parts();
                return Box::pin(dispatch_encrypted_vless_udp(
                    halves.reader,
                    halves.writer,
                    req_dec,
                    VlessUdpDispatchInput {
                        uplink_prefix,
                        wire_dest,
                        admitted_policy,
                        endpoint_ctx: &endpoint_ctx,
                    },
                    auth,
                    ctx,
                    report,
                ))
                .await;
            }
            _ => {
                return Err(SocksSessionError::Dispatch(TcpDispatchError::Internal).into());
            }
        }
    }

    let (read_outcome, _) = read_vless_with_optional_fallback(
        io,
        (conn_sni, conn_alpn),
        peer_addr,
        ctx,
        report,
        handshake_guard,
    )
    .await?;

    let req = match read_outcome {
        UnencryptedReadOutcome::Accepted(req) => req,
        UnencryptedReadOutcome::Fallback(term) => return Ok(term),
    };
    report.observe(
        AsyncSocksSessionEvent::HandshakeFinished,
        Instant::now(),
        admitted_at,
    );

    let user_id = req.accepted.authenticated().account().user_id();
    let wire_user_id = req.accepted.authenticated().sent_user_id();
    let Some((account_id, user_name, account_control, effective_flow)) =
        prepared.runtime.user_dispatch_meta(&user_id)
    else {
        return Err(handshake_read_err(io::ErrorKind::PermissionDenied));
    };
    if effective_flow == VlessFlow::Vision && !outer_is_tls13_or_reality {
        return Err(handshake_read_err(io::ErrorKind::PermissionDenied));
    }
    let route_id = prepared
        .runtime
        .route_id_from_uuid()
        .then(|| req.accepted.authenticated().route_token().as_u16());

    let command = req.accepted.request().command();
    let body_mode = req.accepted.body_mode();
    let is_mux_carrier = command == weneed_vless_wire::Command::Mux
        || (command == weneed_vless_wire::Command::Tcp
            && body_mode == VlessBodyMode::Plain
            && prepared.multiplex.is_some_and(|m| m.enabled)
            && req
                .accepted
                .request()
                .destination()
                .is_some_and(weneed_stream_transport::sing_mux::is_sing_mux_destination));
    let policy_res = if is_mux_carrier {
        dispatcher.admit_mux_carrier_policy(
            Some(&prepared.tag),
            Some((account_id.as_ref(), &account_control)),
            peer_ip,
        )
    } else {
        dispatcher.admit_socks_policy(
            Some(&prepared.tag),
            Some((account_id.as_ref(), &account_control)),
            peer_ip,
        )
    };
    let Ok(admitted_policy) = policy_res else {
        return Ok(AsyncRawSocksSessionTermination::Blocked);
    };

    if command == weneed_vless_wire::Command::Reverse {
        let cancel = reverse.as_mut().map_or_else(|| cancellation.clone(), ReverseSessionHandoff::begin);
        services
            .portal_registry
            .serve_plain_or_vision(
                &prepared.tag,
                req.accepted,
                req.uplink_prefix,
                admitted_policy,
                cancel,
            )
            .map_err(|err| handshake_read_err(err.kind()))?
            .dispatch(reverse.map(|h| h.session));
        return Ok(AsyncRawSocksSessionTermination::DirectionsClosed);
    }

    let is_vision = matches!(body_mode, VlessBodyMode::Vision { .. });
    let mux_tcp_relay = effective_flow != VlessFlow::Vision || is_vision;
    let auth = VlessAuthContext {
        user_id,
        wire_user_id,
        account_id: &account_id,
        user_name: &user_name,
        account_control: &account_control,
        route_id,
    };
    let mut mux_ctx = make_vless_mux_ctx(
        auth,
        &endpoint_ctx,
        peer_addr,
        is_vision,
        mux_tcp_relay,
        ctx,
    );

    if command == weneed_vless_wire::Command::Mux {
        let mut resp_bytes = Vec::with_capacity(2);
        let established = req
            .accepted
            .send_response_to(&mut resp_bytes)
            .map_err(|_| SocksSessionError::Dispatch(TcpDispatchError::Internal))?;
        let VlessTransport::Plain(mut stream) = established.into_inner() else {
            return Err(SocksSessionError::Dispatch(TcpDispatchError::Internal).into());
        };
        flush_plain_response(&mut stream, &resp_bytes).await?;
        let parent_policy = admitted_policy.map(Arc::new);
        mux_ctx.parent_policy = parent_policy.clone();
        let mux_cancel = CancellationToken::new();
        return if is_vision {
            let (rd, wr) = tokio::io::split(stream);
            let io_stream = VisionMuxCarrierIo::new_vless_xudp(
                rd,
                wr,
                req.uplink_prefix,
                wire_user_id,
                prepared.runtime.user_vision_padding_params(&user_id),
            );
            run_vless_mux_with_policy_watch(
                serve_inbound_forward_mux_cool_io(io_stream, mux_ctx, &mux_cancel),
                parent_policy,
                cancellation,
                &mux_cancel,
            )
            .await
        } else {
            let io_stream = weneed_platform_net::prefixed_io::PrefixedIo {
                io: stream,
                prefix: bytes::Bytes::from(req.uplink_prefix),
            };
            run_vless_mux_with_policy_watch(
                serve_inbound_forward_mux_cool_io(io_stream, mux_ctx, &mux_cancel),
                parent_policy,
                cancellation,
                &mux_cancel,
            )
            .await
        };
    }

    let wire_dest = req
        .accepted
        .request()
        .destination()
        .cloned()
        .ok_or(SocksSessionError::Dispatch(TcpDispatchError::InvalidDestination))?;

    match command {
        weneed_vless_wire::Command::Tcp => {
            if body_mode == VlessBodyMode::Plain
                && prepared.multiplex.is_some_and(|m| m.enabled)
                && weneed_stream_transport::sing_mux::is_sing_mux_destination(&wire_dest)
            {
                let require_padding = prepared.multiplex.is_some_and(|m| m.require_padding);
                let mut resp_bytes = Vec::with_capacity(2);
                let established = req
                    .accepted
                    .send_response_to(&mut resp_bytes)
                    .map_err(|_| SocksSessionError::Dispatch(TcpDispatchError::Internal))?;
                let VlessTransport::Plain(mut stream) = established.into_inner() else {
                    return Err(SocksSessionError::Dispatch(TcpDispatchError::Internal).into());
                };
                flush_plain_response(&mut stream, &resp_bytes).await?;
                let io_stream = weneed_platform_net::prefixed_io::PrefixedIo {
                    io: stream,
                    prefix: bytes::Bytes::from(req.uplink_prefix),
                };
                let parent_policy = admitted_policy.map(Arc::new);
                mux_ctx.parent_policy = parent_policy.clone();
                let mux_cancel = CancellationToken::new();
                return run_vless_mux_with_policy_watch(
                    serve_inbound_sing_mux_io(io_stream, require_padding, mux_ctx, &mux_cancel),
                    parent_policy,
                    cancellation,
                    &mux_cancel,
                )
                .await;
            }

            Box::pin(dispatch_plain_vless_tcp(
                req.accepted,
                reality_direct,
                VlessTcpDispatchInput {
                    uplink_prefix: req.uplink_prefix,
                    body_mode,
                    wire_dest,
                    admitted_policy,
                    endpoint_ctx,
                },
                auth,
                ctx,
                report,
            ))
            .await
        }
        #[cfg(feature = "udp-relay")]
        weneed_vless_wire::Command::Udp => {
            Box::pin(dispatch_plain_vless_udp(
                req.accepted,
                VlessUdpDispatchInput {
                    uplink_prefix: req.uplink_prefix,
                    wire_dest,
                    admitted_policy,
                    endpoint_ctx: &endpoint_ctx,
                },
                auth,
                ctx,
                report,
            ))
            .await
        }
        _ => Err(SocksSessionError::Dispatch(TcpDispatchError::Internal).into()),
    }
}

async fn run_vless_mux_with_policy_watch<F>(
    fut: F,
    admitted_policy: Option<Arc<crate::connection_policy::AdmittedPolicySession>>,
    cancellation: &CancellationToken,
    mux_cancel: &CancellationToken,
) -> Result<AsyncRawSocksSessionTermination, AsyncSocksSessionError>
where
    F: Future<Output = Result<(), AsyncSocksSessionError>>,
{
    let policy_guard = admitted_policy;
    let policy_watch = policy_guard
        .as_deref()
        .map(crate::connection_policy::AdmittedPolicySession::watch);
    tokio::pin!(fut);
    let mut policy_cancelled = false;
    let res = tokio::select! {
        biased;
        r = &mut fut => r,
        () = cancellation.cancelled() => {
            mux_cancel.cancel();
            fut.await
        }
        () = async {
            match &policy_watch {
                Some(w) => w.wait_cancelled_or_expired().await,
                None => std::future::pending().await,
            }
        } => {
            policy_cancelled = true;
            mux_cancel.cancel();
            fut.await
        }
    };
    res?;
    if cancellation.is_cancelled() || policy_cancelled {
        Ok(AsyncRawSocksSessionTermination::Cancelled)
    } else {
        Ok(AsyncRawSocksSessionTermination::DirectionsClosed)
    }
}

pub(super) fn make_vless_mux_ctx<D: ?Sized, O: ?Sized>(
    auth: VlessAuthContext<'_>,
    endpoint_ctx: &InboundEndpointContext,
    peer_addr: Option<SocketAddr>,
    is_vision: bool,
    tcp_relay: bool,
    ctx: VlessSessionContext<'_, D, O>,
) -> InboundMuxDispatchContext {
    let VlessSessionContext {
        local_addr,
        prepared,
        services,
        streams,
        ..
    } = ctx;
    InboundMuxDispatchContext {
        inbound_tag: prepared.tag.clone(),
        identity: Arc::clone(&prepared.identity),
        peer_addr,
        local_addr,
        allow_udp: cfg!(feature = "udp-relay") && prepared.udp_relay,
        tcp_relay,
        udp_relay: prepared.udp_relay,
        udp_nat: prepared.udp_nat,
        is_vision,
        is_trojan: false,
        account_id: Some(Box::from(auth.account_id)),
        principal: weneed_routing_core::InboundPrincipal::authenticated(
            weneed_routing_core::OwnedInboundUser::Vless {
                uuid: auth.user_id,
                name: Box::from(auth.user_name),
            },
        )
        .with_route_id(auth.route_id),
        account_control: Some(auth.account_control.clone()),
        account_user_id: auth.user_id,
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
        endpoint_context: Some(endpoint_ctx.clone()),
        brutal: prepared.multiplex.and_then(|m| m.brutal),
        parent_policy: None,
    }
}

pub(super) async fn flush_plain_response<IO: AsyncWrite + Unpin>(
    stream: &mut IO,
    resp_bytes: &[u8],
) -> Result<(), SocksSessionError> {
    stream.write_all(resp_bytes).await.map_err(|err| {
        SocksSessionError::Dispatch(TcpDispatchError::SessionPreparation { kind: err.kind() })
    })?;
    stream.flush().await.map_err(|err| {
        SocksSessionError::Dispatch(TcpDispatchError::SessionPreparation { kind: err.kind() })
    })?;
    Ok(())
}

struct VisionPeekSniffSource<'a, R> {
    reader: &'a mut R,
    raw_prefix: &'a mut Vec<u8>,
    user_id: [u8; 16],
    last_sniff_protocol: Option<weneed_routing_core::SniffProtocol>,
}

impl<'a, R> VisionPeekSniffSource<'a, R> {
    fn new(reader: &'a mut R, raw_prefix: &'a mut Vec<u8>, user_id: [u8; 16]) -> Self {
        Self {
            reader,
            raw_prefix,
            user_id,
            last_sniff_protocol: None,
        }
    }

    const fn last_sniff_protocol(&self) -> Option<weneed_routing_core::SniffProtocol> {
        self.last_sniff_protocol
    }
}

impl<R: AsyncRead + Unpin + Send> crate::native_socks_transport::TcpSniffSource
    for VisionPeekSniffSource<'_, R>
{
    fn sniff_initial_bytes<'a>(
        &'a mut self,
        dst_port: u16,
        plan: &'a weneed_routing_core::SniffRulePlan,
        capture_http_attrs: bool,
        already_sniffed: bool,
        cancellation: &'a CancellationToken,
    ) -> crate::native_socks_transport::NativeFuture<
        'a,
        Result<Option<weneed_routing_core::SniffResult>, TcpDispatchError>,
    > {
        Box::pin(async move {
            use tokio::io::AsyncReadExt as _;
            use weneed_routing_core::{
                SniffOutcome, is_plaintext_server_first_port, sniff_tcp_bytes,
            };
            use weneed_vision_core::{DecoderEffect, VisionFrameDecoder};

            if already_sniffed
                || cancellation.is_cancelled()
                || plan.protocols.is_empty()
                || !plan.protocols.has_any_tcp()
            {
                return Ok(None);
            }

            let mut decoder = VisionFrameDecoder::new(self.user_id);
            let mut sniff_buf = Vec::<u8>::with_capacity(1024);
            let push_chunk = |dec: &mut VisionFrameDecoder, out: &mut Vec<u8>, chunk: &[u8]| {
                if let Ok(decoded_out) = dec.push(chunk) {
                    if !decoded_out.content.is_empty() {
                        out.extend_from_slice(&decoded_out.content);
                    }
                    if decoded_out.effect == Some(DecoderEffect::SwitchToRawAfterDelivery) {
                        let _ = dec.confirm_direct_barrier();
                    }
                    true
                } else {
                    false
                }
            };

            if !self.raw_prefix.is_empty()
                && !push_chunk(&mut decoder, &mut sniff_buf, self.raw_prefix)
            {
                return Ok(None);
            }
            if !sniff_buf.is_empty() {
                match sniff_tcp_bytes(&sniff_buf, plan.protocols, capture_http_attrs) {
                    SniffOutcome::Matched(matched) => {
                        self.last_sniff_protocol = Some(matched.protocol);
                        return Ok(Some(matched));
                    }
                    SniffOutcome::NotMatched => return Ok(None),
                    SniffOutcome::NeedMoreData => {}
                }
            }
            if is_plaintext_server_first_port(dst_port) {
                return Ok(None);
            }

            let timeout_ms = plan.timeout_ms.clamp(1, 5000);
            let deadline = tokio::time::Instant::now() + Duration::from_millis(timeout_ms);
            let mut scratch = [0u8; 2048];
            while self.raw_prefix.len() < 8192 {
                let remaining = 8192 - self.raw_prefix.len();
                let cap = remaining.min(scratch.len());
                let Some(buf) = scratch.get_mut(..cap) else {
                    break;
                };
                let read_res = tokio::select! {
                    biased;
                    () = cancellation.cancelled() => return Err(TcpDispatchError::Cancelled),
                    r = tokio::time::timeout_at(deadline, self.reader.read(buf)) => r,
                };
                let Ok(Ok(n)) = read_res else {
                    break;
                };
                if n == 0 {
                    break;
                }
                let Some(chunk) = scratch.get(..n) else {
                    break;
                };
                self.raw_prefix.extend_from_slice(chunk);
                if !push_chunk(&mut decoder, &mut sniff_buf, chunk) {
                    break;
                }
                if !sniff_buf.is_empty() {
                    match sniff_tcp_bytes(&sniff_buf, plan.protocols, capture_http_attrs) {
                        SniffOutcome::Matched(matched) => {
                            self.last_sniff_protocol = Some(matched.protocol);
                            return Ok(Some(matched));
                        }
                        SniffOutcome::NotMatched => return Ok(None),
                        SniffOutcome::NeedMoreData => {}
                    }
                }
            }
            if cancellation.is_cancelled() {
                return Err(TcpDispatchError::Cancelled);
            }
            Ok(None)
        })
    }
}

pub(super) enum VlessTcpDispatchOutcome {
    UploadReady {
        session: Box<RawUploadReady>,
        _stream_permit: Option<weneed_platform_net::connection_budget::StreamPermit>,
    },
    DnsIntercept {
        pending: PendingSocksConnect,
        peer_addr: Option<SocketAddr>,
        _stream_permit: Option<weneed_platform_net::connection_budget::StreamPermit>,
    },
    Terminated(AsyncRawSocksSessionTermination),
}

pub(super) async fn prepare_and_dispatch_vless_tcp<D, O, S>(
    wire_dest: &weneed_vless_wire::Destination,
    auth: VlessAuthContext<'_>,
    endpoint_ctx: InboundEndpointContext,
    ctx: VlessSessionContext<'_, D, O>,
    report: &mut AsyncRawSocksSessionReport,
    sniff_source: &mut S,
) -> Result<VlessTcpDispatchOutcome, AsyncSocksSessionError>
where
    D: NativeTcpDispatcher<Session = RawUploadReady> + ?Sized,
    O: AsyncSocksSessionObserver + ?Sized,
    S: crate::native_socks_transport::TcpSniffSource,
{
    let VlessSessionContext {
        deadline,
        prepared,
        dispatcher,
        admitted_at,
        cancellation,
        observer,
        streams,
        ..
    } = ctx;
    if wire_dest.port == 0 {
        return Err(SocksSessionError::Dispatch(TcpDispatchError::InvalidDestination).into());
    }
    let peer_addr = endpoint_ctx.verified_client();
    let connect_host = vless_addr_to_connect_host(&wire_dest.address);
    let pending = PendingSocksConnect::for_inbound(
        connect_host,
        wire_dest.port,
        Vec::new(),
        Some(Arc::clone(&prepared.identity)),
        weneed_routing_core::InboundPrincipal::authenticated(
            weneed_routing_core::OwnedInboundUser::Vless {
                uuid: auth.user_id,
                name: Box::from(auth.user_name),
            },
        )
        .with_route_id(auth.route_id),
    )
    .with_endpoint_context(endpoint_ctx);
    if !dispatcher.accepts_target(pending.host()) {
        return Ok(VlessTcpDispatchOutcome::Terminated(
            AsyncRawSocksSessionTermination::AddressRejected,
        ));
    }
    match dispatcher.precheck_static_route(&pending, peer_addr, cancellation) {
        Ok(()) => {}
        Err(TcpDispatchError::RouteRejected | TcpDispatchError::RouteDropped) => {
            return Ok(VlessTcpDispatchOutcome::Terminated(
                AsyncRawSocksSessionTermination::Blocked,
            ));
        }
        Err(TcpDispatchError::DnsIntercept) if dispatcher.dns_hijack().is_some() => {
            let stream_permit = streams
                .reserve()
                .map_err(|_| SocksSessionError::Dispatch(TcpDispatchError::LogicalStreamLimit))?;
            return Ok(VlessTcpDispatchOutcome::DnsIntercept {
                pending,
                peer_addr,
                _stream_permit: stream_permit,
            });
        }
        Err(e) => return Err(SocksSessionError::Dispatch(e).into()),
    }
    let stream_permit = streams
        .reserve()
        .map_err(|_| SocksSessionError::Dispatch(TcpDispatchError::LogicalStreamLimit))?;
    let _dispatch = prepared.state.raw.dispatch_started();
    let outcome = tokio::select! {
        biased;
        () = cancellation.cancelled() => Err(TcpDispatchError::Cancelled),
        () = tokio::time::sleep_until(deadline.into()) => Err(TcpDispatchError::DeadlineExceeded),
        res = dispatcher.dispatch_tcp(crate::native_socks_transport::TcpDispatchRequest {
            pending: &pending,
            session_id: observer.core_session_id(),
            deadline,
            cancel: cancellation,
            scope: None,
            source: peer_addr,
            sniff_source: Some(sniff_source as &mut dyn crate::native_socks_transport::TcpSniffSource),
            report_route_drop: true,
        }) => res,
    };
    let outcome = match outcome {
        Ok(outcome) => outcome,
        Err(TcpDispatchError::Cancelled) if cancellation.is_cancelled() => {
            return Ok(VlessTcpDispatchOutcome::Terminated(observe_cancel(
                report,
                observer,
                admitted_at,
            )));
        }
        Err(TcpDispatchError::RouteRejected | TcpDispatchError::RouteDropped) => {
            return Ok(VlessTcpDispatchOutcome::Terminated(
                AsyncRawSocksSessionTermination::Blocked,
            ));
        }
        Err(TcpDispatchError::DnsIntercept) if dispatcher.dns_hijack().is_some() => {
            return Ok(VlessTcpDispatchOutcome::DnsIntercept {
                pending,
                peer_addr,
                _stream_permit: stream_permit,
            });
        }
        Err(err) => return Err(SocksSessionError::Dispatch(err).into()),
    };
    let NativeDispatch::UploadReady(session) = outcome else {
        return Ok(VlessTcpDispatchOutcome::Terminated(
            AsyncRawSocksSessionTermination::Blocked,
        ));
    };
    Ok(VlessTcpDispatchOutcome::UploadReady {
        session: Box::new(session),
        _stream_permit: stream_permit,
    })
}

#[allow(
    clippy::too_many_arguments,
    reason = "Relay completion retains explicit client halves, auth, policy, context, report, and alignment"
)]
pub(super) async fn finish_vless_tcp_relay<R, W, D, O>(
    session: RawUploadReady,
    client_io: (R, W),
    initial_payload: Vec<u8>,
    auth: VlessAuthContext<'_>,
    admitted_policy: Option<crate::connection_policy::AdmittedPolicySession>,
    ctx: VlessSessionContext<'_, D, O>,
    report: &mut AsyncRawSocksSessionReport,
    client_preferred_write_chunk: Option<usize>,
) -> Result<AsyncRawSocksSessionTermination, AsyncSocksSessionError>
where
    R: AsyncRead + Unpin + Send,
    W: AsyncWrite + Unpin + Send,
    D: NativeTcpDispatcher<Session = RawUploadReady> + ?Sized,
    O: AsyncSocksSessionObserver + ?Sized,
{
    let (mut client_read, mut client_write) = client_io;
    let VlessSessionContext {
        local_addr,
        deadline,
        prepared,
        dispatcher,
        admitted_at,
        cancellation,
        observer,
        ..
    } = ctx;
    let at = Instant::now();
    observer.observe(AsyncSocksSessionEvent::UploadReady, at);
    report.observe(AsyncSocksSessionEvent::UploadReady, at, admitted_at);
    prepared.state.raw.sessions_started();
    let selected_outbound = session.selected_outbound_index();
    let user_policy_name = auth.account_control.policy.as_deref();
    let stream_timeouts = dispatcher
        .effective_stream_timeouts(Some(&prepared.tag), user_policy_name, selected_outbound)
        .map(|timeouts| {
            timeouts.with_live_counters(dispatcher.live_conn_counters(observer.core_session_id()))
        });
    let session = session.with_policy_guard(admitted_policy, stream_timeouts);
    let res = session
        .serve_ready_split_io_aligned(
            &mut client_read,
            &mut client_write,
            local_addr,
            initial_payload,
            SocksReplyVersion::V5,
            true,
            deadline,
            admitted_at,
            cancellation,
            observer,
            report,
            client_preferred_write_chunk,
        )
        .await
        .map_err(Into::into);
    if let Some(stats) = dispatcher.stats_collector() {
        let outbound_tag = selected_outbound.and_then(|idx| dispatcher.outbound_tag(idx));
        let counters = report.counters_mut();
        stats.record_bytes(
            Some(&prepared.tag),
            outbound_tag,
            Some(auth.account_id),
            counters.uplink.committed_bytes,
            counters.downlink.committed_bytes,
        );
    }
    res
}

#[allow(
    clippy::too_many_lines,
    reason = "Keeps encrypted VLESS TCP sniff, response flush, and Vision/plain relay branches together"
)]
pub(super) async fn dispatch_encrypted_vless_tcp<R, W, D, O>(
    mut reader: EncryptedServerReader<R>,
    mut writer: EncryptedServerWriter<W>,
    req_dec: DecryptedVlessRequest,
    input: VlessTcpDispatchInput,
    auth: VlessAuthContext<'_>,
    ctx: VlessSessionContext<'_, D, O>,
    report: &mut AsyncRawSocksSessionReport,
) -> Result<AsyncRawSocksSessionTermination, AsyncSocksSessionError>
where
    R: AsyncRead + Unpin + Send + 'static,
    W: AsyncWrite + Unpin + Send + 'static,
    D: NativeTcpDispatcher<Session = RawUploadReady> + ?Sized,
    O: AsyncSocksSessionObserver + ?Sized,
{
    let VlessTcpDispatchInput {
        mut uplink_prefix,
        body_mode,
        wire_dest,
        admitted_policy,
        endpoint_ctx,
    } = input;
    let VlessSessionContext {
        deadline,
        prepared,
        dispatcher,
        admitted_at,
        cancellation,
        observer,
        ..
    } = ctx;
    let is_vision = matches!(body_mode, VlessBodyMode::Vision { .. });
    let (dispatch_outcome, ready_payload, sniff_protocol) = if is_vision {
        let mut sniff =
            VisionPeekSniffSource::new(&mut reader, &mut uplink_prefix, auth.wire_user_id);
        let outcome = prepare_and_dispatch_vless_tcp(
            &wire_dest,
            auth,
            endpoint_ctx,
            ctx,
            report,
            &mut sniff,
        )
        .await?;
        let proto = sniff.last_sniff_protocol();
        (outcome, Vec::new(), proto)
    } else {
        let mut sniff = crate::native_socks_transport::BufferedStreamSniffSource::new(
            &mut reader,
            std::mem::take(&mut uplink_prefix),
        );
        let outcome = prepare_and_dispatch_vless_tcp(
            &wire_dest,
            auth,
            endpoint_ctx,
            ctx,
            report,
            &mut sniff,
        )
        .await?;
        let (buf, proto) = sniff.into_parts();
        (outcome, buf, proto)
    };
    if let VlessTcpDispatchOutcome::Terminated(term) = dispatch_outcome {
        return Ok(term);
    }

    match send_encrypted_response(&mut writer, req_dec, Some(deadline), cancellation).await {
        Ok(()) => prepared.state.raw.vless_response_flushed(),
        Err(_) if cancellation.is_cancelled() => {
            return Ok(observe_cancel(report, observer, admitted_at));
        }
        Err(_) => {
            return Err(SocksSessionError::Dispatch(TcpDispatchError::Internal).into());
        }
    }

    if is_vision {
        let enc_ctrl = EncryptionDirectControl::default();
        let _outcome = crate::vless_encryption_server_async_vision::DirectOutcome {
            control: enc_ctrl.clone(),
            observer: prepared.state.raw.clone(),
        };
        reader.install_direct_control(enc_ctrl.clone());
        writer.install_direct_control(enc_ctrl.clone());
        let io_stream = VisionMuxCarrierIo::new_vless_tcp(
            reader,
            writer,
            uplink_prefix,
            auth.wire_user_id,
            prepared.runtime.user_vision_padding_params(&auth.user_id),
            None,
            Some(enc_ctrl),
        );
        let (mut cr, mut cw) = tokio::io::split(io_stream);
        match dispatch_outcome {
            VlessTcpDispatchOutcome::UploadReady {
                session,
                _stream_permit,
            } => {
                finish_vless_tcp_relay(
                    *session,
                    (cr, cw),
                    ready_payload,
                    auth,
                    admitted_policy,
                    ctx,
                    report,
                    None,
                )
                .await
            }
            VlessTcpDispatchOutcome::DnsIntercept {
                pending,
                peer_addr,
                _stream_permit,
            } => {
                let _admitted = admitted_policy;
                match crate::native_socks_transport::serve_tcp_dns_hijack_split(
                    dispatcher.dns_hijack(),
                    Arc::clone(&prepared.identity),
                    &pending,
                    peer_addr,
                    sniff_protocol,
                    &mut cr,
                    &mut cw,
                    Vec::new(),
                    cancellation,
                )
                .await
                {
                    Ok(()) => Ok(AsyncRawSocksSessionTermination::DirectionsClosed),
                    Err(_) if cancellation.is_cancelled() => {
                        Ok(observe_cancel(report, observer, admitted_at))
                    }
                    Err(_) => Err(SocksSessionError::Dispatch(TcpDispatchError::DnsIntercept).into()),
                }
            }
            VlessTcpDispatchOutcome::Terminated(term) => Ok(term),
        }
    } else {
        match dispatch_outcome {
            VlessTcpDispatchOutcome::UploadReady {
                session,
                _stream_permit,
            } => {
                let preferred = writer.preferred_write_chunk();
                finish_vless_tcp_relay(
                    *session,
                    (reader, writer),
                    ready_payload,
                    auth,
                    admitted_policy,
                    ctx,
                    report,
                    Some(preferred),
                )
                .await
            }
            VlessTcpDispatchOutcome::DnsIntercept {
                pending,
                peer_addr,
                _stream_permit,
            } => {
                let _admitted = admitted_policy;
                match crate::native_socks_transport::serve_tcp_dns_hijack_split(
                    dispatcher.dns_hijack(),
                    Arc::clone(&prepared.identity),
                    &pending,
                    peer_addr,
                    sniff_protocol,
                    &mut reader,
                    &mut writer,
                    ready_payload,
                    cancellation,
                )
                .await
                {
                    Ok(()) => Ok(AsyncRawSocksSessionTermination::DirectionsClosed),
                    Err(_) if cancellation.is_cancelled() => {
                        Ok(observe_cancel(report, observer, admitted_at))
                    }
                    Err(_) => Err(SocksSessionError::Dispatch(TcpDispatchError::DnsIntercept).into()),
                }
            }
            VlessTcpDispatchOutcome::Terminated(term) => Ok(term),
        }
    }
}

#[allow(
    clippy::too_many_lines,
    reason = "Keeps plain VLESS TCP sniff, response flush, and Vision/plain relay branches together"
)]
pub(super) async fn dispatch_plain_vless_tcp<IO, D, O>(
    accepted: AcceptedVlessInbound<IO>,
    reality_direct: Option<RealityDirectControl>,
    input: VlessTcpDispatchInput,
    auth: VlessAuthContext<'_>,
    ctx: VlessSessionContext<'_, D, O>,
    report: &mut AsyncRawSocksSessionReport,
) -> Result<AsyncRawSocksSessionTermination, AsyncSocksSessionError>
where
    IO: AsyncRead + AsyncWrite + weneed_platform_net::RecordPlaintextBudget + Unpin + Send + 'static,
    D: NativeTcpDispatcher<Session = RawUploadReady> + ?Sized,
    O: AsyncSocksSessionObserver + ?Sized,
{
    let VlessTcpDispatchInput {
        mut uplink_prefix,
        body_mode,
        wire_dest,
        admitted_policy,
        endpoint_ctx,
    } = input;
    let VlessSessionContext {
        prepared,
        dispatcher,
        admitted_at,
        cancellation,
        observer,
        ..
    } = ctx;
    let is_vision = matches!(body_mode, VlessBodyMode::Vision { .. });
    let mut resp_bytes = Vec::with_capacity(2);
    let established = accepted
        .send_response_to(&mut resp_bytes)
        .map_err(|_| SocksSessionError::Dispatch(TcpDispatchError::Internal))?;
    let VlessTransport::Plain(mut stream) = established.into_inner() else {
        return Err(SocksSessionError::Dispatch(TcpDispatchError::Internal).into());
    };
    let (dispatch_outcome, ready_payload, sniff_protocol) = if is_vision {
        let mut sniff =
            VisionPeekSniffSource::new(&mut stream, &mut uplink_prefix, auth.wire_user_id);
        let outcome = prepare_and_dispatch_vless_tcp(
            &wire_dest,
            auth,
            endpoint_ctx,
            ctx,
            report,
            &mut sniff,
        )
        .await?;
        let proto = sniff.last_sniff_protocol();
        (outcome, Vec::new(), proto)
    } else {
        let mut sniff = crate::native_socks_transport::BufferedStreamSniffSource::new(
            &mut stream,
            std::mem::take(&mut uplink_prefix),
        );
        let outcome = prepare_and_dispatch_vless_tcp(
            &wire_dest,
            auth,
            endpoint_ctx,
            ctx,
            report,
            &mut sniff,
        )
        .await?;
        let (buf, proto) = sniff.into_parts();
        (outcome, buf, proto)
    };
    if let VlessTcpDispatchOutcome::Terminated(term) = dispatch_outcome {
        return Ok(term);
    }

    if tokio::select! {
        biased;
        () = cancellation.cancelled() => true,
        res = flush_plain_response(&mut stream, &resp_bytes) => {
            res?;
            false
        }
    } {
        return Ok(observe_cancel(report, observer, admitted_at));
    }

    prepared.state.raw.vless_response_flushed();
    let client_preferred_write_chunk =
        weneed_platform_net::RecordPlaintextBudget::preferred_write_chunk(&stream);
    let (mut rd, mut wr) = tokio::io::split(stream);
    if is_vision {
        let _outcome = reality_direct.as_ref().map(|control| crate::reality_server_async_app::DirectOutcome {
            control: control.clone(),
            observer: prepared.state.raw.clone(),
        });
        let direct_ctrl = if prepared.is_pure_tcp {
            reality_direct
        } else {
            None
        };
        let io_stream = VisionMuxCarrierIo::new_vless_tcp(
            rd,
            wr,
            uplink_prefix,
            auth.wire_user_id,
            prepared.runtime.user_vision_padding_params(&auth.user_id),
            direct_ctrl,
            None,
        );
        let (mut cr, mut cw) = tokio::io::split(io_stream);
        match dispatch_outcome {
            VlessTcpDispatchOutcome::UploadReady {
                session,
                _stream_permit,
            } => {
                finish_vless_tcp_relay(
                    *session,
                    (cr, cw),
                    ready_payload,
                    auth,
                    admitted_policy,
                    ctx,
                    report,
                    None,
                )
                .await
            }
            VlessTcpDispatchOutcome::DnsIntercept {
                pending,
                peer_addr,
                _stream_permit,
            } => {
                let _admitted = admitted_policy;
                match crate::native_socks_transport::serve_tcp_dns_hijack_split(
                    dispatcher.dns_hijack(),
                    Arc::clone(&prepared.identity),
                    &pending,
                    peer_addr,
                    sniff_protocol,
                    &mut cr,
                    &mut cw,
                    Vec::new(),
                    cancellation,
                )
                .await
                {
                    Ok(()) => Ok(AsyncRawSocksSessionTermination::DirectionsClosed),
                    Err(_) if cancellation.is_cancelled() => {
                        Ok(observe_cancel(report, observer, admitted_at))
                    }
                    Err(_) => Err(SocksSessionError::Dispatch(TcpDispatchError::DnsIntercept).into()),
                }
            }
            VlessTcpDispatchOutcome::Terminated(term) => Ok(term),
        }
    } else {
        match dispatch_outcome {
            VlessTcpDispatchOutcome::UploadReady {
                session,
                _stream_permit,
            } => {
                finish_vless_tcp_relay(
                    *session,
                    (rd, wr),
                    ready_payload,
                    auth,
                    admitted_policy,
                    ctx,
                    report,
                    client_preferred_write_chunk,
                )
                .await
            }
            VlessTcpDispatchOutcome::DnsIntercept {
                pending,
                peer_addr,
                _stream_permit,
            } => {
                let _admitted = admitted_policy;
                match crate::native_socks_transport::serve_tcp_dns_hijack_split(
                    dispatcher.dns_hijack(),
                    Arc::clone(&prepared.identity),
                    &pending,
                    peer_addr,
                    sniff_protocol,
                    &mut rd,
                    &mut wr,
                    ready_payload,
                    cancellation,
                )
                .await
                {
                    Ok(()) => Ok(AsyncRawSocksSessionTermination::DirectionsClosed),
                    Err(_) if cancellation.is_cancelled() => {
                        Ok(observe_cancel(report, observer, admitted_at))
                    }
                    Err(_) => Err(SocksSessionError::Dispatch(TcpDispatchError::DnsIntercept).into()),
                }
            }
            VlessTcpDispatchOutcome::Terminated(term) => Ok(term),
        }
    }
}

#[cfg(test)]
mod vless_protocol_tcp_edge_tests {
    use super::*;
    use crate::native_socks_transport::TcpSniffSource;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[tokio::test(flavor = "current_thread")]
    async fn vision_peek_and_carrier_require_wire_sent_user_id_when_route_id_set() {
        let canonical_uuid: [u8; 16] = [
            0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee,
            0x00, 0x00,
        ];
        // Client sends non-zero routeId (0x1234) in trailing 2 bytes of wire UUID.
        let mut wire_uuid = canonical_uuid;
        wire_uuid[14] = 0x12;
        wire_uuid[15] = 0x34;

        // Build a valid Vision-padded first packet containing a minimal HTTP GET request framed
        // with `wire_uuid` (exact wire bytes sent by a client with routeIdFromUuid: true).
        let payload = b"GET / HTTP/1.1\r\nHost: vision-routeid.example\r\n\r\n";
        let mut framed = Vec::with_capacity(16 + 5 + payload.len());
        framed.extend_from_slice(&wire_uuid);
        framed.push(0x00); // CommandPaddingContinue / end-of-padding
        framed.extend_from_slice(&u16::try_from(payload.len()).unwrap().to_be_bytes());
        framed.extend_from_slice(&0_u16.to_be_bytes());
        framed.extend_from_slice(payload);

        let sniff_plan = weneed_routing_core::SniffRulePlan {
            protocols: weneed_routing_core::SniffProtocolMask::from_slice(&[
                weneed_routing_core::SniffProtocol::Http,
            ]),
            timeout_ms: 500,
            override_dest: true,
            exclude_rule_sets: Box::new([]),
        };

        // Positive: VisionPeekSniffSource with `wire_uuid` (`sent_user_id`) decodes Vision framing
        // and sniffs Host `vision-routeid.example`.
        {
            let mut cursor = io::Cursor::new(Vec::<u8>::new());
            let mut prefix = framed.clone();
            let mut sniff = VisionPeekSniffSource::new(&mut cursor, &mut prefix, wire_uuid);
            let res = sniff
                .sniff_initial_bytes(80, &sniff_plan, false, false, &CancellationToken::new())
                .await
                .expect("Vision peek should not IO-error")
                .expect("Vision peek with wire sent_user_id must sniff HTTP host");
            assert_eq!(res.domain.as_deref(), Some("vision-routeid.example"));
            assert_eq!(
                sniff.last_sniff_protocol(),
                Some(weneed_routing_core::SniffProtocol::Http)
            );
        }

        // Negative: Using canonical `user_id` (zeroed routeId bytes) fails Vision framing unpad.
        {
            let mut cursor = io::Cursor::new(Vec::<u8>::new());
            let mut prefix = framed.clone();
            let mut sniff = VisionPeekSniffSource::new(&mut cursor, &mut prefix, canonical_uuid);
            let res = sniff
                .sniff_initial_bytes(80, &sniff_plan, false, false, &CancellationToken::new())
                .await;
            assert!(
                matches!(res, Ok(None) | Err(_)),
                "Vision peek with canonical user_id must not match wire_uuid-framed packet: {res:?}"
            );
        }

        // Positive 2: VisionMuxCarrierIo::new_vless_tcp with `wire_uuid` cleanly unframes the stream.
        {
            let (mut client_side, server_side) = tokio::io::duplex(4096);
            let (rd, wr) = tokio::io::split(server_side);
            let mut carrier = VisionMuxCarrierIo::new_vless_tcp(
                rd,
                wr,
                framed,
                wire_uuid,
                weneed_vision_core::PaddingParameters::default(),
                None,
                None,
            );
            client_side.shutdown().await.unwrap();
            let mut decoded = vec![0u8; payload.len()];
            carrier.read_exact(&mut decoded).await.unwrap();
            assert_eq!(&decoded, payload);
        }
    }

    #[tokio::test(flavor = "current_thread")]
    async fn vless_mux_policy_watch_cancels_carrier_on_eviction_and_allows_substream() {
        let json = r#"{
            "general": {
                "schema": {"major": 1, "minor": 0},
                "connectionPolicy": {
                    "profiles": {
                        "strict": {
                            "maxUserConnections": 1,
                            "ipLimit": { "maxIps": 1, "action": "evictOldest", "graceSecs": 0 }
                        }
                    }
                }
            },
            "inbound": [{
                "tag": "vless-mux-a15",
                "protocol": "vless",
                "listen": {"address": "127.0.0.1", "port": 18443},
                "settings": {"users": [{"uuid": "11111111-1111-1111-1111-111111111111", "policy": "strict"}]}
            }],
            "outbound": [{"tag": "direct", "protocol": "direct"}],
            "route": {"final": "direct"}
        }"#;
        let parsed = weneed_config_adapter::parse_native_config_json(json).unwrap();
        let enforcer = Arc::new(crate::PolicyEnforcer::new(
            parsed.connection_policy().clone(),
            Arc::new(weneed_platform_net::NtpClock::new(false)),
        ));
        let control = weneed_config_adapter::NativeAccountControl {
            policy: Some(Box::from("strict")),
            enabled: true,
            not_before_unix_ms: None,
            expires_at_unix_ms: None,
        };
        let ip1 = std::net::IpAddr::V4(std::net::Ipv4Addr::new(198, 51, 100, 10));
        let ip2 = std::net::IpAddr::V4(std::net::Ipv4Addr::new(198, 51, 100, 11));

        let carrier = Arc::new(
            enforcer
                .admit_carrier_session("vless-mux-a15", None, Some(("acc-vless", &control)), Some(ip1))
                .expect("carrier admission"),
        );
        let sub = carrier
            .try_admit_substream(CancellationToken::new())
            .expect("first substream under maxUserConnections=1 must succeed");
        assert!(carrier.try_admit_substream(CancellationToken::new()).is_err());
        drop(sub);

        let outer_cancel = CancellationToken::new();
        let mux_cancel = CancellationToken::new();
        let mux_cancel_inner = mux_cancel.clone();
        let fut = async move {
            mux_cancel_inner.cancelled().await;
            Ok::<(), AsyncSocksSessionError>(())
        };
        // Evict carrier via 2nd IP under ipLimit=1 while `run_vless_mux_with_policy_watch` is active.
        let carrier_ref = Arc::clone(&carrier);
        let task = tokio::spawn(async move {
            run_vless_mux_with_policy_watch(fut, Some(carrier_ref), &outer_cancel, &mux_cancel)
                .await
        });
        tokio::task::yield_now().await;
        let _evictor = enforcer
            .admit_carrier_session("vless-mux-a15", None, Some(("acc-vless", &control)), Some(ip2))
            .expect("second IP evicts first carrier");
        let term = tokio::time::timeout(Duration::from_secs(2), task)
            .await
            .expect("evicted mux carrier must terminate")
            .unwrap()
            .unwrap();
        assert!(matches!(term, AsyncRawSocksSessionTermination::Cancelled));
    }
}

