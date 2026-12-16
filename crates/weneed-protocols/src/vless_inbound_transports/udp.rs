// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

#[cfg(feature = "tun-tcp")]
use std::collections::{HashMap, HashSet};
#[cfg(feature = "tun-tcp")]
use std::io;
#[cfg(feature = "tun-tcp")]
use std::net::SocketAddr;
#[cfg(feature = "tun-tcp")]
use std::sync::Arc;
#[cfg(feature = "tun-tcp")]
use std::sync::atomic::{AtomicU64, Ordering};
#[cfg(feature = "tun-tcp")]
use std::time::Instant;

#[cfg(feature = "tun-tcp")]
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
#[cfg(feature = "tun-tcp")]
use weneed_reality_server_flight::CancellationToken;
#[cfg(feature = "tun-tcp")]
use weneed_routing_core::{DomainName, Host, Network};
#[cfg(feature = "tun-tcp")]
use weneed_vmess_wire::{PACKET_ADDR_MAGIC_DOMAIN, decode_packet_addr, encode_packet_addr};

#[cfg(feature = "tun-tcp")]
use crate::native_socks_transport::{NativeFrontendReport, NativeTcpDispatcher};
#[cfg(feature = "tun-tcp")]
use crate::proxy_protocol::InboundEndpointContext;
#[cfg(feature = "tun-tcp")]
use crate::socks_async_session::{
    AsyncSocksSessionError, AsyncSocksSessionEvent, AsyncSocksSessionObserver,
};
#[cfg(feature = "tun-tcp")]
use crate::socks_raw_async_session::{
    AsyncRawSocksSessionReport, AsyncRawSocksSessionTermination, RawUploadReady,
};
#[cfg(feature = "tun-tcp")]
use crate::socks_session::SocksSessionError;
#[cfg(feature = "tun-tcp")]
use crate::stats_runtime::NewConnectionMetadata;
#[cfg(feature = "tun-tcp")]
use crate::tun_udp_outbound::TunUdpError;
#[cfg(feature = "tun-tcp")]
use crate::vless::VlessTransport;
#[cfg(feature = "tun-tcp")]
use crate::vless_encryption_server_async::{
    EncryptedServerReader, EncryptedServerWriter, send_encrypted_response,
};
#[cfg(feature = "tun-tcp")]
use crate::vmess_inbound::observe_cancel;
#[cfg(feature = "tun-tcp")]
use crate::{AcceptedVlessInbound, DecryptedVlessRequest, TcpDispatchError};

#[cfg(feature = "tun-tcp")]
use super::protocol_tcp::{VlessAuthContext, VlessSessionContext, flush_plain_response};

#[cfg(feature = "tun-tcp")]
pub(super) struct VlessUdpDispatchInput<'a> {
    pub uplink_prefix: Vec<u8>,
    pub wire_dest: weneed_vless_wire::Destination,
    pub admitted_policy: Option<crate::connection_policy::AdmittedPolicySession>,
    pub peer_addr: Option<SocketAddr>,
    pub endpoint_ctx: &'a InboundEndpointContext,
}

#[cfg(feature = "tun-tcp")]
pub(super) fn is_vless_packet_addr_dest(dest: &weneed_vless_wire::Destination) -> bool {
    matches!(
        &dest.address,
        weneed_vless_wire::Address::Domain(dom)
            if dom.eq_ignore_ascii_case(PACKET_ADDR_MAGIC_DOMAIN)
    )
}

#[cfg(feature = "tun-tcp")]
#[allow(
    clippy::too_many_lines,
    reason = "Coordinates encrypted VLESS UDP packetAddr/native dispatch, NAT reservation, and response flush"
)]
pub(super) async fn dispatch_encrypted_vless_udp<R, W, D, O>(
    reader: EncryptedServerReader<R>,
    mut writer: EncryptedServerWriter<W>,
    req_dec: DecryptedVlessRequest,
    input: VlessUdpDispatchInput<'_>,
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
    let VlessUdpDispatchInput {
        uplink_prefix,
        wire_dest,
        admitted_policy,
        peer_addr,
        endpoint_ctx,
    } = input;
    let VlessSessionContext {
        deadline,
        prepared,
        services,
        admitted_at,
        cancellation,
        observer,
        streams,
        ..
    } = ctx;
    let Some(udp_dispatcher) = services.udp_dispatcher.as_ref() else {
        return Err(SocksSessionError::Dispatch(TcpDispatchError::Internal).into());
    };
    if is_vless_packet_addr_dest(&wire_dest) {
        send_encrypted_response(&mut writer, req_dec, Some(deadline), cancellation)
            .await
            .map_err(|_| SocksSessionError::Dispatch(TcpDispatchError::Internal))?;
        let at = Instant::now();
        observer.observe(AsyncSocksSessionEvent::UploadReady, at);
        report.observe(AsyncSocksSessionEvent::UploadReady, at, admitted_at);
        let framed_read = AsyncReadExt::chain(io::Cursor::new(uplink_prefix), reader);
        return relay_vless_packet_addr_udp(
            (framed_read, writer),
            auth,
            admitted_policy,
            (peer_addr, endpoint_ctx),
            udp_dispatcher,
            ctx,
            report,
        )
        .await;
    }

    if wire_dest.port == 0 {
        return Err(SocksSessionError::Dispatch(TcpDispatchError::InvalidDestination).into());
    }
    let dest = vless_addr_to_udp_dest(&wire_dest)?;
    let target_port = dest.port();
    let capture_domain = endpoint_ctx.netns_capture_domain();
    let _stream_permit = streams
        .reserve()
        .map_err(|_| SocksSessionError::Dispatch(TcpDispatchError::LogicalStreamLimit))?;
    let _udp_session_permit = crate::adaptive_udp_nat_pool::reserve_inbound_udp_nat_session(
        Some(&services.resource_budgets),
        &prepared.tag,
        prepared.udp_nat,
    )
    .map_err(|_| SocksSessionError::Dispatch(TcpDispatchError::LogicalStreamLimit))?;
    let open = match udp_dispatcher
        .open_destination(
            crate::udp_hooks::UdpDestinationOpenRequest {
                logical: dest,
                deadline,
                scope: None,
                source: peer_addr,
                inbound: Some(Arc::clone(&prepared.identity)),
                origin: crate::udp_hooks::UdpDestinationOrigin::Inbound {
                    unassigned_host: false,
                },
                principal: weneed_routing_core::InboundPrincipal::authenticated(
                    weneed_routing_core::OwnedInboundUser::Vless {
                        uuid: auth.user_id,
                        name: Box::from(auth.user_name),
                    },
                )
                .with_route_id(auth.route_id),
                initial_payload: None,
                dscp: None,
            },
            cancellation,
        )
        .await
    {
        Ok(open) => open,
        Err(TunUdpError::Dispatch(TcpDispatchError::DnsIntercept))
            if udp_dispatcher.dns_hijack().is_some() =>
        {
            let user = weneed_routing_core::InboundPrincipal::authenticated(
                weneed_routing_core::OwnedInboundUser::Vless {
                    uuid: auth.user_id,
                    name: Box::from(auth.user_name),
                },
            )
            .with_route_id(auth.route_id);
            crate::udp_hooks::TunUdpConnection::open_dns_hijack(
                udp_dispatcher.dns_hijack(),
                crate::udp_hooks::UdpDnsHijackRequest {
                    identity: Arc::clone(&prepared.identity),
                    source: peer_addr,
                    target_port,
                    source_rewritten: endpoint_ctx.is_source_rewritten(),
                    principal: &user,
                    capture_domain,
                },
                cancellation.clone(),
            )
            .map_err(|_| SocksSessionError::Dispatch(TcpDispatchError::DnsIntercept))?
        }
        Err(err) => {
            return Err(match err {
                TunUdpError::Dispatch(d) => SocksSessionError::Dispatch(d).into(),
                _ => SocksSessionError::Dispatch(TcpDispatchError::Internal).into(),
            });
        }
    };
    let Some(conn) = open.connection else {
        return Ok(AsyncRawSocksSessionTermination::Blocked);
    };
    let _open_stream = open.stream;
    send_encrypted_response(&mut writer, req_dec, Some(deadline), cancellation)
        .await
        .map_err(|_| SocksSessionError::Dispatch(TcpDispatchError::Internal))?;
    let at = Instant::now();
    observer.observe(AsyncSocksSessionEvent::UploadReady, at);
    report.observe(AsyncSocksSessionEvent::UploadReady, at, admitted_at);

    let framed_read = AsyncReadExt::chain(io::Cursor::new(uplink_prefix), reader);
    relay_vless_native_udp(
        framed_read,
        writer,
        (conn, open.outbound_index),
        auth,
        admitted_policy,
        ctx,
        report,
    )
    .await
}

#[cfg(feature = "tun-tcp")]
#[allow(
    clippy::too_many_lines,
    reason = "Coordinates plain VLESS UDP packetAddr/native dispatch, NAT reservation, and response flush"
)]
pub(super) async fn dispatch_plain_vless_udp<IO, D, O>(
    accepted: AcceptedVlessInbound<IO>,
    input: VlessUdpDispatchInput<'_>,
    auth: VlessAuthContext<'_>,
    ctx: VlessSessionContext<'_, D, O>,
    report: &mut AsyncRawSocksSessionReport,
) -> Result<AsyncRawSocksSessionTermination, AsyncSocksSessionError>
where
    IO: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    D: NativeTcpDispatcher<Session = RawUploadReady> + ?Sized,
    O: AsyncSocksSessionObserver + ?Sized,
{
    let VlessUdpDispatchInput {
        uplink_prefix,
        wire_dest,
        admitted_policy,
        peer_addr,
        endpoint_ctx,
    } = input;
    let VlessSessionContext {
        deadline,
        prepared,
        services,
        admitted_at,
        cancellation,
        observer,
        streams,
        ..
    } = ctx;
    let Some(udp_dispatcher) = services.udp_dispatcher.as_ref() else {
        return Err(SocksSessionError::Dispatch(TcpDispatchError::Internal).into());
    };
    if is_vless_packet_addr_dest(&wire_dest) {
        let mut resp_bytes = Vec::with_capacity(2);
        let established = accepted
            .send_response_to(&mut resp_bytes)
            .map_err(|_| SocksSessionError::Dispatch(TcpDispatchError::Internal))?;
        let VlessTransport::Plain(mut stream) = established.into_inner() else {
            return Err(SocksSessionError::Dispatch(TcpDispatchError::Internal).into());
        };
        flush_plain_response(&mut stream, &resp_bytes).await?;
        let at = Instant::now();
        observer.observe(AsyncSocksSessionEvent::UploadReady, at);
        report.observe(AsyncSocksSessionEvent::UploadReady, at, admitted_at);
        let (cr, cw) = tokio::io::split(stream);
        let framed_read = AsyncReadExt::chain(io::Cursor::new(uplink_prefix), cr);
        return relay_vless_packet_addr_udp(
            (framed_read, cw),
            auth,
            admitted_policy,
            (peer_addr, endpoint_ctx),
            udp_dispatcher,
            ctx,
            report,
        )
        .await;
    }

    if wire_dest.port == 0 {
        return Err(SocksSessionError::Dispatch(TcpDispatchError::InvalidDestination).into());
    }
    let dest = vless_addr_to_udp_dest(&wire_dest)?;
    let target_port = dest.port();
    let capture_domain = endpoint_ctx.netns_capture_domain();
    let _stream_permit = streams
        .reserve()
        .map_err(|_| SocksSessionError::Dispatch(TcpDispatchError::LogicalStreamLimit))?;
    let _udp_session_permit = crate::adaptive_udp_nat_pool::reserve_inbound_udp_nat_session(
        Some(&services.resource_budgets),
        &prepared.tag,
        prepared.udp_nat,
    )
    .map_err(|_| SocksSessionError::Dispatch(TcpDispatchError::LogicalStreamLimit))?;
    let open = match udp_dispatcher
        .open_destination(
            crate::udp_hooks::UdpDestinationOpenRequest {
                logical: dest,
                deadline,
                scope: None,
                source: peer_addr,
                inbound: Some(Arc::clone(&prepared.identity)),
                origin: crate::udp_hooks::UdpDestinationOrigin::Inbound {
                    unassigned_host: false,
                },
                principal: weneed_routing_core::InboundPrincipal::authenticated(
                    weneed_routing_core::OwnedInboundUser::Vless {
                        uuid: auth.user_id,
                        name: Box::from(auth.user_name),
                    },
                )
                .with_route_id(auth.route_id),
                initial_payload: None,
                dscp: None,
            },
            cancellation,
        )
        .await
    {
        Ok(open) => open,
        Err(TunUdpError::Dispatch(TcpDispatchError::DnsIntercept))
            if udp_dispatcher.dns_hijack().is_some() =>
        {
            let user = weneed_routing_core::InboundPrincipal::authenticated(
                weneed_routing_core::OwnedInboundUser::Vless {
                    uuid: auth.user_id,
                    name: Box::from(auth.user_name),
                },
            )
            .with_route_id(auth.route_id);
            crate::udp_hooks::TunUdpConnection::open_dns_hijack(
                udp_dispatcher.dns_hijack(),
                crate::udp_hooks::UdpDnsHijackRequest {
                    identity: Arc::clone(&prepared.identity),
                    source: peer_addr,
                    target_port,
                    source_rewritten: endpoint_ctx.is_source_rewritten(),
                    principal: &user,
                    capture_domain,
                },
                cancellation.clone(),
            )
            .map_err(|_| SocksSessionError::Dispatch(TcpDispatchError::DnsIntercept))?
        }
        Err(err) => {
            return Err(match err {
                TunUdpError::Dispatch(d) => SocksSessionError::Dispatch(d).into(),
                _ => SocksSessionError::Dispatch(TcpDispatchError::Internal).into(),
            });
        }
    };
    let Some(conn) = open.connection else {
        return Ok(AsyncRawSocksSessionTermination::Blocked);
    };
    let _open_stream = open.stream;
    let mut resp_bytes = Vec::with_capacity(2);
    let established = accepted
        .send_response_to(&mut resp_bytes)
        .map_err(|_| SocksSessionError::Dispatch(TcpDispatchError::Internal))?;
    let VlessTransport::Plain(mut stream) = established.into_inner() else {
        return Err(SocksSessionError::Dispatch(TcpDispatchError::Internal).into());
    };
    flush_plain_response(&mut stream, &resp_bytes).await?;
    let at = Instant::now();
    observer.observe(AsyncSocksSessionEvent::UploadReady, at);
    report.observe(AsyncSocksSessionEvent::UploadReady, at, admitted_at);

    let (cr, cw) = tokio::io::split(stream);
    let framed_read = AsyncReadExt::chain(io::Cursor::new(uplink_prefix), cr);
    relay_vless_native_udp(
        framed_read,
        cw,
        (conn, open.outbound_index),
        auth,
        admitted_policy,
        ctx,
        report,
    )
    .await
}

#[cfg(feature = "tun-tcp")]
#[allow(
    clippy::too_many_lines,
    reason = "Bridges framed VLESS UDP reader/writer, outbound connection, rateLimit/idle policy, observer, and byte accounting"
)]
pub(super) async fn relay_vless_native_udp<R, W, D, O>(
    mut framed_read: R,
    mut cw: W,
    outbound: (crate::tun_udp_outbound::TunUdpConnection, usize),
    auth: VlessAuthContext<'_>,
    admitted_policy: Option<crate::connection_policy::AdmittedPolicySession>,
    ctx: VlessSessionContext<'_, D, O>,
    report: &mut AsyncRawSocksSessionReport,
) -> Result<AsyncRawSocksSessionTermination, AsyncSocksSessionError>
where
    R: AsyncRead + Unpin + Send,
    W: AsyncWrite + Unpin + Send,
    D: NativeTcpDispatcher<Session = RawUploadReady> + ?Sized,
    O: AsyncSocksSessionObserver + ?Sized,
{
    let (conn, outbound_index) = outbound;
    let account_id = auth.account_id;
    let user_policy = auth.account_control.policy.as_deref();
    let VlessSessionContext {
        prepared,
        dispatcher,
        admitted_at,
        cancellation,
        observer,
        ..
    } = ctx;
    let policy_guard = admitted_policy;
    let policy_watch = policy_guard
        .as_ref()
        .map(crate::connection_policy::AdmittedPolicySession::watch);
    let rate_limiter = policy_guard
        .as_ref()
        .and_then(|p| p.rate_limiter().cloned());
    let udp_idle = dispatcher
        .effective_stream_timeouts(Some(&prepared.tag), user_policy, Some(outbound_index))
        .map_or(
            Some(crate::connection_policy::DEFAULT_UDP_IDLE_TIMEOUT),
            |t| t.udp_idle,
        );
    let (mut reader, mut writer) = conn.split();
    let up_bytes = AtomicU64::new(0);
    let down_bytes = AtomicU64::new(0);
    let started = Instant::now();
    let last_active_ns = AtomicU64::new(0);
    let up_limiter = rate_limiter.clone();
    let upload = async {
        let mut len_buf = [0u8; 2];
        let mut payload = vec![0u8; usize::from(u16::MAX)];
        loop {
            match framed_read.read(&mut len_buf[..1]).await {
                Ok(0) => return Ok::<(), io::Error>(()),
                Ok(_) => {}
                Err(err) => return Err(err),
            }
            framed_read.read_exact(&mut len_buf[1..]).await?;
            let len = usize::from(u16::from_be_bytes(len_buf));
            let Some(dst) = payload.get_mut(..len) else {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "VLESS UDP datagram exceeds buffer",
                ));
            };
            framed_read.read_exact(dst).await?;
            if let Some(limiter) = up_limiter.as_ref()
                && limiter.try_consume_udp_upload(len).is_err()
            {
                continue;
            }
            writer
                .send(dst)
                .await
                .map_err(|_| io::Error::other("UDP send failed"))?;
            let ns = u64::try_from(started.elapsed().as_nanos()).unwrap_or(u64::MAX);
            last_active_ns.store(ns, Ordering::Release);
            up_bytes.fetch_add(len as u64, Ordering::Relaxed);
        }
    };
    let down_limiter = rate_limiter;
    let download = async {
        let mut framed = Vec::new();
        let outcome: io::Result<()> = loop {
            let Ok(pkt) = reader.recv().await else {
                break Err(io::Error::other("UDP recv failed"));
            };
            if let Some(limiter) = down_limiter.as_ref()
                && limiter.try_consume_udp_download(pkt.len()).is_err()
            {
                continue;
            }
            framed.clear();
            if let Err(err) = weneed_vless_wire::encode_datagram(&mut framed, &pkt) {
                break Err(io::Error::other(err));
            }
            if let Err(err) = cw.write_all(&framed).await {
                break Err(err);
            }
            if let Err(err) = cw.flush().await {
                break Err(err);
            }
            let ns = u64::try_from(started.elapsed().as_nanos()).unwrap_or(u64::MAX);
            last_active_ns.store(ns, Ordering::Release);
            down_bytes.fetch_add(pkt.len() as u64, Ordering::Relaxed);
        };
        outcome
    };
    let idle_watch = async {
        let Some(idle) = udp_idle else {
            return std::future::pending::<()>().await;
        };
        loop {
            let now_ns = u64::try_from(started.elapsed().as_nanos()).unwrap_or(u64::MAX);
            let last_ns = last_active_ns.load(Ordering::Acquire);
            let elapsed = std::time::Duration::from_nanos(now_ns.saturating_sub(last_ns));
            if elapsed >= idle {
                break;
            }
            tokio::time::sleep(idle.saturating_sub(elapsed)).await;
        }
    };
    let relay = async { tokio::try_join!(upload, download) };
    let cancelled = tokio::select! {
        biased;
        () = cancellation.cancelled() => true,
        () = async {
            match &policy_watch {
                Some(w) => w.wait_cancelled_or_expired().await,
                None => std::future::pending().await,
            }
        } => true,
        () = idle_watch => false,
        _ = relay => false,
    };
    let _ = writer.finish().await;
    let _ = cw.shutdown().await;
    let up = up_bytes.load(Ordering::Relaxed);
    let down = down_bytes.load(Ordering::Relaxed);
    report.counters_mut().uplink.committed_bytes += up;
    report.counters_mut().downlink.committed_bytes += down;
    if let Some(stats) = dispatcher.stats_collector() {
        let outbound_tag = dispatcher.outbound_tag(outbound_index);
        stats.record_bytes(
            Some(&prepared.tag),
            outbound_tag,
            Some(account_id),
            up,
            down,
        );
    }
    if cancelled {
        Ok(observe_cancel(report, observer, admitted_at))
    } else {
        Ok(AsyncRawSocksSessionTermination::DirectionsClosed)
    }
}

#[cfg(feature = "tun-tcp")]
#[allow(
    clippy::too_many_lines,
    reason = "Owns packetAddr UDP NAT pool lifecycle, bidirectional frame relay, and per-outbound byte accounting"
)]
pub(super) async fn relay_vless_packet_addr_udp<R, W, D, O>(
    io: (R, W),
    auth: VlessAuthContext<'_>,
    admitted_policy: Option<crate::connection_policy::AdmittedPolicySession>,
    endpoint: (Option<SocketAddr>, &InboundEndpointContext),
    udp_dispatcher: &Arc<dyn crate::tun_udp_outbound::TunUdpDispatcher>,
    ctx: VlessSessionContext<'_, D, O>,
    report: &mut AsyncRawSocksSessionReport,
) -> Result<AsyncRawSocksSessionTermination, AsyncSocksSessionError>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
    D: ?Sized,
    O: ?Sized,
{
    let (mut framed_read, mut cw) = io;
    let (effective_peer, endpoint_ctx) = endpoint;
    let VlessAuthContext {
        user_id,
        account_id,
        user_name,
        account_control,
        route_id,
        ..
    } = auth;
    let user_policy = account_control.policy.as_deref();
    let VlessSessionContext {
        prepared,
        services,
        cancellation,
        streams,
        ..
    } = ctx;
    let policy_guard = admitted_policy;
    let policy_watch = policy_guard
        .as_ref()
        .map(crate::connection_policy::AdmittedPolicySession::watch);
    let rate_limiter = policy_guard
        .as_ref()
        .and_then(|p| p.rate_limiter().cloned());
    let udp_idle_base = udp_dispatcher
        .effective_udp_idle_timeout(Some(&prepared.tag), user_policy, None)
        .unwrap_or(Some(crate::connection_policy::DEFAULT_UDP_IDLE_TIMEOUT));
    let source_rewritten = endpoint_ctx.is_source_rewritten();
    let local_addr = {
        let addr = endpoint_ctx.socket_local();
        (!addr.ip().is_unspecified() || addr.port() != 0).then_some(addr)
    };
    let capture_domain = endpoint_ctx.netns_capture_domain();
    let _stream_permit = streams
        .reserve()
        .map_err(|_| SocksSessionError::Dispatch(TcpDispatchError::LogicalStreamLimit))?;
    let nat_plan = prepared.udp_nat;
    let session_permit = crate::adaptive_udp_nat_pool::reserve_inbound_udp_nat_session(
        Some(&services.resource_budgets),
        &prepared.tag,
        nat_plan,
    )
    .map_err(|_| SocksSessionError::Dispatch(TcpDispatchError::LogicalStreamLimit))?;
    let stats_kick = CancellationToken::new();
    let _active_conn = services.stats.open_connection_with_cancel(
        NewConnectionMetadata {
            inbound_tag: Some(prepared.tag.clone()),
            outbound_tag: None,
            network: "udp-packetaddr",
            source: effective_peer,
            target: PACKET_ADDR_MAGIC_DOMAIN.into(),
            account_id: Some(Box::from(account_id)),
            account_name: (!user_name.is_empty()).then(|| Box::from(user_name)),
            matched_asn: None,
        },
        Some(stats_kick.clone()),
    );

    let session_cancel = CancellationToken::new();
    let (pool, mut reply_rx) = crate::adaptive_udp_nat_pool::AdaptiveUdpNatPool::new(
        crate::adaptive_udp_nat_pool::AdaptiveUdpNatConfig::new(
            Arc::clone(udp_dispatcher),
            Some(Arc::clone(&services.resource_budgets)),
            Some(Arc::clone(&prepared.identity)),
            effective_peer,
            None,
            weneed_routing_core::InboundPrincipal::authenticated(
                weneed_routing_core::OwnedInboundUser::Vless {
                    uuid: user_id,
                    name: Box::from(user_name),
                },
            )
            .with_route_id(route_id),
            nat_plan,
            session_cancel.clone(),
        )
        .with_dns_hijack(udp_dispatcher.dns_hijack())
        .with_local_addr(local_addr)
        .with_capture_domain(capture_domain)
        .with_establishment_timeout(services.establishment_timeout)
        .with_source_rewritten(source_rewritten)
        .with_session_permit(session_permit)
        .with_rate_limiter(rate_limiter)
        .with_udp_idle_policy(udp_idle_base, None),
    );
    let mut up_totals: HashMap<usize, u64> = HashMap::new();
    let mut down_totals: HashMap<usize, u64> = HashMap::new();

    let mut frame_buf = vec![0u8; usize::from(u16::MAX)];
    let mut framed_down = Vec::new();
    let mut cancelled = false;

    loop {
        let idle_deadline = pool.next_policy_idle_deadline();
        tokio::select! {
            biased;
            () = cancellation.cancelled() => {
                cancelled = true;
                break;
            }
            () = stats_kick.cancelled() => {
                cancelled = true;
                break;
            }
            () = async {
                match &policy_watch {
                    Some(w) => w.wait_cancelled_or_expired().await,
                    None => std::future::pending().await,
                }
            } => {
                cancelled = true;
                break;
            }
            () = crate::connection_policy::sleep_until_optional(idle_deadline) => {
                pool.evict_idle_by_policy().await;
                if pool.is_session_idle_expired() {
                    break;
                }
            }
            pkt = reply_rx.recv() => {
                let Some(reply) = pkt else { break };
                let Host::Ip(ip) = reply.source.host() else { continue };
                let src = SocketAddr::new(ip.to_canonical(), reply.source.port());
                let encoded = encode_packet_addr(src, &reply.payload);
                framed_down.clear();
                if weneed_vless_wire::encode_datagram(&mut framed_down, &encoded).is_err()
                    || cw.write_all(&framed_down).await.is_err()
                    || cw.flush().await.is_err()
                {
                    break;
                }
                *down_totals.entry(reply.outbound_index).or_insert(0) += reply.payload.len() as u64;
            }
            rec = read_vless_datagram_len_and_body(&mut framed_read, &mut frame_buf) => {
                let Ok(Some(len)) = rec else { break };
                let Some(frame_slice) = frame_buf.get(..len) else { break };
                let Ok((target_addr, payload)) = decode_packet_addr(frame_slice) else {
                    break;
                };
                if target_addr.port() == 0 {
                    continue;
                }
                let route_dst = weneed_routing_core::Destination::new(
                    Network::Udp,
                    Host::Ip(target_addr.ip().to_canonical()),
                    target_addr.port(),
                );
                let plen = payload.len() as u64;
                if let Ok(outcome) = pool.send_to(route_dst, payload.to_vec()).await
                    && !outcome.blocked
                {
                    *up_totals.entry(outcome.outbound_index).or_insert(0) += plen;
                }
            }
        }
    }

    session_cancel.cancel();
    pool.close().await;
    let _ = cw.shutdown().await;

    let mut total_up = 0u64;
    let mut total_down = 0u64;
    let mut all_outbounds: HashSet<usize> = up_totals.keys().copied().collect();
    all_outbounds.extend(down_totals.keys().copied());
    for idx in all_outbounds {
        let up = up_totals.get(&idx).copied().unwrap_or(0);
        let down = down_totals.get(&idx).copied().unwrap_or(0);
        total_up += up;
        total_down += down;
        let outbound_tag = services.outbound_tags.get(idx).map(Box::as_ref);
        services.stats.record_bytes(
            Some(&prepared.tag),
            outbound_tag,
            Some(account_id),
            up,
            down,
        );
    }
    report.counters_mut().uplink.committed_bytes += total_up;
    report.counters_mut().downlink.committed_bytes += total_down;
    if cancelled {
        Ok(AsyncRawSocksSessionTermination::Cancelled)
    } else {
        Ok(AsyncRawSocksSessionTermination::DirectionsClosed)
    }
}

#[cfg(feature = "tun-tcp")]
pub(super) async fn read_vless_datagram_len_and_body<R: AsyncRead + Unpin>(
    reader: &mut R,
    buf: &mut [u8],
) -> io::Result<Option<usize>> {
    let mut len_buf = [0u8; 2];
    match reader.read(&mut len_buf[..1]).await? {
        0 => return Ok(None),
        1 => {}
        _ => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "read count exceeded VLESS datagram length prefix",
            ));
        }
    }
    reader.read_exact(&mut len_buf[1..]).await?;
    let len = usize::from(u16::from_be_bytes(len_buf));
    let Some(dst) = buf.get_mut(..len) else {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "VLESS datagram exceeds read buffer",
        ));
    };
    reader.read_exact(dst).await?;
    Ok(Some(len))
}

#[cfg(feature = "tun-tcp")]
pub(super) fn vless_addr_to_udp_dest(
    dest: &weneed_vless_wire::Destination,
) -> Result<weneed_routing_core::Destination, AsyncSocksSessionError> {
    let host = match &dest.address {
        weneed_vless_wire::Address::Ipv4(v4) => Host::Ip((*v4).into()),
        weneed_vless_wire::Address::Ipv6(v6) => Host::Ip((*v6).into()),
        weneed_vless_wire::Address::Domain(d) => Host::Domain(
            DomainName::new(d.clone())
                .map_err(|_| SocksSessionError::Dispatch(TcpDispatchError::InvalidDestination))?,
        ),
    };
    Ok(weneed_routing_core::Destination::new(
        Network::Udp,
        host,
        dest.port,
    ))
}
