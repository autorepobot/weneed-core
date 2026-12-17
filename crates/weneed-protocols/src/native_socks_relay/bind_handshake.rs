// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::future::Future;
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use weneed_config_adapter::{SocksBindPlan, SocksInboundPlan};
use weneed_reality_server_flight::CancellationToken;
use weneed_socks_wire::{MAX_HANDSHAKE_BUFFER_BYTES, SocksReplyCode};
use zeroize::Zeroizing;

use super::directions::{observe_cancellation_dyn, relay_error};
use super::policy_session::{
    ASYNC_SOCKS_RELAY_BUFFER_BYTES, AsyncPolicyMonitor, send_bind_reply_io_dyn,
};
use weneed_platform_net::connection_budget::StreamBudget;
use crate::connection_policy::EffectiveStreamTimeouts;
use crate::http_proxy_inbound::InboundClientIo;
use crate::native_socks_transport::{NativeFrontendReport, NativeTcpDispatcher};
use crate::socks_async_auth::SocksAsyncAuthHandle;
use crate::socks_async_session::{
    AsyncSocksSessionCounters, AsyncSocksSessionError, AsyncSocksSessionEvent,
    AsyncSocksSessionObserver,
};
use crate::socks_handshake::SocksReplyVersion;
use crate::{
    PendingSocksConnect, SocksHandshake, SocksHandshakeError, SocksHandshakeIoError,
    SocksHandshakeResponse, SocksHandshakeResponsePhase, SocksHandshakeStep, SocksRelayDirection,
    SocksRelayOperation, SocksSessionError, TcpDispatchError,
};

pub(super) enum SocksNonConnectOutcome {
    Completed,
    Cancelled,
    Blocked,
    AddressRejected,
}

impl SocksNonConnectOutcome {
    pub(super) fn into_end<R: NativeFrontendReport>(self) -> R::End {
        match self {
            Self::Completed => R::completed(),
            Self::Cancelled => R::cancelled(),
            Self::Blocked => R::blocked(),
            Self::AddressRejected => R::address_rejected(),
        }
    }
}

pub(super) trait DynSocksControlDispatcher: Sync {
    fn dyn_resolve_bind_domain<'a>(
        &'a self,
        domain: &'a weneed_routing_core::DomainName,
        deadline: Instant,
        cancellation: &'a CancellationToken,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<IpAddr>, TcpDispatchError>> + Send + 'a>>;
    fn dyn_bind_wait_timeout(&self, inbound_tag: Option<&str>, user_policy: Option<&str>) -> Duration;
    fn dyn_inbound_handshake_timeout(&self, inbound_tag: Option<&str>) -> Option<Duration>;
    fn dyn_effective_stream_timeouts(
        &self,
        inbound_tag: Option<&str>,
        user_policy: Option<&str>,
        selected_outbound: Option<usize>,
    ) -> Option<EffectiveStreamTimeouts>;
    fn dyn_live_conn_counters(
        &self,
        session_id: Option<usize>,
    ) -> Option<crate::stats_hooks::ActiveConnectionCounters>;
    fn dyn_stats_collector(&self) -> Option<crate::stats_hooks::DynStatsCollector>;
    fn dyn_outbound_tag(&self, outbound_index: usize) -> Option<&str>;
    #[cfg(any(feature = "udp-relay", feature = "experimental-vless-raw-async"))]
    fn dyn_udp_dispatcher(&self) -> Option<Arc<dyn crate::udp_hooks::UdpDispatcher>>;
    fn dyn_resource_budgets(&self) -> Option<Arc<weneed_platform_net::connection_budget::CoreResourceBudgets>>;
    fn dyn_dns_hijack(&self) -> Option<weneed_dns::tun_dns::SocketDnsHijack>;
}

impl<D: NativeTcpDispatcher + ?Sized> DynSocksControlDispatcher for D {
    fn dyn_resolve_bind_domain<'a>(
        &'a self,
        domain: &'a weneed_routing_core::DomainName,
        deadline: Instant,
        cancellation: &'a CancellationToken,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<IpAddr>, TcpDispatchError>> + Send + 'a>> {
        self.resolve_bind_domain(domain, deadline, cancellation)
    }

    fn dyn_bind_wait_timeout(&self, inbound_tag: Option<&str>, user_policy: Option<&str>) -> Duration {
        self.bind_wait_timeout(inbound_tag, user_policy)
    }

    fn dyn_inbound_handshake_timeout(&self, inbound_tag: Option<&str>) -> Option<Duration> {
        self.inbound_handshake_timeout(inbound_tag)
    }

    fn dyn_effective_stream_timeouts(
        &self,
        inbound_tag: Option<&str>,
        user_policy: Option<&str>,
        selected_outbound: Option<usize>,
    ) -> Option<EffectiveStreamTimeouts> {
        self.effective_stream_timeouts(inbound_tag, user_policy, selected_outbound)
    }

    fn dyn_live_conn_counters(
        &self,
        session_id: Option<usize>,
    ) -> Option<crate::stats_hooks::ActiveConnectionCounters> {
        self.live_conn_counters(session_id)
    }

    fn dyn_stats_collector(&self) -> Option<crate::stats_hooks::DynStatsCollector> {
        self.stats_collector()
    }

    fn dyn_outbound_tag(&self, outbound_index: usize) -> Option<&str> {
        self.outbound_tag(outbound_index)
    }

    #[cfg(any(feature = "udp-relay", feature = "experimental-vless-raw-async"))]
    fn dyn_udp_dispatcher(&self) -> Option<Arc<dyn crate::udp_hooks::UdpDispatcher>> {
        self.udp_dispatcher()
    }

    fn dyn_resource_budgets(&self) -> Option<Arc<weneed_platform_net::connection_budget::CoreResourceBudgets>> {
        self.resource_budgets()
    }

    fn dyn_dns_hijack(&self) -> Option<weneed_dns::tun_dns::SocketDnsHijack> {
        self.dns_hijack()
    }
}

pub(super) fn bind_socks_listener(
    bind_ip: IpAddr,
    port_ranges: &[(u16, u16)],
    socket_options: &weneed_config_adapter::InboundSocketOptions,
    #[cfg(target_os = "linux")] netns: Option<&Arc<weneed_platform_net::netns_runtime::LinuxNetnsHandle>>,
) -> io::Result<tokio::net::TcpListener> {
    let bind_one = |port: u16| -> io::Result<tokio::net::TcpListener> {
        let std_listener = weneed_platform_net::listener_socket::bind_configured_temp_tcp_listener(
            SocketAddr::new(bind_ip, port),
            socket_options,
            16,
            #[cfg(target_os = "linux")]
            netns,
        )?;
        tokio::net::TcpListener::from_std(std_listener)
    };
    if port_ranges.is_empty() {
        return bind_one(0);
    }
    let mut last_err =
        io::Error::new(io::ErrorKind::AddrNotAvailable, "no bind port range available");
    for &(from, to) in port_ranges {
        for port in from..=to {
            match bind_one(port) {
                Ok(listener) => return Ok(listener),
                Err(err) => last_err = err,
            }
        }
    }
    Err(last_err)
}

/// Shared deadline, admission timestamp, cancellation, and observer for SOCKS handshakes and replies.
#[derive(Clone, Copy)]
pub struct SocksReplyContext<'a> {
    pub deadline: Instant,
    pub admitted_at: Instant,
    pub cancellation: &'a CancellationToken,
    pub observer: &'a dyn AsyncSocksSessionObserver,
}

impl SocksReplyContext<'_> {
    #[must_use]
    pub const fn with_deadline(self, deadline: Instant) -> Self {
        Self { deadline, ..self }
    }
}

pub(super) struct SocksNonConnectContext<'a> {
    pub local_addr: SocketAddr,
    pub dispatcher: &'a dyn DynSocksControlDispatcher,
    pub inbound_tag: Option<&'a str>,
    pub inbound_protocol: Option<weneed_routing_core::InboundProtocol>,
    pub authed_username: Option<&'a str>,
    pub user_policy_name: Option<&'a str>,
    pub admitted_policy: Option<crate::AdmittedPolicySession>,
    pub reply: SocksReplyContext<'a>,
    pub streams: &'a StreamBudget,
}

#[allow(
    clippy::too_many_lines,
    reason = "SOCKS BIND transaction coordinates validation, temporary listener lifecycle, two-phase reply, and bidirectional relay"
)]
pub(super) async fn serve_socks_bind_io(
    mut socket: InboundClientIo,
    pending: PendingSocksConnect,
    bind_plan: &SocksBindPlan,
    ctx: SocksNonConnectContext<'_>,
    report: &mut dyn DynReportObserver,
) -> Result<SocksNonConnectOutcome, AsyncSocksSessionError> {
    let SocksNonConnectContext {
        local_addr,
        dispatcher,
        inbound_tag,
        inbound_protocol,
        authed_username,
        user_policy_name,
        admitted_policy,
        reply: reply_ctx,
        streams,
    } = ctx;
    let SocksReplyContext {
        deadline,
        admitted_at,
        cancellation,
        observer,
    } = reply_ctx;
    let reply_version = pending.reply_version();
    let bind_ip = bind_plan
        .listen_address
        .unwrap_or_else(|| local_addr.ip().to_canonical());
    let adv_ip = bind_plan.advertise_address.unwrap_or_else(|| {
        if bind_ip.is_unspecified() {
            local_addr.ip().to_canonical()
        } else {
            bind_ip
        }
    });
    let zero_bound = SocketAddr::new(
        if reply_version == SocksReplyVersion::V4 {
            IpAddr::V4(Ipv4Addr::UNSPECIFIED)
        } else {
            bind_ip
        },
        0,
    );

    let Some(socket_opts) = socket.endpoint().physical_socket_options().cloned() else {
        return if send_bind_reply_io_dyn(
            &mut socket,
            reply_version,
            false,
            SocksReplyCode::ConnectionNotAllowed,
            zero_bound,
            reply_ctx,
            report,
        )
        .await?
        {
            Ok(SocksNonConnectOutcome::Blocked)
        } else {
            Ok(SocksNonConnectOutcome::Cancelled)
        };
    };
    #[cfg(target_os = "linux")]
    let physical_netns = socket.endpoint().physical_netns().cloned();

    if reply_version == SocksReplyVersion::V4
        && (bind_ip.is_ipv6()
            || adv_ip.is_ipv6()
            || matches!(pending.host(), crate::SocksConnectHost::Ip(IpAddr::V6(_))))
    {
        return if send_bind_reply_io_dyn(
            &mut socket,
            reply_version,
            false,
            SocksReplyCode::AddressTypeNotSupported,
            zero_bound,
            reply_ctx,
            report,
        )
        .await?
        {
            Ok(SocksNonConnectOutcome::AddressRejected)
        } else {
            Ok(SocksNonConnectOutcome::Cancelled)
        };
    }

    let expected_ips: Option<Vec<IpAddr>> = match pending.host() {
        crate::SocksConnectHost::Ip(ip) => {
            let ip = ip.to_canonical();
            if ip.is_unspecified() {
                // Enforce non-loopback wildcard BIND guard on effective bind IP.
                if !bind_ip.is_loopback() && !bind_plan.allow_any_peer {
                    return if send_bind_reply_io_dyn(
                        &mut socket,
                        reply_version,
                        false,
                        SocksReplyCode::ConnectionNotAllowed,
                        zero_bound,
                        reply_ctx,
                        report,
                    )
                    .await?
                    {
                        Ok(SocksNonConnectOutcome::Blocked)
                    } else {
                        Ok(SocksNonConnectOutcome::Cancelled)
                    };
                }
                None
            } else {
                Some(vec![ip])
            }
        }
        crate::SocksConnectHost::Domain(raw) => {
            let Ok(text) = std::str::from_utf8(raw) else {
                return if send_bind_reply_io_dyn(
                    &mut socket,
                    reply_version,
                    false,
                    SocksReplyCode::AddressTypeNotSupported,
                    zero_bound,
                    reply_ctx,
                    report,
                )
                .await?
                {
                    Ok(SocksNonConnectOutcome::AddressRejected)
                } else {
                    Ok(SocksNonConnectOutcome::Cancelled)
                };
            };
            let Ok(domain) = weneed_routing_core::DomainName::new(text) else {
                return if send_bind_reply_io_dyn(
                    &mut socket,
                    reply_version,
                    false,
                    SocksReplyCode::AddressTypeNotSupported,
                    zero_bound,
                    reply_ctx,
                    report,
                )
                .await?
                {
                    Ok(SocksNonConnectOutcome::AddressRejected)
                } else {
                    Ok(SocksNonConnectOutcome::Cancelled)
                };
            };
            let mut ips = match tokio::select! {
                biased;
                () = cancellation.cancelled() => Err(TcpDispatchError::Cancelled),
                res = dispatcher.dyn_resolve_bind_domain(&domain, deadline, cancellation) => res,
            } {
                Ok(list) => list,
                Err(TcpDispatchError::Cancelled) if cancellation.is_cancelled() => {
                    observe_cancellation_dyn(report, observer, admitted_at);
                    return Ok(SocksNonConnectOutcome::Cancelled);
                }
                Err(_) => Vec::new(),
            };
            for ip in &mut ips {
                *ip = ip.to_canonical();
            }
            if reply_version == SocksReplyVersion::V4 {
                ips.retain(IpAddr::is_ipv4);
            }
            if ips.is_empty() {
                return if send_bind_reply_io_dyn(
                    &mut socket,
                    reply_version,
                    false,
                    SocksReplyCode::HostUnreachable,
                    zero_bound,
                    reply_ctx,
                    report,
                )
                .await?
                {
                    Ok(SocksNonConnectOutcome::AddressRejected)
                } else {
                    Ok(SocksNonConnectOutcome::Cancelled)
                };
            }
            Some(ips)
        }
    };

    let Ok(_stream_permit) = streams.reserve() else {
        let _ = send_bind_reply_io_dyn(
            &mut socket,
            reply_version,
            false,
            SocksReplyCode::GeneralFailure,
            zero_bound,
            reply_ctx,
            report,
        )
        .await;
        return Err(SocksSessionError::Dispatch(TcpDispatchError::LogicalStreamLimit).into());
    };

    let listener = match bind_socks_listener(
        bind_ip,
        &bind_plan.port_ranges,
        &socket_opts,
        #[cfg(target_os = "linux")]
        physical_netns.as_ref(),
    ) {
        Ok(l) => l,
        Err(err) => {
            let _ = send_bind_reply_io_dyn(
                &mut socket,
                reply_version,
                false,
                SocksReplyCode::GeneralFailure,
                zero_bound,
                reply_ctx,
                report,
            )
            .await;
            return Err(SocksSessionError::Dispatch(TcpDispatchError::SessionPreparation {
                kind: err.kind(),
            })
            .into());
        }
    };

    let adv_port = listener.local_addr().map_or(0, |a| a.port());
    let adv_addr = SocketAddr::new(adv_ip, adv_port);
    if !send_bind_reply_io_dyn(
        &mut socket,
        reply_version,
        true,
        SocksReplyCode::Succeeded,
        adv_addr,
        reply_ctx,
        report,
    )
    .await?
    {
        drop(listener);
        return Ok(SocksNonConnectOutcome::Cancelled);
    }
    let at = Instant::now();
    report.dyn_observe(AsyncSocksSessionEvent::UploadReady, at, admitted_at);
    observer.observe(AsyncSocksSessionEvent::UploadReady, at);

    let wait_timeout = dispatcher.dyn_bind_wait_timeout(inbound_tag, user_policy_name);
    let wait_deadline = (!wait_timeout.is_zero()).then(|| Instant::now() + wait_timeout);
    let wait_sleep = async move {
        if let Some(dl) = wait_deadline {
            tokio::time::sleep_until(dl.into()).await;
        } else {
            std::future::pending::<()>().await;
        }
    };
    tokio::pin!(wait_sleep);

    let mut pipelined_ctrl = Vec::new();
    let mut ctrl_buf = [0u8; 4096];
    let (peer_stream, peer_addr) = loop {
        tokio::select! {
            biased;
            () = cancellation.cancelled() => {
                drop(listener);
                observe_cancellation_dyn(report, observer, admitted_at);
                return Ok(SocksNonConnectOutcome::Cancelled);
            }
            () = &mut wait_sleep => {
                drop(listener);
                let reply_dl = Instant::now() + Duration::from_secs(5);
                let _ = send_bind_reply_io_dyn(
                    &mut socket,
                    reply_version,
                    false,
                    SocksReplyCode::TtlExpired,
                    zero_bound,
                    reply_ctx.with_deadline(reply_dl),
                    report,
                )
                .await;
                return Err(SocksSessionError::Dispatch(TcpDispatchError::DeadlineExceeded).into());
            }
            res = socket.read(&mut ctrl_buf) => {
                match res {
                    Ok(0) | Err(_) => {
                        drop(listener);
                        return Err(SocksSessionError::Handshake(
                            SocksHandshakeIoError::UnexpectedEof,
                        )
                        .into());
                    }
                    Ok(n) => {
                        if pipelined_ctrl.len() + n > MAX_HANDSHAKE_BUFFER_BYTES * 64 {
                            drop(listener);
                            return Err(SocksSessionError::RelayAborted.into());
                        }
                        let Some(chunk) = ctrl_buf.get(..n) else {
                            drop(listener);
                            return Err(SocksSessionError::RelayAborted.into());
                        };
                        pipelined_ctrl.extend_from_slice(chunk);
                    }
                }
            }
            res = listener.accept() => {
                match res {
                    Ok((peer_stream, raw_peer)) => {
                        let peer_ip = raw_peer.ip().to_canonical();
                        let peer_canon = SocketAddr::new(peer_ip, raw_peer.port());
                        if let Some(allowed) = &expected_ips
                            && !allowed.contains(&peer_ip)
                        {
                            drop(peer_stream);
                            continue;
                        }
                        if reply_version == SocksReplyVersion::V4 && !peer_ip.is_ipv4() {
                            drop(peer_stream);
                            continue;
                        }
                        weneed_platform_net::listener_socket::apply_accepted_tcp_options(
                            &peer_stream,
                            &socket_opts,
                        );
                        break (peer_stream, peer_canon);
                    }
                    Err(err) => {
                        drop(listener);
                        return Err(SocksSessionError::Dispatch(
                            TcpDispatchError::SessionPreparation { kind: err.kind() },
                        )
                        .into());
                    }
                }
            }
        }
    };
    drop(listener);

    let reply2_budget = dispatcher
        .dyn_inbound_handshake_timeout(inbound_tag)
        .unwrap_or(Duration::from_secs(10))
        .max(Duration::from_secs(10));
    let reply2_dl = Instant::now() + reply2_budget;
    if !send_bind_reply_io_dyn(
        &mut socket,
        reply_version,
        true,
        SocksReplyCode::Succeeded,
        peer_addr,
        reply_ctx.with_deadline(reply2_dl),
        report,
    )
    .await?
    {
        return Ok(SocksNonConnectOutcome::Cancelled);
    }

    let timeouts = dispatcher
        .dyn_effective_stream_timeouts(inbound_tag, user_policy_name, None)
        .map(|timeouts| {
            timeouts.with_live_counters(dispatcher.dyn_live_conn_counters(observer.core_session_id()))
        });
    let monitor = if admitted_policy.is_some() || timeouts.is_some() {
        Some(Arc::new(AsyncPolicyMonitor::new(admitted_policy, timeouts)))
    } else {
        None
    };

    let (_, _, initial_payload) = pending.into_parts();
    let (mut cr, mut cw) = tokio::io::split(socket);
    let (mut pr, mut pw) = tokio::io::split(peer_stream);

    for pre in [&initial_payload, &pipelined_ctrl] {
        if !pre.is_empty() {
            if let Some(m) = monitor.as_ref() {
                m.record_activity();
                if let Some(rl) = m.rate_limiter() {
                    let _ = rl.consume_upload_bytes(pre.len(), cancellation).await;
                }
            }
            tokio::select! {
                biased;
                () = cancellation.cancelled() => {
                    observe_cancellation_dyn(report, observer, admitted_at);
                    return Ok(SocksNonConnectOutcome::Cancelled);
                }
                res = pw.write_all(pre) => {
                    res.map_err(|e| relay_error(SocksRelayDirection::Uplink, SocksRelayOperation::Write, &e))?;
                }
            }
            if let Some(m) = monitor.as_ref() {
                m.add_uplink_bytes(pre.len() as u64);
            }
            report.dyn_counters_mut().uplink.committed_bytes += pre.len() as u64;
        }
    }
    if (!initial_payload.is_empty() || !pipelined_ctrl.is_empty())
        && pw.flush().await.is_err()
    {
        return Err(SocksSessionError::RelayAborted.into());
    }

    let up_bytes = AtomicU64::new(0);
    let down_bytes = AtomicU64::new(0);
    let monitor_up = monitor.clone();
    let monitor_dn = monitor.clone();
    let up = async {
        let buf_len = monitor_up
            .as_ref()
            .map_or(ASYNC_SOCKS_RELAY_BUFFER_BYTES, |m| m.relay_buffer_bytes());
        let mut buf = vec![0u8; buf_len];
        loop {
            let n = cr.read(&mut buf).await.map_err(|e| {
                relay_error(SocksRelayDirection::Uplink, SocksRelayOperation::Read, &e)
            })?;
            if n == 0 {
                let _ = pw.shutdown().await;
                if let Some(m) = monitor_up.as_ref() {
                    m.record_eof(SocksRelayDirection::Uplink);
                }
                return Ok::<(), SocksSessionError>(());
            }
            if let Some(m) = monitor_up.as_ref() {
                m.record_activity();
                if let Some(rl) = m.rate_limiter() {
                    let no_cancel = CancellationToken::new();
                    let _ = rl.consume_upload_bytes(n, &no_cancel).await;
                }
            }
            let Some(chunk) = buf.get(..n) else {
                return Err(SocksSessionError::RelayAborted);
            };
            pw.write_all(chunk).await.map_err(|e| {
                relay_error(SocksRelayDirection::Uplink, SocksRelayOperation::Write, &e)
            })?;
            pw.flush().await.map_err(|e| {
                relay_error(SocksRelayDirection::Uplink, SocksRelayOperation::Write, &e)
            })?;
            if let Some(m) = monitor_up.as_ref() {
                m.add_uplink_bytes(n as u64);
            }
            up_bytes.fetch_add(n as u64, Ordering::Relaxed);
        }
    };
    let down = async {
        let buf_len = monitor_dn
            .as_ref()
            .map_or(ASYNC_SOCKS_RELAY_BUFFER_BYTES, |m| m.relay_buffer_bytes());
        let mut buf = vec![0u8; buf_len];
        loop {
            let n = pr.read(&mut buf).await.map_err(|e| {
                relay_error(SocksRelayDirection::Downlink, SocksRelayOperation::Read, &e)
            })?;
            if n == 0 {
                let _ = cw.shutdown().await;
                if let Some(m) = monitor_dn.as_ref() {
                    m.record_eof(SocksRelayDirection::Downlink);
                }
                return Ok::<(), SocksSessionError>(());
            }
            if let Some(m) = monitor_dn.as_ref() {
                m.record_activity();
                if let Some(rl) = m.rate_limiter() {
                    let no_cancel = CancellationToken::new();
                    let _ = rl.consume_download_bytes(n, &no_cancel).await;
                }
            }
            let Some(chunk) = buf.get(..n) else {
                return Err(SocksSessionError::RelayAborted);
            };
            cw.write_all(chunk).await.map_err(|e| {
                relay_error(SocksRelayDirection::Downlink, SocksRelayOperation::Write, &e)
            })?;
            cw.flush().await.map_err(|e| {
                relay_error(SocksRelayDirection::Downlink, SocksRelayOperation::Write, &e)
            })?;
            if let Some(m) = monitor_dn.as_ref() {
                m.add_downlink_bytes(n as u64);
            }
            down_bytes.fetch_add(n as u64, Ordering::Relaxed);
        }
    };

    let relay_fut = async { tokio::try_join!(up, down) };
    let res = if let Some(m) = monitor.as_ref() {
        let wait_policy = m.wait_cancelled_or_timed_out();
        tokio::select! {
            biased;
            () = cancellation.cancelled() => {
                observe_cancellation_dyn(report, observer, admitted_at);
                Ok(SocksNonConnectOutcome::Cancelled)
            }
            () = wait_policy => Ok(SocksNonConnectOutcome::Cancelled),
            r = relay_fut => match r {
                Ok(((), ())) => Ok(SocksNonConnectOutcome::Completed),
                Err(e) => Err(e.into()),
            }
        }
    } else {
        tokio::select! {
            biased;
            () = cancellation.cancelled() => {
                observe_cancellation_dyn(report, observer, admitted_at);
                Ok(SocksNonConnectOutcome::Cancelled)
            }
            r = relay_fut => match r {
                Ok(((), ())) => Ok(SocksNonConnectOutcome::Completed),
                Err(e) => Err(e.into()),
            }
        }
    };

    let up_total = up_bytes.load(Ordering::Relaxed);
    let dn_total = down_bytes.load(Ordering::Relaxed);
    {
        let counters = report.dyn_counters_mut();
        counters.uplink.committed_bytes += up_total;
        counters.downlink.committed_bytes += dn_total;
    }
    if let Some(stats) = dispatcher.dyn_stats_collector() {
        let account_id = authed_username.map(|u| {
            crate::stats_hooks::stats_user_for_inbound(inbound_protocol, u).account_id()
        });
        let counters = report.dyn_counters_mut();
        stats.record_bytes(
            inbound_tag,
            None,
            account_id.as_deref(),
            counters.uplink.committed_bytes,
            counters.downlink.committed_bytes,
        );
    }
    res
}

pub(super) enum AwaitIoError {
    Cancelled,
    Deadline,
    Io(io::ErrorKind),
}

pub(super) async fn await_io<F, T>(
    operation: F,
    deadline: Instant,
    cancellation: &CancellationToken,
) -> Result<T, AwaitIoError>
where
    F: Future<Output = io::Result<T>>,
{
    tokio::select! {
        biased;
        () = cancellation.cancelled() => Err(AwaitIoError::Cancelled),
        () = tokio::time::sleep_until(deadline.into()) => Err(AwaitIoError::Deadline),
        result = operation => result.map_err(|error| AwaitIoError::Io(error.kind())),
    }
}

pub(super) fn handshake_lifetime(
    deadline: Instant,
    cancellation: &CancellationToken,
) -> Result<(), SocksHandshakeIoError> {
    if cancellation.is_cancelled() {
        Err(SocksHandshakeIoError::Cancelled)
    } else if Instant::now() >= deadline {
        Err(SocksHandshakeIoError::DeadlineExceeded)
    } else {
        Ok(())
    }
}

pub(super) trait DynReportObserver: Send {
    fn dyn_counters_mut(&mut self) -> &mut AsyncSocksSessionCounters;
    fn dyn_observe(
        &mut self,
        event: AsyncSocksSessionEvent,
        at: Instant,
        admitted_at: Instant,
    ) -> bool;
}

impl<P: NativeFrontendReport> DynReportObserver for P {
    fn dyn_counters_mut(&mut self) -> &mut AsyncSocksSessionCounters {
        NativeFrontendReport::counters_mut(self)
    }

    fn dyn_observe(
        &mut self,
        event: AsyncSocksSessionEvent,
        at: Instant,
        admitted_at: Instant,
    ) -> bool {
        NativeFrontendReport::observe(self, event, at, admitted_at)
    }
}

pub(super) trait AsyncReadWrite: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> AsyncReadWrite for T {}

/// Drives an asynchronous SOCKS4/4a/5 inbound handshake to a pending request.
///
/// # Errors
///
/// Returns [`AsyncSocksSessionError`] if the handshake fails I/O, times out, is rejected, or
/// fails authentication.
pub async fn drive_handshake<I, P: NativeFrontendReport>(
    client: &mut I,
    plan: &SocksInboundPlan,
    auth_exempt: bool,
    auth: Option<&SocksAsyncAuthHandle>,
    ctx: SocksReplyContext<'_>,
    report: &mut P,
) -> Result<PendingSocksConnect, AsyncSocksSessionError>
where
    I: AsyncRead + AsyncWrite + Unpin + Send,
{
    drive_handshake_with_clock_dyn(client, plan, auth_exempt, auth, ctx, report, None).await
}

#[allow(
    clippy::too_many_lines,
    reason = "Handshake keeps one absolute deadline, auth/NTP state, and owner in a single loop"
)]
pub(super) async fn drive_handshake_with_clock_dyn(
    client: &mut dyn AsyncReadWrite,
    plan: &SocksInboundPlan,
    auth_exempt: bool,
    auth: Option<&SocksAsyncAuthHandle>,
    ctx: SocksReplyContext<'_>,
    report: &mut dyn DynReportObserver,
    ntp_clock: Option<Arc<weneed_platform_net::ntp_clock::NtpClock>>,
) -> Result<PendingSocksConnect, AsyncSocksSessionError> {
    let SocksReplyContext {
        deadline,
        admitted_at,
        cancellation,
        observer,
    } = ctx;
    let mut machine = SocksHandshake::with_auth_exemption_and_clock(auth_exempt, ntp_clock);
    let mut scratch = Zeroizing::new([0_u8; MAX_HANDSHAKE_BUFFER_BYTES]);
    loop {
        handshake_lifetime(deadline, cancellation)?;
        let step = if let Some(auth) = auth {
            let (returned, result) = match auth.advance(machine, deadline, cancellation).await {
                Ok(result) => result,
                Err(error) => {
                    // The executor still owns and zeroizes an abandoned job.
                    // Never recreate its credentials or replay its transition.
                    handshake_lifetime(deadline, cancellation)?;
                    return Err(AsyncSocksSessionError::AuthenticationExecutor(error.kind()));
                }
            };
            machine = returned;
            result?
        } else {
            machine.advance(plan)?
        };
        match step {
            SocksHandshakeStep::NeedInput { .. } => {
                let capacity = MAX_HANDSHAKE_BUFFER_BYTES - machine.buffered_bytes();
                if capacity == 0 {
                    return Err(SocksHandshakeError::BufferLimitExceeded {
                        attempted: MAX_HANDSHAKE_BUFFER_BYTES + 1,
                        limit: MAX_HANDSHAKE_BUFFER_BYTES,
                    }
                    .into());
                }
                let Some(read_buf) = scratch.get_mut(..capacity) else {
                    return Err(SocksHandshakeError::BufferLimitExceeded {
                        attempted: MAX_HANDSHAKE_BUFFER_BYTES + 1,
                        limit: MAX_HANDSHAKE_BUFFER_BYTES,
                    }
                    .into());
                };
                let count = match await_io(
                    client.read(read_buf),
                    deadline,
                    cancellation,
                )
                .await
                {
                    Ok(0) => return Err(SocksHandshakeIoError::UnexpectedEof.into()),
                    Ok(count) => count,
                    Err(AwaitIoError::Cancelled) => {
                        return Err(SocksHandshakeIoError::Cancelled.into());
                    }
                    Err(AwaitIoError::Deadline) => {
                        return Err(SocksHandshakeIoError::DeadlineExceeded.into());
                    }
                    Err(AwaitIoError::Io(io::ErrorKind::Interrupted)) => {
                        tokio::task::yield_now().await;
                        continue;
                    }
                    Err(AwaitIoError::Io(kind)) => {
                        return Err(SocksHandshakeIoError::Read { kind }.into());
                    }
                };
                report.dyn_counters_mut().handshake_read_bytes += count as u64;
                report.dyn_counters_mut().handshake_partial_reads += u64::from(count < capacity);
                let Some(filled) = scratch.get(..count) else {
                    return Err(SocksHandshakeError::BufferLimitExceeded {
                        attempted: MAX_HANDSHAKE_BUFFER_BYTES + 1,
                        limit: MAX_HANDSHAKE_BUFFER_BYTES,
                    }
                    .into());
                };
                machine.feed(filled)?;
            }
            SocksHandshakeStep::Send(response) => {
                write_handshake_response(
                    client,
                    response,
                    deadline,
                    cancellation,
                    report.dyn_counters_mut(),
                )
                .await?;
                machine.response_written()?;
                let at = Instant::now();
                let event = match response {
                    SocksHandshakeResponse::Method(_) => {
                        AsyncSocksSessionEvent::MethodReplyCommitted
                    }
                    SocksHandshakeResponse::Password(_) => {
                        AsyncSocksSessionEvent::PasswordReplyCommitted
                    }
                    SocksHandshakeResponse::ConnectV4(_) => {
                        AsyncSocksSessionEvent::ConnectReplyCommitted(
                            SocksReplyCode::ConnectionNotAllowed,
                        )
                    }
                };
                report.dyn_observe(event, at, admitted_at);
                observer.observe(event, at);
            }
            SocksHandshakeStep::Ready(pending) => {
                handshake_lifetime(deadline, cancellation)?;
                return Ok(pending);
            }
            SocksHandshakeStep::Rejected(rejection) => {
                return Err(SocksHandshakeIoError::Rejected(rejection).into());
            }
        }
    }
}

pub(super) async fn write_handshake_response(
    client: &mut (dyn AsyncWrite + Unpin + Send),
    response: SocksHandshakeResponse,
    deadline: Instant,
    cancellation: &CancellationToken,
    counters: &mut AsyncSocksSessionCounters,
) -> Result<(), SocksHandshakeIoError> {
    let phase = SocksHandshakeResponsePhase::from(response);
    let mut committed = 0;
    while committed < response.as_bytes().len() {
        let Some(remaining) = response.as_bytes().get(committed..) else {
            break;
        };
        let count = match await_io(client.write(remaining), deadline, cancellation).await {
            Ok(0) => return Err(SocksHandshakeIoError::WriteZero { phase, committed }),
            Ok(count) => count,
            Err(AwaitIoError::Cancelled) => return Err(SocksHandshakeIoError::Cancelled),
            Err(AwaitIoError::Deadline) => return Err(SocksHandshakeIoError::DeadlineExceeded),
            Err(AwaitIoError::Io(io::ErrorKind::Interrupted)) => {
                tokio::task::yield_now().await;
                continue;
            }
            Err(AwaitIoError::Io(kind)) => {
                return Err(SocksHandshakeIoError::Write {
                    phase,
                    committed,
                    kind,
                });
            }
        };
        counters.handshake_partial_writes += u64::from(count < remaining.len());
        counters.handshake_write_bytes += count as u64;
        committed += count;
    }
    Ok(())
}

/// Encodes and writes a SOCKS reply using the TCP stream's local bound address.
///
/// # Errors
///
/// Returns [`SocksSessionError`] if querying the local address fails, the reply deadline expires,
/// or writing to the client socket fails.
pub async fn commit_reply<P: NativeFrontendReport>(
    client: &mut TcpStream,
    version: SocksReplyVersion,
    code: SocksReplyCode,
    ctx: SocksReplyContext<'_>,
    report: &mut P,
) -> Result<bool, SocksSessionError> {
    let bound = client
        .local_addr()
        .map_err(|error| SocksSessionError::LocalAddress { kind: error.kind() })?;
    commit_reply_io_dyn(client, bound, version, code, ctx, report).await
}

pub(super) async fn commit_reply_io_dyn(
    client: &mut (dyn AsyncWrite + Unpin + Send),
    bound: std::net::SocketAddr,
    version: SocksReplyVersion,
    code: SocksReplyCode,
    ctx: SocksReplyContext<'_>,
    report: &mut dyn DynReportObserver,
) -> Result<bool, SocksSessionError> {
    let reply = version.encode(code, bound);
    let ok = commit_reply_bytes_io_dyn(client, reply.as_slice(), code, ctx, report).await?;
    Ok(ok)
}

pub(super) async fn commit_reply_bytes_io_dyn(
    client: &mut (dyn AsyncWrite + Unpin + Send),
    reply_bytes: &[u8],
    code: SocksReplyCode,
    ctx: SocksReplyContext<'_>,
    report: &mut dyn DynReportObserver,
) -> Result<bool, SocksSessionError> {
    let SocksReplyContext {
        deadline,
        admitted_at,
        cancellation,
        observer,
    } = ctx;
    let mut committed = 0;
    while committed < reply_bytes.len() {
        let Some(remaining) = reply_bytes.get(committed..) else {
            break;
        };
        #[cfg(test)]
        let result = await_io(
            async {
                let limit = if code == SocksReplyCode::Succeeded {
                    observer.test_connect_reply_failure_after()
                } else {
                    None
                };
                let input = if let Some(limit) = limit {
                    if committed >= limit {
                        return Err(io::Error::from(io::ErrorKind::BrokenPipe));
                    }
                    &remaining[..remaining.len().min(limit - committed)]
                } else {
                    remaining
                };
                client.write(input).await
            },
            deadline,
            cancellation,
        )
        .await;
        #[cfg(not(test))]
        let result = await_io(client.write(remaining), deadline, cancellation).await;
        let count = match result {
            Ok(0) => return Err(SocksSessionError::ReplyWriteZero { code, committed }),
            Ok(count) => count,
            Err(AwaitIoError::Cancelled) => {
                observe_cancellation_dyn(report, observer, admitted_at);
                return Ok(false);
            }
            Err(AwaitIoError::Deadline) => {
                return Err(SocksSessionError::ReplyDeadlineExceeded { code, committed });
            }
            Err(AwaitIoError::Io(io::ErrorKind::Interrupted)) => {
                tokio::task::yield_now().await;
                continue;
            }
            Err(AwaitIoError::Io(kind)) => {
                return Err(SocksSessionError::ReplyWrite {
                    code,
                    committed,
                    kind,
                });
            }
        };
        report.dyn_counters_mut().connect_reply_partial_writes += u64::from(count < remaining.len());
        report.dyn_counters_mut().connect_reply_bytes += count as u64;
        committed += count;
    }
    let at = Instant::now();
    report.dyn_observe(
        AsyncSocksSessionEvent::ConnectReplyCommitted(code),
        at,
        admitted_at,
    );
    observer.observe(AsyncSocksSessionEvent::ConnectReplyCommitted(code), at);
    Ok(true)
}
