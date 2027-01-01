// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use tokio::io::{AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::Notify;
use weneed_config_adapter::{ConnectReplyMode, SocksInboundPlan};
use weneed_reality_server_flight::CancellationToken;
use weneed_socks_wire::{SocksReplyCode, encode_connect_reply, encode_socks4_reply};

use super::bind_handshake::{
    AwaitIoError, DynReportObserver, SocksNonConnectContext, SocksNonConnectOutcome,
    SocksReplyContext, await_io, commit_reply_io_dyn, drive_handshake_with_clock_dyn,
    serve_socks_bind_io,
};
use super::directions::{observe_cancellation, observe_cancellation_dyn};
use super::udp_associate::{serve_socks_sing_uot_io, serve_socks_udp_associate_io};
use weneed_platform_net::connection_budget::StreamBudget;
use crate::connection_policy::{EffectiveStreamTimeouts, PolicyRateLimiter};
use crate::http_proxy_inbound::InboundClientIo;
use crate::native_socks_transport::{
    NativeDispatch, NativeFrontendReport, NativeTcpDispatcher, NativeUploadReady,
};
use crate::socks_async_auth::SocksAsyncAuthHandle;
use crate::socks_async_session::{
    AsyncSocksSessionError, AsyncSocksSessionEvent, AsyncSocksSessionObserver,
};
use crate::socks_handshake::SocksReplyVersion;
use crate::{
    SocksHandshakeError, SocksHandshakeIoError, SocksRelayDirection, SocksSessionError,
    SocksSessionPolicy, TcpDispatchError,
};

#[derive(Clone, Copy, Eq, PartialEq)]
pub(super) enum PolicyStop {
    Withdrawn,
    Idle,
}

pub struct AsyncPolicyMonitor {
    pub(super) admitted: Option<crate::AdmittedPolicySession>,
    pub(super) rate_limiter: Option<Arc<PolicyRateLimiter>>,
    pub(super) timeouts: Option<EffectiveStreamTimeouts>,
    // Activity and the timer waiting for it must use the same clock.
    pub(super) started_at: tokio::time::Instant,
    pub(super) last_activity_ns: AtomicU64,
    pub(super) uplink_eof_ns: AtomicU64,
    pub(super) downlink_eof_ns: AtomicU64,
    pub(super) notify: Notify,
}

impl AsyncPolicyMonitor {
    pub(super) const EOF_NONE: u64 = u64::MAX;

    #[must_use]
    pub fn new(
        admitted: Option<crate::AdmittedPolicySession>,
        timeouts: Option<EffectiveStreamTimeouts>,
    ) -> Self {
        let rate_limiter = admitted
            .as_ref()
            .and_then(|session| session.rate_limiter().cloned());
        Self {
            admitted,
            rate_limiter,
            timeouts,
            started_at: tokio::time::Instant::now(),
            last_activity_ns: AtomicU64::new(0),
            uplink_eof_ns: AtomicU64::new(Self::EOF_NONE),
            downlink_eof_ns: AtomicU64::new(Self::EOF_NONE),
            notify: Notify::new(),
        }
    }

    pub const fn rate_limiter(&self) -> Option<&Arc<PolicyRateLimiter>> {
        self.rate_limiter.as_ref()
    }

    pub fn relay_buffer_bytes(&self) -> usize {
        self.timeouts
            .as_ref()
            .map_or(ASYNC_SOCKS_RELAY_BUFFER_BYTES, |t| t.buffer_bytes)
    }

    pub fn add_uplink_bytes(&self, bytes: u64) {
        if let Some(counters) = self.timeouts.as_ref().and_then(|t| t.live_counters.as_ref()) {
            counters.add_uplink_bytes(bytes);
        }
    }

    pub fn add_downlink_bytes(&self, bytes: u64) {
        if let Some(counters) = self.timeouts.as_ref().and_then(|t| t.live_counters.as_ref()) {
            counters.add_downlink_bytes(bytes);
        }
    }

    pub(super) fn elapsed_ns(&self) -> u64 {
        u64::try_from(self.started_at.elapsed().as_nanos())
            .unwrap_or(Self::EOF_NONE - 1)
            .min(Self::EOF_NONE - 1)
    }

    pub fn record_activity(&self) {
        // Concurrent reads can only extend the idle deadline. The existing
        // timer rereads the timestamp when it fires, so ordinary traffic need
        // not wake the relay. EOF can shorten the budget and still notifies.
        self.last_activity_ns
            .fetch_max(self.elapsed_ns(), Ordering::Release);
        if let Some(admitted) = &self.admitted {
            admitted.touch_activity();
        }
    }

    pub fn record_eof(&self, direction: SocksRelayDirection) {
        let now = self.elapsed_ns();
        match direction {
            SocksRelayDirection::Uplink => {
                let _ = self.uplink_eof_ns.compare_exchange(
                    Self::EOF_NONE,
                    now,
                    Ordering::AcqRel,
                    Ordering::Acquire,
                );
            }
            SocksRelayDirection::Downlink => {
                let _ = self.downlink_eof_ns.compare_exchange(
                    Self::EOF_NONE,
                    now,
                    Ordering::AcqRel,
                    Ordering::Acquire,
                );
            }
        }
        self.notify.notify_waiters();
    }

    /// Records a directional EOF unless an equal-or-tighter transport close/drain
    /// budget already governs the remaining half-open phase.
    pub fn record_eof_with_transport_budget(
        &self,
        direction: SocksRelayDirection,
        transport_budget: Option<Duration>,
    ) {
        if let Some(budget) = transport_budget {
            let policy_limit = self.timeouts.as_ref().and_then(|t| match direction {
                SocksRelayDirection::Downlink => t.uplink_only,
                SocksRelayDirection::Uplink => t.downlink_only,
            });
            if policy_limit.is_some_and(|limit| limit >= budget) {
                return;
            }
        }
        self.record_eof(direction);
    }

    pub async fn wait_cancelled_or_timed_out(&self) {
        self.wait_with_reader(&()).await;
    }

    pub(super) async fn wait_with_reader(&self, reader: &dyn AsyncSocksSessionObserver) -> PolicyStop {
        self.wait_for_relay(reader, || false).await
    }

    pub(super) async fn wait_for_relay(
        &self,
        reader: &dyn AsyncSocksSessionObserver,
        response_wait_owns_idle: impl Fn() -> bool,
    ) -> PolicyStop {
        loop {
            let notified = self.notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if let Some(admitted) = &self.admitted
                && admitted.is_expired_or_cancelled()
            {
                return PolicyStop::Withdrawn;
            }
            let mut next_sleep: Option<Duration> = None;
            if let Some(timeouts) = self.timeouts.as_ref() {
                let now = self.elapsed_ns();
                let mut check = |since_ns: u64, budget: Option<Duration>| {
                    if let Some(limit) = budget {
                        let limit_ns = u64::try_from(limit.as_nanos()).unwrap_or(u64::MAX);
                        let rem = limit_ns.saturating_sub(now.saturating_sub(since_ns));
                        let rem_dur = Duration::from_nanos(rem);
                        next_sleep =
                            Some(next_sleep.map_or(rem_dur, |cur: Duration| cur.min(rem_dur)));
                    }
                };
                let last_activity = self.last_activity_ns.load(Ordering::Acquire);
                check(last_activity, timeouts.conn_idle);
                let dl_eof = self.downlink_eof_ns.load(Ordering::Acquire);
                if dl_eof != Self::EOF_NONE {
                    // Refreshing post-EOF idle budget: continuing uplink activity extends the
                    // deadline while keeping the full window from the observed downlink EOF.
                    // The GET may finish after the relay noticed target EOF.
                    // Recheck ownership on wake. Only an active pending read
                    // can defer to the inbox. Stalled writes, overall idle
                    // and tighter account or route limits remain bounded.
                    let owner = reader.pending_upload_idle();
                    let since = match (owner, timeouts.uplink_only) {
                        (Some(bound), Some(limit)) if bound <= limit => now,
                        _ => dl_eof.max(last_activity),
                    };
                    check(since, timeouts.uplink_only);
                }
                let ul_eof = self.uplink_eof_ns.load(Ordering::Acquire);
                if ul_eof != Self::EOF_NONE {
                    // Refreshing post-EOF idle budget: continuing downlink activity extends the
                    // deadline while keeping the full window from the observed uplink EOF.
                    let since = if response_wait_owns_idle() {
                        now
                    } else {
                        ul_eof.max(last_activity)
                    };
                    check(since, timeouts.downlink_only);
                }
            }
            if next_sleep.is_some_and(|d| d.is_zero()) {
                return PolicyStop::Idle;
            }
            // Cap wait when half-close timers are configured without idle timeout
            // so EOF state transitions are observed promptly even without missed notifies.
            let timer_wait = if let Some(dur) = next_sleep {
                dur
            } else if self.timeouts.as_ref().is_some_and(|t| t.uplink_only.is_some() || t.downlink_only.is_some()) {
                Duration::from_millis(200)
            } else {
                Duration::from_secs(3600)
            };
            let admitted_wait = async {
                if let Some(admitted) = &self.admitted {
                    admitted.wait_cancelled_or_expired().await;
                } else {
                    std::future::pending::<()>().await;
                }
            };
            tokio::select! {
                biased;
                () = admitted_wait => return PolicyStop::Withdrawn,
                () = &mut notified => {}
                () = tokio::time::sleep(timer_wait) => {}
            }
        }
    }
}

pub const ASYNC_SOCKS_RELAY_BUFFER_BYTES: usize = 16 * 1024;
pub(super) type NativeReport<D> =
    <<D as NativeTcpDispatcher>::Session as NativeUploadReady>::Report;

pub struct HandshakeCompletion<'a, O: AsyncSocksSessionObserver + ?Sized>(pub &'a O);

impl<O: AsyncSocksSessionObserver + ?Sized> Drop for HandshakeCompletion<'_, O> {
    fn drop(&mut self) {
        self.0
            .observe(AsyncSocksSessionEvent::HandshakeFinished, Instant::now());
    }
}

/// Shared inbound plan, auth handle, admission timestamp, policy, cancellation, observer, and stream budget.
#[derive(Clone, Copy)]
pub struct SocksSessionContext<'a> {
    pub plan: &'a SocksInboundPlan,
    pub auth: Option<&'a SocksAsyncAuthHandle>,
    pub admitted_at: Instant,
    pub policy: SocksSessionPolicy,
    pub cancellation: &'a CancellationToken,
    pub observer: &'a dyn AsyncSocksSessionObserver,
    pub streams: &'a StreamBudget,
}

/// Run on the driver's shared runtime, inside the outer frontend task owner.
/// Dropping this future drops the accepted socket and transfers any native
/// session retirement to its existing driver-owned cleanup mechanism.
pub async fn serve_native_socks_session_with_options_and_netns<D>(
    client: TcpStream,
    socket_options: weneed_config_adapter::InboundSocketOptions,
    #[cfg(target_os = "linux")] physical_netns: Option<
        std::sync::Arc<weneed_platform_net::netns_runtime::LinuxNetnsHandle>,
    >,
    dispatcher: &D,
    ctx: SocksSessionContext<'_>,
) -> NativeReport<D>
where
    D: NativeTcpDispatcher + ?Sized,
{
    let local_addr = match client.local_addr() {
        Ok(addr) => addr,
        Err(error) => {
            let mut report = NativeReport::<D>::new_report();
            report.set_result(Err(SocksSessionError::LocalAddress { kind: error.kind() }.into()));
            report.finish_session_time(ctx.admitted_at.elapsed());
            return report;
        }
    };
    let peer_addr = client.peer_addr().unwrap_or(local_addr);
    let endpoint = weneed_stream_transport::proxy_protocol::InboundEndpointContext::direct_tcp(local_addr, peer_addr)
        .with_physical_socket_options(socket_options)
        .with_brutal_tcp(&client);
    #[cfg(target_os = "linux")]
    let endpoint = endpoint.with_physical_netns(physical_netns);
    serve_native_socks_io(
        InboundClientIo::from_plain_with_context(client, Vec::new(), endpoint),
        dispatcher,
        ctx,
    )
    .await
}

pub async fn serve_native_socks_io<D>(
    client: InboundClientIo,
    dispatcher: &D,
    ctx: SocksSessionContext<'_>,
) -> NativeReport<D>
where
    D: NativeTcpDispatcher + ?Sized,
{
    let mut report = NativeReport::<D>::new_report();
    let result = run_session_io::<D::Session>(client, &dispatcher, ctx, &mut report).await;
    if result.as_ref().is_ok_and(NativeReport::<D>::is_cancelled) {
        observe_cancellation(&mut report, ctx.observer, ctx.admitted_at);
    }
    report.set_result(result);
    report.finish_session_time(ctx.admitted_at.elapsed());
    report
}

struct SocksConnectSniffSource<'a, R: NativeFrontendReport> {
    client: &'a mut InboundClientIo,
    initial_payload: &'a mut Vec<u8>,
    replied: &'a mut bool,
    reply_error: &'a mut Option<AsyncSocksSessionError>,
    local_addr: SocketAddr,
    reply_version: SocksReplyVersion,
    deadline: Instant,
    admitted_at: Instant,
    observer: &'a dyn AsyncSocksSessionObserver,
    report: &'a mut R,
}

impl<R: NativeFrontendReport> crate::native_socks_transport::TcpSniffSource
    for SocksConnectSniffSource<'_, R>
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
            if already_sniffed
                || cancellation.is_cancelled()
                || plan.protocols.is_empty()
                || !plan.protocols.has_any_tcp()
            {
                return Ok(None);
            }
            if !*self.replied {
                match commit_reply_io_dyn(
                    self.client,
                    self.local_addr,
                    self.reply_version,
                    SocksReplyCode::Succeeded,
                    SocksReplyContext {
                        deadline: self.deadline,
                        admitted_at: self.admitted_at,
                        cancellation,
                        observer: self.observer,
                    },
                    self.report,
                )
                .await
                {
                    Ok(true) => *self.replied = true,
                    Ok(false) => return Err(TcpDispatchError::Cancelled),
                    Err(err) => {
                        *self.reply_error = Some(err.into());
                        return Err(TcpDispatchError::SessionPreparation {
                            kind: io::ErrorKind::BrokenPipe,
                        });
                    }
                }
            }
            if !self.initial_payload.is_empty() {
                self.client.prepend_prefix(self.initial_payload);
                self.initial_payload.clear();
            }
            let (bytes, res) = crate::sniffer::sniff_tcp_stream_ref(
                self.client,
                dst_port,
                plan,
                capture_http_attrs,
                already_sniffed,
                cancellation,
            )
            .await;
            self.client.prepend_prefix(&bytes);
            if cancellation.is_cancelled() {
                return Err(TcpDispatchError::Cancelled);
            }
            Ok(res)
        })
    }
}

#[allow(
    clippy::too_many_lines,
    reason = "One linear handshake/dispatch/reply transaction shares the admitted owner"
)]
pub(super) async fn run_session_io<S>(
    mut socket: InboundClientIo,
    dispatcher: &dyn NativeTcpDispatcher<Session = S>,
    ctx: SocksSessionContext<'_>,
    report: &mut S::Report,
) -> Result<<S::Report as NativeFrontendReport>::End, AsyncSocksSessionError>
where
    S: NativeUploadReady,
{
    let SocksSessionContext {
        plan,
        auth,
        admitted_at,
        policy,
        cancellation,
        observer,
        streams,
    } = ctx;
    let inbound_identity = plan.inbound().cloned();
    let inbound_tag = inbound_identity.as_ref().map(|id| id.tag());
    let inbound_protocol = inbound_identity.as_ref().map(|id| id.protocol());
    let local_addr = socket.socket_local_addr();
    let verified_client = socket.verified_client();
    let peer_ip = socket.verified_client_ip();
    let endpoint_ctx = socket.endpoint().clone();
    let auth_exempt = plan.skips_auth(peer_ip);
    let client = &mut socket;
    let handshake_completion = HandshakeCompletion(observer);
    let auth = if auth_exempt { None } else { auth };
    let hs_policy = dispatcher
        .inbound_handshake_timeout(inbound_tag)
        .and_then(|timeout| crate::SocksHandshakePolicy::new(timeout, policy.handshake().poll_interval()).ok())
        .unwrap_or_else(|| policy.handshake());
    let deadline = admitted_at
        .checked_add(policy.establishment_timeout().max(hs_policy.timeout()))
        .ok_or(SocksSessionError::EstablishmentDeadlineOverflow)?;
    let handshake_deadline = admitted_at
        .checked_add(hs_policy.timeout())
        .ok_or(SocksSessionError::Handshake(
            SocksHandshakeIoError::DeadlineOverflow,
        ))?;
    let reply_ctx = SocksReplyContext {
        deadline,
        admitted_at,
        cancellation,
        observer,
    };
    let handshake = drive_handshake_with_clock_dyn(
        client,
        plan,
        auth_exempt,
        auth,
        reply_ctx.with_deadline(handshake_deadline),
        report,
        dispatcher.ntp_clock(),
    )
    .await;
    drop(handshake_completion);
    report.observe(
        AsyncSocksSessionEvent::HandshakeFinished,
        Instant::now(),
        admitted_at,
    );
    let mut pending = match handshake {
        Ok(pending) => pending.with_endpoint_context(endpoint_ctx),
        Err(AsyncSocksSessionError::Session(SocksSessionError::Handshake(
            SocksHandshakeIoError::Cancelled,
        ))) => {
            observe_cancellation(report, observer, admitted_at);
            return Ok(S::Report::cancelled());
        }
        Err(error) => {
            if let AsyncSocksSessionError::Session(SocksSessionError::Handshake(
                SocksHandshakeIoError::Machine(SocksHandshakeError::ConnectRejected {
                    reply, ..
                }),
            )) = error
                && !commit_reply_io_dyn(
                    client,
                    local_addr,
                    SocksReplyVersion::V5,
                    reply,
                    reply_ctx,
                    report,
                )
                .await?
            {
                return Ok(S::Report::cancelled());
            }
            return Err(error);
        }
    };
    let reply_version = pending.reply_version();
    report.counters_mut().pipeline_bytes = pending.initial_payload().len();
    let sing_uot_version = match pending.host() {
        crate::SocksConnectHost::Domain(dom) => {
            crate::socks_handshake::sing_uot_version_for_host_bytes(dom)
        }
        crate::SocksConnectHost::Ip(_) => None,
    };
    if sing_uot_version.is_some()
        && (!plan.udp_relay() || !plan.versions().v5 || reply_version != SocksReplyVersion::V5)
    {
        return if commit_reply_io_dyn(
            client,
            local_addr,
            reply_version,
            SocksReplyCode::ConnectionNotAllowed,
            reply_ctx,
            report,
        )
        .await?
        {
            Ok(S::Report::blocked())
        } else {
            Ok(S::Report::cancelled())
        };
    }
    // This check happens only after the common decoder authenticated and
    // validated the entire CONNECT. No dispatcher or outbound has run yet.
    if !pending.is_bind()
        && !pending.is_udp_associate()
        && sing_uot_version.is_none()
        && !dispatcher.accepts_target(pending.host())
    {
        return if commit_reply_io_dyn(
            client,
            local_addr,
            reply_version,
            SocksReplyCode::AddressTypeNotSupported,
            reply_ctx,
            report,
        )
        .await?
        {
            Ok(S::Report::address_rejected())
        } else {
            Ok(S::Report::cancelled())
        };
    }
    let authed_username: Option<Box<str>> = (!auth_exempt)
        .then(|| pending.authenticated_username())
        .flatten()
        .map(Into::into);
    let account = authed_username
        .as_deref()
        .and_then(|username| plan.account_control(username).map(|ctrl| (username, ctrl)));
    let user_policy_name = account
        .as_ref()
        .and_then(|(_, ctrl)| ctrl.policy.as_deref())
        .map(ToOwned::to_owned);
    let account_ref = account.as_ref().map(|(username, ctrl)| (*username, ctrl));
    let Ok(admitted_policy) = dispatcher.admit_socks_policy(inbound_tag, account_ref, peer_ip)
    else {
        return if commit_reply_io_dyn(
            client,
            local_addr,
            reply_version,
            SocksReplyCode::ConnectionNotAllowed,
            reply_ctx,
            report,
        )
        .await?
        {
            Ok(S::Report::blocked())
        } else {
            Ok(S::Report::cancelled())
        };
    };
    if pending.is_bind() {
        return Box::pin(serve_socks_bind_io(
            socket,
            pending,
            plan.bind(),
            SocksNonConnectContext {
                local_addr,
                dispatcher: &dispatcher,
                inbound_tag,
                inbound_protocol,
                authed_username: authed_username.as_deref(),
                user_policy_name: user_policy_name.as_deref(),
                admitted_policy,
                reply: reply_ctx,
                streams,
            },
            report,
        ))
        .await
        .map(SocksNonConnectOutcome::into_end::<S::Report>);
    }
    if pending.is_udp_associate() {
        return Box::pin(serve_socks_udp_associate_io(
            socket,
            pending,
            plan,
            SocksNonConnectContext {
                local_addr,
                dispatcher: &dispatcher,
                inbound_tag,
                inbound_protocol,
                authed_username: authed_username.as_deref(),
                user_policy_name: user_policy_name.as_deref(),
                admitted_policy,
                reply: reply_ctx,
                streams,
            },
            report,
        ))
        .await
        .map(SocksNonConnectOutcome::into_end::<S::Report>);
    }
    if let Some(uot_ver) = sing_uot_version {
        return Box::pin(serve_socks_sing_uot_io(
            socket,
            pending,
            uot_ver == 2,
            plan,
            SocksNonConnectContext {
                local_addr,
                dispatcher: &dispatcher,
                inbound_tag,
                inbound_protocol,
                authed_username: authed_username.as_deref(),
                user_policy_name: user_policy_name.as_deref(),
                admitted_policy,
                reply: reply_ctx,
                streams,
            },
            report,
        ))
        .await
        .map(SocksNonConnectOutcome::into_end::<S::Report>);
    }
    let mut replied = false;
    let mut precheck_hijack = None;
    if plan.connect_reply() == ConnectReplyMode::OnRoute {
        match dispatcher.precheck_static_route(&pending, verified_client, deadline, cancellation).await {
            Ok(()) => {
                if !commit_reply_io_dyn(
                    client,
                    local_addr,
                    reply_version,
                    SocksReplyCode::Succeeded,
                    reply_ctx,
                    report,
                )
                .await?
                {
                    return Ok(S::Report::cancelled());
                }
                replied = true;
            }
            Err(TcpDispatchError::RouteRejected) => {
                return if commit_reply_io_dyn(
                    client,
                    local_addr,
                    reply_version,
                    SocksReplyCode::ConnectionNotAllowed,
                    reply_ctx,
                    report,
                )
                .await?
                {
                    Ok(S::Report::blocked())
                } else {
                    Ok(S::Report::cancelled())
                };
            }
            Err(TcpDispatchError::RouteDropped) => {
                return Ok(S::Report::blocked());
            }
            Err(TcpDispatchError::DnsIntercept) => {
                if let Some(hijack) = dispatcher.dns_hijack() {
                    if !commit_reply_io_dyn(
                        client,
                        local_addr,
                        reply_version,
                        SocksReplyCode::Succeeded,
                        reply_ctx,
                        report,
                    )
                    .await?
                    {
                        return Ok(S::Report::cancelled());
                    }
                    replied = true;
                    precheck_hijack = Some(hijack);
                } else {
                    return if commit_reply_io_dyn(
                        client,
                        local_addr,
                        reply_version,
                        TcpDispatchError::DnsIntercept.socks_reply(),
                        reply_ctx,
                        report,
                    )
                    .await?
                    {
                        Err(SocksSessionError::Dispatch(TcpDispatchError::DnsIntercept).into())
                    } else {
                        Ok(S::Report::cancelled())
                    };
                }
            }
            Err(error) => {
                return if commit_reply_io_dyn(
                    client,
                    local_addr,
                    reply_version,
                    error.socks_reply(),
                    reply_ctx,
                    report,
                )
                .await?
                {
                    Err(SocksSessionError::Dispatch(error).into())
                } else {
                    Ok(S::Report::cancelled())
                };
            }
        }
    }
    let mut initial_payload = pending.take_initial_payload();
    if let Some(hijack) = precheck_hijack {
        let identity = pending.inbound().cloned().unwrap_or_else(|| {
            Arc::new(weneed_routing_core::InboundIdentity::new(
                inbound_tag.unwrap_or("socks"),
                inbound_protocol.unwrap_or(weneed_routing_core::InboundProtocol::Socks),
            ))
        });
        let dns = hijack
            .for_inbound(identity)
            .map_err(|_| SocksSessionError::Dispatch(TcpDispatchError::Internal))?;
        if !initial_payload.is_empty() {
            client.prepend_prefix(&initial_payload);
            initial_payload.clear();
        }
        let source_rewritten = client.endpoint().is_source_rewritten();
        return match dns
            .serve_tcp_with_source_and_rewrite(
                verified_client,
                Some(pending.port()),
                client,
                cancellation,
                None,
                source_rewritten,
            )
            .await
        {
            Ok(()) => Ok(S::Report::completed()),
            Err(_) if cancellation.is_cancelled() => {
                observe_cancellation(report, observer, admitted_at);
                Ok(S::Report::cancelled())
            }
            Err(_) => Err(SocksSessionError::Dispatch(TcpDispatchError::DnsIntercept).into()),
        };
    }

    let stream_permit = streams.reserve();
    let mut sniff_reply_error: Option<AsyncSocksSessionError> = None;
    let outcome = if stream_permit.is_ok() {
        let mut sniff_source = SocksConnectSniffSource {
            client,
            initial_payload: &mut initial_payload,
            replied: &mut replied,
            reply_error: &mut sniff_reply_error,
            local_addr,
            reply_version,
            deadline,
            admitted_at,
            observer,
            report,
        };
        tokio::select! {
            biased;
            () = cancellation.cancelled() => Err(TcpDispatchError::Cancelled),
            () = tokio::time::sleep_until(deadline.into()) => Err(TcpDispatchError::DeadlineExceeded),
            result = dispatcher.dispatch_tcp(crate::native_socks_transport::TcpDispatchRequest {
                pending: &pending,
                session_id: observer.core_session_id(),
                deadline,
                cancel: cancellation,
                scope: None,
                source: verified_client,
                sniff_source: Some(&mut sniff_source),
                report_route_drop: true,
            }) => result,
        }
    } else {
        Err(TcpDispatchError::LogicalStreamLimit)
    };
    if let Some(reply_err) = sniff_reply_error {
        return Err(reply_err);
    }
    let outcome = match outcome {
        Ok(outcome) => outcome,
        Err(TcpDispatchError::Cancelled) if cancellation.is_cancelled() => {
            observe_cancellation(report, observer, admitted_at);
            return Ok(S::Report::cancelled());
        }
        Err(TcpDispatchError::RouteDropped) => {
            return Ok(S::Report::blocked());
        }
        Err(TcpDispatchError::DnsIntercept) => {
            let Some(hijack) = dispatcher.dns_hijack() else {
                if replied {
                    return Err(SocksSessionError::Dispatch(TcpDispatchError::DnsIntercept).into());
                }
                return if commit_reply_io_dyn(
                    client,
                    local_addr,
                    reply_version,
                    TcpDispatchError::DnsIntercept.socks_reply(),
                    reply_ctx,
                    report,
                )
                .await?
                {
                    Err(SocksSessionError::Dispatch(TcpDispatchError::DnsIntercept).into())
                } else {
                    Ok(S::Report::cancelled())
                };
            };
            if !replied
                && !commit_reply_io_dyn(
                    client,
                    local_addr,
                    reply_version,
                    SocksReplyCode::Succeeded,
                    reply_ctx,
                    report,
                )
                .await?
            {
                return Ok(S::Report::cancelled());
            }
            let identity = pending.inbound().cloned().unwrap_or_else(|| {
                Arc::new(weneed_routing_core::InboundIdentity::new(
                    inbound_tag.unwrap_or("socks"),
                    inbound_protocol.unwrap_or(weneed_routing_core::InboundProtocol::Socks),
                ))
            });
            let dns = hijack
                .for_inbound(identity)
                .map_err(|_| SocksSessionError::Dispatch(TcpDispatchError::Internal))?;
            if !initial_payload.is_empty() {
                client.prepend_prefix(&initial_payload);
                initial_payload.clear();
            }
            let source_rewritten = client.endpoint().is_source_rewritten();
            return match dns
                .serve_tcp_with_source_and_rewrite(
                    verified_client,
                    Some(pending.port()),
                    client,
                    cancellation,
                    None,
                    source_rewritten,
                )
                .await
            {
                Ok(()) => Ok(S::Report::completed()),
                Err(_) if cancellation.is_cancelled() => {
                    observe_cancellation(report, observer, admitted_at);
                    Ok(S::Report::cancelled())
                }
                Err(_) => Err(SocksSessionError::Dispatch(TcpDispatchError::DnsIntercept).into()),
            };
        }
        Err(error) => {
            if replied {
                return Err(SocksSessionError::Dispatch(error).into());
            }
            return if commit_reply_io_dyn(
                client,
                local_addr,
                reply_version,
                error.socks_reply(),
                reply_ctx,
                report,
            )
            .await?
            {
                Err(SocksSessionError::Dispatch(error).into())
            } else {
                Ok(S::Report::cancelled())
            };
        }
    };
    match outcome {
        NativeDispatch::Blocked => {
            if replied {
                return Ok(S::Report::blocked());
            }
            if commit_reply_io_dyn(
                client,
                local_addr,
                reply_version,
                SocksReplyCode::ConnectionNotAllowed,
                reply_ctx,
                report,
            )
            .await?
            {
                Ok(S::Report::blocked())
            } else {
                Ok(S::Report::cancelled())
            }
        }
        NativeDispatch::UploadReady(session) => {
            let at = Instant::now();
            report.observe(AsyncSocksSessionEvent::UploadReady, at, admitted_at);
            observer.observe(AsyncSocksSessionEvent::UploadReady, at);
            let selected_outbound = session.selected_outbound_index();
            let stream_timeouts = dispatcher
                .effective_stream_timeouts(
                    inbound_tag,
                    user_policy_name.as_deref(),
                    selected_outbound,
                )
                .map(|timeouts| {
                    timeouts.with_live_counters(dispatcher.live_conn_counters(observer.core_session_id()))
                });
            let session = session.with_policy_guard(admitted_policy, stream_timeouts);
            let res = session
                .serve_ready_io(
                    socket,
                    initial_payload,
                    reply_version,
                    replied,
                    deadline,
                    admitted_at,
                    policy.relay_poll_interval(),
                    cancellation,
                    observer,
                    report,
                )
                .await
                .map_err(Into::into);
            if let Some(stats) = dispatcher.stats_collector() {
                let outbound_tag = selected_outbound.and_then(|idx| dispatcher.outbound_tag(idx));
                let account_id = authed_username.as_deref().map(|u| {
                    crate::stats_hooks::stats_user_for_inbound(inbound_protocol, u).account_id()
                });
                let counters = report.counters_mut();
                stats.record_bytes(
                    inbound_tag,
                    outbound_tag,
                    account_id.as_deref(),
                    counters.uplink.committed_bytes,
                    counters.downlink.committed_bytes,
                );
            }
            res
        }
    }
}

pub(super) async fn send_bind_reply_io_dyn(
    client: &mut (dyn AsyncWrite + Unpin + Send),
    version: SocksReplyVersion,
    granted: bool,
    v5_code: SocksReplyCode,
    bound: SocketAddr,
    ctx: SocksReplyContext<'_>,
    report: &mut dyn DynReportObserver,
) -> Result<bool, SocksSessionError> {
    let SocksReplyContext {
        deadline,
        admitted_at,
        cancellation,
        observer,
    } = ctx;
    let v4_buf;
    let mut v5_buf = None;
    let slice: &[u8] = match version {
        SocksReplyVersion::V4 => {
            let v4_ip = match bound.ip().to_canonical() {
                IpAddr::V4(ip) => ip,
                IpAddr::V6(_) => Ipv4Addr::UNSPECIFIED,
            };
            v4_buf = encode_socks4_reply(granted, bound.port(), v4_ip);
            &v4_buf
        }
        SocksReplyVersion::V5 => {
            let reply = encode_connect_reply(v5_code, bound);
            let inserted = v5_buf.insert(reply);
            inserted.as_slice()
        }
    };
    let mut committed = 0;
    while committed < slice.len() {
        let Some(remaining) = slice.get(committed..) else {
            break;
        };
        let count = match await_io(client.write(remaining), deadline, cancellation).await {
            Ok(0) => {
                return Err(SocksSessionError::ReplyWriteZero {
                    code: v5_code,
                    committed,
                });
            }
            Ok(n) => n,
            Err(AwaitIoError::Cancelled) => {
                observe_cancellation_dyn(report, observer, admitted_at);
                return Ok(false);
            }
            Err(AwaitIoError::Deadline) => {
                return Err(SocksSessionError::ReplyDeadlineExceeded {
                    code: v5_code,
                    committed,
                });
            }
            Err(AwaitIoError::Io(io::ErrorKind::Interrupted)) => {
                tokio::task::yield_now().await;
                continue;
            }
            Err(AwaitIoError::Io(kind)) => {
                return Err(SocksSessionError::ReplyWrite {
                    code: v5_code,
                    committed,
                    kind,
                });
            }
        };
        committed += count;
    }
    match await_io(client.flush(), deadline, cancellation).await {
        Ok(()) => {
            if version == SocksReplyVersion::V5 {
                let at = Instant::now();
                observer.observe(AsyncSocksSessionEvent::ConnectReplyCommitted(v5_code), at);
                report.dyn_observe(
                    AsyncSocksSessionEvent::ConnectReplyCommitted(v5_code),
                    at,
                    admitted_at,
                );
            }
            Ok(true)
        }
        Err(AwaitIoError::Cancelled) => {
            observe_cancellation_dyn(report, observer, admitted_at);
            Ok(false)
        }
        Err(AwaitIoError::Deadline) => Err(SocksSessionError::ReplyDeadlineExceeded {
            code: v5_code,
            committed: slice.len(),
        }),
        Err(AwaitIoError::Io(kind)) => Err(SocksSessionError::ReplyWrite {
            code: v5_code,
            committed: slice.len(),
            kind,
        }),
    }
}

