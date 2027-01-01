// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Native `protocol: "direct"` raw TCP/UDP port-forwarding and injected stream inbound.

use std::collections::BTreeMap;
#[cfg(feature = "udp-relay")]
use std::collections::HashMap;
#[cfg(feature = "udp-relay")]
use std::io;
use std::net::{IpAddr, Ipv4Addr};
#[cfg(feature = "udp-relay")]
use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
#[cfg(feature = "udp-relay")]
use std::sync::Mutex;
#[cfg(feature = "udp-relay")]
use std::time::Duration;
use std::time::Instant;

#[cfg(feature = "udp-relay")]
use tokio::sync::mpsc;
#[cfg(feature = "udp-relay")]
use tokio::task::JoinSet;
use weneed_config_adapter::{AddressPlan, DirectInboundPlan, DirectTarget};
#[cfg(feature = "udp-relay")]
use weneed_config_adapter::InboundAccessControl;
use weneed_reality_server_flight::CancellationToken;
#[cfg(feature = "udp-relay")]
use weneed_routing_core::{Destination, DomainName, Host, Network};
use weneed_routing_core::{InboundIdentity, InboundProtocol};

use weneed_platform_net::connection_budget::StreamBudget;
use crate::http_proxy_inbound::InboundClientIo;
use crate::native_socks_transport::{
    NativeDispatch, NativeFrontendReport, NativeTcpDispatcher, NativeUploadReady,
};
use crate::socks_async_session::{
    AsyncSocksSessionError, AsyncSocksSessionEvent, AsyncSocksSessionObserver,
};
use crate::socks_handshake::{PendingSocksConnect, SocksReplyVersion};
#[cfg(feature = "udp-relay")]
use crate::stats_hooks::DynStatsCollector;
#[cfg(feature = "udp-relay")]
use crate::udp_hooks::{UdpDispatcher, UdpDispatchError};
#[cfg(feature = "udp-relay")]
use crate::PolicyEnforcer;
use crate::{SocksConnectHost, SocksSessionError, SocksSessionPolicy, TcpDispatchError};

#[cfg(feature = "udp-relay")]
const MAX_DIRECT_UDP_SESSIONS: usize = 1024;
#[cfg(feature = "udp-relay")]
const DIRECT_UDP_CHANNEL_CAPACITY: usize = 64;

/// Prepared runtime state for one `protocol: "direct"` inbound handler.
pub struct PreparedDirectInbound {
    identity: Arc<InboundIdentity>,
    plan: DirectInboundPlan,
    #[cfg(feature = "udp-relay")]
    policy_profile: Option<Box<str>>,
    override_targets_rr: AtomicUsize,
    port_map_rr: BTreeMap<u16, AtomicUsize>,
    dns_hijack: Option<weneed_dns::tun_dns::SocketDnsHijack>,
}

impl PreparedDirectInbound {
    #[must_use]
    pub fn new(
        tag: &str,
        plan: DirectInboundPlan,
        policy_profile: Option<Box<str>>,
    ) -> Self {
        let port_map_rr = plan
            .port_map()
            .keys()
            .map(|&port| (port, AtomicUsize::new(0)))
            .collect();
        #[cfg(not(feature = "udp-relay"))]
        drop(policy_profile);
        Self {
            identity: Arc::new(InboundIdentity::new(tag, InboundProtocol::Direct)),
            plan,
            #[cfg(feature = "udp-relay")]
            policy_profile,
            override_targets_rr: AtomicUsize::new(0),
            port_map_rr,
            dns_hijack: None,
        }
    }

    #[must_use]
    pub fn with_dns_hijack(
        mut self,
        hijack: Option<weneed_dns::tun_dns::SocketDnsHijack>,
    ) -> Self {
        self.dns_hijack = hijack;
        self
    }

    pub fn identity(&self) -> &Arc<InboundIdentity> {
        &self.identity
    }

    #[must_use]
    pub const fn udp_timeout_secs(&self) -> Option<u64> {
        self.plan.udp_timeout_secs()
    }

    /// Selects target for traffic arriving on this `direct` inbound's own physical listener.
    pub fn select_own_listener_target(
        &self,
        socket_local_port: u16,
    ) -> (SocksConnectHost, u16, bool) {
        let override_targets = self.plan.override_targets();
        if !override_targets.is_empty()
            && let Some(target) = override_targets
                .get(self.override_targets_rr.fetch_add(1, Ordering::Relaxed) % override_targets.len())
        {
            return target_to_connect_host(target);
        }
        if let Some(targets) = self.plan.port_map().get(&socket_local_port)
            && !targets.is_empty()
            && let Some(counter) = self.port_map_rr.get(&socket_local_port)
            && let Some(target) = targets.get(counter.fetch_add(1, Ordering::Relaxed) % targets.len())
        {
            return target_to_connect_host(target);
        }
        let (host, unassigned_host) = match self.plan.override_address() {
            Some(address) => (address_plan_to_connect_host(address), false),
            None => (SocksConnectHost::Ip(IpAddr::V4(Ipv4Addr::UNSPECIFIED)), true),
        };
        let port = self.plan.override_port().unwrap_or(socket_local_port);
        (host, port, unassigned_host)
    }

    /// Selects target for traffic injected from an upstream `detour` or `sniRouter`.
    /// Never consults `portMap` and never defaults port to `socket_local_port`.
    /// When `overrideAddress`/`overridePort`/`overrideTargets` are not specified, preserves `outer_target`.
    pub fn select_injected_target(
        &self,
        outer_target: Option<(&SocksConnectHost, u16)>,
    ) -> (SocksConnectHost, u16, bool) {
        let override_targets = self.plan.override_targets();
        if !override_targets.is_empty()
            && let Some(target) = override_targets
                .get(self.override_targets_rr.fetch_add(1, Ordering::Relaxed) % override_targets.len())
        {
            return target_to_connect_host(target);
        }
        let (host, unassigned_host) = match self.plan.override_address() {
            Some(address) => (address_plan_to_connect_host(address), false),
            None => match outer_target {
                Some((outer_host, _)) => (outer_host.clone(), false),
                None => (SocksConnectHost::Ip(IpAddr::V4(Ipv4Addr::UNSPECIFIED)), true),
            },
        };
        let port = self
            .plan
            .override_port()
            .or_else(|| outer_target.map(|(_, p)| p))
            .unwrap_or(0);
        (host, port, unassigned_host)
    }

    #[cfg(feature = "udp-relay")]
    fn effective_udp_idle_timeout(&self, policy_enforcer: &PolicyEnforcer) -> Option<Duration> {
        match self.plan.udp_timeout_secs() {
            Some(0) => None,
            Some(secs) => Some(Duration::from_secs(secs)),
            None => {
                let merged = policy_enforcer.plan().merge_session_policy(
                    self.policy_profile.as_deref(),
                    None,
                    None,
                );
                (merged.udp_idle_timeout_secs > 0)
                    .then(|| Duration::from_secs(merged.udp_idle_timeout_secs))
            }
        }
    }
}

fn address_plan_to_connect_host(address: &AddressPlan) -> SocksConnectHost {
    match address {
        AddressPlan::Ip(ip) => SocksConnectHost::Ip(*ip),
        AddressPlan::Domain(domain) => {
            SocksConnectHost::Domain(domain.as_bytes().to_vec().into_boxed_slice())
        }
    }
}

fn target_to_connect_host(target: &DirectTarget) -> (SocksConnectHost, u16, bool) {
    (address_plan_to_connect_host(&target.host), target.port, false)
}

#[cfg(feature = "udp-relay")]
fn connect_host_to_destination(
    host: SocksConnectHost,
    port: u16,
) -> Result<Destination, TcpDispatchError> {
    let routed_host = match host {
        SocksConnectHost::Ip(ip) => Host::Ip(ip),
        SocksConnectHost::Domain(bytes) => {
            let text = std::str::from_utf8(&bytes).map_err(|_| TcpDispatchError::InvalidDestination)?;
            let domain = DomainName::new(text.to_owned())
                .map_err(|_| TcpDispatchError::InvalidDestination)?;
            Host::Domain(domain)
        }
    };
    Ok(Destination::new(Network::Udp, routed_host, port))
}

struct HandshakeDropGuard<'a, O: AsyncSocksSessionObserver + ?Sized>(&'a O);

impl<O: AsyncSocksSessionObserver + ?Sized> Drop for HandshakeDropGuard<'_, O> {
    fn drop(&mut self) {
        self.0
            .observe(AsyncSocksSessionEvent::HandshakeFinished, Instant::now());
    }
}

fn observe_cancellation<P: NativeFrontendReport, O: AsyncSocksSessionObserver + ?Sized>(
    report: &mut P,
    observer: &O,
    admitted_at: Instant,
) {
    let at = Instant::now();
    observer.observe(AsyncSocksSessionEvent::CancellationObserved, at);
    report.observe(AsyncSocksSessionEvent::CancellationObserved, at, admitted_at);
}

#[allow(
    clippy::too_many_arguments,
    reason = "Public direct TCP inbound entry point passes dispatcher, policy, cancellation, observer, and budget handles"
)]
pub async fn serve_direct_tcp_io<D, O>(
    client: InboundClientIo,
    direct: &PreparedDirectInbound,
    from_own_listener: bool,
    dispatcher: &D,
    admitted_at: Instant,
    policy: SocksSessionPolicy,
    cancellation: &CancellationToken,
    observer: &O,
    streams: &StreamBudget,
) -> <D::Session as NativeUploadReady>::Report
where
    D: NativeTcpDispatcher + ?Sized,
    O: AsyncSocksSessionObserver + ?Sized,
{
    let mut report = <D::Session as NativeUploadReady>::Report::new_report();
    let result = Box::pin(run_direct_tcp_session(
        client,
        direct,
        from_own_listener,
        dispatcher,
        admitted_at,
        policy,
        cancellation,
        observer,
        streams,
        &mut report,
    ))
    .await;
    report.set_result(result);
    report.finish_session_time(admitted_at.elapsed());
    report
}

#[allow(
    clippy::too_many_arguments,
    clippy::too_many_lines,
    reason = "Direct TCP session keeps target selection, static-route precheck, DNS hijack, dispatch, and relay accounting linear"
)]
async fn run_direct_tcp_session<D, O>(
    mut client: InboundClientIo,
    direct: &PreparedDirectInbound,
    from_own_listener: bool,
    dispatcher: &D,
    admitted_at: Instant,
    policy: SocksSessionPolicy,
    cancellation: &CancellationToken,
    observer: &O,
    streams: &StreamBudget,
    report: &mut <D::Session as NativeUploadReady>::Report,
) -> Result<<<D::Session as NativeUploadReady>::Report as NativeFrontendReport>::End, AsyncSocksSessionError>
where
    D: NativeTcpDispatcher + ?Sized,
    O: AsyncSocksSessionObserver + ?Sized,
{
    type ReportOf<D> = <D as NativeTcpDispatcher>::Session;
    let handshake_guard = HandshakeDropGuard(observer);
    if cancellation.is_cancelled() {
        drop(handshake_guard);
        observe_cancellation(report, observer, admitted_at);
        return Ok(<<ReportOf<D> as NativeUploadReady>::Report as NativeFrontendReport>::cancelled());
    }
    let inbound_tag = Some(direct.identity.tag());
    let socket_local = client.socket_local_addr();
    let verified_client = client.verified_client();
    let peer_ip = client.verified_client_ip();
    let (host, port, unassigned_host) = if from_own_listener {
        direct.select_own_listener_target(socket_local.port())
    } else {
        let outer = client
            .endpoint()
            .outer_target
            .as_ref()
            .map(|(h, p, _)| (h, *p));
        direct.select_injected_target(outer)
    };
    let endpoint_ctx = client.endpoint().clone();
    let mut pending = PendingSocksConnect::for_direct_inbound(
        host,
        port,
        Vec::new(),
        Some(Arc::clone(direct.identity())),
        unassigned_host,
    )
    .with_endpoint_context(endpoint_ctx);
    if unassigned_host {
        pending = pending.with_high_trust_domain(false);
    }
    drop(handshake_guard);
    report.observe(
        AsyncSocksSessionEvent::HandshakeFinished,
        Instant::now(),
        admitted_at,
    );
    if !dispatcher.accepts_target(pending.host()) {
        return Ok(<<ReportOf<D> as NativeUploadReady>::Report as NativeFrontendReport>::address_rejected());
    }
    let Ok(admitted_policy) = dispatcher.admit_socks_policy(inbound_tag, None, peer_ip) else {
        return Ok(<<ReportOf<D> as NativeUploadReady>::Report as NativeFrontendReport>::blocked());
    };
    let mut precheck_hijack = None;
    let hs_timeout = dispatcher
        .inbound_handshake_timeout(inbound_tag)
        .unwrap_or_else(|| policy.handshake().timeout());
    let deadline = admitted_at
        .checked_add(policy.establishment_timeout().max(hs_timeout))
        .ok_or(SocksSessionError::EstablishmentDeadlineOverflow)?;
    match dispatcher.precheck_static_route(&pending, verified_client, deadline, cancellation).await {
        Ok(()) => {}
        Err(TcpDispatchError::RouteRejected) => {
            client.reset_tcp_with_linger();
            return Ok(<<ReportOf<D> as NativeUploadReady>::Report as NativeFrontendReport>::blocked());
        }
        Err(TcpDispatchError::RouteDropped) => {
            return Ok(<<ReportOf<D> as NativeUploadReady>::Report as NativeFrontendReport>::blocked());
        }
        Err(TcpDispatchError::DnsIntercept) if direct.dns_hijack.is_some() => {
            precheck_hijack = direct.dns_hijack.as_ref();
        }
        Err(error) => return Err(SocksSessionError::Dispatch(error).into()),
    }
    if let Some(hijack) = precheck_hijack {
        let dns = hijack
            .for_inbound(Arc::clone(&direct.identity))
            .map_err(|_| SocksSessionError::Dispatch(TcpDispatchError::Internal))?;
        let source_rewritten = client.endpoint().is_source_rewritten();
        let mut stream = client;
        return match dns
            .serve_tcp_with_source_and_rewrite(
                verified_client,
                Some(port),
                &mut stream,
                cancellation,
                None,
                source_rewritten,
            )
            .await
        {
            Ok(()) => Ok(<<ReportOf<D> as NativeUploadReady>::Report as NativeFrontendReport>::completed()),
            Err(_) if cancellation.is_cancelled() => {
                observe_cancellation(report, observer, admitted_at);
                Ok(<<ReportOf<D> as NativeUploadReady>::Report as NativeFrontendReport>::cancelled())
            }
            Err(_) => Err(SocksSessionError::Dispatch(TcpDispatchError::DnsIntercept).into()),
        };
    }
    let _stream_permit = streams
        .reserve()
        .map_err(|_| SocksSessionError::Dispatch(TcpDispatchError::LogicalStreamLimit))?;
    let outcome = {
        let mut sniff_source =
            crate::native_socks_transport::InboundIoSniffSource(&mut client);
        tokio::select! {
            biased;
            () = cancellation.cancelled() => Err(TcpDispatchError::Cancelled),
            () = tokio::time::sleep_until(deadline.into()) => Err(TcpDispatchError::DeadlineExceeded),
            res = dispatcher.dispatch_tcp(crate::native_socks_transport::TcpDispatchRequest {
                pending: &pending,
                session_id: observer.core_session_id(),
                deadline,
                cancel: cancellation,
                scope: None,
                source: verified_client,
                sniff_source: Some(&mut sniff_source),
                report_route_drop: true,
            }) => res,
        }
    };
    let outcome = match outcome {
        Ok(outcome) => outcome,
        Err(TcpDispatchError::Cancelled) if cancellation.is_cancelled() => {
            observe_cancellation(report, observer, admitted_at);
            return Ok(<<ReportOf<D> as NativeUploadReady>::Report as NativeFrontendReport>::cancelled());
        }
        Err(TcpDispatchError::RouteDropped) => {
            return Ok(<<ReportOf<D> as NativeUploadReady>::Report as NativeFrontendReport>::blocked());
        }
        Err(TcpDispatchError::DnsIntercept) => {
            let Some(hijack) = direct.dns_hijack.as_ref() else {
                return Err(SocksSessionError::Dispatch(TcpDispatchError::DnsIntercept).into());
            };
            let dns = hijack
                .for_inbound(Arc::clone(&direct.identity))
                .map_err(|_| SocksSessionError::Dispatch(TcpDispatchError::Internal))?;
            let source_rewritten = client.endpoint().is_source_rewritten();
            let mut stream = client;
            return match dns
                .serve_tcp_with_source_and_rewrite(
                    verified_client,
                    Some(port),
                    &mut stream,
                    cancellation,
                    None,
                    source_rewritten,
                )
                .await
            {
                Ok(()) => Ok(<<ReportOf<D> as NativeUploadReady>::Report as NativeFrontendReport>::completed()),
                Err(_) if cancellation.is_cancelled() => {
                    observe_cancellation(report, observer, admitted_at);
                    Ok(<<ReportOf<D> as NativeUploadReady>::Report as NativeFrontendReport>::cancelled())
                }
                Err(_) => Err(SocksSessionError::Dispatch(TcpDispatchError::DnsIntercept).into()),
            };
        }
        Err(error) => return Err(SocksSessionError::Dispatch(error).into()),
    };
    match outcome {
        NativeDispatch::Blocked => {
            client.reset_tcp_with_linger();
            Ok(<<ReportOf<D> as NativeUploadReady>::Report as NativeFrontendReport>::blocked())
        }
        NativeDispatch::UploadReady(session) => {
            let at = Instant::now();
            report.observe(AsyncSocksSessionEvent::UploadReady, at, admitted_at);
            observer.observe(AsyncSocksSessionEvent::UploadReady, at);
            let selected_outbound = session.selected_outbound_index();
            let stream_timeouts = dispatcher
                .effective_stream_timeouts(inbound_tag, None, selected_outbound)
                .map(|timeouts| {
                    timeouts.with_live_counters(
                        dispatcher.live_conn_counters(observer.core_session_id()),
                    )
                });
            let session = session.with_policy_guard(admitted_policy, stream_timeouts);
            let (_, _, initial_payload) = pending.into_parts();
            let res = session
                .serve_ready_io(
                    client,
                    initial_payload,
                    SocksReplyVersion::V5,
                    true,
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
                let counters = report.counters_mut();
                stats.record_bytes(
                    inbound_tag,
                    outbound_tag,
                    None,
                    counters.uplink.committed_bytes,
                    counters.downlink.committed_bytes,
                );
            }
            res
        }
    }
}

#[cfg(feature = "udp-relay")]
type DirectUdpSessionMap = Arc<Mutex<HashMap<SocketAddr, mpsc::Sender<Vec<u8>>>>>;

#[cfg(feature = "udp-relay")]
struct DirectUdpSessionGuard {
    sessions: DirectUdpSessionMap,
    peer_addr: SocketAddr,
    tx: mpsc::Sender<Vec<u8>>,
}

#[cfg(feature = "udp-relay")]
impl Drop for DirectUdpSessionGuard {
    fn drop(&mut self) {
        let mut map = self
            .sessions
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if map
            .get(&self.peer_addr)
            .is_some_and(|cur| cur.same_channel(&self.tx))
        {
            map.remove(&self.peer_addr);
        }
    }
}

#[cfg(feature = "udp-relay")]
#[allow(
    clippy::too_many_arguments,
    clippy::too_many_lines,
    reason = "Public direct UDP listener loop receives all runtime service handles and coordinates session lifecycle and shutdown drain"
)]
pub async fn run_direct_udp_listener(
    socket: Arc<tokio::net::UdpSocket>,
    access_control: Option<Arc<InboundAccessControl>>,
    direct: Arc<PreparedDirectInbound>,
    udp_dispatcher: Arc<dyn UdpDispatcher>,
    policy_enforcer: Arc<PolicyEnforcer>,
    stats: DynStatsCollector,
    outbound_tags: Arc<[Box<str>]>,
    establishment_timeout: Duration,
    shutdown_timeout: Duration,
    resource_budgets: Arc<weneed_platform_net::connection_budget::CoreResourceBudgets>,
    registry: Arc<crate::vless_raw_state::RawRegistry>,
    accept_stop: CancellationToken,
    stop: CancellationToken,
) {
    let local_port = match socket.local_addr() {
        Ok(addr) => addr.port(),
        Err(_) => return,
    };
    let sessions: Arc<Mutex<HashMap<SocketAddr, mpsc::Sender<Vec<u8>>>>> =
        Arc::new(Mutex::new(HashMap::new()));
    let mut join_set = JoinSet::new();
    let mut buf = vec![0u8; 65_536];
    let idle_timeout = direct.effective_udp_idle_timeout(&policy_enforcer);

    loop {
        while let Some(_res) = join_set.try_join_next() {}
        let recv_res = tokio::select! {
            biased;
            () = stop.cancelled() => break,
            res = socket.recv_from(&mut buf) => res,
        };
        let (len, peer_addr) = match recv_res {
            Ok(pair) => pair,
            Err(err)
                if err.kind() == io::ErrorKind::ConnectionReset
                    || err.raw_os_error() == Some(10054) =>
            {
                continue;
            }
            Err(_) => break,
        };
        if access_control
            .as_ref()
            .is_some_and(|acl| !acl.allows(peer_addr.ip()))
        {
            continue;
        }
        let Some(slice) = buf.get(..len) else {
            continue;
        };
        let datagram = slice.to_vec();
        let existing_tx = {
            let map = sessions
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            map.get(&peer_addr).cloned()
        };
        if let Some(tx) = existing_tx {
            match tx.try_send(datagram) {
                Ok(()) | Err(mpsc::error::TrySendError::Full(_)) => continue,
                Err(mpsc::error::TrySendError::Closed(returned)) => {
                    let mut map = sessions
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    if map
                        .get(&peer_addr)
                        .is_some_and(|cur| cur.same_channel(&tx))
                    {
                        map.remove(&peer_addr);
                    }
                    drop(map);
                    if accept_stop.is_cancelled() {
                        continue;
                    }
                    // Fall through with `returned` to recreate NAT session cleanly.
                    let (host, port, unassigned_host) = direct.select_own_listener_target(local_port);
                    let Ok(dest) = connect_host_to_destination(host, port) else {
                        continue;
                    };
                    spawn_udp_session(
                        returned,
                        dest,
                        unassigned_host,
                        peer_addr,
                        &socket,
                        &direct,
                        &udp_dispatcher,
                        &policy_enforcer,
                        &stats,
                        &outbound_tags,
                        establishment_timeout,
                        idle_timeout,
                        &resource_budgets,
                        &sessions,
                        &registry,
                        &accept_stop,
                        &stop,
                        &mut join_set,
                    );
                    continue;
                }
            }
        }
        if accept_stop.is_cancelled() {
            continue;
        }
        let (host, port, unassigned_host) = direct.select_own_listener_target(local_port);
        let Ok(dest) = connect_host_to_destination(host, port) else {
            continue;
        };
        spawn_udp_session(
            datagram,
            dest,
            unassigned_host,
            peer_addr,
            &socket,
            &direct,
            &udp_dispatcher,
            &policy_enforcer,
            &stats,
            &outbound_tags,
            establishment_timeout,
            idle_timeout,
            &resource_budgets,
            &sessions,
            &registry,
            &accept_stop,
            &stop,
            &mut join_set,
        );
    }

    sessions
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .clear();
    if tokio::time::timeout(shutdown_timeout, async {
        while join_set.join_next().await.is_some() {}
    })
    .await
    .is_err()
    {
        join_set.abort_all();
        while join_set.join_next().await.is_some() {}
    }
}

#[cfg(feature = "udp-relay")]
#[allow(
    clippy::too_many_arguments,
    reason = "Internal UDP session spawner forwards listener service handles into the spawned task"
)]
fn spawn_udp_session(
    initial: Vec<u8>,
    dest: Destination,
    unassigned_host: bool,
    peer_addr: SocketAddr,
    socket: &Arc<tokio::net::UdpSocket>,
    direct: &Arc<PreparedDirectInbound>,
    udp_dispatcher: &Arc<dyn UdpDispatcher>,
    policy_enforcer: &Arc<PolicyEnforcer>,
    stats: &DynStatsCollector,
    outbound_tags: &Arc<[Box<str>]>,
    establishment_timeout: Duration,
    idle_timeout: Option<Duration>,
    resource_budgets: &Arc<weneed_platform_net::connection_budget::CoreResourceBudgets>,
    sessions: &DirectUdpSessionMap,
    registry: &Arc<crate::vless_raw_state::RawRegistry>,
    accept_stop: &CancellationToken,
    stop: &CancellationToken,
    join_set: &mut JoinSet<()>,
) {
    let Some(activity) = registry.admit_ingress(accept_stop) else {
        return;
    };
    let Some(udp_session_permit) = resource_budgets.reserve_udp_session() else {
        return;
    };
    let (tx, rx) = mpsc::channel(DIRECT_UDP_CHANNEL_CAPACITY);
    {
        let mut map = sessions
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if map.len() >= MAX_DIRECT_UDP_SESSIONS {
            return;
        }
        map.insert(peer_addr, tx.clone());
    }
    let sessions_ref = Arc::clone(sessions);
    let socket_ref = Arc::clone(socket);
    let direct_ref = Arc::clone(direct);
    let udp_dispatcher_ref = Arc::clone(udp_dispatcher);
    let policy_ref = Arc::clone(policy_enforcer);
    let stats_ref = Arc::clone(stats);
    let outbound_tags_ref = Arc::clone(outbound_tags);
    let stop_ref = stop.clone();

    join_set.spawn(async move {
        let _activity = activity;
        let _udp_session_permit = udp_session_permit;
        let _guard = DirectUdpSessionGuard {
            sessions: sessions_ref,
            peer_addr,
            tx,
        };
        run_udp_session(
            initial,
            rx,
            dest,
            unassigned_host,
            peer_addr,
            socket_ref,
            direct_ref,
            udp_dispatcher_ref,
            policy_ref,
            stats_ref,
            outbound_tags_ref,
            establishment_timeout,
            idle_timeout,
            stop_ref,
        )
        .await;
    });
}

#[cfg(feature = "udp-relay")]
#[allow(
    clippy::too_many_arguments,
    clippy::too_many_lines,
    reason = "Direct UDP session task owns policy admission, DNS hijack loop, bidirectional relay, rate limiting, and stats recording"
)]
async fn run_udp_session(
    initial: Vec<u8>,
    mut rx: mpsc::Receiver<Vec<u8>>,
    dest: Destination,
    unassigned_host: bool,
    peer_addr: SocketAddr,
    socket: Arc<tokio::net::UdpSocket>,
    direct: Arc<PreparedDirectInbound>,
    udp_dispatcher: Arc<dyn UdpDispatcher>,
    policy_enforcer: Arc<PolicyEnforcer>,
    stats: DynStatsCollector,
    outbound_tags: Arc<[Box<str>]>,
    establishment_timeout: Duration,
    idle_timeout: Option<Duration>,
    stop: CancellationToken,
) {
    let inbound_tag = direct.identity.tag();
    let Ok(admitted) = policy_enforcer.admit_session(
        inbound_tag,
        direct.policy_profile.as_deref(),
        None,
        Some(peer_addr.ip()),
    ) else {
        return;
    };
    let dest_port = dest.port();
    let Some(deadline) = Instant::now().checked_add(establishment_timeout) else {
        return;
    };
    let local_addr = socket
        .local_addr()
        .ok()
        .map(|addr| SocketAddr::new(addr.ip().to_canonical(), addr.port()));
    let open_res = tokio::select! {
        biased;
        () = stop.cancelled() => return,
        res = crate::udp_hooks::with_udp_inbound_local_addr(
            local_addr,
            udp_dispatcher.open_destination(
                crate::udp_hooks::UdpDestinationOpenRequest {
                    logical: dest,
                    deadline,
                    scope: None,
                    source: Some(peer_addr),
                    inbound: Some(Arc::clone(&direct.identity)),
                    origin: crate::udp_hooks::UdpDestinationOrigin::Inbound { unassigned_host },
                    principal: weneed_routing_core::InboundPrincipal::default(),
                    initial_payload: Some(&initial),
                    dscp: None,
                },
                &stop,
            ),
        ) => res,
    };
    let open = match open_res {
        Ok(open) => open,
        Err(UdpDispatchError::Dispatch(TcpDispatchError::DnsIntercept)) => {
            if let Some(hijack) = direct.dns_hijack.as_ref()
                && let Ok(dns) = hijack.for_inbound(Arc::clone(&direct.identity))
            {
                let mut up_bytes = 0u64;
                let mut down_bytes = 0u64;
                let mut last_active = tokio::time::Instant::now();
                let mut ok = handle_direct_dns_udp_packet(
                    initial,
                    peer_addr,
                    dest_port,
                    &dns,
                    &admitted,
                    &socket,
                    &stop,
                    &mut up_bytes,
                    &mut down_bytes,
                    &mut last_active,
                )
                .await;
                while ok {
                    let sleep_deadline = idle_timeout
                        .and_then(|t| last_active.checked_add(t))
                        .unwrap_or_else(|| tokio::time::Instant::now() + Duration::from_hours(24));
                    tokio::select! {
                        biased;
                        () = stop.cancelled() => break,
                        pkt = rx.recv() => {
                            let Some(pkt) = pkt else { break };
                            ok = handle_direct_dns_udp_packet(
                                pkt,
                                peer_addr,
                                dest_port,
                                &dns,
                                &admitted,
                                &socket,
                                &stop,
                                &mut up_bytes,
                                &mut down_bytes,
                                &mut last_active,
                            )
                            .await;
                        }
                        () = tokio::time::sleep_until(sleep_deadline), if idle_timeout.is_some() => break,
                    }
                }
                stats.record_bytes(Some(inbound_tag), None, None, up_bytes, down_bytes);
            }
            return;
        }
        Err(_) => return,
    };
    let idle_timeout = match open.udp_timeout_secs_override {
        Some(0) => None,
        Some(secs) => Some(Duration::from_secs(secs)),
        None if direct.plan.udp_timeout_secs().is_some() => idle_timeout,
        None => udp_dispatcher.tighten_udp_idle_with_outbound(idle_timeout, open.outbound_index),
    };
    let Some(conn) = open.connection else {
        return;
    };
    let _stream = open.stream;
    let outbound_tag = outbound_tags.get(open.outbound_index).map(Box::as_ref);
    let (mut reader, mut writer) = conn.split();

    let mut up_bytes = 0u64;
    let mut down_bytes = 0u64;

    if admitted
        .rate_limiter()
        .is_none_or(|l| l.try_consume_udp_upload(initial.len()).is_ok())
    {
        if writer.send(&initial).await.is_err() {
            return;
        }
        up_bytes = up_bytes.saturating_add(initial.len() as u64);
    }

    let mut last_active = tokio::time::Instant::now();
    loop {
        let sleep_deadline = idle_timeout.map_or_else(
            || tokio::time::Instant::now() + Duration::from_hours(24),
            |d| last_active + d,
        );
        tokio::select! {
            biased;
            () = stop.cancelled() => break,
            pkt = rx.recv() => {
                let Some(pkt) = pkt else { break };
                if let Some(limiter) = admitted.rate_limiter()
                    && limiter.try_consume_udp_upload(pkt.len()).is_err()
                {
                    continue;
                }
                if writer.send(&pkt).await.is_err() {
                    break;
                }
                up_bytes = up_bytes.saturating_add(pkt.len() as u64);
                last_active = tokio::time::Instant::now();
            }
            res = reader.recv() => {
                match res {
                    Ok(pkt) => {
                        if let Some(limiter) = admitted.rate_limiter()
                            && limiter.try_consume_udp_download(pkt.len()).is_err()
                        {
                            continue;
                        }
                        if socket.send_to(&pkt, peer_addr).await.is_err() {
                            break;
                        }
                        down_bytes = down_bytes.saturating_add(pkt.len() as u64);
                        last_active = tokio::time::Instant::now();
                    }
                    Err(_) => break,
                }
            }
            () = tokio::time::sleep_until(sleep_deadline), if idle_timeout.is_some() => {
                break;
            }
        }
    }
    rx.close();
    drop(reader);
    writer.retire(&stop).await;
    stats.record_bytes(Some(inbound_tag), outbound_tag, None, up_bytes, down_bytes);
}

#[cfg(feature = "udp-relay")]
#[allow(
    clippy::too_many_arguments,
    reason = "Direct DNS-hijack datagram helper passes socket, policy, counters, and idle-tracking state"
)]
async fn handle_direct_dns_udp_packet(
    pkt: Vec<u8>,
    peer_addr: SocketAddr,
    dest_port: u16,
    dns: &weneed_dns::tun_dns::TunDns,
    admitted: &crate::AdmittedPolicySession,
    socket: &tokio::net::UdpSocket,
    stop: &CancellationToken,
    up_bytes: &mut u64,
    down_bytes: &mut u64,
    last_active: &mut tokio::time::Instant,
) -> bool {
    if let Some(limiter) = admitted.rate_limiter()
        && limiter.try_consume_udp_upload(pkt.len()).is_err()
    {
        return true;
    }
    *up_bytes = up_bytes.saturating_add(pkt.len() as u64);
    *last_active = tokio::time::Instant::now();
    if let Some(reply) = dns.query_datagram(peer_addr, dest_port, &pkt, stop).await {
        if let Some(limiter) = admitted.rate_limiter()
            && limiter.try_consume_udp_download(reply.len()).is_err()
        {
            return true;
        }
        if socket.send_to(&reply, peer_addr).await.is_err() {
            return false;
        }
        *down_bytes = down_bytes.saturating_add(reply.len() as u64);
        *last_active = tokio::time::Instant::now();
    }
    true
}

#[cfg(all(test, feature = "udp-relay"))]
mod direct_inbound_edge_tests {
    use super::*;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    struct TighteningMockUdpDispatcher {
        route_override: Option<u64>,
        outbound_tighten: Option<Duration>,
        tighten_called: Arc<AtomicUsize>,
        opened: Arc<AtomicBool>,
    }

    impl UdpDispatcher for TighteningMockUdpDispatcher {
        fn open_destination<'a>(
            &'a self,
            _req: crate::udp_hooks::UdpDestinationOpenRequest<'a>,
            _cancel: &'a CancellationToken,
        ) -> crate::native_socks_transport::NativeFuture<'a, Result<crate::udp_hooks::UdpOpen, UdpDispatchError>> {
            self.opened.store(true, Ordering::SeqCst);
            let route_override = self.route_override;
            Box::pin(async move {
                let (dn_tx, dn_rx) = mpsc::channel::<Vec<u8>>(4);
                let (up_tx, mut up_rx) = mpsc::channel::<Vec<u8>>(4);
                tokio::spawn(async move {
                    let _keep_dn_open = dn_tx;
                    while up_rx.recv().await.is_some() {}
                });
                Ok(crate::udp_hooks::UdpOpen {
                    outbound_index: 0,
                    connection: Some(crate::udp_hooks::UdpConnection::from_channel(
                        dn_rx, up_tx,
                    )),
                    stream: None,
                    udp_timeout_secs_override: route_override,
                })
            })
        }

        fn tighten_udp_idle_with_outbound(
            &self,
            base_idle: Option<Duration>,
            _selected_outbound: usize,
        ) -> Option<Duration> {
            self.tighten_called.fetch_add(1, Ordering::SeqCst);
            match (base_idle, self.outbound_tighten) {
                (Some(a), Some(b)) => Some(a.min(b)),
                (None, Some(b)) => Some(b),
                (a, None) => a,
            }
        }
    }

    fn make_direct(udp_timeout_json: &str) -> Arc<PreparedDirectInbound> {
        let json = format!(
            r#"{{
                "general": {{"schema": {{"major": 1, "minor": 0}}}},
                "inbound": [{{
                    "tag": "direct-b18",
                    "protocol": "direct",
                    "listen": {{"address": "127.0.0.1", "port": 15353, "networks": ["udp"]}},
                    "settings": {{"overrideAddress": "1.1.1.1", "overridePort": 53{udp_timeout_json}}}
                }}],
                "outbound": [{{"tag": "direct-out", "protocol": "direct"}}],
                "route": {{"final": "direct-out"}}
            }}"#
        );
        let parsed = weneed_config_adapter::parse_native_config_json(&json).unwrap();
        let handler = &parsed.inbounds()[0];
        let plan = handler.direct().unwrap().clone();
        Arc::new(PreparedDirectInbound::new(
            handler.tag(),
            plan,
            handler.policy().map(Box::from),
        ))
    }

    #[tokio::test(flavor = "current_thread", start_paused = true)]
    async fn direct_udp_tightens_with_outbound_only_when_inbound_and_route_omit_timeout() {
        let policy_enforcer = Arc::new(PolicyEnforcer::new(
            weneed_config_adapter::NativeConnectionPolicyPlan::default(),
            Arc::new(weneed_platform_net::NtpClock::new(false)),
        ));
        let stats: DynStatsCollector = Arc::new(crate::stats_hooks::NoopStatsSink);
        let outbound_tags: Arc<[Box<str>]> = Arc::from(vec![Box::from("direct-out")]);
        let dest = Destination::new(Network::Udp, Host::Ip(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1))), 53);

        // Positive: no inbound udpTimeoutSecs & no route override -> outbound tightening IS called and expires quickly.
        {
            let direct = make_direct("");
            let tighten_called = Arc::new(AtomicUsize::new(0));
            let opened = Arc::new(AtomicBool::new(false));
            let dispatcher: Arc<dyn UdpDispatcher> = Arc::new(TighteningMockUdpDispatcher {
                route_override: None,
                outbound_tighten: Some(Duration::from_millis(80)),
                tighten_called: Arc::clone(&tighten_called),
                opened: Arc::clone(&opened),
            });
            let sock = Arc::new(tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap());
            let peer = sock.local_addr().unwrap();
            let (_tx, rx) = mpsc::channel(4);
            let stop = CancellationToken::new();
            tokio::time::timeout(
                Duration::from_secs(1),
                run_udp_session(
                    b"q".to_vec(),
                    rx,
                    dest.clone(),
                    false,
                    peer,
                    sock,
                    direct,
                    dispatcher,
                    Arc::clone(&policy_enforcer),
                    Arc::clone(&stats),
                    Arc::clone(&outbound_tags),
                    Duration::from_secs(2),
                    Some(Duration::from_secs(30)),
                    stop,
                ),
            )
            .await
            .expect("outbound-tightened direct UDP session must exit quickly");
            assert!(opened.load(Ordering::SeqCst));
            assert_eq!(tighten_called.load(Ordering::SeqCst), 1);
        }

        // Negative/Precedence: explicit Level 3 `direct.settings.udpTimeoutSecs` MUST NOT be tightened by Level 4 outbound.
        {
            let direct = make_direct(r#", "udpTimeoutSecs": 10"#);
            assert_eq!(direct.udp_timeout_secs(), Some(10));
            let tighten_called = Arc::new(AtomicUsize::new(0));
            let opened = Arc::new(AtomicBool::new(false));
            let dispatcher: Arc<dyn UdpDispatcher> = Arc::new(TighteningMockUdpDispatcher {
                route_override: None,
                outbound_tighten: Some(Duration::from_millis(50)),
                tighten_called: Arc::clone(&tighten_called),
                opened: Arc::clone(&opened),
            });
            let sock = Arc::new(tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap());
            let peer = sock.local_addr().unwrap();
            let (_tx, rx) = mpsc::channel(4);
            let stop = CancellationToken::new();
            let session = run_udp_session(
                b"q".to_vec(),
                rx,
                dest,
                false,
                peer,
                sock,
                direct,
                dispatcher,
                policy_enforcer,
                stats,
                outbound_tags,
                Duration::from_secs(2),
                Some(Duration::from_secs(10)),
                stop.clone(),
            );
            tokio::pin!(session);

            // Virtual time crosses the incorrect 50ms outbound timeout while
            // remaining far below the explicit 10s inbound timeout.
            let expired_early = tokio::select! {
                biased;
                () = &mut session => true,
                () = tokio::time::sleep(Duration::from_millis(60)) => false,
            };
            assert!(
                !expired_early,
                "session must not expire at the 50ms outbound timeout"
            );
            assert!(opened.load(Ordering::SeqCst));
            assert_eq!(
                tighten_called.load(Ordering::SeqCst),
                0,
                "Level 3 direct.settings.udpTimeoutSecs must bypass Level 4 outbound tightening"
            );

            stop.cancel();
            tokio::time::timeout(Duration::from_secs(1), session)
                .await
                .expect("explicitly cancelled direct UDP session must exit promptly");
        }
    }
}
