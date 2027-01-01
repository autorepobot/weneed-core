// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

#[cfg(all(any(target_os = "linux", target_os = "android"), feature = "udp-relay"))]
use std::collections::{HashMap, VecDeque};
#[cfg(all(any(target_os = "linux", target_os = "android"), feature = "udp-relay"))]
use std::io;
use std::net::{IpAddr, SocketAddr};
#[cfg(any(target_os = "linux", target_os = "android"))]
use std::os::fd::AsFd;
#[cfg(all(any(target_os = "linux", target_os = "android"), feature = "udp-relay"))]
use std::sync::Mutex;
use std::sync::Arc;
#[cfg(all(any(target_os = "linux", target_os = "android"), feature = "udp-relay"))]
use std::time::Duration;
use std::time::Instant;

use tokio::net::TcpStream;
#[cfg(all(any(target_os = "linux", target_os = "android"), feature = "udp-relay"))]
use weneed_config_adapter::InboundAccessControl;
use weneed_config_adapter::RedirectInboundPlan;
#[cfg(any(target_os = "linux", target_os = "android"))]
use weneed_config_adapter::TproxyInboundPlan;
#[cfg(target_os = "macos")]
use weneed_network_source::darwin::query_darwin_interfaces;
#[cfg(target_os = "freebsd")]
use weneed_network_source::freebsd::query_freebsd_interfaces;
#[cfg(any(target_os = "linux", target_os = "android"))]
use weneed_network_source::linux::{get_original_dst_fd, query_linux_interfaces};
#[cfg(any(target_os = "freebsd", target_os = "macos"))]
use weneed_network_source::pf_natlook::get_pf_original_dst;
use weneed_reality_server_flight::CancellationToken;
use weneed_routing_core::{InboundIdentity, InboundProtocol};

use weneed_platform_net::connection_budget::StreamBudget;
use crate::http_proxy_inbound::InboundClientIo;
use crate::native_socks_relay::observe_cancellation;
use crate::native_socks_transport::{
    NativeDispatch, NativeFrontendReport, NativeTcpDispatcher, NativeUploadReady,
};
use crate::socks_async_session::{
    AsyncSocksSessionError, AsyncSocksSessionEvent, AsyncSocksSessionObserver,
};
use crate::socks_handshake::{PendingSocksConnect, SocksReplyVersion};
#[cfg(target_os = "linux")]
use weneed_platform_net::netns_runtime::LinuxNetnsHandle;
use weneed_dns::tun_dns::SocketDnsHijack;
use crate::{SocksConnectHost, SocksSessionError, SocksSessionPolicy, TcpDispatchError};

#[cfg(all(any(target_os = "linux", target_os = "android"), feature = "udp-relay"))]
use tokio::io::Interest;
#[cfg(all(any(target_os = "linux", target_os = "android"), feature = "udp-relay"))]
use tokio::sync::mpsc;
#[cfg(all(any(target_os = "linux", target_os = "android"), feature = "udp-relay"))]
use weneed_network_source::linux::{
    bind_tproxy_udp_reply_socket, recv_tproxy_udp_origdst_with_dscp_fd,
};
#[cfg(all(any(target_os = "linux", target_os = "android"), feature = "udp-relay"))]
use crate::adaptive_udp_nat_pool::reserve_inbound_udp_nat_session;
#[cfg(all(any(target_os = "linux", target_os = "android"), feature = "udp-relay"))]
use weneed_routing_core::{Destination, Host, Network};
#[cfg(all(any(target_os = "linux", target_os = "android"), feature = "udp-relay"))]
use crate::PolicyEnforcer;
#[cfg(all(any(target_os = "linux", target_os = "android"), feature = "udp-relay"))]
use crate::stats_hooks::DynStatsCollector;
#[cfg(all(any(target_os = "linux", target_os = "android"), feature = "udp-relay"))]
use crate::udp_hooks::UdpDispatcher;
pub use crate::tproxy_udp_nat::effective_tproxy_udp_max_sessions;
#[cfg(all(any(target_os = "linux", target_os = "android"), feature = "udp-relay"))]
use crate::tproxy_udp_nat::{
    TproxyUdpNatPoolArgs, build_tproxy_udp_nat_pool, tproxy_udp_idle_policy,
};

type ReportOf<D> = <D as NativeTcpDispatcher>::Session;

struct HandshakeDropGuard<'a, O: AsyncSocksSessionObserver + ?Sized>(&'a O);

impl<O: AsyncSocksSessionObserver + ?Sized> Drop for HandshakeDropGuard<'_, O> {
    fn drop(&mut self) {
        self.0
            .observe(AsyncSocksSessionEvent::HandshakeFinished, Instant::now());
    }
}

pub struct PreparedRedirectInbound {
    identity: Arc<InboundIdentity>,
    _plan: RedirectInboundPlan,
    dns_hijack: Option<SocketDnsHijack>,
    #[cfg(target_os = "linux")]
    netns: Option<Arc<LinuxNetnsHandle>>,
}

impl PreparedRedirectInbound {
    #[must_use]
    pub fn new(
        tag: &str,
        plan: RedirectInboundPlan,
        dns_hijack: Option<SocketDnsHijack>,
        #[cfg(target_os = "linux")] netns: Option<Arc<LinuxNetnsHandle>>,
    ) -> Self {
        Self {
            identity: Arc::new(InboundIdentity::new(tag, InboundProtocol::Redirect)),
            _plan: plan,
            dns_hijack,
            #[cfg(target_os = "linux")]
            netns,
        }
    }
}

#[cfg(any(target_os = "linux", target_os = "android"))]
pub struct PreparedTproxyInbound {
    identity: Arc<InboundIdentity>,
    #[cfg(feature = "udp-relay")]
    plan: TproxyInboundPlan,
    #[cfg(feature = "udp-relay")]
    policy_profile: Option<Box<str>>,
    dns_hijack: Option<SocketDnsHijack>,
    #[cfg(feature = "udp-relay")]
    routing_mark: u32,
    #[cfg(feature = "udp-relay")]
    bind_interface: Option<Box<str>>,
    #[cfg(target_os = "linux")]
    netns: Option<Arc<LinuxNetnsHandle>>,
    listener_addrs: Arc<[SocketAddr]>,
}

#[cfg(any(target_os = "linux", target_os = "android"))]
impl PreparedTproxyInbound {
    #[allow(
        clippy::too_many_arguments,
        reason = "constructs immutable TPROXY inbound metadata from independent config and runtime fields"
    )]
    #[must_use]
    pub fn new(
        tag: &str,
        plan: TproxyInboundPlan,
        policy_profile: Option<Box<str>>,
        dns_hijack: Option<SocketDnsHijack>,
        routing_mark: u32,
        bind_interface: Option<Box<str>>,
        #[cfg(target_os = "linux")] netns: Option<Arc<LinuxNetnsHandle>>,
        listener_addrs: Arc<[SocketAddr]>,
    ) -> Self {
        #[cfg(not(feature = "udp-relay"))]
        let _ = (plan, policy_profile, routing_mark, bind_interface);
        Self {
            identity: Arc::new(InboundIdentity::new(tag, InboundProtocol::Tproxy)),
            #[cfg(feature = "udp-relay")]
            plan,
            #[cfg(feature = "udp-relay")]
            policy_profile,
            dns_hijack,
            #[cfg(feature = "udp-relay")]
            routing_mark,
            #[cfg(feature = "udp-relay")]
            bind_interface,
            #[cfg(target_os = "linux")]
            netns,
            listener_addrs,
        }
    }
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn ip_matches_local_interface(
    ip: IpAddr,
    #[cfg(target_os = "linux")] netns: Option<&LinuxNetnsHandle>,
) -> bool {
    let canonical = ip.to_canonical();
    if canonical.is_loopback() {
        return true;
    }
    #[cfg(target_os = "linux")]
    let ifaces = match netns {
        Some(ns) => ns.run(query_linux_interfaces).ok(),
        None => query_linux_interfaces().ok(),
    };
    #[cfg(target_os = "android")]
    let ifaces = query_linux_interfaces().ok();
    ifaces.is_some_and(|list| {
        list.iter().any(|iface| {
            iface
                .addresses
                .iter()
                .any(|entry| entry.addr.to_canonical() == canonical)
        })
    })
}

#[cfg(any(target_os = "freebsd", target_os = "macos"))]
fn ip_matches_local_interface(ip: IpAddr) -> bool {
    let canonical = ip.to_canonical();
    if canonical.is_loopback() {
        return true;
    }
    #[cfg(target_os = "freebsd")]
    let ifaces = query_freebsd_interfaces().ok();
    #[cfg(target_os = "macos")]
    let ifaces = query_darwin_interfaces().ok();
    ifaces.is_some_and(|list| {
        list.iter().any(|iface| {
            iface
                .addresses
                .iter()
                .any(|entry| entry.addr.to_canonical() == canonical)
        })
    })
}

fn is_transparent_self_loop(
    orig_dst: SocketAddr,
    bind_addrs: &[SocketAddr],
    #[cfg(target_os = "linux")] netns: Option<&LinuxNetnsHandle>,
) -> bool {
    let orig_ip = orig_dst.ip().to_canonical();
    bind_addrs.iter().any(|bind| {
        if bind.port() != orig_dst.port() {
            return false;
        }
        let bind_ip = bind.ip().to_canonical();
        orig_ip == bind_ip
            || (bind_ip.is_unspecified() && {
                #[cfg(target_os = "linux")]
                {
                    ip_matches_local_interface(orig_ip, netns)
                }
                #[cfg(not(target_os = "linux"))]
                {
                    ip_matches_local_interface(orig_ip)
                }
            })
    })
}

pub struct TransparentTcpSessionCtx<'a, D: ?Sized, O: ?Sized> {
    pub local_addr: SocketAddr,
    pub peer_addr: SocketAddr,
    pub dispatcher: &'a D,
    pub admitted_at: Instant,
    pub policy: SocksSessionPolicy,
    pub cancellation: &'a CancellationToken,
    pub observer: &'a O,
    pub streams: &'a StreamBudget,
}

impl<D: ?Sized, O: ?Sized> Clone for TransparentTcpSessionCtx<'_, D, O> {
    fn clone(&self) -> Self {
        *self
    }
}

impl<D: ?Sized, O: ?Sized> Copy for TransparentTcpSessionCtx<'_, D, O> {}

pub async fn serve_redirect_tcp_io<D, O>(
    socket: TcpStream,
    redirect: &PreparedRedirectInbound,
    ctx: TransparentTcpSessionCtx<'_, D, O>,
) -> <D::Session as NativeUploadReady>::Report
where
    D: NativeTcpDispatcher + ?Sized,
    O: AsyncSocksSessionObserver + ?Sized,
{
    let TransparentTcpSessionCtx {
        local_addr,
        peer_addr,
        admitted_at,
        observer,
        ..
    } = ctx;
    let mut report = <D::Session as NativeUploadReady>::Report::new_report();
    #[cfg(any(target_os = "linux", target_os = "android"))]
    let orig_dst_res = get_original_dst_fd(socket.as_fd(), local_addr);
    #[cfg(any(target_os = "freebsd", target_os = "macos"))]
    let orig_dst_res = get_pf_original_dst(peer_addr, local_addr);
    let orig_dst = match orig_dst_res {
        Ok(dst)
            if !dst.ip().to_canonical().is_unspecified()
                && dst.port() != 0
                && !is_transparent_self_loop(
                    dst,
                    &[local_addr],
                    #[cfg(target_os = "linux")]
                    redirect.netns.as_deref(),
                ) =>
        {
            dst
        }
        Ok(_) => {
            observer.observe(AsyncSocksSessionEvent::HandshakeFinished, Instant::now());
            report.set_result(Ok(
                <ReportOf<D> as NativeUploadReady>::Report::address_rejected(),
            ));
            report.finish_session_time(admitted_at.elapsed());
            return report;
        }
        Err(_) => {
            observer.observe(AsyncSocksSessionEvent::HandshakeFinished, Instant::now());
            report.set_result(Err(SocksSessionError::Dispatch(
                TcpDispatchError::InvalidDestination,
            )
            .into()));
            report.finish_session_time(admitted_at.elapsed());
            return report;
        }
    };
    // Note on DSCP for Linux TPROXY TCP: Linux `SOCK_STREAM` does not expose peer-sent
    // inbound IPv4 TOS or IPv6 Traffic Class via `accept()`, `recvmsg()`, or `getsockopt()`
    // (`IP_RECVTOS` / `IPV6_RECVTCLASS` are datagram/raw-only, and `getsockopt(IP_TOS)` /
    // `getsockopt(IPV6_TCLASS)` return only the local outbound socket option). Therefore
    // TPROXY TCP leaves `dscp: None` (`when.dscp` evaluates as `UNKNOWN`) rather than
    // fabricating or misreading local outbound TOS. TPROXY UDP and TUN TCP/UDP capture
    // real per-packet/per-flow DSCP values.
    let client = InboundClientIo::from_plain(socket, local_addr, peer_addr);
    let result = Box::pin(serve_transparent_tcp_session(
        client,
        orig_dst,
        &redirect.identity,
        redirect.dns_hijack.as_ref(),
        ctx,
        &mut report,
    ))
    .await;
    report.set_result(result);
    report.finish_session_time(admitted_at.elapsed());
    report
}

#[cfg(any(target_os = "linux", target_os = "android"))]
pub async fn serve_tproxy_tcp_io<D, O>(
    socket: TcpStream,
    tproxy: &PreparedTproxyInbound,
    ctx: TransparentTcpSessionCtx<'_, D, O>,
) -> <D::Session as NativeUploadReady>::Report
where
    D: NativeTcpDispatcher + ?Sized,
    O: AsyncSocksSessionObserver + ?Sized,
{
    let TransparentTcpSessionCtx {
        local_addr,
        peer_addr,
        admitted_at,
        observer,
        ..
    } = ctx;
    let mut report = <D::Session as NativeUploadReady>::Report::new_report();
    if is_transparent_self_loop(
        local_addr,
        &tproxy.listener_addrs,
        #[cfg(target_os = "linux")]
        tproxy.netns.as_deref(),
    ) {
        observer.observe(AsyncSocksSessionEvent::HandshakeFinished, Instant::now());
        report.set_result(Ok(
            <ReportOf<D> as NativeUploadReady>::Report::address_rejected(),
        ));
        report.finish_session_time(admitted_at.elapsed());
        return report;
    }
    // Note on DSCP for Linux TPROXY TCP: Linux `SOCK_STREAM` does not expose peer-sent
    // inbound IPv4 TOS or IPv6 Traffic Class via `accept()`, `recvmsg()`, or `getsockopt()`
    // (`IP_RECVTOS` / `IPV6_RECVTCLASS` are datagram/raw-only, and `getsockopt(IP_TOS)` /
    // `getsockopt(IPV6_TCLASS)` return only the local outbound socket option). Therefore
    // TPROXY TCP leaves `dscp: None` (`when.dscp` evaluates as `UNKNOWN`) rather than
    // fabricating or misreading local outbound TOS. TPROXY UDP and TUN TCP/UDP capture
    // real per-packet/per-flow DSCP values.
    let client = InboundClientIo::from_plain(socket, local_addr, peer_addr);
    let result = Box::pin(serve_transparent_tcp_session(
        client,
        local_addr,
        &tproxy.identity,
        tproxy.dns_hijack.as_ref(),
        ctx,
        &mut report,
    ))
    .await;
    report.set_result(result);
    report.finish_session_time(admitted_at.elapsed());
    report
}

#[allow(
    clippy::too_many_lines,
    reason = "transparent TCP dispatch and relay keeps handshake, DNS hijack, cancellation, and accounting in one linear flow"
)]
async fn serve_transparent_tcp_session<D, O>(
    mut client: InboundClientIo,
    orig_dst: SocketAddr,
    identity: &Arc<InboundIdentity>,
    dns_hijack: Option<&SocketDnsHijack>,
    ctx: TransparentTcpSessionCtx<'_, D, O>,
    report: &mut <D::Session as NativeUploadReady>::Report,
) -> Result<<<D::Session as NativeUploadReady>::Report as NativeFrontendReport>::End, AsyncSocksSessionError>
where
    D: NativeTcpDispatcher + ?Sized,
    O: AsyncSocksSessionObserver + ?Sized,
{
    let TransparentTcpSessionCtx {
        peer_addr,
        dispatcher,
        admitted_at,
        policy,
        cancellation,
        observer,
        streams,
        ..
    } = ctx;
    let handshake_guard = HandshakeDropGuard(observer);
    if cancellation.is_cancelled() {
        drop(handshake_guard);
        observe_cancellation(report, observer, admitted_at);
        return Ok(<ReportOf<D> as NativeUploadReady>::Report::cancelled());
    }
    let inbound_tag = Some(identity.tag());
    let pending = PendingSocksConnect::for_direct_inbound(
        SocksConnectHost::Ip(orig_dst.ip().to_canonical()),
        orig_dst.port(),
        Vec::new(),
        Some(Arc::clone(identity)),
        false,
    )
    .with_endpoint_context(client.endpoint().clone())
    .with_inbound_domain(false);
    drop(handshake_guard);
    report.observe(
        AsyncSocksSessionEvent::HandshakeFinished,
        Instant::now(),
        admitted_at,
    );
    if !dispatcher.accepts_target(pending.host()) {
        return Ok(<ReportOf<D> as NativeUploadReady>::Report::address_rejected());
    }
    let Ok(admitted_policy) =
        dispatcher.admit_socks_policy(inbound_tag, None, Some(peer_addr.ip()))
    else {
        return Ok(<ReportOf<D> as NativeUploadReady>::Report::blocked());
    };
    let mut precheck_hijack = None;
    let hs_timeout = dispatcher
        .inbound_handshake_timeout(inbound_tag)
        .unwrap_or_else(|| policy.handshake().timeout());
    let deadline = admitted_at
        .checked_add(policy.establishment_timeout().max(hs_timeout))
        .ok_or(SocksSessionError::EstablishmentDeadlineOverflow)?;
    match dispatcher.precheck_static_route(&pending, Some(peer_addr), deadline, cancellation).await {
        Ok(()) => {}
        Err(TcpDispatchError::RouteRejected) => {
            client.reset_tcp_with_linger();
            return Ok(<ReportOf<D> as NativeUploadReady>::Report::blocked());
        }
        Err(TcpDispatchError::RouteDropped) => {
            return Ok(<ReportOf<D> as NativeUploadReady>::Report::blocked());
        }
        Err(TcpDispatchError::DnsIntercept) if dns_hijack.is_some() => {
            precheck_hijack = dns_hijack;
        }
        Err(error) => return Err(SocksSessionError::Dispatch(error).into()),
    }
    if let Some(hijack) = precheck_hijack {
        let dns = hijack
            .for_inbound(Arc::clone(identity))
            .map_err(|_| SocksSessionError::Dispatch(TcpDispatchError::Internal))?;
        let mut stream = client;
        return match dns
            .serve_tcp(peer_addr, Some(orig_dst.port()), &mut stream, cancellation, None)
            .await
        {
            Ok(()) => Ok(<ReportOf<D> as NativeUploadReady>::Report::completed()),
            Err(_) if cancellation.is_cancelled() => {
                observe_cancellation(report, observer, admitted_at);
                Ok(<ReportOf<D> as NativeUploadReady>::Report::cancelled())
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
                source: Some(peer_addr),
                sniff_source: Some(&mut sniff_source),
                report_route_drop: true,
            }) => res,
        }
    };
    let outcome = match (outcome, dns_hijack) {
        (Ok(outcome), _) => outcome,
        (Err(TcpDispatchError::Cancelled), _) if cancellation.is_cancelled() => {
            observe_cancellation(report, observer, admitted_at);
            return Ok(<ReportOf<D> as NativeUploadReady>::Report::cancelled());
        }
        (Err(TcpDispatchError::RouteDropped), _) => {
            return Ok(<ReportOf<D> as NativeUploadReady>::Report::blocked());
        }
        (Err(TcpDispatchError::DnsIntercept), Some(hijack)) => {
            let dns = hijack
                .for_inbound(Arc::clone(identity))
                .map_err(|_| SocksSessionError::Dispatch(TcpDispatchError::Internal))?;
            let mut stream = client;
            return match dns
                .serve_tcp(peer_addr, Some(orig_dst.port()), &mut stream, cancellation, None)
                .await
            {
                Ok(()) => Ok(<ReportOf<D> as NativeUploadReady>::Report::completed()),
                Err(_) if cancellation.is_cancelled() => {
                    observe_cancellation(report, observer, admitted_at);
                    Ok(<ReportOf<D> as NativeUploadReady>::Report::cancelled())
                }
                Err(_) => Err(SocksSessionError::Dispatch(TcpDispatchError::DnsIntercept).into()),
            };
        }
        (Err(error), _) => return Err(SocksSessionError::Dispatch(error).into()),
    };
    match outcome {
        NativeDispatch::Blocked => {
            client.reset_tcp_with_linger();
            Ok(<ReportOf<D> as NativeUploadReady>::Report::blocked())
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

#[cfg(all(any(target_os = "linux", target_os = "android"), feature = "udp-relay"))]
const TPROXY_UDP_CHANNEL_CAP: usize = 64;

#[cfg(all(any(target_os = "linux", target_os = "android"), feature = "udp-relay"))]
const TPROXY_REPLY_SOCK_CACHE_CAP: usize = 256;

#[cfg(all(any(target_os = "linux", target_os = "android"), feature = "udp-relay"))]
struct TproxyUplinkPacket {
    orig_dst: SocketAddr,
    payload: Vec<u8>,
}

#[cfg(all(any(target_os = "linux", target_os = "android"), feature = "udp-relay"))]
struct TproxySessionGuard {
    sessions: Arc<Mutex<HashMap<SocketAddr, mpsc::Sender<TproxyUplinkPacket>>>>,
    key: SocketAddr,
    tx: mpsc::Sender<TproxyUplinkPacket>,
}

#[cfg(all(any(target_os = "linux", target_os = "android"), feature = "udp-relay"))]
impl Drop for TproxySessionGuard {
    fn drop(&mut self) {
        let mut map = self
            .sessions
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if map
            .get(&self.key)
            .is_some_and(|cur| cur.same_channel(&self.tx))
        {
            map.remove(&self.key);
        }
    }
}

#[cfg(all(any(target_os = "linux", target_os = "android"), feature = "udp-relay"))]
pub struct TproxyUdpListenerArgs {
    pub std_socket: std::net::UdpSocket,
    pub access_control: Option<Arc<InboundAccessControl>>,
    pub tproxy: Arc<PreparedTproxyInbound>,
    pub udp_dispatcher: Arc<dyn UdpDispatcher>,
    pub policy_enforcer: Arc<PolicyEnforcer>,
    pub stats: DynStatsCollector,
    pub outbound_tags: Arc<[Box<str>]>,
    pub establishment_timeout: Duration,
    pub shutdown_timeout: Duration,
    pub resource_budgets: Arc<weneed_platform_net::connection_budget::CoreResourceBudgets>,
    pub registry: Arc<crate::vless_raw_state::RawRegistry>,
    pub accept_stop: CancellationToken,
    pub stop: CancellationToken,
}

#[cfg(all(any(target_os = "linux", target_os = "android"), feature = "udp-relay"))]
#[allow(
    clippy::too_many_lines,
    reason = "TPROXY UDP listener wires runtime dispatcher, budgets, stats, and cancellation tokens"
)]
pub async fn run_tproxy_udp_listener(args: TproxyUdpListenerArgs) {
    let TproxyUdpListenerArgs {
        std_socket,
        access_control,
        tproxy,
        udp_dispatcher,
        policy_enforcer,
        stats,
        outbound_tags,
        establishment_timeout,
        shutdown_timeout,
        resource_budgets,
        registry,
        accept_stop,
        stop,
    } = args;
    let Ok(async_sock) = tokio::net::UdpSocket::from_std(std_socket) else {
        return;
    };
    let local_addr = async_sock
        .local_addr()
        .ok()
        .map(|addr| SocketAddr::new(addr.ip().to_canonical(), addr.port()));
    let sessions: Arc<Mutex<HashMap<SocketAddr, mpsc::Sender<TproxyUplinkPacket>>>> =
        Arc::new(Mutex::new(HashMap::new()));
    let mut join_set = tokio::task::JoinSet::new();
    let workers_stop = CancellationToken::new();
    let nat_plan = tproxy.plan.udp_nat();
    let max_sessions = effective_tproxy_udp_max_sessions(nat_plan);
    let (udp_idle_base, explicit_udp_idle) = tproxy_udp_idle_policy(
        tproxy.plan.udp_timeout_secs(),
        &policy_enforcer,
        tproxy.policy_profile.as_deref(),
    );
    let mut buf = vec![0u8; 65_536];

    loop {
        while join_set.try_join_next().is_some() {}
        let recv_result = tokio::select! {
            biased;
            () = stop.cancelled() => break,
            ready = async_sock.readable() => {
                if ready.is_err() {
                    break;
                }
                match async_sock.try_io(Interest::READABLE, || {
                    recv_tproxy_udp_origdst_with_dscp_fd(async_sock.as_fd(), &mut buf)
                }) {
                    Ok(tuple) => Some(tuple),
                    Err(err) if err.kind() == io::ErrorKind::WouldBlock => continue,
                    Err(_) => break,
                }
            }
        };
        let Some((len, peer_addr, maybe_orig_dst, _dscp)) = recv_result else {
            continue;
        };
        let Some(orig_dst) = maybe_orig_dst else {
            continue;
        };
        if access_control
            .as_deref()
            .is_some_and(|acl| !acl.allows(peer_addr.ip()))
        {
            continue;
        }
        if is_transparent_self_loop(
            orig_dst,
            &tproxy.listener_addrs,
            #[cfg(target_os = "linux")]
            tproxy.netns.as_deref(),
        ) {
            continue;
        }
        let pkt = buf.get(..len).unwrap_or_default().to_vec();
        let peer_canon = SocketAddr::new(peer_addr.ip().to_canonical(), peer_addr.port());
        let orig_canon = SocketAddr::new(orig_dst.ip().to_canonical(), orig_dst.port());
        let packet = TproxyUplinkPacket {
            orig_dst: orig_canon,
            payload: pkt,
        };
        let existing_tx = {
            let map = sessions
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            map.get(&peer_canon).cloned()
        };
        let packet = if let Some(tx) = existing_tx {
            match tx.try_send(packet) {
                Ok(()) | Err(mpsc::error::TrySendError::Full(_)) => continue,
                Err(mpsc::error::TrySendError::Closed(returned)) => returned,
            }
        } else {
            packet
        };
        let Some(activity) = registry.admit_ingress(&accept_stop) else {
            continue;
        };
        let Ok(session_permit) = reserve_inbound_udp_nat_session(
            Some(&resource_budgets),
            tproxy.identity.tag(),
            nat_plan,
        ) else {
            continue;
        };
        let Ok(admitted) = policy_enforcer.admit_session(
            tproxy.identity.tag(),
            tproxy.policy_profile.as_deref(),
            None,
            Some(peer_canon.ip()),
        ) else {
            continue;
        };
        let (tx, rx) = mpsc::channel(TPROXY_UDP_CHANNEL_CAP);
        {
            let mut map = sessions
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if max_sessions.is_some_and(|limit| map.len() >= limit) {
                continue;
            }
            map.insert(peer_canon, tx.clone());
        }
        let sessions_ref = Arc::clone(&sessions);
        let tproxy_ref = Arc::clone(&tproxy);
        let udp_ref = Arc::clone(&udp_dispatcher);
        let stats_ref = Arc::clone(&stats);
        let outbound_tags_ref = Arc::clone(&outbound_tags);
        let budgets_ref = Arc::clone(&resource_budgets);
        let stop_ref = workers_stop.clone();
        join_set.spawn(async move {
            let _activity = activity;
            let _guard = TproxySessionGuard {
                sessions: sessions_ref,
                key: peer_canon,
                tx,
            };
            run_tproxy_udp_session(TproxyUdpSessionArgs {
                initial: packet,
                rx,
                peer_addr: peer_canon,
                local_addr,
                nat_plan,
                session_permit,
                admitted,
                tproxy: tproxy_ref,
                udp_dispatcher: udp_ref,
                stats: stats_ref,
                outbound_tags: outbound_tags_ref,
                establishment_timeout,
                udp_idle_base,
                explicit_udp_idle,
                resource_budgets: budgets_ref,
                stop: stop_ref,
            })
            .await;
        });
    }

    workers_stop.cancel();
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

#[cfg(all(any(target_os = "linux", target_os = "android"), feature = "udp-relay"))]
struct TproxyReplySocketCache {
    sockets: HashMap<SocketAddr, Arc<tokio::net::UdpSocket>>,
    fifo: VecDeque<SocketAddr>,
}

#[cfg(all(any(target_os = "linux", target_os = "android"), feature = "udp-relay"))]
impl TproxyReplySocketCache {
    fn new() -> Self {
        Self {
            sockets: HashMap::new(),
            fifo: VecDeque::new(),
        }
    }

    fn get_or_bind(
        &mut self,
        src_addr: SocketAddr,
        tproxy: &PreparedTproxyInbound,
    ) -> Option<Arc<tokio::net::UdpSocket>> {
        if let Some(existing) = self.sockets.get(&src_addr) {
            return Some(Arc::clone(existing));
        }
        let iface = tproxy.bind_interface.as_deref().map(str::to_owned);
        let mark = tproxy.routing_mark;
        let bind_fn = move || bind_tproxy_udp_reply_socket(src_addr, iface.as_deref(), mark);
        #[cfg(target_os = "linux")]
        let std_reply = match tproxy.netns.as_ref() {
            Some(ns) => ns.run(bind_fn).ok()?,
            None => bind_fn().ok()?,
        };
        #[cfg(target_os = "android")]
        let std_reply = bind_fn().ok()?;
        let sock = Arc::new(tokio::net::UdpSocket::from_std(std_reply).ok()?);
        if self.fifo.len() >= TPROXY_REPLY_SOCK_CACHE_CAP
            && let Some(evict) = self.fifo.pop_front()
        {
            self.sockets.remove(&evict);
        }
        self.fifo.push_back(src_addr);
        self.sockets.insert(src_addr, Arc::clone(&sock));
        Some(sock)
    }
}

#[cfg(all(any(target_os = "linux", target_os = "android"), feature = "udp-relay"))]
struct TproxyUdpSessionArgs {
    initial: TproxyUplinkPacket,
    rx: mpsc::Receiver<TproxyUplinkPacket>,
    peer_addr: SocketAddr,
    local_addr: Option<SocketAddr>,
    nat_plan: weneed_config_adapter::NativeTunUdpNatPlan,
    session_permit: Option<weneed_platform_net::connection_budget::InboundUdpSessionPermit>,
    admitted: crate::AdmittedPolicySession,
    tproxy: Arc<PreparedTproxyInbound>,
    udp_dispatcher: Arc<dyn UdpDispatcher>,
    stats: DynStatsCollector,
    outbound_tags: Arc<[Box<str>]>,
    establishment_timeout: Duration,
    udp_idle_base: Option<Duration>,
    #[allow(
        clippy::option_option,
        reason = "None=inherit and tighten with outbound policy, Some(None)=explicit unlimited (0s), Some(Some(d))=explicit finite timeout"
    )]
    explicit_udp_idle: Option<Option<Duration>>,
    resource_budgets: Arc<weneed_platform_net::connection_budget::CoreResourceBudgets>,
    stop: CancellationToken,
}

#[cfg(all(any(target_os = "linux", target_os = "android"), feature = "udp-relay"))]
#[allow(
    clippy::too_many_lines,
    reason = "TPROXY UDP session supervisor owns AdaptiveUdpNatPool, bounded transparent reply sockets, policy eviction, and stats accounting"
)]
async fn run_tproxy_udp_session(args: TproxyUdpSessionArgs) {
    let TproxyUdpSessionArgs {
        initial,
        mut rx,
        peer_addr,
        local_addr,
        nat_plan,
        session_permit,
        admitted,
        tproxy,
        udp_dispatcher,
        stats,
        outbound_tags,
        establishment_timeout,
        udp_idle_base,
        explicit_udp_idle,
        resource_budgets,
        stop,
    } = args;
    let inbound_tag = tproxy.identity.tag();
    let policy_watch = admitted.watch();
    let (pool, mut reply_rx) = build_tproxy_udp_nat_pool(TproxyUdpNatPoolArgs {
        udp_dispatcher,
        resource_budgets: Some(resource_budgets),
        identity: Arc::clone(&tproxy.identity),
        peer_addr,
        local_addr,
        nat_plan,
        establishment_timeout,
        session_permit,
        dns_hijack: tproxy.dns_hijack.clone(),
        rate_limiter: admitted.rate_limiter().cloned(),
        udp_idle_base,
        explicit_udp_idle,
        cancel: stop.clone(),
    });

    let mut reply_cache = TproxyReplySocketCache::new();
    let mut up_totals: HashMap<usize, u64> = HashMap::new();
    let mut down_totals: HashMap<usize, u64> = HashMap::new();

    let send_initial_len = initial.payload.len() as u64;
    let initial_dest = Destination::new(
        Network::Udp,
        Host::Ip(initial.orig_dst.ip().to_canonical()),
        initial.orig_dst.port(),
    );
    if let Ok(outcome) = pool.send_to(initial_dest, initial.payload).await
        && !outcome.blocked
    {
        *up_totals.entry(outcome.outbound_index).or_insert(0) += send_initial_len;
    }

    loop {
        let idle_deadline = pool.next_policy_idle_deadline();
        tokio::select! {
            biased;
            () = stop.cancelled() => break,
            () = policy_watch.wait_cancelled_or_expired() => break,
            () = crate::connection_policy::sleep_until_optional(idle_deadline) => {
                pool.evict_idle_by_policy().await;
                if pool.is_session_idle_expired() {
                    break;
                }
            }
            maybe_up = rx.recv() => {
                let Some(pkt) = maybe_up else { break };
                let plen = pkt.payload.len() as u64;
                let dest = Destination::new(
                    Network::Udp,
                    Host::Ip(pkt.orig_dst.ip().to_canonical()),
                    pkt.orig_dst.port(),
                );
                if let Ok(outcome) = pool.send_to(dest, pkt.payload).await
                    && !outcome.blocked
                {
                    *up_totals.entry(outcome.outbound_index).or_insert(0) += plen;
                }
            }
            maybe_down = reply_rx.recv() => {
                let Some(reply) = maybe_down else { break };
                let Host::Ip(src_ip) = reply.source.host() else {
                    continue;
                };
                let src_addr = SocketAddr::new(src_ip.to_canonical(), reply.source.port());
                if let Some(sock) = reply_cache.get_or_bind(src_addr, &tproxy)
                    && sock.send_to(&reply.payload, peer_addr).await.is_ok()
                {
                    *down_totals.entry(reply.outbound_index).or_insert(0) += reply.payload.len() as u64;
                }
            }
        }
    }

    pool.close().await;
    for (idx, up_b) in up_totals {
        let down_b = down_totals.remove(&idx).unwrap_or(0);
        let outbound_tag = outbound_tags.get(idx).map(Box::as_ref);
        stats.record_bytes(Some(inbound_tag), outbound_tag, None, up_b, down_b);
    }
    for (idx, down_b) in down_totals {
        let outbound_tag = outbound_tags.get(idx).map(Box::as_ref);
        stats.record_bytes(Some(inbound_tag), outbound_tag, None, 0, down_b);
    }
}

impl crate::hooks::TransparentInboundTarget for PreparedRedirectInbound {
    fn serve_tcp_io<'a>(
        &'a self,
        tcp_socket: TcpStream,
        route_local: SocketAddr,
        peer: SocketAddr,
        dispatcher: &'a dyn crate::native_socks_transport::NativeTcpDispatcher<
            Session = crate::socks_raw_async_session::RawUploadReady,
        >,
        admitted_at: Instant,
        policy: crate::SocksSessionPolicy,
        cancellation: &'a CancellationToken,
        observer: &'a dyn crate::socks_async_session::AsyncSocksSessionObserver,
        streams: &'a weneed_platform_net::connection_budget::StreamBudget,
    ) -> crate::native_socks_transport::NativeFuture<'a, crate::AsyncRawSocksSessionReport>
    {
        Box::pin(serve_redirect_tcp_io(
            tcp_socket,
            self,
            TransparentTcpSessionCtx {
                local_addr: route_local,
                peer_addr: peer,
                dispatcher,
                admitted_at,
                policy,
                cancellation,
                observer,
                streams,
            },
        ))
    }
}

#[cfg(any(target_os = "linux", target_os = "android"))]
impl crate::hooks::TransparentInboundTarget for PreparedTproxyInbound {
    fn serve_tcp_io<'a>(
        &'a self,
        tcp_socket: TcpStream,
        route_local: SocketAddr,
        peer: SocketAddr,
        dispatcher: &'a dyn crate::native_socks_transport::NativeTcpDispatcher<
            Session = crate::socks_raw_async_session::RawUploadReady,
        >,
        admitted_at: Instant,
        policy: crate::SocksSessionPolicy,
        cancellation: &'a CancellationToken,
        observer: &'a dyn crate::socks_async_session::AsyncSocksSessionObserver,
        streams: &'a weneed_platform_net::connection_budget::StreamBudget,
    ) -> crate::native_socks_transport::NativeFuture<'a, crate::AsyncRawSocksSessionReport>
    {
        Box::pin(serve_tproxy_tcp_io(
            tcp_socket,
            self,
            TransparentTcpSessionCtx {
                local_addr: route_local,
                peer_addr: peer,
                dispatcher,
                admitted_at,
                policy,
                cancellation,
                observer,
                streams,
            },
        ))
    }

    #[cfg(feature = "udp-relay")]
    fn run_tproxy_udp(
        self: Arc<Self>,
        std_socket: std::net::UdpSocket,
        access_control: Option<Arc<InboundAccessControl>>,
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
    ) -> crate::native_socks_transport::NativeFuture<'static, ()> {
        Box::pin(run_tproxy_udp_listener(TproxyUdpListenerArgs {
            std_socket,
            access_control,
            tproxy: self,
            udp_dispatcher,
            policy_enforcer,
            stats,
            outbound_tags,
            establishment_timeout,
            shutdown_timeout,
            resource_budgets,
            registry,
            accept_stop,
            stop,
        }))
    }
}
