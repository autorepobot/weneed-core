// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener};
use std::sync::{Arc, mpsc};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use weneed_config_adapter::{
    InboundAccessControl, InboundHandlerPlan, InboundListenPlan, StreamNetwork, StreamSecurityPlan,
};
use weneed_reality_server_flight::CancellationToken;

use crate::native_socks_frontend::PreparedRawInbound;
use crate::raw_tls_config::prepared_server_with_admission;
use crate::tcp_dispatcher::DispatcherCounters;
#[cfg(target_os = "linux")]
use crate::tcp_outbound::raw as raw_outbound;
use crate::tcp_outbound::raw::CoreNativeRawSocksPrepareError;
use crate::TcpDispatcherReport;

use super::{CoreNativeRawSocksObserver, CoreNativeRawSocksReport};
#[cfg(any(feature = "transport-hysteria2", feature = "transport-tuic"))]
use super::prepared::{Hy2TargetsVec, RawQuicUdpSocketSpec, TuicTargetsVec, UdpTargetsVec};
#[cfg(feature = "tun-tcp")]
use super::prepared::RawUdpTarget;
#[cfg(not(feature = "tun-tcp"))]
use super::prepared::RawUdpTargetPlaceholder;
use super::prepared::{
    HostSelectionTargetKind, PendingHostSelectionGroup, RawInboundTarget, TrojanUdpTarget,
};

pub(crate) struct CoreNativeRawSocksStartError {
    pub(crate) kind: io::ErrorKind,
    pub(crate) report: Box<CoreNativeRawSocksReport>,
    pub(crate) shutdown_started_at: Instant,
    pub(crate) physical_resolution: Option<(usize, crate::TcpDispatchError)>,
}
pub(super) fn empty_report(observer: &CoreNativeRawSocksObserver) -> CoreNativeRawSocksReport {
    CoreNativeRawSocksReport {
        #[cfg(feature = "transport-xhttp")]
        xhttp_tcp_tasks: None,
        snapshot: observer.snapshot(),
        dispatcher: TcpDispatcherReport::default(),
        exit_error: None,
        auth: None,
        shutdown_duration: Duration::ZERO,
        frontend_drain: crate::DrainOutcome::Completed,
        shutdown_bound_exceeded: false,
        resource_cleanup_clean: false,
        clean: false,
    }
}

pub(super) fn bind_raw_tcp_listener(
    entry: &RawInboundTarget,
    log_runtime: Option<&crate::LogRuntime>,
) -> io::Result<TcpListener> {
    let is_transparent = {
        #[cfg(any(target_os = "linux", target_os = "android"))]
        {
            entry.is_transparent
        }
        #[cfg(not(any(target_os = "linux", target_os = "android")))]
        {
            false
        }
    };
    #[cfg(target_os = "linux")]
    if let Some(ns) = entry.netns.as_ref() {
        return ns.run(|| {
            crate::listener_socket::bind_configured_tcp_listener(
                entry.bind_addr,
                &entry.options,
                is_transparent,
                128,
                log_runtime,
            )
        });
    }
    crate::listener_socket::bind_configured_tcp_listener(
        entry.bind_addr,
        &entry.options,
        is_transparent,
        128,
        log_runtime,
    )
}

pub(super) fn bind_udp_socket_with_options(
    bind_addr: SocketAddr,
    options: &weneed_config_adapter::InboundSocketOptions,
    #[cfg(target_os = "linux")] netns: Option<&Arc<raw_outbound::LinuxNetnsHandle>>,
    is_tproxy: bool,
    log_runtime: Option<&crate::LogRuntime>,
) -> io::Result<std::net::UdpSocket> {
    #[cfg(target_os = "linux")]
    if let Some(ns) = netns {
        return ns.run(|| {
            crate::listener_socket::bind_configured_udp_listener(
                bind_addr,
                options,
                is_tproxy,
                log_runtime,
            )
        });
    }
    crate::listener_socket::bind_configured_udp_listener(
        bind_addr,
        options,
        is_tproxy,
        log_runtime,
    )
}

#[cfg(feature = "tun-tcp")]
pub(super) fn bind_raw_udp_listener(
    entry: &RawUdpTarget,
    log_runtime: Option<&crate::LogRuntime>,
) -> io::Result<std::net::UdpSocket> {
    let is_tproxy = {
        #[cfg(any(target_os = "linux", target_os = "android"))]
        {
            entry.is_tproxy
        }
        #[cfg(not(any(target_os = "linux", target_os = "android")))]
        {
            false
        }
    };
    bind_udp_socket_with_options(
        entry.bind_addr,
        &entry.options,
        #[cfg(target_os = "linux")]
        entry.netns.as_ref(),
        is_tproxy,
        log_runtime,
    )
}

#[cfg(any(feature = "transport-hysteria2", feature = "transport-tuic"))]
pub(super) fn bind_quic_udp_listener(
    spec: &RawQuicUdpSocketSpec,
    log_runtime: Option<&crate::LogRuntime>,
) -> io::Result<std::net::UdpSocket> {
    bind_udp_socket_with_options(
        spec.bind_addr,
        &spec.options,
        #[cfg(target_os = "linux")]
        spec.netns.as_ref(),
        false,
        log_runtime,
    )
}

pub(super) fn bind_trojan_udp_listener(
    entry: &TrojanUdpTarget,
    log_runtime: Option<&crate::LogRuntime>,
) -> io::Result<std::net::UdpSocket> {
    bind_udp_socket_with_options(
        entry.bind_addr,
        &entry.options,
        #[cfg(target_os = "linux")]
        entry.netns.as_ref(),
        false,
        log_runtime,
    )
}
pub(crate) struct NativeRawCoreService {
    pub(super) stop: CancellationToken,
    pub(super) session_stop: CancellationToken,
    pub(super) has_shutdown_drain: bool,
    pub(super) accept_stop: crate::core_host::AcceptStopSignal,
    pub(super) finished: Arc<std::sync::atomic::AtomicBool>,
    pub(super) observer: Arc<CoreNativeRawSocksObserver>,
    pub(super) report_source: Arc<DispatcherCounters>,
    pub(super) local_addrs: Box<[SocketAddr]>,
    pub(super) tcp_addrs: Box<[SocketAddr]>,
    pub(super) udp_addrs: Box<[SocketAddr]>,
    pub(super) worker: Option<JoinHandle<CoreNativeRawSocksReport>>,
}
impl NativeRawCoreService {
    pub(crate) fn stop_accepting_handle(&self) -> impl Fn() + Send + Sync + 'static {
        let signal = self.accept_stop.clone();
        let finished = Arc::clone(&self.finished);
        move || {
            signal.trigger_and_wait(|| finished.load(std::sync::atomic::Ordering::Acquire));
        }
    }

    pub(crate) fn request_shutdown(&self) {
        self.observer.stopping();
        if self.accept_stop.cancel.is_cancelled() || !self.has_shutdown_drain {
            self.session_stop.cancel();
        }
        self.stop.cancel();
    }
    pub(crate) fn is_finished(&self) -> bool {
        self.worker.as_ref().is_none_or(JoinHandle::is_finished)
    }
    pub(crate) fn report_source(&self) -> Arc<DispatcherCounters> {
        Arc::clone(&self.report_source)
    }
    pub(crate) fn observer(&self) -> Arc<CoreNativeRawSocksObserver> {
        Arc::clone(&self.observer)
    }
    pub(crate) fn local_addrs(&self) -> &[SocketAddr] {
        &self.local_addrs
    }
    pub(crate) fn tcp_addrs(&self) -> &[SocketAddr] {
        &self.tcp_addrs
    }
    pub(crate) fn udp_addrs(&self) -> &[SocketAddr] {
        &self.udp_addrs
    }
    pub(crate) fn shutdown(mut self) -> CoreNativeRawSocksReport {
        self.finish()
    }
    pub(super) fn finish(&mut self) -> CoreNativeRawSocksReport {
        self.request_shutdown();
        self.worker.take().map_or_else(
            || empty_report(&self.observer),
            |worker| {
                worker.join().unwrap_or_else(|_| {
                    self.observer.update(|s| s.owner_panics += 1);
                    empty_report(&self.observer)
                })
            },
        )
    }
}
impl Drop for NativeRawCoreService {
    fn drop(&mut self) {
        if self.worker.is_some() {
            let _report = self.finish();
        }
    }
}
pub(super) struct ReadyPayload {
    pub(super) counters: Arc<DispatcherCounters>,
    pub(super) local_addrs: Box<[SocketAddr]>,
    pub(super) tcp_addrs: Box<[SocketAddr]>,
    pub(super) udp_addrs: Box<[SocketAddr]>,
}
pub(super) type ReadySender = mpsc::SyncSender<Result<ReadyPayload, io::ErrorKind>>;

pub(super) fn listen_ip(listen: &InboundListenPlan) -> IpAddr {
    match listen {
        InboundListenPlan::Ip(ip) => *ip,
        InboundListenPlan::Localhost => IpAddr::V4(Ipv4Addr::LOCALHOST),
        InboundListenPlan::Any => IpAddr::V4(Ipv4Addr::UNSPECIFIED),
    }
}

pub(super) type ListenAddrWithAcl = (SocketAddr, Option<Arc<InboundAccessControl>>);

pub(super) fn primary_listen_addrs(
    inbound: &InboundHandlerPlan,
) -> Result<Vec<ListenAddrWithAcl>, CoreNativeRawSocksPrepareError> {
    let ip = listen_ip(inbound.listen());
    if inbound.ports().is_empty() {
        if !inbound.additional_tcp_listeners().is_empty()
            || !inbound.additional_udp_listeners().is_empty()
            || !inbound.host_selections().is_empty()
            || !inbound.unix_listeners().is_empty()
        {
            return Ok(Vec::new());
        }
        return Err(CoreNativeRawSocksPrepareError::Unsupported(
            "inbound listener requires listen port",
        ));
    }
    let mut addrs = Vec::new();
    for range in inbound.ports() {
        for port in range.from()..=range.to() {
            if port == 0 {
                return Err(CoreNativeRawSocksPrepareError::Unsupported(
                    "inbound listener requires non-zero port",
                ));
            }
            addrs.push((SocketAddr::new(ip, port), inbound.access_control().cloned()));
        }
    }
    Ok(addrs)
}

pub(super) fn listeners_collide(
    a_netns: Option<&str>,
    a_addr: SocketAddr,
    a_dual_stack: bool,
    b_netns: Option<&str>,
    b_addr: SocketAddr,
    b_dual_stack: bool,
) -> bool {
    if a_netns != b_netns {
        return false;
    }
    if a_addr == b_addr {
        return true;
    }
    if a_addr.port() != b_addr.port() {
        return false;
    }
    let a_wild_dual = a_dual_stack && a_addr.ip() == IpAddr::V6(std::net::Ipv6Addr::UNSPECIFIED);
    let b_wild_dual = b_dual_stack && b_addr.ip() == IpAddr::V6(std::net::Ipv6Addr::UNSPECIFIED);
    (a_wild_dual && b_addr.is_ipv4()) || (b_wild_dual && a_addr.is_ipv4())
}

pub(super) struct TcpPushOpts<'a> {
    pub(super) options: &'a weneed_config_adapter::InboundSocketOptions,
    #[cfg(target_os = "linux")]
    pub(super) netns_map: &'a mut raw_outbound::LinuxNetnsMap,
    #[cfg(any(target_os = "linux", target_os = "android"))]
    pub(super) is_transparent: bool,
}

pub(super) fn push_unique_tcp(
    index: usize,
    addr: SocketAddr,
    access_control: Option<Arc<InboundAccessControl>>,
    tcp_targets: &mut Vec<RawInboundTarget>,
    opts: &mut TcpPushOpts<'_>,
) -> Result<(), CoreNativeRawSocksPrepareError> {
    let dual = opts.options.dual_stack.unwrap_or(false);
    let netns_name = opts.options.netns.as_deref();
    if tcp_targets.iter().any(|prev| {
        listeners_collide(
            prev.options.netns.as_deref(),
            prev.bind_addr,
            prev.options.dual_stack.unwrap_or(false),
            netns_name,
            addr,
            dual,
        )
    }) {
        return Err(CoreNativeRawSocksPrepareError::Unsupported(
            "duplicate proxy listener address",
        ));
    }
    #[cfg(target_os = "linux")]
    let netns = match opts.options.netns.as_deref() {
        Some(spec) => Some(opts.netns_map.resolve(spec)?),
        None => None,
    };
    tcp_targets.push(RawInboundTarget {
        spec: PreparedRawInbound {
            index,
            access_control,
            socket_options: opts.options.clone(),
        },
        bind_addr: addr,
        options: opts.options.clone(),
        #[cfg(target_os = "linux")]
        netns,
        #[cfg(any(target_os = "linux", target_os = "android"))]
        is_transparent: opts.is_transparent,
    });
    Ok(())
}

pub(super) fn push_unique_trojan_udp(
    index: usize,
    addr: SocketAddr,
    access_control: Option<Arc<InboundAccessControl>>,
    trojan_udp_targets: &mut Vec<TrojanUdpTarget>,
    opts: &mut TcpPushOpts<'_>,
) -> Result<(), CoreNativeRawSocksPrepareError> {
    let dual = opts.options.dual_stack.unwrap_or(false);
    let netns_name = opts.options.netns.as_deref();
    if trojan_udp_targets.iter().any(|prev| {
        listeners_collide(
            prev.options.netns.as_deref(),
            prev.bind_addr,
            prev.options.dual_stack.unwrap_or(false),
            netns_name,
            addr,
            dual,
        )
    }) {
        return Err(CoreNativeRawSocksPrepareError::Unsupported(
            "duplicate Trojan UDP listener address",
        ));
    }
    #[cfg(target_os = "linux")]
    let netns = match opts.options.netns.as_deref() {
        Some(spec) => Some(opts.netns_map.resolve(spec)?),
        None => None,
    };
    trojan_udp_targets.push(TrojanUdpTarget {
        index,
        bind_addr: addr,
        access_control,
        options: opts.options.clone(),
        #[cfg(target_os = "linux")]
        netns,
    });
    Ok(())
}

pub(super) struct UdpPushOpts<'a> {
    pub(super) options: &'a weneed_config_adapter::InboundSocketOptions,
    #[cfg(target_os = "linux")]
    pub(super) netns_map: &'a mut raw_outbound::LinuxNetnsMap,
    #[cfg(any(target_os = "linux", target_os = "android"))]
    pub(super) is_tproxy: bool,
}

#[cfg(feature = "tun-tcp")]
pub(super) fn push_unique_udp(
    index: usize,
    addr: SocketAddr,
    access_control: Option<Arc<InboundAccessControl>>,
    udp_targets: &mut Vec<RawUdpTarget>,
    opts: &mut UdpPushOpts<'_>,
) -> Result<(), CoreNativeRawSocksPrepareError> {
    let dual = opts.options.dual_stack.unwrap_or(false);
    let netns_name = opts.options.netns.as_deref();
    if udp_targets.iter().any(|prev| {
        listeners_collide(
            prev.options.netns.as_deref(),
            prev.bind_addr,
            prev.options.dual_stack.unwrap_or(false),
            netns_name,
            addr,
            dual,
        )
    }) {
        return Err(CoreNativeRawSocksPrepareError::Unsupported(
            "duplicate UDP listener address",
        ));
    }
    #[cfg(target_os = "linux")]
    let netns = match opts.options.netns.as_deref() {
        Some(spec) => Some(opts.netns_map.resolve(spec)?),
        None => None,
    };
    udp_targets.push(RawUdpTarget {
        index,
        bind_addr: addr,
        access_control,
        options: opts.options.clone(),
        #[cfg(target_os = "linux")]
        netns,
        #[cfg(any(target_os = "linux", target_os = "android"))]
        is_tproxy: opts.is_tproxy,
    });
    Ok(())
}

#[cfg(not(feature = "tun-tcp"))]
pub(super) fn push_unique_udp(
    index: usize,
    addr: SocketAddr,
    access_control: Option<Arc<InboundAccessControl>>,
    udp_targets: &mut Vec<RawUdpTargetPlaceholder>,
    _opts: &mut UdpPushOpts<'_>,
) -> Result<(), CoreNativeRawSocksPrepareError> {
    if udp_targets.iter().any(|prev| prev.bind_addr == addr) {
        return Err(CoreNativeRawSocksPrepareError::Unsupported(
            "duplicate UDP listener address",
        ));
    }
    udp_targets.push(RawUdpTargetPlaceholder {
        _index: index,
        bind_addr: addr,
        _access_control: access_control,
    });
    Ok(())
}

pub(super) fn prepare_inbound_security(
    inbound: &InboundHandlerPlan,
    vision_flow: bool,
) -> Result<crate::sni_router::RawInboundSecurity, CoreNativeRawSocksPrepareError> {
    match inbound.stream() {
        None => Ok(crate::sni_router::RawInboundSecurity::None),
        Some(stream) => {
            if stream.network() != StreamNetwork::Tcp
                || stream.address().is_some()
                || stream.port().is_some()
            {
                return Err(CoreNativeRawSocksPrepareError::Unsupported(
                    "inbound stream transport must be plain or TLS TCP",
                ));
            }
            match stream.security() {
                StreamSecurityPlan::None => Ok(crate::sni_router::RawInboundSecurity::None),
                StreamSecurityPlan::Tls(tls_plan) => {
                    let Some(raw_tls) = tls_plan.raw_server() else {
                        return Err(CoreNativeRawSocksPrepareError::Unsupported(
                            "TLS inbound requires server TLS material",
                        ));
                    };
                    let prepared = prepared_server_with_admission(raw_tls).map_err(|_| {
                        CoreNativeRawSocksPrepareError::Unsupported(
                            "TLS inbound server configuration failed",
                        )
                    })?;
                    if vision_flow {
                        crate::raw_tls_config::mark_server_config_vision(&prepared.config);
                    }
                    Ok(crate::sni_router::RawInboundSecurity::Tls(
                        prepared,
                        raw_tls.reject_unknown_sni(),
                    ))
                }
                StreamSecurityPlan::Reality(weneed_config_adapter::RealityPlan::Server(
                    real_plan,
                )) => {
                    let slot =
                        crate::inbound_reality::InboundRealitySlot::prepare(real_plan, false)
                            .map_err(CoreNativeRawSocksPrepareError::Unsupported)?
                            .with_vision_flow(vision_flow);
                    Ok(crate::sni_router::RawInboundSecurity::Reality(Arc::new(
                        slot,
                    )))
                }
                StreamSecurityPlan::Reality(weneed_config_adapter::RealityPlan::Client(_)) => {
                    Err(CoreNativeRawSocksPrepareError::Unsupported(
                        "inbound REALITY requires server settings",
                    ))
                }
            }
        }
    }
}

#[cfg(any(feature = "transport-hysteria2", feature = "transport-tuic"))]
fn quic_spec_collides(
    spec: &RawQuicUdpSocketSpec,
    netns_name: Option<&str>,
    addr: SocketAddr,
    dual: bool,
) -> bool {
    listeners_collide(
        spec.options.netns.as_deref(),
        spec.bind_addr,
        spec.options.dual_stack.unwrap_or(false),
        netns_name,
        addr,
        dual,
    )
}

#[cfg(any(feature = "transport-hysteria2", feature = "transport-tuic"))]
pub(super) fn collect_quic_udp_sockets(
    inbound: &InboundHandlerPlan,
    primary_opts: &weneed_config_adapter::InboundSocketOptions,
    udp_targets: &UdpTargetsVec,
    hy2_targets: &Hy2TargetsVec,
    tuic_targets: &TuicTargetsVec,
    #[cfg(target_os = "linux")] netns_map: &mut raw_outbound::LinuxNetnsMap,
) -> Result<Vec<RawQuicUdpSocketSpec>, CoreNativeRawSocksPrepareError> {
    if !inbound.has_listener() {
        return Ok(Vec::new());
    }
    let mut sockets: Vec<RawQuicUdpSocketSpec> = Vec::new();
    let mut push_sock = |addr: SocketAddr,
                         acl: Option<Arc<InboundAccessControl>>,
                         options: &weneed_config_adapter::InboundSocketOptions|
     -> Result<(), CoreNativeRawSocksPrepareError> {
        let dual = options.dual_stack.unwrap_or(false);
        let netns_name = options.netns.as_deref();
        #[cfg(feature = "tun-tcp")]
        if udp_targets.iter().any(|prev| {
            listeners_collide(
                prev.options.netns.as_deref(),
                prev.bind_addr,
                prev.options.dual_stack.unwrap_or(false),
                netns_name,
                addr,
                dual,
            )
        }) {
            return Err(CoreNativeRawSocksPrepareError::Unsupported(
                "duplicate UDP listener address",
            ));
        }
        #[cfg(not(feature = "tun-tcp"))]
        let _ = udp_targets;
        #[cfg(feature = "transport-hysteria2")]
        let hy2_collision = hy2_targets
            .iter()
            .flat_map(|t| t.sockets.iter())
            .any(|prev| quic_spec_collides(prev, netns_name, addr, dual));
        #[cfg(not(feature = "transport-hysteria2"))]
        let hy2_collision = {
            let _ = hy2_targets;
            false
        };
        #[cfg(feature = "transport-tuic")]
        let tuic_collision = tuic_targets
            .iter()
            .flat_map(|t| t.sockets.iter())
            .any(|prev| quic_spec_collides(prev, netns_name, addr, dual));
        #[cfg(not(feature = "transport-tuic"))]
        let tuic_collision = {
            let _ = tuic_targets;
            false
        };
        if hy2_collision
            || tuic_collision
            || sockets
                .iter()
                .any(|prev| quic_spec_collides(prev, netns_name, addr, dual))
        {
            return Err(CoreNativeRawSocksPrepareError::Unsupported(
                "duplicate UDP listener address",
            ));
        }
        #[cfg(target_os = "linux")]
        let netns = match options.netns.as_deref() {
            Some(spec) => Some(netns_map.resolve(spec)?),
            None => None,
        };
        sockets.push(RawQuicUdpSocketSpec {
            bind_addr: addr,
            access_control: acl,
            options: options.clone(),
            #[cfg(target_os = "linux")]
            netns,
        });
        Ok(())
    };
    for (addr, acl) in primary_listen_addrs(inbound)? {
        push_sock(addr, acl, primary_opts)?;
    }
    for extra in inbound.additional_udp_listeners() {
        push_sock(
            extra.address,
            extra.access_control.clone(),
            &extra.options,
        )?;
    }
    Ok(sockets)
}

#[cfg_attr(
    not(target_os = "linux"),
    allow(
        clippy::unnecessary_wraps,
        reason = "Linux netns resolution returns Result from this shared helper"
    )
)]
pub(super) fn queue_host_selections(
    index: usize,
    kind: HostSelectionTargetKind,
    inbound: &InboundHandlerPlan,
    #[cfg(target_os = "linux")] netns_map: &mut raw_outbound::LinuxNetnsMap,
    out: &mut Vec<PendingHostSelectionGroup>,
) -> Result<(), CoreNativeRawSocksPrepareError> {
    for hs in inbound.host_selections() {
        #[cfg(target_os = "linux")]
        let netns = match hs.options.netns.as_deref() {
            Some(spec) => Some(netns_map.resolve(spec)?),
            None => None,
        };
        out.push(PendingHostSelectionGroup {
            slot_index: index,
            kind,
            plan: hs.clone(),
            #[cfg(target_os = "linux")]
            netns,
        });
    }
    Ok(())
}
