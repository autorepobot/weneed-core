// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::{Arc, mpsc};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use weneed_config_adapter::{
    InboundAccessControl, InboundHandlerPlan, InboundListenPlan, StreamNetwork, StreamSecurityPlan,
};
use weneed_reality_server_flight::CancellationToken;

use crate::TcpDispatcherReport;
use crate::native_socks_frontend::PreparedRawInbound;
use crate::raw_tls_config::prepared_server_with_admission;
use crate::tcp_dispatcher::DispatcherCounters;
#[cfg(target_os = "linux")]
use crate::tcp_outbound::raw as raw_outbound;
use crate::tcp_outbound::raw::CoreNativeRawSocksPrepareError;

use super::bindings::{PendingHostSelectionGroup, RawInboundTarget, RawUdpTarget, collides};
use super::{CoreNativeRawSocksObserver, CoreNativeRawSocksReport};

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
        listener_tasks: super::ListenerTaskReport::default(),
        shutdown_bound_exceeded: false,
        resource_cleanup_clean: false,
        clean: false,
    }
}

pub(crate) struct NativeRawCoreService {
    pub(super) stop: CancellationToken,
    pub(super) session_stop: CancellationToken,
    pub(super) has_shutdown_drain: bool,
    #[cfg(feature = "transport-anytls")]
    pub(crate) idle_pools: crate::anytls_client::IdleDrain,
    pub(super) accept_stop: crate::core_host::AcceptStopSignal,
    pub(super) observer: Arc<CoreNativeRawSocksObserver>,
    pub(super) report_source: Arc<DispatcherCounters>,
    pub(super) local_addrs: Box<[SocketAddr]>,
    pub(super) tcp_addrs: Box<[SocketAddr]>,
    pub(super) udp_addrs: Box<[SocketAddr]>,
    pub(super) worker: Option<JoinHandle<CoreNativeRawSocksReport>>,
}
impl NativeRawCoreService {
    pub(crate) fn accept_stop_signal(&self) -> crate::core_host::AcceptStopSignal {
        self.accept_stop.clone()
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
    if tcp_targets
        .iter()
        .any(|prev| collides(&prev.options, prev.bind_addr, opts.options, addr))
    {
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

pub(super) struct UdpPushOpts<'a> {
    pub(super) options: &'a weneed_config_adapter::InboundSocketOptions,
    #[cfg(target_os = "linux")]
    pub(super) netns_map: &'a mut raw_outbound::LinuxNetnsMap,
    #[cfg(any(target_os = "linux", target_os = "android"))]
    pub(super) is_tproxy: bool,
}

pub(super) fn push_unique_udp(
    index: usize,
    addr: SocketAddr,
    access_control: Option<Arc<InboundAccessControl>>,
    udp_targets: &mut Vec<RawUdpTarget>,
    opts: &mut UdpPushOpts<'_>,
) -> Result<(), CoreNativeRawSocksPrepareError> {
    if udp_targets
        .iter()
        .any(|prev| collides(&prev.options, prev.bind_addr, opts.options, addr))
    {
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

pub(super) fn prepare_inbound_security(
    inbound: &InboundHandlerPlan,
    vision_flow: bool,
) -> Result<weneed_protocols::inbound::InboundSecurity, CoreNativeRawSocksPrepareError> {
    match inbound.stream() {
        None => Ok(weneed_protocols::inbound::InboundSecurity::None),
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
                StreamSecurityPlan::None => Ok(weneed_protocols::inbound::InboundSecurity::None),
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
                    Ok(weneed_protocols::inbound::InboundSecurity::Tls {
                        tls: prepared,
                        reject_unknown_sni: raw_tls.reject_unknown_sni(),
                    })
                }
                StreamSecurityPlan::Reality(weneed_config_adapter::RealityPlan::Server(
                    real_plan,
                )) => {
                    let slot =
                        crate::inbound_reality::InboundRealitySlot::prepare(real_plan, false)
                            .map_err(CoreNativeRawSocksPrepareError::Unsupported)?
                            .with_vision_flow(vision_flow);
                    Ok(weneed_protocols::inbound::InboundSecurity::Reality(
                        Arc::new(slot),
                    ))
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

#[cfg_attr(
    not(target_os = "linux"),
    allow(
        clippy::unnecessary_wraps,
        reason = "Linux netns resolution returns Result from this shared helper"
    )
)]
pub(super) fn queue_host_selections(
    index: usize,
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
            plan: hs.clone(),
            #[cfg(target_os = "linux")]
            netns,
        });
    }
    Ok(())
}
