// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket};
use std::sync::atomic::{AtomicBool, Ordering as AtomicOrdering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use weneed_config_adapter::{
    NativeDnsIpStrategy, NativeTunUdpNatPolicy, NativeWireguardEndpointPlan, WireguardPeerPlan,
};
use weneed_reality_server_flight::CancellationToken;
use weneed_routing_core::{
    Destination, DnsQueryOptions, DomainName, Host, HostNetworkType, InboundIdentity,
    InboundProtocol, NetworkSelectionPlan, NetworkSelectionStrategy, ResolveError, ResolveQuery,
};

use super::super::crypto::WgSecretKey;
use super::super::device::{
    WgDevice, WgDeviceHandle, WgEndpointDeviceConfig, WgOuterTransport, WgPeerSpec,
    WgUdpNoiseConfig,
};
use super::super::stack::{WgStackConfig, WgUdpNatMode, WgVirtualStackHandle};
#[cfg(feature = "udp-relay")]
use super::super::stack::{WgUdpReader, WgUdpWriter};
#[cfg(feature = "udp-relay")]
use super::peers_helpers::run_detour_outer_pump;
use super::peers_helpers::{
    amnezia_plan_to_config, build_pre_handshake_filter, peer_plan_to_spec,
};
use super::types::{
    DEFAULT_MAX_FLOWS, LivePeersState, PreparedSockets, RunningState, WireguardEndpointRuntime,
    WireguardStartServices,
};
#[cfg(feature = "udp-relay")]
use super::types::{
    WgDomainNatTable, WgMultiUdpReader, WgMultiUdpWriter, WgOutboundUdpReader, WgOutboundUdpWriter,
};
#[cfg(feature = "udp-relay")]
use weneed_platform_net::connection_budget::ConnectionBudget;
use weneed_platform_net::connection_budget::{ConnectionPermit, StreamBudget};
#[cfg(feature = "udp-relay")]
use crate::dial_detour_hooks::PlatformNetworkDetourExt;
use crate::server_resolution::ServerResolutionBackend;
use crate::socks_raw_async_session::{RawUploadReady, VlessRawUploadReady};
use crate::stats_hooks::DynStatsCollector;
#[cfg(feature = "udp-relay")]
use crate::udp_hooks::{UdpConnection, UdpDispatchError};
use crate::vless_raw_io::{self, OwnedRawIo, RawIo};
use crate::vless_raw_state::{
    RawCounters, RawSessionFacts, VlessRawFailure, VlessRawFailureKind as Kind,
    VlessRawPhase as Phase,
};
use weneed_platform_net::platform_network::{
    OutboundDialConfig, PlatformIoErrorKind, PlatformNetworkError,
};
use crate::{PlatformNetwork, PlatformNetworkPurpose, PolicyEnforcer, TcpDispatchError};

impl WireguardEndpointRuntime {
    #[allow(
        clippy::too_many_arguments,
        reason = "constructs WireguardEndpointRuntime with all runtime service dependencies"
    )]
    pub fn new(
        plan: Arc<NativeWireguardEndpointPlan>,
        platform: PlatformNetwork,
        #[cfg(target_os = "linux")] netns: Option<Arc<crate::policy_types::LinuxNetnsHandle>>,
        resolution_backend: ServerResolutionBackend,
        policy_enforcer: Arc<PolicyEnforcer>,
        stats: DynStatsCollector,
        ntp_clock: Arc<weneed_platform_net::ntp_clock::NtpClock>,
        streams: StreamBudget,
        counters: Arc<RawCounters>,
    ) -> Self {
        let identity = Arc::new(InboundIdentity::new(
            plan.tag.clone(),
            InboundProtocol::Wireguard,
        ));
        #[cfg(feature = "udp-relay")]
        let udp_sessions = plan
            .settings
            .udp_nat
            .as_ref()
            .and_then(|nat| nat.max_sessions)
            .and_then(|limit| u32::try_from(limit).ok())
            .and_then(ConnectionBudget::bounded);
        let peers = Mutex::new(LivePeersState::from_plan(&plan.settings.peers));
        Self {
            plan,
            identity,
            platform,
            canonical_hub: None,
            #[cfg(target_os = "linux")]
            netns,
            resolution_backend,
            policy_enforcer,
            stats,
            ntp_clock,
            streams,
            capacity_rejections: std::sync::atomic::AtomicU32::new(0),
            standalone_echoes: std::sync::OnceLock::new(),
            #[cfg(feature = "udp-relay")]
            udp_sessions,
            resource_budgets: weneed_platform_net::connection_budget::current_resource_budgets(),
            _counters: counters,
            peers,
            prepared_sockets: Mutex::new(None),
            io_owner: std::sync::OnceLock::new(),
            running: tokio::sync::Mutex::new(None),
            device_handle: Mutex::new(None),
            stack_handle: Mutex::new(None),
            endpoint_refresh_notify: Arc::new(tokio::sync::Notify::new()),
            edit_gate: Arc::new(tokio::sync::RwLock::new(())),
            has_v4_outer: AtomicBool::new(true),
            has_v6_outer: AtomicBool::new(false),
            bound_outer_addrs: Mutex::new(Vec::new()),
        }
    }

    #[must_use]
    pub fn plan(&self) -> &Arc<NativeWireguardEndpointPlan> {
        &self.plan
    }

    /// Attaches a Core [`crate::dial_detour_hooks::DetourHub`] so outbound dials lazily delegate to
    /// the Core's canonical running `WireguardEndpointRuntime` instead of starting a duplicate.
    #[must_use]
    pub fn with_canonical_hub(
        mut self,
        hub: Option<Arc<crate::dial_detour_hooks::DetourHub>>,
    ) -> Self {
        self.canonical_hub = hub;
        self
    }

    /// Attaches explicit Core [`weneed_platform_net::connection_budget::CoreResourceBudgets`] (wiring
    /// `general.limits.maxMemoryBytes` into the `weneed-netstack` `MemoryGovernor`).
    #[must_use]
    pub fn with_resource_budgets(
        mut self,
        resource_budgets: Option<Arc<weneed_platform_net::connection_budget::CoreResourceBudgets>>,
    ) -> Self {
        self.resource_budgets = resource_budgets;
        self
    }

    /// Configured WireGuard L3<->L4 virtual stack (`"weneed"` default or `"smoltcp"` fallback).
    #[must_use]
    pub fn stack_kind(&self) -> weneed_config_adapter::NativeTunStack {
        self.plan.stack()
    }

    /// Configured WireGuard TCP congestion control algorithm (`"bbr"` default or `"cubic"`).
    #[must_use]
    pub fn tcp_congestion(&self) -> weneed_config_adapter::WireguardTcpCongestion {
        self.plan.tcp_congestion()
    }

    /// Effective `weneed-netstack` congestion algorithm when running on `"weneed"`
    /// (`None` before start or on `"smoltcp"`).
    #[must_use]
    pub fn stack_congestion_algorithm(
        &self,
    ) -> Option<weneed_netstack_proto::engine::CongestionAlgorithm> {
        self.stack_handle
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .as_ref()
            .and_then(WgVirtualStackHandle::weneed_congestion_algorithm)
    }

    /// Effective virtual-stack memory ceiling when the runtime is started.
    #[must_use]
    pub fn stack_memory_budget_bytes(&self) -> Option<usize> {
        self.stack_handle
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .as_ref()
            .map(WgVirtualStackHandle::memory_budget_bytes)
    }

    /// Live `(used, peak)` `MemoryGovernor` snapshot when running on the `"weneed"` stack.
    #[must_use]
    pub fn stack_memory_usage_snapshot(&self) -> Option<(usize, usize)> {
        self.stack_handle
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .as_ref()
            .map(WgVirtualStackHandle::memory_usage_snapshot)
    }

    /// Resolves the canonical `WireguardEndpointRuntime` for outbound dials.
    ///
    /// Never spawns a duplicate runtime when a Core `DetourHub` is bound.
    pub(super) fn resolve_canonical_for_dial(self: &Arc<Self>) -> io::Result<Arc<Self>> {
        if self
            .stack_handle
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .is_some()
        {
            return Ok(Arc::clone(self));
        }
        if let Some(hub) = self.canonical_hub.as_ref() {
            if let Some(canonical) = hub.wireguard_runtime(self.plan.tag.as_ref()) {
                return Ok(canonical);
            }
            return Err(io::Error::new(
                io::ErrorKind::NotConnected,
                format!(
                    "WireGuard endpoint `{}` canonical runtime not registered in DetourHub",
                    self.plan.tag
                ),
            ));
        }
        let scoped_hub = super::types::ACTIVE_DIAL_DETOUR_HUB
            .try_with(Clone::clone)
            .ok()
            .flatten();
        if let Some(hub) = scoped_hub
            && let Some(canonical) = hub.wireguard_runtime(self.plan.tag.as_ref())
        {
            return Ok(canonical);
        }
        Ok(Arc::clone(self))
    }

    /// Pre-binds configured `settings.listen` UDP sockets (after `netns` materialization)
    /// and returns the bound local listener addresses.
    pub fn bind_listeners(&self) -> io::Result<Vec<SocketAddr>> {
        if self.plan.settings.listen.is_empty() || self.plan.dial.options.detour_index.is_some() {
            return Ok(Vec::new());
        }
        let mut guard = self
            .prepared_sockets
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(existing) = guard.as_ref() {
            return Ok(existing.bound_addrs.clone());
        }
        let mut sockets = Vec::with_capacity(self.plan.settings.listen.len());
        let mut addrs = Vec::with_capacity(self.plan.settings.listen.len());
        for listen in &self.plan.settings.listen {
            let bind_addr = SocketAddr::new(listen.address, listen.port);
            let ipv6_only = if listen.address == IpAddr::V6(Ipv6Addr::UNSPECIFIED) {
                Some(!listen.dual_stack)
            } else {
                None
            };
            let is_dual_stack =
                listen.address == IpAddr::V6(Ipv6Addr::UNSPECIFIED) && listen.dual_stack;
            let udp = self.bind_udp_socket(
                bind_addr,
                ipv6_only,
                self.plan.dial.reuse_addr.unwrap_or(true),
                None,
            )?;
            let actual = udp.local_addr()?;
            addrs.push(actual);
            sockets.push((udp, actual, is_dual_stack, None));
        }
        *guard = Some(PreparedSockets {
            listen_sockets: sockets,
            bound_addrs: addrs.clone(),
        });
        Ok(addrs)
    }

    pub(super) fn bind_udp_socket(
        &self,
        bind_addr: SocketAddr,
        ipv6_only: Option<bool>,
        reuse_addr: bool,
        cancel: Option<&CancellationToken>,
    ) -> io::Result<UdpSocket> {
        let platform = self.effective_dial_platform();
        self.bind_udp_socket_on(&platform, bind_addr, ipv6_only, reuse_addr, cancel, None)
    }

    fn bind_udp_socket_on(
        &self,
        platform: &PlatformNetwork,
        bind_addr: SocketAddr,
        ipv6_only: Option<bool>,
        reuse_addr: bool,
        cancel: Option<&CancellationToken>,
        target_ip: Option<IpAddr>,
    ) -> io::Result<UdpSocket> {
        let timeout_secs = self.plan.dial.connect_timeout_secs.unwrap_or(10).max(1);
        let deadline = Instant::now() + Duration::from_secs(timeout_secs);
        let platform = platform.clone();
        let cancel_token = cancel.cloned().unwrap_or_default();
        let rx_buf = self
            .plan
            .dial
            .rx_buffer_bytes
            .and_then(|v| usize::try_from(v).ok());
        let tx_buf = self
            .plan
            .dial
            .tx_buffer_bytes
            .and_then(|v| usize::try_from(v).ok());
        let do_bind = move || {
            platform
                .create_bound_udp_with_options_for_target(
                    PlatformNetworkPurpose::FreedomUdp,
                    bind_addr,
                    ipv6_only,
                    reuse_addr,
                    rx_buf,
                    tx_buf,
                    deadline,
                    &cancel_token,
                    target_ip,
                )
                .map(|(udp, _lease)| udp)
                .map_err(platform_network_err_to_io)
        };
        let res = {
            #[cfg(target_os = "linux")]
            {
                if let Some(netns) = self.netns.as_ref() {
                    netns.run(do_bind)
                } else {
                    do_bind()
                }
            }
            #[cfg(not(target_os = "linux"))]
            {
                do_bind()
            }
        }?;
        if let Some(frag) = self.plan.dial.udp_fragment() {
            let _ = weneed_tun_tcp::set_udp_dont_fragment(&res, !frag);
        }
        Ok(res)
    }

    #[cfg(test)]
    #[must_use]
    pub(crate) fn plan_for_test(&self) -> &NativeWireguardEndpointPlan {
        &self.plan
    }

    pub(crate) fn effective_dial_platform(&self) -> PlatformNetwork {
        if self.platform.outbound_dial().is_some() {
            return self.platform.clone();
        }
        let auto_detect = self.plan.dial.options.auto_detect_interface == Some(true);
        if auto_detect
            || self.plan.dial.options.bind_interface.is_some()
            || self.plan.dial.options.bind_v4.is_some()
            || self.plan.dial.options.bind_v6.is_some()
        {
            let cfg = OutboundDialConfig::from_adapter_options(
                &self.plan.dial.options,
                None,
                false,
                None,
                auto_detect,
                Arc::from([]),
            );
            return self.platform.clone().with_outbound_dial(cfg);
        }
        self.platform.clone()
    }

    pub(super) fn effective_network_selection_plan(&self) -> Option<NetworkSelectionPlan> {
        if let Some((strategy_str, types, fallback_types, fallback_delay_ms)) =
            self.plan.dial.network_selection_spec()
        {
            let strategy = NetworkSelectionStrategy::parse(strategy_str).unwrap_or_default();
            let parsed_types = (!types.is_empty()).then(|| {
                types
                    .iter()
                    .filter_map(|t| HostNetworkType::parse(t))
                    .collect::<Vec<_>>()
                    .into_boxed_slice()
            });
            let parsed_fallback = (!fallback_types.is_empty()).then(|| {
                fallback_types
                    .iter()
                    .filter_map(|t| HostNetworkType::parse(t))
                    .collect::<Vec<_>>()
                    .into_boxed_slice()
            });
            return Some(NetworkSelectionPlan {
                strategy,
                types: parsed_types,
                fallback_types: parsed_fallback,
                fallback_delay_ms,
            });
        }
        self.platform
            .outbound_dial()
            .and_then(|d| d.network_selection.clone())
    }

    fn representative_peer_ip(&self, ipv6: bool) -> Option<IpAddr> {
        let mut matching = self.plan.settings.peers.iter().filter_map(|p| {
            let ep = p.endpoint.as_ref()?;
            match ep.address {
                Host::Ip(ip) => {
                    let canon = ip.to_canonical();
                    (canon.is_ipv6() == ipv6).then_some(canon)
                }
                Host::Domain(_) => None,
            }
        });
        let first = matching.next()?;
        let mut all_same = true;
        let mut all_loopback = first.is_loopback();
        for ip in matching {
            if ip != first {
                all_same = false;
            }
            if !ip.is_loopback() {
                all_loopback = false;
            }
        }
        (all_same || all_loopback).then_some(first)
    }

    pub(super) fn resolve_peer_endpoint_addr(&self, addr: SocketAddr) -> io::Result<SocketAddr> {
        let SocketAddr::V6(v6) = addr else {
            return Ok(addr);
        };
        if !v6.ip().is_unicast_link_local() {
            return Ok(addr);
        }
        let platform = self.effective_dial_platform();
        let ns_plan = self.effective_network_selection_plan();
        let resolve = move || {
            platform
                .resolve_socket_addr_scope_id(addr, ns_plan.as_ref())
                .map(|(resolved, _iface)| resolved)
        };
        #[cfg(target_os = "linux")]
        if let Some(netns) = self.netns.as_ref() {
            return netns.run(resolve);
        }
        resolve()
    }

    fn bind_client_udp_socket(
        &self,
        ipv6: bool,
        stop: &CancellationToken,
    ) -> io::Result<UdpSocket> {
        let base_platform = self.effective_dial_platform();
        let ns_plan = self.effective_network_selection_plan();
        let explicit_source = if ipv6 {
            self.plan.dial.bind_sources.ipv6.map(IpAddr::V6)
        } else {
            self.plan.dial.bind_sources.ipv4.map(IpAddr::V4)
        };
        let target_ip = self.representative_peer_ip(ipv6);
        let resolved = {
            #[cfg(target_os = "linux")]
            {
                if let Some(netns) = self.netns.as_ref() {
                    let p = base_platform.clone();
                    let ns = ns_plan.clone();
                    netns.run(move || {
                        p.resolve_udp_client_bind(ns.as_ref(), explicit_source, target_ip, ipv6)
                    })?
                } else {
                    base_platform.resolve_udp_client_bind(
                        ns_plan.as_ref(),
                        explicit_source,
                        target_ip,
                        ipv6,
                    )?
                }
            }
            #[cfg(not(target_os = "linux"))]
            {
                base_platform.resolve_udp_client_bind(
                    ns_plan.as_ref(),
                    explicit_source,
                    target_ip,
                    ipv6,
                )?
            }
        };
        let bind_ip = resolved
            .source_ip
            .filter(|ip| ip.is_ipv6() == ipv6)
            .unwrap_or(if ipv6 {
                IpAddr::V6(Ipv6Addr::UNSPECIFIED)
            } else {
                IpAddr::V4(Ipv4Addr::UNSPECIFIED)
            });
        let bind_sock_addr = match bind_ip {
            IpAddr::V6(v6) if v6.is_unicast_link_local() => SocketAddr::V6(
                std::net::SocketAddrV6::new(v6, 0, 0, resolved.source_scope_id.unwrap_or(0)),
            ),
            ip => SocketAddr::new(ip, 0),
        };
        let reuse_addr = self.plan.dial.reuse_addr.unwrap_or(false);
        let ipv6_only = ipv6.then_some(true);
        #[cfg(target_os = "freebsd")]
        let bind_platform = base_platform.clone();
        #[cfg(not(target_os = "freebsd"))]
        let bind_platform = match resolved.bind_interface.as_deref() {
            Some(iface) => base_platform.with_interface_override(iface),
            None => base_platform.clone(),
        };
        let bind_res = self.bind_udp_socket_on(
            &bind_platform,
            bind_sock_addr,
            ipv6_only,
            reuse_addr,
            Some(stop),
            target_ip,
        );
        #[cfg(any(target_os = "linux", target_os = "android"))]
        if let Err(ref err) = bind_res
            && err.kind() == io::ErrorKind::PermissionDenied
            && resolved.bind_interface.is_some()
            && self.plan.dial.options.bind_interface.is_none()
            && !bind_ip.is_unspecified()
        {
            return self.bind_udp_socket_on(
                &base_platform,
                bind_sock_addr,
                ipv6_only,
                reuse_addr,
                Some(stop),
                target_ip,
            );
        }
        bind_res
    }

    #[must_use]
    pub(crate) fn needs_ipv6_outer_socket(&self) -> bool {
        let has_v6_peer_or_domain = self.plan.settings.peers.iter().any(|p| {
            p.endpoint.as_ref().is_some_and(|e| match e.address {
                Host::Ip(ip) => ip.is_ipv6(),
                Host::Domain(_) => true,
            })
        });
        !matches!(
            self.plan.dial.ip_strategy,
            Some(NativeDnsIpStrategy::Ipv4Only)
        ) && (self.plan.dial.bind_sources.ipv6.is_some()
            || self.plan.dial.options.bind_v6.is_some()
            || matches!(
                self.plan.dial.ip_strategy,
                Some(
                    NativeDnsIpStrategy::Ipv6Only
                        | NativeDnsIpStrategy::PreferIpv6
                        | NativeDnsIpStrategy::Dual
                )
            )
            || self.plan.settings.has_ipv6
            || has_v6_peer_or_domain)
    }

    #[must_use]
    pub(crate) fn allows_ipv4_peer_resolution(&self) -> bool {
        let has_detour = self.plan.dial.options.detour_index.is_some();
        !matches!(
            self.plan.dial.ip_strategy,
            Some(NativeDnsIpStrategy::Ipv6Only)
        ) && (self.has_v4_outer.load(AtomicOrdering::Acquire) || has_detour)
    }

    #[must_use]
    pub(crate) fn allows_ipv6_peer_resolution(&self) -> bool {
        let has_detour = self.plan.dial.options.detour_index.is_some();
        !matches!(
            self.plan.dial.ip_strategy,
            Some(NativeDnsIpStrategy::Ipv4Only)
        ) && (self.has_v6_outer.load(AtomicOrdering::Acquire)
            || self.plan.dial.bind_sources.ipv6.is_some()
            || self.plan.dial.options.bind_v6.is_some()
            || has_detour)
    }

    pub(crate) fn maybe_warn_override_android_vpn_for_target(&self, is_android: bool) -> bool {
        if self.plan.dial.override_android_vpn != Some(true) {
            return false;
        }
        let effective_auto_detect = self.plan.dial.options.auto_detect_interface == Some(true)
            || self
                .platform
                .outbound_dial()
                .is_some_and(|d| d.auto_detect_interface);
        if !is_android || !effective_auto_detect {
            let reason = if is_android {
                "without active autoDetectInterface"
            } else {
                "outside Android"
            };
            let msg = format!(
                "WireGuard endpoint `{}` configured dial.overrideAndroidVpn=true, which is ignored ({reason})",
                self.plan.tag
            );
            self.platform.emit_runtime_warn_or_global("wireguard", &msg);
            return true;
        }
        false
    }

    fn bind_client_udp_sockets(
        &self,
        stop: &CancellationToken,
        permits: &mut Vec<ConnectionPermit>,
    ) -> io::Result<Vec<UdpSocket>> {
        let mut client_sockets = Vec::new();
        let need_v4 = !matches!(
            self.plan.dial.ip_strategy,
            Some(NativeDnsIpStrategy::Ipv6Only)
        );
        let need_v6 = self.needs_ipv6_outer_socket();
        let v4_explicit_zero_needed = need_v4 || !need_v6;
        let mut first_v4_err: Option<io::Error> = None;

        if v4_explicit_zero_needed {
            match self.platform.reserve_outbound_socket() {
                Ok(Some(permit)) => permits.push(permit),
                Ok(None) => {}
                Err(err) => {
                    return Err(io::Error::other(format!(
                        "WireGuard client socket budget exhausted: {err:?}"
                    )));
                }
            }
            match self.bind_client_udp_socket(false, stop) {
                Ok(udp4) => client_sockets.push(udp4),
                Err(err)
                    if !need_v6
                        || matches!(
                            self.plan.dial.ip_strategy,
                            Some(NativeDnsIpStrategy::Ipv4Only)
                        ) =>
                {
                    return Err(err);
                }
                Err(err) => first_v4_err = Some(err),
            }
        }

        if need_v6 {
            if let Ok(Some(permit)) = self.platform.reserve_outbound_socket() {
                permits.push(permit);
            }
            match self.bind_client_udp_socket(true, stop) {
                Ok(udp6) => client_sockets.push(udp6),
                Err(err)
                    if matches!(
                        self.plan.dial.ip_strategy,
                        Some(NativeDnsIpStrategy::Ipv6Only)
                    ) || !v4_explicit_zero_needed =>
                {
                    return Err(err);
                }
                Err(err) => {
                    if client_sockets.is_empty() {
                        return Err(first_v4_err.unwrap_or(err));
                    }
                }
            }
        }

        if client_sockets.is_empty() {
            return Err(first_v4_err.unwrap_or_else(|| {
                io::Error::new(
                    io::ErrorKind::AddrNotAvailable,
                    "WireGuard client endpoint could not bind any outer UDP socket",
                )
            }));
        }
        Ok(client_sockets)
    }

    /// Pin lazy client starts to the runtime that is responsible for device shutdown.
    /// A short-lived rule fetcher must never become the lifetime owner of the actor.
    pub fn bind_io_owner(
        &self,
        owner: &tokio::runtime::Handle,
        stop: &CancellationToken,
    ) -> io::Result<()> {
        let (attached, _) = self.io_owner.get_or_init(|| (owner.clone(), stop.clone()));
        if attached.id() != owner.id() {
            return Err(io::Error::other("WireGuard endpoint belongs to a different runtime"));
        }
        Ok(())
    }

    /// Starts the WireGuard device and stack inside an active Tokio runtime.
    pub async fn start(
        self: &Arc<Self>,
        services: Option<WireguardStartServices>,
        parent_cancel: CancellationToken,
    ) -> io::Result<()> {
        let mut running_guard = self.running.lock().await;
        if let Some((owner, stop)) = self.io_owner.get() {
            if stop.is_cancelled() || parent_cancel.is_cancelled() {
                return Err(io::Error::new(io::ErrorKind::Interrupted, "WireGuard owner stopped"));
            }
            if owner.id() != tokio::runtime::Handle::current().id() {
                return Err(io::Error::other("WireGuard start outside its I/O owner"));
            }
        }
        if let Some(state) = &*running_guard {
            return if state.shutdown.is_some() {
                Err(io::Error::new(io::ErrorKind::Interrupted, "WireGuard endpoint is stopping"))
            } else {
                Ok(())
            };
        }

        let stop = CancellationToken::new();
        let pre_handshake_filter = build_pre_handshake_filter(&self.plan.settings.listen);
        let max_udp_sessions = self
            .plan
            .settings
            .udp_nat
            .as_ref()
            .and_then(|nat| nat.max_sessions)
            .unwrap_or(0);
        let udp_nat_mode = match self
            .plan
            .settings
            .udp_nat
            .as_ref()
            .map(|nat| nat.mapping)
        {
            Some(NativeTunUdpNatPolicy::AddressAndPortDependent) => {
                WgUdpNatMode::AddressAndPortDependent
            }
            Some(NativeTunUdpNatPolicy::AddressDependent) => WgUdpNatMode::AddressDependent,
            _ => WgUdpNatMode::EndpointIndependent,
        };
        // When inbound services are attached, `handle_inbound_udp` enforces the full 5-level UDP
        // idle timeout chain (including route `udpTimeoutSecs` overrides and outbound tightening)
        // so `WgVirtualStack` must not prematurely reap long-lived/unlimited route-overridden flows.
        let udp_timeout = if services.is_some() {
            None
        } else {
            self.effective_udp_idle_timeout(None)
        };
        let (handshake_timeout, idle_timeout) = self.effective_stack_timeouts();
        let max_memory_bytes = self
            .resource_budgets
            .as_ref()
            .map_or(0, |budgets| budgets.max_memory_bytes());
        let stack_cfg = WgStackConfig {
            stack: self.plan.stack(),
            tcp_congestion: self.plan.tcp_congestion(),
            max_memory_bytes,
            addresses: self.plan.settings.address.to_vec(),
            mtu: self.plan.settings.mtu,
            accept_inbound: self.plan.settings.accept_inbound,
            tcp_relay: self.plan.settings.tcp_relay,
            udp_relay: self.plan.settings.udp_relay,
            icmp_relay: self.plan.settings.icmp_relay,
            max_flows: DEFAULT_MAX_FLOWS,
            max_udp_sessions,
            udp_timeout,
            udp_nat_mode,
            handshake_timeout,
            idle_timeout,
            route_local_icmp: true,
            ..WgStackConfig::default()
        };

        let peers_snapshot: Vec<WireguardPeerPlan> = {
            let guard = self
                .peers
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            guard
                .by_account
                .values()
                .map(|entry| entry.plan.clone())
                .collect()
        };
        let mut wg_peers: Vec<WgPeerSpec> = peers_snapshot
            .iter()
            .map(peer_plan_to_spec)
            .collect::<Result<Vec<_>, _>>()
            .map_err(io::Error::other)?;
        if self.plan.dial.options.detour_index.is_none() {
            for peer in &mut wg_peers {
                if let Some(ep) = peer.endpoint {
                    peer.endpoint = Some(self.resolve_peer_endpoint_addr(ep)?);
                }
            }
        }
        let amnezia = amnezia_plan_to_config(&self.plan.settings.amnezia);
        let device_cfg = WgEndpointDeviceConfig {
            tag: self.plan.tag.clone(),
            private_key: WgSecretKey::from_raw_bytes(*self.plan.settings.private_key.as_bytes())
                .map_err(io::Error::other)?,
            stack: stack_cfg,
            amnezia,
            peers: wg_peers,
            pre_handshake_filter,
            ntp_clock: Some(Arc::clone(&self.ntp_clock)),
        };

        let _ = self.maybe_warn_override_android_vpn_for_target(cfg!(target_os = "android"));
        // Peer-level WireGuard outer sockets have no single inbound IP context; bindSourceMode skips per-flow binding.
        let _ = self.plan.dial.bind_source_mode_code();

        let mut tasks = tokio::task::JoinSet::new();
        let mut permits = Vec::new();
        #[cfg(feature = "udp-relay")]
        let mut detour_pump_args: Option<(
            crate::dial_detour_hooks::DetourDialer,
            tokio::sync::mpsc::Receiver<(usize, SocketAddr, Vec<u8>)>,
            tokio::sync::mpsc::Sender<(usize, SocketAddr, Vec<u8>)>,
        )> = None;
        let outer = if let Some(detour_idx) = self.plan.dial.options.detour_index {
            #[cfg(feature = "udp-relay")]
            {
                let detour = self
                    .platform
                    .clone()
                    .with_detour_index(Some(detour_idx))
                    .detour_dialer()
                    .ok_or_else(|| {
                        io::Error::other(format!(
                            "WireGuard endpoint `{}` missing DetourHub on PlatformNetwork",
                            self.plan.tag
                        ))
                    })?;
                let (out_tx, out_rx) = tokio::sync::mpsc::channel(512);
                let (in_tx, in_rx) = tokio::sync::mpsc::channel(512);
                detour_pump_args = Some((detour, out_rx, in_tx));
                let dummy_addr = SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0);
                self.has_v4_outer.store(true, AtomicOrdering::Release);
                self.has_v6_outer.store(true, AtomicOrdering::Release);
                WgOuterTransport::Channel {
                    outbound_tx: out_tx,
                    inbound_rx: in_rx,
                    socket_local_addrs: vec![Some(dummy_addr)],
                }
            }
            #[cfg(not(feature = "udp-relay"))]
            {
                let _ = detour_idx;
                return Err(io::Error::other(
                    "WireGuard dial.detour requires `udp-relay` feature",
                ));
            }
        } else {
            let prebound = self
                .prepared_sockets
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .take();
            let raw_sockets: Vec<(UdpSocket, bool)> = if let Some(mut pre) = prebound {
                let mut vec = Vec::with_capacity(pre.listen_sockets.len());
                for (udp, _addr, dual_stack, permit) in pre.listen_sockets.drain(..) {
                    if let Some(p) = permit {
                        permits.push(p);
                    }
                    vec.push((udp, dual_stack));
                }
                vec
            } else if !self.plan.settings.listen.is_empty() {
                // The synchronous binder uses only the prepared-socket lock. Keep
                // the async lifecycle lock so another start cannot take the sockets.
                self.bind_listeners()?;
                let mut pre = self
                    .prepared_sockets
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .take()
                    .ok_or_else(|| io::Error::other("WireGuard bound sockets vanished"))?;
                let mut vec = Vec::with_capacity(pre.listen_sockets.len());
                for (udp, _addr, dual_stack, permit) in pre.listen_sockets.drain(..) {
                    if let Some(p) = permit {
                        permits.push(p);
                    }
                    vec.push((udp, dual_stack));
                }
                vec
            } else {
                self.bind_client_udp_sockets(&stop, &mut permits)?
                    .into_iter()
                    .map(|udp| (udp, false))
                    .collect()
            };
            let has_v4 = raw_sockets.iter().any(|(s, dual_stack)| {
                s.local_addr().is_ok_and(|la| {
                    la.is_ipv4() || (*dual_stack && la.is_ipv6() && la.ip().is_unspecified())
                })
            });
            let local_addrs: Vec<SocketAddr> = raw_sockets
                .iter()
                .filter_map(|(s, _)| s.local_addr().ok())
                .collect();
            let has_v6 = local_addrs.iter().any(SocketAddr::is_ipv6);
            *self
                .bound_outer_addrs
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner) = local_addrs;
            self.has_v4_outer.store(has_v4, AtomicOrdering::Release);
            self.has_v6_outer.store(has_v6, AtomicOrdering::Release);
            let mut tokio_sockets = Vec::with_capacity(raw_sockets.len());
            for (std_udp, dual_stack) in raw_sockets {
                std_udp.set_nonblocking(true)?;
                tokio_sockets.push((
                    Arc::new(tokio::net::UdpSocket::from_std(std_udp)?),
                    dual_stack,
                ));
            }
            WgOuterTransport::UdpSocketsWithMeta(tokio_sockets)
        };

        let workers = if self.plan.settings.workers == 0 {
            std::thread::available_parallelism().map_or(1, usize::from)
        } else {
            usize::try_from(self.plan.settings.workers).unwrap_or(64)
        }
        .clamp(1, 64);
        let udp_noise = WgUdpNoiseConfig::from_dial_plan(&self.plan.dial);
        let (device, accepted) = WgDevice::spawn_with_runtime_options(
            device_cfg,
            outer,
            workers,
            udp_noise,
            Some(Arc::clone(&self.endpoint_refresh_notify)),
        )
        .map_err(|e| io::Error::other(format!("WireGuard device start failed: {e}")))?;
        let handle = device.handle.clone();
        #[cfg(feature = "udp-relay")]
        if let Some((detour, out_rx, in_tx)) = detour_pump_args {
            let pump = run_detour_outer_pump(
                detour,
                out_rx,
                in_tx,
                handle.clone(),
                stop.clone(),
                parent_cancel.clone(),
            );
            tasks.spawn(async move {
                pump.await;
                true
            });
        }
        // Map runtime peer_id -> account_id.
        let initial_snaps = handle.list_peers().await;
        {
            let mut guard = self
                .peers
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            guard.by_peer_id.clear();
            for entry in guard.by_account.values_mut() {
                entry.attach(None);
            }
            for snap in initial_snaps {
                if let Some(entry) = guard.by_account.get_mut(&snap.account_id) {
                    entry.attach(Some(snap.peer_id));
                    guard.by_peer_id.insert(snap.peer_id, snap.account_id);
                }
            }
        }

        // Initial outer peer endpoint resolution (dial.domainResolver + dial.ipStrategy).
        self.resolve_and_update_peer_endpoints(&handle, &stop).await;
        handle.initiate_keepalive_handshakes().await;

        // Always keep one lightweight domain-endpoint refresh driver alive in `tasks` so
        // dynamic `add_live_peer`/`patch_live_peer` domain updates resolve immediately and
        // engage periodic `endpointRefreshSecs` refreshes even when startup had 0 domain peers.
        {
            let ep = Arc::clone(self);
            let h = handle.clone();
            let interval_secs = self.plan.settings.endpoint_refresh_secs;
            let s = stop.clone();
            let p = parent_cancel.clone();
            let notify = Arc::clone(&self.endpoint_refresh_notify);
            tasks.spawn(async move {
                loop {
                    if ep.has_domain_peers() && interval_secs > 0 {
                        tokio::select! {
                            biased;
                            () = p.cancelled() => break,
                            () = s.cancelled() => break,
                            () = notify.notified() => {
                                ep.resolve_and_update_peer_endpoints(&h, &s).await;
                            }
                            () = tokio::time::sleep(Duration::from_secs(interval_secs)) => {
                                ep.resolve_and_update_peer_endpoints(&h, &s).await;
                            }
                        }
                    } else {
                        tokio::select! {
                            biased;
                            () = p.cancelled() => break,
                            () = s.cancelled() => break,
                            () = notify.notified() => {
                                if ep.has_domain_peers() {
                                    ep.resolve_and_update_peer_endpoints(&h, &s).await;
                                }
                            }
                        }
                    }
                }
                true
            });
        }

        if self.plan.settings.accept_inbound {
            if let Some(svc) = services {
                self.spawn_inbound_acceptors(accepted, svc, &mut tasks, &stop, &parent_cancel);
            }
        } else {
            drop(accepted);
        }

        // Publish only after the asynchronous setup is complete. If an initiating
        // request is dropped during setup, no later dial may observe a partial stack.
        *self
            .device_handle
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(handle.clone());
        *self
            .stack_handle
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(handle.stack.clone());
        *running_guard = Some(RunningState {
            device,
            stop,
            tasks,
            shutdown: None,
            _permits: permits,
        });
        Ok(())
    }

    pub(super) fn has_domain_peers(&self) -> bool {
        let guard = self
            .peers
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.by_account.values().any(|entry| {
            entry
                .plan
                .endpoint
                .as_ref()
                .is_some_and(|ep| matches!(ep.address, Host::Domain(_)))
        })
    }

    pub(super) async fn resolve_and_update_peer_endpoints(
        &self,
        handle: &WgDeviceHandle,
        cancel: &CancellationToken,
    ) {
        let to_resolve: Vec<_> = {
            let guard = self
                .peers
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            guard
                .by_account
                .values()
                .filter_map(|entry| {
                    let ep = entry.plan.endpoint.as_ref()?;
                    match &ep.address {
                        Host::Domain(domain) => Some((
                            entry.lookup_ticket()?,
                            entry.plan.public_key, domain.clone(), ep.port,
                        )),
                        Host::Ip(_) => None,
                    }
                })
                .collect()
        };
        let has_detour = self.plan.dial.options.detour_index.is_some();
        let allow_v4 = self.allows_ipv4_peer_resolution();
        let allow_v6 = self.allows_ipv6_peer_resolution();
        for (owner, pk, domain, port) in to_resolve {
            let timeout = Duration::from_secs(self.plan.dial.connect_timeout_secs.unwrap_or(10));
            let deadline = Instant::now() + timeout;
            if let Ok(ips) = self
                .resolve_domain(
                    domain,
                    self.plan.dial.domain_resolver,
                    self.plan.dial.ip_strategy,
                    allow_v4,
                    allow_v6,
                    deadline,
                    cancel,
                )
                .await
            {
                let interleaved_ips = crate::dial_failover::interleave_ips_with_strategy(
                    &ips,
                    self.plan.dial.ip_strategy,
                    usize::MAX,
                );
                let mut candidates = Vec::with_capacity(interleaved_ips.len());
                for ip in interleaved_ips {
                    let candidate = SocketAddr::new(ip, port);
                    let resolved = if has_detour {
                        Ok(candidate)
                    } else {
                        self.resolve_peer_endpoint_addr(candidate)
                    };
                    if let Ok(addr) = resolved {
                        candidates.push(addr);
                    }
                }
                if !candidates.is_empty() && owner.strong_count() > 0 {
                    // The device rechecks the weak owner in command order. Waiting
                    // for queue space never reserves the endpoint's edit slot.
                    tokio::select! {
                        biased;
                        () = cancel.cancelled() => return,
                        () = handle.queue_peer_endpoint_candidates(pk, candidates, Some(owner)) => {}
                    }
                }
            }
        }
    }

    #[allow(
        clippy::too_many_arguments,
        reason = "resolves endpoint domains with explicit resolver, strategy, family, and deadline controls"
    )]
    pub(super) async fn resolve_domain(
        &self,
        domain: DomainName,
        resolver_id: Option<weneed_routing_core::DnsResolverId>,
        strategy: Option<NativeDnsIpStrategy>,
        allow_ipv4: bool,
        allow_ipv6: bool,
        deadline: Instant,
        cancel: &CancellationToken,
    ) -> Result<Vec<IpAddr>, TcpDispatchError> {
        let options = DnsQueryOptions {
            ip_strategy: strategy,
            ..DnsQueryOptions::default()
        };
        let query = match (allow_ipv4, allow_ipv6) {
            (true, false) => ResolveQuery::IPV4,
            (false, true) => ResolveQuery::IPV6,
            (true, true) => options.address_families(),
            (false, false) => return Err(TcpDispatchError::DnsNoAddress),
        };
        let backend = self.resolution_backend.clone();
        let cancel_c = cancel.clone();
        let ips = tokio::task::spawn_blocking(move || {
            backend.lookup_with_query_options(
                &domain,
                query,
                resolver_id,
                options,
                deadline,
                &cancel_c,
                None,
            )
        })
        .await
        .map_err(|_| TcpDispatchError::Internal)?
        .map_err(|err| {
            if matches!(err, ResolveError::Cancelled) {
                TcpDispatchError::Cancelled
            } else {
                TcpDispatchError::DnsNoAddress
            }
        })?;
        let fake_ip = self.resolution_backend.fake_ip_registry();
        let filtered: Vec<IpAddr> = ips
            .into_iter()
            .map(|ip| ip.to_canonical())
            .filter(|ip| {
                !fake_ip.as_ref().is_some_and(|reg| reg.contains_fake_ip(*ip))
                    && ((ip.is_ipv4() && allow_ipv4) || (ip.is_ipv6() && allow_ipv6))
            })
            .collect();
        if filtered.is_empty() {
            return Err(TcpDispatchError::DnsNoAddress);
        }
        Ok(filtered)
    }

    pub(in crate::wireguard) async fn resolve_inner_target_candidates(
        &self,
        target: &Destination,
        deadline: Instant,
        cancel: &CancellationToken,
    ) -> Result<Vec<SocketAddr>, TcpDispatchError> {
        let has_v4 = self.plan.settings.has_ipv4;
        let has_v6 = self.plan.settings.has_ipv6;
        match target.host() {
            Host::Ip(ip) => {
                let canonical = ip.to_canonical();
                if (canonical.is_ipv4() && !has_v4) || (canonical.is_ipv6() && !has_v6) {
                    return Err(TcpDispatchError::DnsNoAddress);
                }
                Ok(vec![SocketAddr::new(canonical, target.port())])
            }
            Host::Domain(domain) => {
                let ips = self
                    .resolve_domain(
                        domain.clone(),
                        self.plan.settings.domain_resolver_id,
                        None,
                        has_v4,
                        has_v6,
                        deadline,
                        cancel,
                    )
                    .await?;
                let selected = crate::dial_failover::select_failover_ips(&ips);
                if selected.is_empty() {
                    return Err(TcpDispatchError::DnsNoAddress);
                }
                Ok(selected
                    .into_iter()
                    .map(|ip| SocketAddr::new(ip, target.port()))
                    .collect())
            }
        }
    }

    #[cfg(feature = "udp-relay")]
    pub(super) async fn resolve_inner_target(
        &self,
        target: &Destination,
        deadline: Instant,
        cancel: &CancellationToken,
    ) -> Result<SocketAddr, TcpDispatchError> {
        let candidates = self
            .resolve_inner_target_candidates(target, deadline, cancel)
            .await?;
        candidates
            .first()
            .copied()
            .ok_or(TcpDispatchError::DnsNoAddress)
    }

    async fn start_client(self: &Arc<Self>) -> io::Result<()> {
        let Some((owner, stop)) = self.io_owner.get() else {
            return self.start(None, CancellationToken::new()).await;
        };
        if stop.is_cancelled() {
            return Err(io::Error::new(io::ErrorKind::Interrupted, "WireGuard owner stopped"));
        }
        if owner.id() == tokio::runtime::Handle::current().id() {
            return self.start(None, stop.clone()).await;
        }
        let endpoint = Arc::clone(self);
        let parent = stop.clone();
        let mut launch = tokio::task::JoinSet::new();
        launch.spawn_on(async move { endpoint.start(None, parent).await }, owner);
        launch.join_next().await
            .ok_or_else(|| io::Error::other("missing WireGuard start task"))?
            .map_err(io::Error::other)?
    }

    /// A client can be needed during bootstrap, before application listeners start.
    pub(super) async fn ensure_stack(self: &Arc<Self>) -> io::Result<WgVirtualStackHandle> {
        if let Some(stack) = self
            .stack_handle
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
        {
            return Ok(stack);
        }
        if !self.plan.settings.accept_inbound {
            self.start_client().await?;
            if let Some(stack) = self
                .stack_handle
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .clone()
            {
                return Ok(stack);
            }
        }
        Err(io::Error::new(
            io::ErrorKind::NotConnected,
            "WireGuard endpoint runtime not started",
        ))
    }

    /// Establishes one user-space TCP stream through the WireGuard virtual stack.
    pub async fn connect_raw_tcp(
        self: &Arc<Self>,
        target: &Destination,
        deadline: Instant,
        cancel: &CancellationToken,
        facts: Arc<RawSessionFacts>,
        counters: &Arc<RawCounters>,
    ) -> Result<RawUploadReady, VlessRawFailure> {
        let err_facts = Arc::clone(&facts);
        async move {
            if !self.plan.settings.tcp_relay {
                return Err(VlessRawFailure::new(Phase::Connect, Kind::Internal));
            }
            if cancel.is_cancelled() {
                return Err(VlessRawFailure::new(Phase::Connect, Kind::Cancelled));
            }
            let rt = self
                .resolve_canonical_for_dial()
                .map_err(|err| VlessRawFailure::io(Phase::Connect, &err))?;
            if !rt.plan.settings.tcp_relay {
                return Err(VlessRawFailure::new(Phase::Connect, Kind::Internal));
            }
            let now = Instant::now();
            if deadline.checked_duration_since(now).is_none() {
                return Err(VlessRawFailure::new(Phase::Connect, Kind::Deadline));
            }
            let _permit = rt.streams.reserve().map_err(|_| {
                VlessRawFailure::new(Phase::Connect, Kind::Io(io::ErrorKind::WouldBlock))
            })?;
            let candidates = rt
                .resolve_inner_target_candidates(target, deadline, cancel)
                .await
                .map_err(|err| match err {
                    TcpDispatchError::Cancelled => {
                        VlessRawFailure::new(Phase::Connect, Kind::Cancelled)
                    }
                    TcpDispatchError::DeadlineExceeded => {
                        VlessRawFailure::new(Phase::Connect, Kind::Deadline)
                    }
                    _ => VlessRawFailure::new(
                        Phase::Connect,
                        Kind::Io(io::ErrorKind::AddrNotAvailable),
                    ),
                })?;
            let stack = rt
                .ensure_stack()
                .await
                .map_err(|err| VlessRawFailure::io(Phase::Connect, &err))?;
            let stream = dial_inner_tcp_candidates(&stack, &candidates, deadline, cancel).await?;
            let now_ready = Instant::now();
            facts.update(|state| {
                state.tcp_connected_at = Some(now_ready);
                state.tcp_or_tls_ready_at = Some(now_ready);
            });
            let io = RawIo::Wireguard(stream);
            let owned = OwnedRawIo::new(io, Arc::clone(&facts), counters)
                .map_err(|err| VlessRawFailure::io(Phase::Connect, &err))?;
            let (reader, writer) = vless_raw_io::split_direct(owned, facts, Arc::clone(counters));
            Ok(RawUploadReady::Vless(VlessRawUploadReady {
                reader,
                writer,
                #[cfg(feature = "transport-ws")]
                maintenance: None,
            }))
        }
        .await
        .map_err(|err| crate::vless_raw_state::record_protocol_failure(&err_facts, err, "wireguard"))
    }

    #[cfg(feature = "udp-relay")]
    pub async fn open_outbound_udp(
        self: &Arc<Self>,
        target: &Destination,
        deadline: Instant,
        cancel: &CancellationToken,
    ) -> Result<UdpConnection, UdpDispatchError> {
        self.open_outbound_udp_with_mode(target, false, deadline, cancel)
            .await
    }

    #[cfg(feature = "udp-relay")]
    pub async fn open_outbound_udp_with_mode(
        self: &Arc<Self>,
        target: &Destination,
        allow_multi_target: bool,
        deadline: Instant,
        cancel: &CancellationToken,
    ) -> Result<UdpConnection, UdpDispatchError> {
        if !self.plan.settings.udp_relay {
            return Err(UdpDispatchError::Unsupported);
        }
        let rt = self.resolve_canonical_for_dial()?;
        if !rt.plan.settings.udp_relay {
            return Err(UdpDispatchError::Unsupported);
        }
        let resolved_addr = rt
            .resolve_inner_target(target, deadline, cancel)
            .await
            .map_err(UdpDispatchError::Dispatch)?;
        let stack = rt.ensure_stack().await?;
        let udp_socket = stack.open_udp().await?;
        let (reader, writer) = udp_socket.into_split();
        Ok(UdpConnection::from_boxed(Box::new(
            WgOutboundUdpConnection {
                reader,
                writer,
                initial_target: resolved_addr,
                initial_logical: target.clone(),
                runtime: rt,
                allow_multi_target,
                cancel: cancel.clone(),
            },
        )))
    }

    /// Sends an ICMPv4 / ICMPv6 Echo Request through this WireGuard tunnel.
    pub async fn ping(
        self: &Arc<Self>,
        dst: IpAddr,
        id: u16,
        seq: u16,
        payload: Vec<u8>,
        timeout: Duration,
    ) -> io::Result<Duration> {
        if !self.plan.settings.icmp_relay {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "WireGuard endpoint has icmpRelay disabled",
            ));
        }
        let rt = self.resolve_canonical_for_dial()?;
        if !rt.plan.settings.icmp_relay {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "WireGuard endpoint has icmpRelay disabled",
            ));
        }
        let stack = rt.ensure_stack().await?;
        stack.ping(dst, id, seq, payload, timeout).await
    }
}

pub(in crate::wireguard) async fn dial_inner_tcp_candidates(
    stack: &WgVirtualStackHandle,
    candidates: &[SocketAddr],
    deadline: Instant,
    cancel: &CancellationToken,
) -> Result<super::super::stack::WgTcpStream, VlessRawFailure> {
    if candidates.is_empty() {
        return Err(VlessRawFailure::new(
            Phase::Connect,
            Kind::Io(io::ErrorKind::AddrNotAvailable),
        ));
    }
    let total = candidates.len();
    let mut last_err: Option<VlessRawFailure> = None;
    for (idx, &candidate_addr) in candidates.iter().enumerate() {
        if cancel.is_cancelled() {
            return Err(VlessRawFailure::new(Phase::Connect, Kind::Cancelled));
        }
        let now = Instant::now();
        let Some(remaining) = deadline
            .checked_duration_since(now)
            .filter(|duration| !duration.is_zero())
        else {
            return Err(
                last_err.unwrap_or_else(|| VlessRawFailure::new(Phase::Connect, Kind::Deadline))
            );
        };
        let remaining_attempts = total.saturating_sub(idx).max(1);
        let attempt_timeout = if remaining_attempts <= 1 {
            remaining
        } else {
            let divisor = u32::try_from(remaining_attempts).unwrap_or(u32::MAX).max(1);
            (remaining / divisor)
                .max(Duration::from_millis(1))
                .min(remaining)
        };
        let attempt = tokio::select! {
            biased;
            () = cancel.cancelled() => {
                return Err(VlessRawFailure::new(Phase::Connect, Kind::Cancelled));
            }
            res = stack.dial_tcp(candidate_addr, attempt_timeout) => res,
        };
        match attempt {
            Ok(stream) => return Ok(stream),
            Err(err) => {
                let failure = VlessRawFailure::io(Phase::Connect, &err);
                let is_terminal = matches!(
                    err.kind(),
                    io::ErrorKind::BrokenPipe
                        | io::ErrorKind::NotConnected
                        | io::ErrorKind::PermissionDenied
                        | io::ErrorKind::OutOfMemory
                );
                if is_terminal {
                    return Err(failure);
                }
                last_err = Some(failure);
            }
        }
    }
    Err(last_err.unwrap_or_else(|| {
        VlessRawFailure::new(Phase::Connect, Kind::Io(io::ErrorKind::AddrNotAvailable))
    }))
}

fn platform_network_err_to_io(err: PlatformNetworkError) -> io::Error {
    let kind = match err {
        PlatformNetworkError::Create { kind }
        | PlatformNetworkError::Bind { kind }
        | PlatformNetworkError::Connect { kind }
        | PlatformNetworkError::Wait { kind }
        | PlatformNetworkError::Finalize { kind } => match kind {
            PlatformIoErrorKind::ConnectionRefused => io::ErrorKind::ConnectionRefused,
            PlatformIoErrorKind::NetworkUnreachable => io::ErrorKind::NetworkUnreachable,
            PlatformIoErrorKind::HostUnreachable | PlatformIoErrorKind::HostDown => {
                io::ErrorKind::HostUnreachable
            }
            PlatformIoErrorKind::NetworkDown => io::ErrorKind::NetworkDown,
            PlatformIoErrorKind::PermissionDenied => io::ErrorKind::PermissionDenied,
            PlatformIoErrorKind::AddressInUse => io::ErrorKind::AddrInUse,
            PlatformIoErrorKind::AddressFamilyNotSupported
            | PlatformIoErrorKind::AddressNotAvailable => io::ErrorKind::AddrNotAvailable,
            PlatformIoErrorKind::TimedOut => io::ErrorKind::TimedOut,
            PlatformIoErrorKind::Other => io::ErrorKind::Other,
        },
        PlatformNetworkError::DeadlineExceeded => io::ErrorKind::TimedOut,
        PlatformNetworkError::Cancelled => io::ErrorKind::Interrupted,
        _ => io::ErrorKind::Other,
    };
    io::Error::new(kind, err)
}

#[cfg(feature = "udp-relay")]
struct WgUdpReaderAdapter(WgOutboundUdpReader);

#[cfg(feature = "udp-relay")]
impl crate::udp_hooks::ProtocolUdpReader for WgUdpReaderAdapter {
    fn recv(
        &mut self,
    ) -> crate::native_socks_transport::NativeFuture<'_, Result<Vec<u8>, UdpDispatchError>> {
        Box::pin(async move { self.0.recv().await })
    }
}

#[cfg(feature = "udp-relay")]
struct WgUdpWriterAdapter(WgOutboundUdpWriter);

#[cfg(feature = "udp-relay")]
impl crate::udp_hooks::ProtocolUdpWriter for WgUdpWriterAdapter {
    fn send<'a>(
        &'a mut self,
        payload: &'a [u8],
    ) -> crate::native_socks_transport::NativeFuture<'a, Result<(), UdpDispatchError>> {
        Box::pin(async move { self.0.send(payload).await })
    }

    fn close(
        &mut self,
    ) -> crate::native_socks_transport::NativeFuture<'_, Result<(), UdpDispatchError>> {
        Box::pin(async move { self.0.close().await })
    }

    fn finish(
        &mut self,
    ) -> crate::native_socks_transport::NativeFuture<'_, Result<(), UdpDispatchError>> {
        Box::pin(async move { self.0.finish().await })
    }
}

#[cfg(feature = "udp-relay")]
struct WgMultiUdpReaderAdapter(WgMultiUdpReader);

#[cfg(feature = "udp-relay")]
impl crate::udp_hooks::ProtocolMultiTargetUdpReader for WgMultiUdpReaderAdapter {
    fn recv_with_addr(
        &mut self,
    ) -> crate::native_socks_transport::NativeFuture<
        '_,
        Result<(Destination, Vec<u8>), UdpDispatchError>,
    > {
        Box::pin(async move { self.0.recv_with_addr().await })
    }
}

#[cfg(feature = "udp-relay")]
struct WgMultiUdpWriterAdapter(WgMultiUdpWriter);

#[cfg(feature = "udp-relay")]
impl crate::udp_hooks::ProtocolMultiTargetUdpWriter for WgMultiUdpWriterAdapter {
    fn send_to<'a>(
        &'a mut self,
        target: &'a Destination,
        payload: &'a [u8],
    ) -> crate::native_socks_transport::NativeFuture<'a, Result<(), UdpDispatchError>> {
        Box::pin(async move { self.0.send_to(target, payload).await })
    }

    fn close(
        &mut self,
    ) -> crate::native_socks_transport::NativeFuture<'_, Result<(), UdpDispatchError>> {
        Box::pin(std::future::ready(Ok(())))
    }
}

#[cfg(feature = "udp-relay")]
struct WgOutboundUdpConnection {
    reader: WgUdpReader,
    writer: WgUdpWriter,
    initial_target: SocketAddr,
    initial_logical: Destination,
    runtime: Arc<WireguardEndpointRuntime>,
    allow_multi_target: bool,
    cancel: CancellationToken,
}

#[cfg(feature = "udp-relay")]
impl crate::udp_hooks::ProtocolUdpConnection for WgOutboundUdpConnection {
    fn lease(&self) -> Option<crate::PathLease> {
        None
    }

    #[cfg(feature = "transport-mkcp")]
    fn mkcp_peer_close(&self) -> Option<CancellationToken> {
        None
    }

    fn split_boxed(
        self: Box<Self>,
    ) -> (
        crate::udp_hooks::UdpReader,
        crate::udp_hooks::UdpWriter,
    ) {
        let this = *self;
        (
            crate::udp_hooks::UdpReader::new(Box::new(WgUdpReaderAdapter(
                WgOutboundUdpReader {
                    reader: this.reader,
                    target: this.initial_target,
                },
            ))),
            crate::udp_hooks::UdpWriter::new(Box::new(WgUdpWriterAdapter(
                WgOutboundUdpWriter {
                    writer: this.writer,
                    target: this.initial_target,
                },
            ))),
        )
    }

    fn try_into_multi_target(
        self: Box<Self>,
    ) -> Result<
        (
            Box<dyn crate::udp_hooks::ProtocolMultiTargetUdpReader>,
            Box<dyn crate::udp_hooks::ProtocolMultiTargetUdpWriter>,
        ),
        Box<dyn crate::udp_hooks::ProtocolUdpConnection>,
    > {
        if !self.allow_multi_target {
            return Err(self);
        }
        let this = *self;
        let mut table = WgDomainNatTable::default();
        match this.initial_logical.host() {
            Host::Domain(domain) => {
                table.record_domain(
                    domain,
                    this.initial_logical.port(),
                    this.initial_target,
                );
            }
            Host::Ip(_) => {
                table.record_ip(this.initial_target);
            }
        }
        let nat = Arc::new(Mutex::new(table));
        Ok((
            Box::new(WgMultiUdpReaderAdapter(WgMultiUdpReader {
                reader: this.reader,
                nat: Arc::clone(&nat),
            })),
            Box::new(WgMultiUdpWriterAdapter(WgMultiUdpWriter {
                writer: this.writer,
                runtime: this.runtime,
                nat,
                cancel: this.cancel,
            })),
        ))
    }

    fn as_any(&self) -> &(dyn std::any::Any + Send) {
        self
    }

    fn into_any(self: Box<Self>) -> Box<dyn std::any::Any + Send> {
        self
    }
}

#[cfg(test)]
#[path = "../../unit_tests/wg_bind_identity_tests.rs"]
mod wg_bind_identity_tests;
