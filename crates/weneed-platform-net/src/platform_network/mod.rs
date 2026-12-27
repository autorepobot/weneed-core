// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Instance-scoped platform outbound socket factory, policy boundary, and network admission.

use std::collections::BTreeSet;
use std::fmt;
use std::net::{IpAddr, SocketAddr};
#[cfg(test)]
use std::net::Ipv4Addr;
use std::sync::atomic::AtomicU64;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use crate::connection_budget::{ConnectionBudget, ConnectionPermit};

mod connect_attempt;
mod dial_selection;
pub mod owned_socket;
mod purpose;
mod socket_options;
mod tcp_connect;
mod tfo_stream;
mod types;
mod udp_connect;

pub use dial_selection::{
    ResolvedUdpClientBind, build_tcp_spoof_bind_context_from_snapshot,
    resolve_link_local_socket_addr_from_snapshot, resolve_network_selection_from_snapshot,
    resolve_udp_client_bind_from_snapshot, sample_ip_prefix_csprng,
};
pub use owned_socket::OutboundSocket;
pub use purpose::{PlatformNetworkCoverage, PlatformNetworkPurpose};
pub use tfo_stream::{DEFAULT_TFO_READ_GRACE, DeferredTfoTcpStream, PlatformTcpStream, TcpOpenReceipt};
pub use types::*;

#[cfg(any(
    feature = "udp-relay",
    feature = "transport-httpupgrade",
    feature = "transport-legacy-http",
    feature = "transport-mkcp",
    feature = "quic",
    feature = "transport-xhttp"
))]
pub mod leased_udp;
#[cfg(any(
    feature = "udp-relay",
    feature = "transport-httpupgrade",
    feature = "transport-legacy-http",
    feature = "transport-mkcp",
    feature = "quic",
    feature = "transport-xhttp"
))]
pub use leased_udp::{LeasedUdpSocket, PreparedUdpSocket};

#[cfg(any(
    feature = "udp-relay",
    feature = "transport-httpupgrade",
    feature = "transport-legacy-http",
    feature = "transport-mkcp",
    feature = "quic",
    feature = "transport-xhttp"
))]
use connect_attempt::check_lifetime_with_lease;

#[cfg(test)]
use connect_attempt::check_lifetime;
#[cfg(all(test, windows))]
use socket2::{Domain, Protocol, SockAddr, Socket, Type};
#[cfg(all(test, windows))]
use std::os::windows::io::AsRawSocket;
#[cfg(all(test, feature = "experimental-h1-async"))]
use types::failure_category;

struct PlatformNetworkInner {
    policy: Arc<dyn PlatformSocketPolicy>,
    explicit_allow_all: bool,
    coverage: PlatformNetworkCoverage,
    next_attempt: AtomicU64,
    counters: PlatformCounters,
    last_resolved_bind_interface: Mutex<Option<Box<str>>>,
}

/// Cloneable, instance-scoped outbound socket factory and policy boundary.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct LocalDnsTestOverrides {
    pub dhcp_by_interface: Vec<(String, Vec<SocketAddr>)>,
    pub dhcp_default: Option<Vec<SocketAddr>>,
    pub mdns_endpoint: Option<SocketAddr>,
}

#[cfg(target_os = "linux")]
#[derive(Clone, Debug, Default)]
pub struct LinuxOutboundDialConfig {
    pub bind_interface: Option<Box<str>>,
    pub routing_mark: u32,
    pub netns: Option<Arc<crate::netns_runtime::LinuxNetnsHandle>>,
    pub auto_detect_interface: bool,
    pub override_android_vpn: bool,
    pub excluded_ifnames: Arc<[Box<str>]>,
    pub extra_excluded_ifname: Option<crate::netns_runtime::LinuxTunExclusionSlot>,
    pub protect_path: Option<Box<str>>,
}

/// Verified inbound client/local endpoint metadata scoped to outbound dial tasks (`bindSourceMode`).
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct InboundSourceContext {
    pub client_peer_ip: Option<IpAddr>,
    pub inbound_local_ip: Option<IpAddr>,
}

tokio::task_local! {
    static INBOUND_SOURCE_CONTEXT: InboundSourceContext;
}

pub async fn with_inbound_source_context<F: std::future::Future>(
    ctx: InboundSourceContext,
    fut: F,
) -> F::Output {
    INBOUND_SOURCE_CONTEXT.scope(ctx, fut).await
}

#[must_use]
pub fn current_inbound_source_context() -> Option<InboundSourceContext> {
    INBOUND_SOURCE_CONTEXT.try_with(|ctx| *ctx).ok()
}

/// Resolved multi-NIC candidates for `networkSelection`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum NetworkSelectionCandidates {
    NoneNeeded,
    Ordered {
        primary: Vec<Box<str>>,
        fallback: Vec<Box<str>>,
        strategy: weneed_routing_core::NetworkSelectionStrategy,
        fallback_delay_ms: u64,
    },
    NoMatchingInterface,
}

impl NetworkSelectionCandidates {
    #[must_use]
    pub fn single_best_interface(&self) -> Option<&str> {
        match self {
            Self::Ordered { primary, fallback, .. } => {
                primary.first().or_else(|| fallback.first()).map(Box::as_ref)
            }
            Self::NoneNeeded | Self::NoMatchingInterface => None,
        }
    }
}

#[derive(Clone, Debug, Default)]
pub struct OutboundDialConfig {
    pub bind_interface: Option<Box<str>>,
    pub routing_mark: u32,
    pub routing_table: Option<i32>,
    pub routing_table_inherited_escape: bool,
    pub netns: Option<Box<str>>,
    pub protect_path: Option<Box<str>>,
    pub auto_detect_interface: bool,
    pub override_android_vpn: bool,
    pub excluded_ifnames: Arc<[Box<str>]>,
    pub bind_v4: Option<weneed_routing_core::IpPrefix>,
    pub bind_v6: Option<weneed_routing_core::IpPrefix>,
    pub bind_source_mode: Option<weneed_config_adapter::NativeBindSourceMode>,
    pub bind_address_no_port: Option<bool>,
    pub reuse_addr: Option<bool>,
    pub udp_fragment: Option<bool>,
    pub tcp_no_delay: Option<bool>,
    pub tcp_keep_alive: Option<(bool, u64, u64)>,
    pub tcp_fast_open: Option<bool>,
    pub tcp_multi_path: Option<bool>,
    pub tcp_congestion: Option<Box<str>>,
    pub tcp_user_timeout_ms: u64,
    pub tcp_window_clamp: u64,
    pub tcp_max_seg: u64,
    pub rx_buffer_bytes: Option<u64>,
    pub tx_buffer_bytes: Option<u64>,
    pub ip_strategy: Option<weneed_routing_core::DnsIpStrategy>,
    pub happy_eyeballs: Option<(bool, u64, usize, usize)>,
    pub network_selection: Option<weneed_routing_core::NetworkSelectionPlan>,
    pub tcp_fragment: Option<weneed_routing_core::TcpFragmentPlan>,
    pub udp_noise: Option<weneed_routing_core::UdpNoisePlan>,
    pub tls_spoof: Option<weneed_routing_core::TlsSpoofPlan>,
    pub emitted_warnings: Option<Arc<Mutex<BTreeSet<String>>>>,
    /// Shared fallback deadline in process-relative monotonic milliseconds.
    /// Zero clears the preference. Never persist this value as a Unix timestamp.
    pub fallback_until_ms: Option<Arc<AtomicU64>>,
}

impl OutboundDialConfig {
    pub fn from_adapter_options(
        dial: &weneed_config_adapter::OutboundDialOptions,
        routing_table: Option<i32>,
        routing_table_inherited_escape: bool,
        protect_path: Option<Box<str>>,
        auto_detect_interface: bool,
        excluded_ifnames: Arc<[Box<str>]>,
    ) -> Self {
        Self {
            bind_interface: dial.bind_interface.as_deref().map(Box::from),
            routing_mark: dial.routing_mark,
            routing_table,
            routing_table_inherited_escape,
            netns: dial.netns.clone(),
            protect_path,
            auto_detect_interface,
            override_android_vpn: dial.override_android_vpn.unwrap_or(false),
            excluded_ifnames,
            bind_v4: dial.bind_v4,
            bind_v6: dial.bind_v6,
            bind_source_mode: dial.bind_source_mode,
            bind_address_no_port: dial.bind_address_no_port,
            reuse_addr: dial.reuse_addr,
            udp_fragment: dial.udp_fragment,
            tcp_no_delay: dial.tcp_no_delay,
            tcp_keep_alive: dial.tcp_keep_alive,
            tcp_fast_open: dial.tcp_fast_open,
            tcp_multi_path: dial.tcp_multi_path,
            tcp_congestion: dial.tcp_congestion.clone(),
            tcp_user_timeout_ms: dial.tcp_user_timeout_ms.unwrap_or(0),
            tcp_window_clamp: dial.tcp_window_clamp.unwrap_or(0),
            tcp_max_seg: dial.tcp_max_seg.unwrap_or(0),
            rx_buffer_bytes: dial.rx_buffer_bytes,
            tx_buffer_bytes: dial.tx_buffer_bytes,
            ip_strategy: dial.ip_strategy,
            happy_eyeballs: dial.happy_eyeballs,
            network_selection: dial.network_selection.clone(),
            tcp_fragment: dial.tcp_fragment.clone(),
            udp_noise: dial.udp_noise.clone(),
            tls_spoof: dial.tls_spoof.clone(),
            emitted_warnings: Some(Arc::new(Mutex::new(BTreeSet::new()))),
            fallback_until_ms: Some(Arc::new(AtomicU64::new(0))),
        }
    }

    #[must_use]
    pub fn is_effectively_empty(&self) -> bool {
        self.bind_interface.is_none()
            && self.routing_mark == 0
            && self.routing_table.is_none()
            && self.netns.is_none()
            && self.protect_path.is_none()
            && !self.auto_detect_interface
            && !self.override_android_vpn
            && self.bind_v4.is_none()
            && self.bind_v6.is_none()
            && self.bind_source_mode.is_none()
            && self.bind_address_no_port.is_none()
            && self.reuse_addr.is_none()
            && self.udp_fragment.is_none()
            && self.tcp_no_delay.is_none()
            && self.tcp_keep_alive.is_none()
            && self.tcp_fast_open.is_none()
            && self.tcp_multi_path.is_none()
            && self.tcp_congestion.is_none()
            && self.tcp_user_timeout_ms == 0
            && self.tcp_window_clamp == 0
            && self.tcp_max_seg == 0
            && self.rx_buffer_bytes.is_none()
            && self.tx_buffer_bytes.is_none()
            && self.ip_strategy.is_none()
            && self.happy_eyeballs.is_none()
            && self.network_selection.is_none()
            && self.tcp_fragment.is_none()
            && self.udp_noise.is_none()
            && self.tls_spoof.is_none()
    }
}

/// Cloneable, instance-scoped outbound socket factory and policy boundary.
#[derive(Clone)]
pub struct PlatformNetwork {
    inner: Arc<PlatformNetworkInner>,
    authority: crate::NetworkAuthority,
    outbound_sockets: Option<Arc<ConnectionBudget>>,
    dns_test_overrides: Option<Arc<LocalDnsTestOverrides>>,
    #[cfg(target_os = "linux")]
    linux_dial: Option<LinuxOutboundDialConfig>,
    #[cfg(target_os = "linux")]
    netns_name: Option<Box<str>>,
    outbound_dial: Option<Arc<OutboundDialConfig>>,
    tun_subnets: Option<crate::tun_subnets::ActiveTunSubnets>,
    detour_hub: Option<Arc<dyn crate::hooks::PlatformDetourHub>>,
    detour_index: Option<usize>,
    connect_timeout: Option<Duration>,
    handshake_timeout: Option<Duration>,
    log_runtime: Option<Arc<crate::LogRuntime>>,
    outbound_tag: Option<Arc<str>>,
}

impl PlatformNetwork {
    /// Create an isolated boundary around one injected socket policy.
    #[must_use]
    pub fn new<P>(policy: Arc<P>, coverage: PlatformNetworkCoverage) -> Self
    where
        P: PlatformSocketPolicy,
    {
        Self {
            authority: crate::NetworkAuthority::default(),
            outbound_sockets: None,
            dns_test_overrides: None,
            #[cfg(target_os = "linux")]
            linux_dial: None,
            #[cfg(target_os = "linux")]
            netns_name: None,
            outbound_dial: None,
            tun_subnets: None,
            detour_hub: None,
            detour_index: None,
            connect_timeout: None,
            handshake_timeout: None,
            log_runtime: None,
            outbound_tag: None,
            inner: Arc::new(PlatformNetworkInner {
                policy,
                explicit_allow_all: std::any::TypeId::of::<P>()
                    == std::any::TypeId::of::<AllowAllSocketPolicy>(),
                coverage,
                next_attempt: AtomicU64::new(0),
                counters: PlatformCounters::default(),
                last_resolved_bind_interface: Mutex::new(None),
            }),
        }
    }

    /// Shares one explicit network authority across every transport in this Core.
    #[must_use]
    pub fn with_network_authority(mut self, authority: crate::NetworkAuthority) -> Self {
        self.authority = authority;
        self
    }

    /// Attaches per-instance mock DNS overrides for `dhcp` and `mdns` testing.
    #[cfg(any(test, feature = "test-support"))]
    #[must_use]
    pub fn with_local_dns_test_overrides(mut self, overrides: LocalDnsTestOverrides) -> Self {
        self.dns_test_overrides = Some(Arc::new(overrides));
        self
    }

    #[cfg(target_os = "linux")]
    #[must_use]
    pub fn with_linux_dial(mut self, config: LinuxOutboundDialConfig) -> Self {
        let empty = config.bind_interface.is_none()
            && config.routing_mark == 0
            && config.netns.is_none()
            && !config.auto_detect_interface
            && !config.override_android_vpn
            && config.extra_excluded_ifname.is_none()
            && config.protect_path.is_none();
        self.linux_dial = (!empty).then_some(config);
        self
    }

    #[cfg(target_os = "linux")]
    #[must_use]
    pub fn linux_dial(&self) -> Option<&LinuxOutboundDialConfig> {
        self.linux_dial.as_ref()
    }

    #[must_use]
    pub fn with_outbound_dial(mut self, config: OutboundDialConfig) -> Self {
        let empty = config.is_effectively_empty();
        self.outbound_dial = (!empty).then(|| Arc::new(config));
        self
    }

    #[must_use]
    pub fn with_interface_override(&self, ifname: &str) -> Self {
        let mut cloned = self.clone();
        let mut dial = cloned
            .outbound_dial
            .as_deref()
            .cloned()
            .unwrap_or_default();
        dial.bind_interface = Some(Box::from(ifname));
        cloned.outbound_dial = Some(Arc::new(dial));
        #[cfg(target_os = "linux")]
        {
            let mut ldial = cloned.linux_dial.take().unwrap_or_default();
            ldial.bind_interface = Some(Box::from(ifname));
            cloned.linux_dial = Some(ldial);
        }
        cloned
    }

    #[must_use]
    pub fn outbound_dial(&self) -> Option<&OutboundDialConfig> {
        self.outbound_dial.as_deref()
    }

    #[must_use]
    pub fn with_active_tun_subnets(
        mut self,
        subnets: crate::tun_subnets::ActiveTunSubnets,
    ) -> Self {
        self.tun_subnets = Some(subnets);
        self
    }

    #[must_use]
    pub const fn has_active_tun_subnets(&self) -> bool {
        self.tun_subnets.is_some()
    }

    /// Reuse the live device registry attached to this generation. Standalone
    /// preparation without an owner starts with the configured addresses.
    #[must_use]
    pub fn tun_subnets_for(
        &self,
        config: &weneed_config_adapter::CoreConfigPlan,
    ) -> crate::ActiveTunSubnets {
        self.tun_subnets.clone().unwrap_or_else(|| crate::ActiveTunSubnets::from_config(config))
    }

    #[cfg(target_os = "linux")]
    #[must_use]
    pub fn with_linux_netns_name(mut self, netns_name: Option<Box<str>>) -> Self {
        self.netns_name = netns_name;
        self
    }

    #[must_use]
    pub fn effective_netns_name(&self) -> Option<Box<str>> {
        #[cfg(target_os = "linux")]
        {
            self.netns_name
                .clone()
                .or_else(|| self.outbound_dial.as_ref().and_then(|c| c.netns.clone()))
        }
        #[cfg(not(target_os = "linux"))]
        {
            self.outbound_dial.as_ref().and_then(|c| c.netns.clone())
        }
    }

    pub(super) fn record_last_resolved_bind_interface(&self, iface: Option<&str>) {
        *self
            .inner
            .last_resolved_bind_interface
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = iface.map(Box::from);
    }

    #[must_use]
    pub fn last_resolved_bind_interface(&self) -> Option<Box<str>> {
        self.inner
            .last_resolved_bind_interface
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    /// Rejects outbound connects targeting an address inside an active local TUN subnet.
    ///
    /// # Errors
    /// Returns [`PlatformNetworkError::PolicyDenied`] when `target_ip` would self-loop into TUN.
    pub fn check_tun_self_loop(&self, target_ip: IpAddr) -> Result<(), PlatformNetworkError> {
        if self.tcp_detour_dialer().is_some() {
            return Ok(());
        }
        let Some(subnets) = &self.tun_subnets else {
            return Ok(());
        };
        #[cfg(target_os = "linux")]
        let netns = self.netns_name.as_deref();
        #[cfg(not(target_os = "linux"))]
        let netns: Option<&str> = None;
        if subnets.is_self_loop(netns, target_ip) {
            return Err(PlatformNetworkError::PolicyDenied {
                reason: PlatformPolicyError::Denied,
            });
        }
        Ok(())
    }

    #[must_use]
    pub fn with_platform_detour_hub(
        mut self,
        hub: Option<Arc<dyn crate::hooks::PlatformDetourHub>>,
    ) -> Self {
        self.detour_hub = hub;
        self
    }

    #[must_use]
    pub fn platform_detour_hub(&self) -> Option<&Arc<dyn crate::hooks::PlatformDetourHub>> {
        self.detour_hub.as_ref()
    }

    #[must_use]
    pub fn with_detour_index(mut self, index: Option<usize>) -> Self {
        self.detour_index = index;
        self
    }

    #[must_use]
    pub const fn detour_index(&self) -> Option<usize> {
        self.detour_index
    }

    #[must_use]
    pub fn tcp_detour_dialer(&self) -> Option<crate::hooks::PlatformTcpDetourDialer> {
        let index = self.detour_index?;
        let hub = self.detour_hub.as_ref()?.clone();
        Some(crate::hooks::PlatformTcpDetourDialer::new(index, hub))
    }

    #[must_use]
    pub fn with_outbound_tag(mut self, tag: &str) -> Self {
        self.outbound_tag = Some(Arc::from(tag));
        self
    }

    #[must_use]
    pub fn outbound_tag(&self) -> &str {
        self.outbound_tag.as_deref().unwrap_or("<unnamed>")
    }

    #[must_use]
    pub fn with_log_runtime(mut self, log_runtime: Option<Arc<crate::LogRuntime>>) -> Self {
        self.log_runtime = log_runtime;
        self
    }

    pub fn emit_runtime_warn(&self, module: &str, message: &str) {
        if let Some(log) = &self.log_runtime {
            log.emit_runtime(weneed_config_adapter::NativeLogLevel::Warn, module, message);
        }
    }

    pub fn emit_runtime_warn_or_global(&self, module: &str, message: &str) {
        if let Some(log) = &self.log_runtime {
            log.emit_runtime(weneed_config_adapter::NativeLogLevel::Warn, module, message);
        } else {
            crate::log_runtime::emit_global_runtime_warn(module, message);
        }
    }

    pub fn emit_dial_warning_once(&self, message: &str) {
        let should_emit = self
            .outbound_dial
            .as_ref()
            .and_then(|c| c.emitted_warnings.as_ref())
            .is_none_or(|lock| {
                let mut guard = lock.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
                guard.insert(message.to_owned())
            });
        if should_emit {
            self.emit_runtime_warn_or_global("network.dial", message);
        }
    }

    #[must_use]
    pub fn happy_eyeballs_settings(&self) -> (bool, u64, usize, usize) {
        self.outbound_dial
            .as_ref()
            .and_then(|c| c.happy_eyeballs)
            .unwrap_or((true, 300, 1, 4))
    }

    #[must_use]
    pub fn local_dns_test_overrides(&self) -> Option<&LocalDnsTestOverrides> {
        self.dns_test_overrides.as_deref()
    }

    #[must_use]
    pub const fn has_outbound_socket_budget(&self) -> bool {
        self.outbound_sockets.is_some()
    }

    #[must_use]
    pub fn with_outbound_socket_budget(mut self, budget: Arc<ConnectionBudget>) -> Self {
        self.outbound_sockets = Some(budget);
        self
    }

    #[must_use]
    pub fn with_outbound_socket_limit(mut self, limit: u32) -> Self {
        self.outbound_sockets = ConnectionBudget::bounded(limit);
        self
    }

    #[must_use]
    pub fn with_phase_timeouts(
        mut self,
        connect_timeout: Option<Duration>,
        handshake_timeout: Option<Duration>,
    ) -> Self {
        self.connect_timeout = connect_timeout;
        self.handshake_timeout = handshake_timeout;
        self
    }

    #[must_use]
    pub const fn connect_timeout(&self) -> Option<Duration> {
        self.connect_timeout
    }

    #[must_use]
    pub const fn handshake_timeout(&self) -> Option<Duration> {
        self.handshake_timeout
    }

    /// Reserves one physical outbound socket permit unless this dial targets a logical detour.
    ///
    /// # Errors
    /// Returns [`PlatformNetworkError::OutboundSocketLimit`] when the outbound socket budget is exhausted.
    pub fn reserve_outbound_socket(&self) -> Result<Option<ConnectionPermit>, PlatformNetworkError> {
        // Logical streams routed through `dial.detour` do not allocate a physical OS socket
        // directly; the detour target outbound reserves the actual physical socket permit once.
        if self.detour_index.is_some() {
            return Ok(None);
        }
        self.outbound_sockets
            .as_ref()
            .map(|budget| budget.reserve().ok_or(PlatformNetworkError::OutboundSocketLimit))
            .transpose()
    }

    #[must_use]
    pub const fn network_authority(&self) -> &crate::NetworkAuthority {
        &self.authority
    }

    /// Returns `true` when the active default [`crate::NetworkPath`] can supply a local source
    /// address matching `target_is_ipv4`, or when no source-constrained active path is configured.
    #[must_use]
    pub fn default_path_supports_family(&self, target_is_ipv4: bool) -> bool {
        let snapshot = self.authority.snapshot();
        let Some(path) = snapshot.selected_path.filter(|path| path.available) else {
            return true;
        };
        let Some(primary) = path.local_address else {
            return true;
        };
        primary.is_ipv4() == target_is_ipv4
            || path
                .additional_local_addresses()
                .iter()
                .any(|ip| ip.is_ipv4() == target_is_ipv4)
    }

    /// Temporary capability boundary for server engines whose outbound socket
    /// factories are not yet integrated with this platform. Never infer that
    /// an opaque custom policy is harmless or silently bypass its callback.
    #[must_use]
    pub fn is_explicit_allow_all(&self) -> bool {
        self.inner.explicit_allow_all
    }

    #[cfg(all(windows, feature = "tun-tcp"))]
    #[must_use]
    pub fn with_socket_policy<P: PlatformSocketPolicy>(self, policy: Arc<P>) -> Self {
        let mut rebuilt = Self::new(policy, self.inner.coverage);
        rebuilt.authority = self.authority;
        rebuilt.outbound_sockets = self.outbound_sockets;
        rebuilt.dns_test_overrides = self.dns_test_overrides;
        rebuilt.outbound_dial = self.outbound_dial;
        rebuilt.tun_subnets = self.tun_subnets;
        rebuilt.detour_hub = self.detour_hub;
        rebuilt.detour_index = self.detour_index;
        rebuilt.connect_timeout = self.connect_timeout;
        rebuilt.handshake_timeout = self.handshake_timeout;
        rebuilt.log_runtime = self.log_runtime;
        rebuilt.outbound_tag = self.outbound_tag;
        rebuilt
    }




    /// Validate every required purpose without creating a socket.
    ///
    /// # Errors
    ///
    /// Returns the first uncovered purpose in caller order.
    pub fn validate_coverage(
        &self,
        required: &[PlatformNetworkPurpose],
    ) -> Result<(), PlatformNetworkError> {
        for purpose in required {
            self.ensure_covered(*purpose)?;
        }
        Ok(())
    }

    /// Snapshot only this instance's socket accounting.
    #[must_use]
    pub fn report(&self) -> PlatformNetworkReport {
        self.inner.counters.snapshot()
    }

    /// Returns nonzero `(origin, category, count)` entries in stable label order.
    ///
    /// A TCP finish future dropped after dialing records one cancellation. Each
    /// completed report counts failures by stage and kind without retaining addresses.
    #[cfg(feature = "experimental-h1-async")]
    #[must_use]
    pub fn experimental_failure_snapshot(&self) -> Vec<(&'static str, &'static str, usize)> {
        self.inner.counters.failure_snapshot()
    }
}

impl Default for PlatformNetwork {
    fn default() -> Self {
        Self::new(
            Arc::new(AllowAllSocketPolicy),
            PlatformNetworkCoverage::all(),
        )
    }
}

impl fmt::Debug for PlatformNetwork {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut result = formatter.debug_struct("PlatformNetwork");
        result
            .field("coverage", &self.inner.coverage)
            .field("authority", &self.authority)
            .field("report", &self.report());
        result.finish_non_exhaustive()
    }
}

#[cfg(test)]
#[path = "../unit_tests/inline/platform_network_tests.rs"]
mod tests;

#[cfg(test)]
mod default_path_family_tests {
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

    use super::PlatformNetwork;
    use crate::{NetworkAuthority, NetworkPath, NetworkSourceSnapshot, PathId};

    fn v4_ip() -> IpAddr {
        IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10))
    }

    fn v6_ip() -> IpAddr {
        IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 0x10))
    }

    #[test]
    fn unconstrained_default_path_supports_both_families() {
        let platform = PlatformNetwork::default();
        assert!(platform.default_path_supports_family(true));
        assert!(platform.default_path_supports_family(false));
    }

    #[test]
    fn ipv4_only_default_path_rejects_ipv6_and_accepts_ipv4() {
        let authority = NetworkAuthority::from_snapshot(NetworkSourceSnapshot {
            source_epoch: 1,
            accepted_sequence: 1,
            default_ipv4: Some(PathId(1)),
            paths: vec![NetworkPath::new(PathId(1), Some(v4_ip()))],
            resolver_view: 0,
        })
        .unwrap();
        let platform = PlatformNetwork::default().with_network_authority(authority);
        assert!(platform.default_path_supports_family(true));
        assert!(!platform.default_path_supports_family(false));
    }

    #[test]
    fn dual_stack_default_path_via_additional_local_addresses_supports_both_families() {
        let authority = NetworkAuthority::from_snapshot(NetworkSourceSnapshot {
            source_epoch: 1,
            accepted_sequence: 1,
            default_ipv4: Some(PathId(1)),
            paths: vec![
                NetworkPath::new(PathId(1), Some(v4_ip()))
                    .with_additional_local_addresses(vec![v6_ip()]),
            ],
            resolver_view: 0,
        })
        .unwrap();
        let platform = PlatformNetwork::default().with_network_authority(authority);
        assert!(platform.default_path_supports_family(true));
        assert!(platform.default_path_supports_family(false));
    }

    #[test]
    fn ipv6_only_default_path_rejects_ipv4_and_accepts_ipv6() {
        let authority = NetworkAuthority::from_snapshot(NetworkSourceSnapshot {
            source_epoch: 1,
            accepted_sequence: 1,
            default_ipv4: Some(PathId(1)),
            paths: vec![NetworkPath::new(PathId(1), Some(v6_ip()))],
            resolver_view: 0,
        })
        .unwrap();
        let platform = PlatformNetwork::default().with_network_authority(authority);
        assert!(!platform.default_path_supports_family(true));
        assert!(platform.default_path_supports_family(false));
    }

    #[test]
    fn unavailable_or_absent_default_path_does_not_filter_families() {
        let authority = NetworkAuthority::from_snapshot(NetworkSourceSnapshot {
            source_epoch: 1,
            accepted_sequence: 1,
            default_ipv4: Some(PathId(1)),
            paths: vec![NetworkPath::new(PathId(1), Some(v4_ip()))],
            resolver_view: 0,
        })
        .unwrap();
        authority
            .apply_snapshot(NetworkSourceSnapshot {
                source_epoch: 1,
                accepted_sequence: 2,
                default_ipv4: None,
                paths: vec![NetworkPath::new(PathId(1), Some(v4_ip())).with_available(false)],
                resolver_view: 0,
            })
            .unwrap();
        let platform = PlatformNetwork::default().with_network_authority(authority);
        assert!(platform.default_path_supports_family(true));
        assert!(platform.default_path_supports_family(false));
    }
}
