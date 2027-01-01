// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering};
#[cfg(test)]
use std::sync::Mutex;
use std::sync::{Arc, OnceLock, PoisonError, RwLock};
use std::time::{Duration, Instant};

use weneed_config_adapter::{FindProcessMode, RoutingPlan};
pub use weneed_network_source::SocketProcessOwner;
use weneed_network_source::{SocketTransport, find_socket_process_owner};
use weneed_routing_core::{
    HostInterfaceSnapshot, HostNetworkEnvProvider, HostNetworkSnapshot, HostNetworkType,
    IngressContext, LiveRuleSet, Network, SharedRouteEnv, canonicalize_ip,
};

/// Dynamic process/package/OS-user lookup gate controlled by `route.findProcess`.
#[derive(Clone, Debug)]
pub struct ProcessLookupGate {
    mode: FindProcessMode,
    static_uses_process: bool,
    live_rule_sets: Arc<[Arc<LiveRuleSet>]>,
}

impl Default for ProcessLookupGate {
    fn default() -> Self {
        Self::disabled()
    }
}

impl ProcessLookupGate {
    #[must_use]
    pub fn disabled() -> Self {
        Self {
            mode: FindProcessMode::Off,
            static_uses_process: false,
            live_rule_sets: Arc::from([]),
        }
    }

    #[must_use]
    pub fn from_routing(routing: Option<&RoutingPlan>) -> Self {
        let Some(routing) = routing else {
            return Self::disabled();
        };
        let mode = routing.find_process();
        let static_uses_process = routing.uses_static_process_predicate();
        let live_rule_sets: Arc<[Arc<LiveRuleSet>]> = Arc::from(routing.live_rule_sets());
        Self {
            mode,
            static_uses_process,
            live_rule_sets,
        }
    }

    #[must_use]
    pub fn should_collect(&self) -> bool {
        match self.mode {
            FindProcessMode::Off => false,
            FindProcessMode::Always => true,
            FindProcessMode::Auto => {
                self.static_uses_process
                    || self
                        .live_rule_sets
                        .iter()
                        .any(|live| live.uses_process_predicate())
            }
        }
    }

    #[must_use]
    pub fn lookup(
        &self,
        network: Network,
        source: Option<SocketAddr>,
        source_rewritten: bool,
    ) -> Option<SocketProcessOwner> {
        if !self.should_collect() {
            return None;
        }
        lookup_socket_owner(network, source, source_rewritten)
    }

    /// Use the accepted socket endpoint when the ingress identifies a physical peer.
    #[must_use]
    pub fn lookup_ingress(
        &self,
        network: Network,
        ingress: &IngressContext<'_>,
    ) -> Option<SocketProcessOwner> {
        if !self.should_collect() || ingress.source_rewritten {
            return None;
        }
        let peer = if cfg!(target_os = "freebsd") {
            client_socket_peer(network, ingress)
        } else {
            None
        };
        lookup_endpoint_owner(network, ingress.source?, peer)
    }
}

fn client_socket_peer(network: Network, ingress: &IngressContext<'_>) -> Option<SocketAddr> {
    use weneed_routing_core::InboundProtocol;

    // A proxy target, a virtual TUN destination and a stream carrying UDP are
    // not necessarily the peer of the local process's socket.
    match (network, ingress.inbound?.protocol()) {
        (Network::Tcp, InboundProtocol::Socks | InboundProtocol::Mixed | InboundProtocol::Http)
        | (_, InboundProtocol::Direct) => ingress
            .local_addr
            .filter(|addr| !addr.ip().to_canonical().is_unspecified() && addr.port() != 0),
        _ => None,
    }
}

#[must_use]
pub fn lookup_socket_owner(
    network: Network,
    source: Option<SocketAddr>,
    source_rewritten: bool,
) -> Option<SocketProcessOwner> {
    if source_rewritten {
        return None;
    }
    lookup_endpoint_owner(network, source?, None)
}

fn lookup_endpoint_owner(
    network: Network,
    source: SocketAddr,
    peer: Option<SocketAddr>,
) -> Option<SocketProcessOwner> {
    let transport = match network {
        Network::Tcp => SocketTransport::Tcp,
        Network::Udp => SocketTransport::Udp,
    };
    find_socket_process_owner(transport, source, peer)
}

pub fn enrich_ingress<'a>(
    ingress: &mut IngressContext<'a>,
    owner: Option<&'a SocketProcessOwner>,
) {
    if ingress.source_rewritten {
        ingress.process_name = None;
        ingress.process_path = None;
        ingress.package_name = None;
        ingress.os_user = None;
        ingress.os_uid = None;
        return;
    }
    let Some(owner) = owner else {
        return;
    };
    if ingress.process_name.is_none() {
        ingress.process_name = owner.process_name.as_deref();
    }
    if ingress.process_path.is_none() {
        ingress.process_path = owner.process_path.as_deref();
    }
    if ingress.package_name.is_none() {
        ingress.package_name = owner.package_name.as_deref();
    }
    if ingress.os_user.is_none() {
        ingress.os_user = owner.os_user.as_deref();
    }
    if ingress.os_uid.is_none() {
        ingress.os_uid = owner.os_uid;
    }
}

const HOST_ENV_CACHE_TTL: Duration = Duration::from_secs(1);

/// Host-pushed network attributes overlay for platforms where host shells
/// (Android `ConnectivityManager`/`WifiManager`, iOS/macOS `NEPathMonitor`, Windows/Linux
/// host applications) push authoritative Wi-Fi SSID/BSSID and metered/constrained
/// status into Core.
///
/// Any `Some(...)` field overlays the native OS probe result immediately (bypassing
/// `HOST_ENV_CACHE_TTL`); `None` falls back to native OS probing (or `UNKNOWN`).
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct HostNetworkAttributesOverride {
    pub network_type: Option<HostNetworkType>,
    pub wifi_ssid: Option<Box<str>>,
    pub wifi_bssid: Option<Box<str>>,
    pub network_is_expensive: Option<bool>,
    pub network_is_constrained: Option<bool>,
}

static HOST_ATTRS_OVERRIDE: RwLock<(u64, Option<Arc<HostNetworkAttributesOverride>>)> =
    RwLock::new((0, None));
static HOST_ATTRS_GENERATION: AtomicU64 = AtomicU64::new(0);

fn normalize_non_empty_box_str(value: Option<Box<str>>) -> Option<Box<str>> {
    value.filter(|s| !s.is_empty())
}

/// Installs or replaces the process-wide host network attributes override.
///
/// Takes effect on the very next `HostNetworkEnvProvider::snapshot()` call without
/// waiting for `HOST_ENV_CACHE_TTL`.
pub fn set_host_network_attributes_override(mut attrs: HostNetworkAttributesOverride) {
    attrs.wifi_ssid = normalize_non_empty_box_str(attrs.wifi_ssid);
    attrs.wifi_bssid = normalize_non_empty_box_str(attrs.wifi_bssid);
    let mut guard = HOST_ATTRS_OVERRIDE
        .write()
        .unwrap_or_else(PoisonError::into_inner);
    let next_gen = guard.0.wrapping_add(1);
    *guard = (next_gen, Some(Arc::new(attrs)));
    HOST_ATTRS_GENERATION.store(next_gen, Ordering::Release);
}

/// Clears the process-wide host network attributes override so Core falls back
/// immediately to native OS probing (or `UNKNOWN` where unsupported).
pub fn clear_host_network_attributes_override() {
    let mut guard = HOST_ATTRS_OVERRIDE
        .write()
        .unwrap_or_else(PoisonError::into_inner);
    let next_gen = guard.0.wrapping_add(1);
    *guard = (next_gen, None);
    HOST_ATTRS_GENERATION.store(next_gen, Ordering::Release);
}

fn read_host_network_attributes_override_with_gen()
-> (u64, Option<Arc<HostNetworkAttributesOverride>>) {
    let guard = HOST_ATTRS_OVERRIDE
        .read()
        .unwrap_or_else(PoisonError::into_inner);
    (guard.0, guard.1.clone())
}

/// Returns the currently installed host network attributes override, if any.
#[must_use]
pub fn current_host_network_attributes_override() -> Option<Arc<HostNetworkAttributesOverride>> {
    read_host_network_attributes_override_with_gen().1
}

fn apply_host_attributes_override(
    mut snap: HostNetworkSnapshot,
    override_attrs: Option<&HostNetworkAttributesOverride>,
) -> HostNetworkSnapshot {
    let Some(ov) = override_attrs else {
        return snap;
    };
    if let Some(network_type) = ov.network_type {
        snap.network_type = Some(network_type);
    }
    if let Some(ref ssid) = ov.wifi_ssid {
        snap.wifi_ssid = Some(ssid.clone());
    }
    if let Some(ref bssid) = ov.wifi_bssid {
        snap.wifi_bssid = Some(bssid.clone());
    }
    if let Some(expensive) = ov.network_is_expensive {
        snap.network_is_expensive = Some(expensive);
    }
    if let Some(constrained) = ov.network_is_constrained {
        snap.network_is_constrained = Some(constrained);
    }
    snap
}

#[cfg(test)]
static TEST_HOST_ENV_OVERRIDE: Mutex<Option<HostNetworkSnapshot>> = Mutex::new(None);

#[derive(Debug, Default)]
struct CachedHostEnv {
    native: Option<(Instant, HostNetworkSnapshot)>,
    merged: Option<(u64, Arc<HostNetworkSnapshot>)>,
}

#[derive(Debug, Default)]
pub struct RuntimeHostNetworkEnvProvider {
    cache: RwLock<CachedHostEnv>,
}

impl RuntimeHostNetworkEnvProvider {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    #[cfg(test)]
    fn snapshot_with(
        &self,
        clock: impl Fn() -> Instant,
        collect: impl FnOnce() -> HostNetworkSnapshot,
    ) -> HostNetworkSnapshot {
        self.shared_with(clock, collect).as_ref().clone()
    }

    fn shared_with(
        &self,
        clock: impl Fn() -> Instant,
        collect: impl FnOnce() -> HostNetworkSnapshot,
    ) -> Arc<HostNetworkSnapshot> {
        {
            let cache = self.cache.read().unwrap_or_else(PoisonError::into_inner);
            if let Some((sampled, _)) = &cache.native
                && clock().saturating_duration_since(*sampled) < HOST_ENV_CACHE_TTL
                && let Some((generation, snapshot)) = &cache.merged
                && *generation == HOST_ATTRS_GENERATION.load(Ordering::Acquire)
            {
                return Arc::clone(snapshot);
            }
        }
        // Recheck after taking the writer lock. Another reader may have
        // published or merged the current generation in the meantime.
        let mut cache = self.cache.write().unwrap_or_else(PoisonError::into_inner);
        let now = clock();
        let (native, merged_cache) = match &mut *cache {
            CachedHostEnv {
                native: Some((started_at, native)),
                merged,
            } if now.saturating_duration_since(*started_at) < HOST_ENV_CACHE_TTL => {
                (native, merged)
            }
            _ => {
                drop(cache);
                let started_at = clock();
                let probed = collect();
                cache = self.cache.write().unwrap_or_else(PoisonError::into_inner);
                let CachedHostEnv { native, merged } = &mut *cache;
                // A probe that started earlier must not replace an already-published sample.
                let (_, native) = match native {
                    Some(winner) if winner.0 >= started_at => winner,
                    slot => {
                        *merged = None;
                        slot.insert((started_at, probed))
                    }
                };
                (native, merged)
            }
        };

        let snapshot = if let Some((merged_gen, snapshot)) = merged_cache
            && *merged_gen == HOST_ATTRS_GENERATION.load(Ordering::Acquire)
        {
            Arc::clone(snapshot)
        } else {
            // The setters never acquire this mutex. Reading the override and
            // publishing here keeps cache refreshes ordered.
            let (applied_gen, attrs) = read_host_network_attributes_override_with_gen();
            let merged = Arc::new(apply_host_attributes_override(
                native.clone(),
                attrs.as_deref(),
            ));
            *merged_cache = Some((applied_gen, Arc::clone(&merged)));
            merged
        };
        drop(cache);
        // A decision pins only its immutable generation. The cache has no
        // back-reference to readers or to the previous merged generation.
        snapshot
    }
}

impl HostNetworkEnvProvider for RuntimeHostNetworkEnvProvider {
    fn snapshot(&self) -> HostNetworkSnapshot {
        self.shared_snapshot().as_ref().clone()
    }

    fn shared_snapshot(&self) -> Arc<HostNetworkSnapshot> {
        #[cfg(test)]
        if let Ok(guard) = TEST_HOST_ENV_OVERRIDE.lock()
            && let Some(override_snap) = guard.as_ref()
        {
            return Arc::new(override_snap.clone());
        }

        self.shared_with(Instant::now, collect_host_network_snapshot)
    }
}

static SHARED_HOST_ENV_PROVIDER: OnceLock<Arc<RuntimeHostNetworkEnvProvider>> = OnceLock::new();

pub fn ensure_shared_route_env_wired(
    env: &Arc<SharedRouteEnv>,
    ntp_clock: Option<&Arc<crate::ntp_clock::NtpClock>>,
) {
    let provider = SHARED_HOST_ENV_PROVIDER
        .get_or_init(|| Arc::new(RuntimeHostNetworkEnvProvider::new()))
        .clone();
    env.install_host_env_provider(provider);
    if let Some(clock) = ntp_clock {
        let clock = Arc::clone(clock);
        env.install_unix_ms_clock(move || clock.now_unix_ms());
    }
}

fn is_tun_like_name(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    lower.starts_with("tun")
        || lower.starts_with("utun")
        || lower.starts_with("tap")
        || lower.starts_with("wg")
        || lower.starts_with("tailscale")
        || lower.starts_with("ppp")
        || lower.starts_with("ipsec")
        || lower.starts_with("gif")
        || lower.starts_with("stf")
        || lower == "lo"
        || lower == "lo0"
        || lower.contains("wintun")
        || lower.contains("wireguard")
}

fn classify_interface_type(name: &str, friendly: &str) -> HostNetworkType {
    let n = name.to_ascii_lowercase();
    let f = friendly.to_ascii_lowercase();
    let has = |needle: &str| n.contains(needle) || f.contains(needle);
    if has("wlan") || has("wi-fi") || has("wifi") || n.starts_with("wl") || n.starts_with("ath") {
        HostNetworkType::Wifi
    } else if has("wwan")
        || has("cellular")
        || has("rmnet")
        || has("pdp_ip")
        || has("ccmni")
        || has("mobile")
        || has("lte")
        || has("5g")
    {
        HostNetworkType::Cellular
    } else if n.starts_with("eth")
        || n.starts_with("en")
        || n.starts_with("em")
        || n.starts_with("igb")
        || n.starts_with("ix")
        || n.starts_with("vtnet")
        || n.starts_with("re")
        || n.starts_with("bge")
        || f.contains("ethernet")
    {
        HostNetworkType::Ethernet
    } else {
        HostNetworkType::Other
    }
}

fn push_unique_ip(out: &mut Vec<IpAddr>, ip: IpAddr) {
    let canonical = canonicalize_ip(ip);
    if !canonical.is_unspecified() && !out.contains(&canonical) {
        out.push(canonical);
    }
}

fn finalize_host_snapshot(
    interfaces: Vec<HostInterfaceSnapshot>,
    network_is_expensive: Option<bool>,
    network_is_constrained: Option<bool>,
) -> HostNetworkSnapshot {
    let mut default_addrs = Vec::new();
    let mut network_type = None;
    let mut wifi_ssid = None;
    let mut primary_bssid = None;

    for iface in &interfaces {
        if iface.is_default {
            if network_type.is_none() {
                network_type = Some(iface.network_type);
            }
            if wifi_ssid.is_none() {
                wifi_ssid.clone_from(&iface.wifi_ssid);
            }
            if primary_bssid.is_none() {
                primary_bssid.clone_from(&iface.wifi_bssid);
            }
            for &ip in &iface.addresses {
                push_unique_ip(&mut default_addrs, ip);
            }
        }
    }

    if network_type.is_none() {
        network_type = interfaces.first().map(|iface| iface.network_type);
    }
    if wifi_ssid.is_none() {
        wifi_ssid = interfaces.iter().find_map(|iface| iface.wifi_ssid.clone());
    }
    if primary_bssid.is_none() {
        primary_bssid = interfaces.iter().find_map(|iface| iface.wifi_bssid.clone());
    }

    HostNetworkSnapshot {
        network_type,
        wifi_ssid,
        wifi_bssid: primary_bssid,
        network_is_expensive,
        network_is_constrained,
        default_interface_addresses: default_addrs.into_boxed_slice(),
        interfaces: interfaces.into_boxed_slice(),
    }
}

#[cfg(windows)]
fn classify_windows_network_type(
    if_type: u32,
    has_wifi_conn: bool,
    name: &str,
    friendly_name: &str,
) -> HostNetworkType {
    if has_wifi_conn || if_type == 71 {
        HostNetworkType::Wifi
    } else if matches!(if_type, 243 | 244) {
        HostNetworkType::Cellular
    } else if if_type == 6 {
        HostNetworkType::Ethernet
    } else {
        classify_interface_type(name, friendly_name)
    }
}

#[cfg(windows)]
fn collect_host_network_snapshot() -> HostNetworkSnapshot {
    let Ok(adapters) = weneed_network_source::query_adapter_dns_info() else {
        return HostNetworkSnapshot::default();
    };
    let wifi_connections = weneed_network_source::windows_wlan::query_connected_wifi_interfaces();
    let mut interfaces = Vec::new();
    let mut primary_expensive: Option<bool> = None;
    let mut primary_constrained: Option<bool> = None;
    let mut first_cost: Option<weneed_network_source::windows_wlan::WindowsNetworkCost> = None;
    for adapter in adapters {
        if !adapter.is_up
            || adapter.is_loopback
            || adapter.is_tunnel
            || is_tun_like_name(&adapter.name)
            || is_tun_like_name(&adapter.friendly_name)
        {
            continue;
        }
        let mut addrs = Vec::new();
        for &ip in &adapter.ipv4_addresses {
            push_unique_ip(&mut addrs, IpAddr::V4(ip));
        }
        for &ip in &adapter.ipv6_addresses {
            push_unique_ip(&mut addrs, IpAddr::V6(ip));
        }
        let norm_guid =
            weneed_network_source::windows_wlan::normalize_adapter_guid(&adapter.name);
        let wifi_conn = norm_guid.as_deref().and_then(|guid| {
            wifi_connections
                .iter()
                .find(|conn| conn.interface_guid == guid)
        });
        let cost = weneed_network_source::windows_wlan::probe_adapter_network_cost(
            &adapter.name,
            adapter.if_type,
            wifi_conn.and_then(|c| c.profile_name.as_deref()),
        );
        let is_default = adapter.has_default_route_v4 || adapter.has_default_route_v6;
        if first_cost.is_none() {
            first_cost = Some(cost);
        }
        if is_default {
            if primary_expensive.is_none() {
                primary_expensive = cost.is_expensive;
            }
            if primary_constrained.is_none() {
                primary_constrained = cost.is_constrained;
            }
        }
        let iface_name = if adapter.friendly_name.is_empty() {
            adapter.name.as_str()
        } else {
            adapter.friendly_name.as_str()
        };
        interfaces.push(HostInterfaceSnapshot {
            name: Box::from(iface_name),
            network_type: classify_windows_network_type(
                adapter.if_type,
                wifi_conn.is_some(),
                &adapter.name,
                &adapter.friendly_name,
            ),
            addresses: addrs.into_boxed_slice(),
            is_default,
            is_expensive: cost.is_expensive.unwrap_or(false),
            is_constrained: cost.is_constrained.unwrap_or(false),
            wifi_ssid: wifi_conn
                .and_then(|c| c.ssid.as_deref())
                .map(Box::<str>::from),
            wifi_bssid: wifi_conn
                .and_then(|c| c.bssid.as_deref())
                .map(Box::<str>::from),
        });
    }
    if primary_expensive.is_none() {
        primary_expensive = first_cost.and_then(|c| c.is_expensive);
    }
    if primary_constrained.is_none() {
        primary_constrained = first_cost.and_then(|c| c.is_constrained);
    }
    finalize_host_snapshot(interfaces, primary_expensive, primary_constrained)
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn collect_host_network_snapshot() -> HostNetworkSnapshot {
    use weneed_network_source::linux::{
        IFF_POINTOPOINT, detect_default_ipv4_interface, detect_default_ipv6_interface,
        query_linux_interfaces,
    };

    let Ok(raw_ifaces) = query_linux_interfaces() else {
        return HostNetworkSnapshot::default();
    };
    let def_v4 = detect_default_ipv4_interface()
        .ok()
        .flatten()
        .map(|d| d.interface.name);
    let def_v6 = detect_default_ipv6_interface()
        .ok()
        .flatten()
        .map(|d| d.interface.name);

    let mut interfaces = Vec::new();
    for info in raw_ifaces {
        if !info.is_up()
            || info.is_loopback()
            || (info.flags & IFF_POINTOPOINT) != 0
            || is_tun_like_name(&info.name)
        {
            continue;
        }
        let mut addrs = Vec::new();
        for addr in &info.addresses {
            push_unique_ip(&mut addrs, addr.addr);
        }
        let wireless_sysfs = std::path::Path::new("/sys/class/net")
            .join(&info.name)
            .join("wireless")
            .exists();
        let net_type = if wireless_sysfs {
            HostNetworkType::Wifi
        } else {
            classify_interface_type(&info.name, "")
        };
        let is_default = def_v4.as_deref() == Some(info.name.as_str())
            || def_v6.as_deref() == Some(info.name.as_str());
        interfaces.push(HostInterfaceSnapshot {
            name: info.name.into_boxed_str(),
            network_type: net_type,
            addresses: addrs.into_boxed_slice(),
            is_default,
            is_expensive: false,
            is_constrained: false,
            wifi_ssid: None,
            wifi_bssid: None,
        });
    }
    finalize_host_snapshot(interfaces, None, None)
}

#[cfg(any(target_os = "macos", target_os = "ios"))]
fn collect_host_network_snapshot() -> HostNetworkSnapshot {
    use weneed_network_source::HostInterfaceKind;
    use weneed_network_source::darwin::{
        IFF_LOOPBACK, IFF_POINTOPOINT, detect_default_darwin_interface, query_darwin_interfaces,
    };

    let Ok(raw_ifaces) = query_darwin_interfaces() else {
        return HostNetworkSnapshot::default();
    };

    let (def_v4, def_v6) = (
        detect_default_darwin_interface(false).ok().flatten(),
        detect_default_darwin_interface(true).ok().flatten(),
    );

    let mut interfaces = Vec::new();
    for info in raw_ifaces {
        if !info.is_up()
            || (info.flags & IFF_LOOPBACK) != 0
            || ((info.flags & IFF_POINTOPOINT) != 0 && info.kind != HostInterfaceKind::Cellular)
            || is_tun_like_name(&info.name)
        {
            continue;
        }
        let mut addrs = Vec::new();
        for addr in &info.addresses {
            push_unique_ip(&mut addrs, addr.addr);
        }
        let net_type = match info.kind {
            HostInterfaceKind::Wifi => HostNetworkType::Wifi,
            HostInterfaceKind::Cellular => HostNetworkType::Cellular,
            HostInterfaceKind::Ethernet => HostNetworkType::Ethernet,
            HostInterfaceKind::Other => classify_interface_type(&info.name, ""),
        };
        let is_default = def_v4.as_deref() == Some(info.name.as_str())
            || def_v6.as_deref() == Some(info.name.as_str());
        interfaces.push(HostInterfaceSnapshot {
            name: info.name.into_boxed_str(),
            network_type: net_type,
            addresses: addrs.into_boxed_slice(),
            is_default,
            is_expensive: false,
            is_constrained: false,
            wifi_ssid: None,
            wifi_bssid: None,
        });
    }

    #[cfg(target_os = "ios")]
    if !interfaces.iter().any(|i| i.is_default)
        && let Some(first) = interfaces.first_mut()
    {
        first.is_default = true;
    }

    finalize_host_snapshot(interfaces, None, None)
}

#[cfg(target_os = "freebsd")]
fn collect_host_network_snapshot() -> HostNetworkSnapshot {
    use weneed_network_source::freebsd::{
        detect_default_freebsd_interface, query_freebsd_interfaces,
    };

    const BSD_IFF_LOOPBACK: u32 = 0x8;
    const BSD_IFF_POINTOPOINT: u32 = 0x10;

    let Ok(raw_ifaces) = query_freebsd_interfaces() else {
        return HostNetworkSnapshot::default();
    };
    let def_v4 = detect_default_freebsd_interface(None, false).ok().flatten();
    let def_v6 = detect_default_freebsd_interface(None, true).ok().flatten();

    let mut interfaces = Vec::new();
    for info in raw_ifaces {
        if !info.is_up()
            || (info.flags & (BSD_IFF_LOOPBACK | BSD_IFF_POINTOPOINT)) != 0
            || is_tun_like_name(&info.name)
        {
            continue;
        }
        let mut addrs = Vec::new();
        for addr in &info.addresses {
            push_unique_ip(&mut addrs, addr.addr);
        }
        let is_default = def_v4.as_deref() == Some(info.name.as_str())
            || def_v6.as_deref() == Some(info.name.as_str());
        interfaces.push(HostInterfaceSnapshot {
            name: info.name.clone().into_boxed_str(),
            network_type: classify_interface_type(&info.name, ""),
            addresses: addrs.into_boxed_slice(),
            is_default,
            is_expensive: false,
            is_constrained: false,
            wifi_ssid: None,
            wifi_bssid: None,
        });
    }
    finalize_host_snapshot(interfaces, None, None)
}

#[cfg(not(any(
    windows,
    target_os = "linux",
    target_os = "android",
    target_os = "macos",
    target_os = "ios",
    target_os = "freebsd"
)))]
fn collect_host_network_snapshot() -> HostNetworkSnapshot {
    HostNetworkSnapshot::default()
}

#[cfg(test)]
mod tests {
    use super::*;
    use weneed_routing_core::{FindNeighborMode, HostInterfaceSnapshot};

    #[test]
    fn process_lookup_uses_only_matching_physical_ingress_endpoints() {
        use weneed_routing_core::{InboundIdentity, InboundProtocol};
        let socks = InboundIdentity::new("proxy", InboundProtocol::Socks);
        let direct = InboundIdentity::new("local", InboundProtocol::Direct);
        let tun = InboundIdentity::new("virtual", InboundProtocol::Tun);
        let peer = SocketAddr::from(([127, 0, 0, 1], 1080));
        let mut ingress = IngressContext {
            source: Some(SocketAddr::from(([127, 0, 0, 1], 45000))),
            inbound: Some(&socks),
            local_addr: Some(peer),
            ..IngressContext::default()
        };
        assert_eq!(client_socket_peer(Network::Tcp, &ingress), Some(peer));
        assert_eq!(client_socket_peer(Network::Udp, &ingress), None);
        ingress.inbound = Some(&direct);
        assert_eq!(client_socket_peer(Network::Udp, &ingress), Some(peer));
        ingress.inbound = Some(&tun);
        assert_eq!(client_socket_peer(Network::Tcp, &ingress), None);
        ingress.inbound = Some(&socks);
        ingress.local_addr = Some(SocketAddr::from(([0; 4], 1080)));
        assert_eq!(client_socket_peer(Network::Tcp, &ingress), None);
        ingress.local_addr = Some(peer);
        ingress.source_rewritten = true;
        let gate = ProcessLookupGate {
            mode: FindProcessMode::Always,
            ..ProcessLookupGate::disabled()
        };
        assert_eq!(gate.lookup_ingress(Network::Tcp, &ingress), None);
    }

    #[test]
    fn shared_route_env_wires_host_env_override_and_ntp_clock() {
        let guard = HostEnvTestGuard::new();
        let env = Arc::new(SharedRouteEnv::new(FindNeighborMode::Auto, Vec::new()));
        let clock = Arc::new(crate::ntp_clock::NtpClock::new(true));
        clock.apply_sample(60_000, crate::ntp_clock::system_now_unix_ms(), 5);
        ensure_shared_route_env_wired(&env, Some(&clock));

        let fake_snap = HostNetworkSnapshot {
            network_type: Some(HostNetworkType::Wifi),
            wifi_ssid: Some(Box::from("LabNet")),
            wifi_bssid: Some(Box::from("02:11:22:33:44:55")),
            network_is_expensive: Some(false),
            network_is_constrained: Some(false),
            default_interface_addresses: Box::new(["192.0.2.10".parse().unwrap()]),
            interfaces: Box::new([HostInterfaceSnapshot {
                name: Box::from("wlan0"),
                network_type: HostNetworkType::Wifi,
                addresses: Box::new(["192.0.2.10".parse().unwrap()]),
                is_default: true,
                is_expensive: false,
                is_constrained: false,
                wifi_ssid: Some(Box::from("LabNet")),
                wifi_bssid: Some(Box::from("02:11:22:33:44:55")),
            }]),
        };
        guard.set_fake_snapshot(Some(fake_snap.clone()));
        assert_eq!(env.host_network_snapshot(), Some(fake_snap));

        let sys_ms = crate::ntp_clock::system_now_unix_ms();
        let env_ms = env.current_unix_ms();
        assert!(env_ms >= sys_ms + 50_000, "NTP offset not reflected: sys={sys_ms} env={env_ms}");
    }

    #[test]
    fn collect_host_snapshot_never_panics_and_filters_loopback_and_tun() {
        let snap = collect_host_network_snapshot();
        for iface in &snap.interfaces {
            assert!(!is_tun_like_name(&iface.name));
        }
        assert!(is_tun_like_name("lo"));
        assert!(is_tun_like_name("lo0"));
        assert!(is_tun_like_name("utun3"));
        assert!(!is_tun_like_name("Local Area Connection"));
    }

    static HOST_ATTRS_TEST_LOCK: Mutex<()> = Mutex::new(());

    struct HostEnvTestGuard {
        _lock: std::sync::MutexGuard<'static, ()>,
    }

    #[allow(
        clippy::unused_self,
        reason = "guard-scoped methods preserve exclusive ownership of process-global test overrides"
    )]
    impl HostEnvTestGuard {
        fn new() -> Self {
            let fixture = Self {
                _lock: HOST_ATTRS_TEST_LOCK
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner),
            };
            fixture.reset();
            fixture
        }

        fn set_fake_snapshot(&self, snapshot: Option<HostNetworkSnapshot>) {
            *TEST_HOST_ENV_OVERRIDE
                .lock()
                .unwrap_or_else(PoisonError::into_inner) = snapshot;
        }

        fn set_override(&self, attrs: HostNetworkAttributesOverride) {
            set_host_network_attributes_override(attrs);
        }

        fn clear_override(&self) {
            clear_host_network_attributes_override();
        }

        fn reset(&self) {
            self.set_fake_snapshot(None);
            self.clear_override();
        }
    }

    impl Drop for HostEnvTestGuard {
        fn drop(&mut self) {
            self.reset();
        }
    }

    #[test]
    fn host_network_readers_share_only_the_published_generation() {
        let guard = HostEnvTestGuard::new();
        let provider = RuntimeHostNetworkEnvProvider::new();
        guard.set_override(HostNetworkAttributesOverride {
            wifi_ssid: Some("Previous".into()),
            network_is_expensive: Some(false),
            ..Default::default()
        });
        let previous = provider.shared_snapshot();
        let old = Arc::downgrade(&previous);
        let published = || {
            let cache = provider.cache.read().expect("published snapshot");
            Arc::clone(&cache.merged.as_ref().expect("cached value").1)
        };
        assert!(Arc::ptr_eq(&previous, &published()));
        guard.set_override(HostNetworkAttributesOverride {
            wifi_ssid: Some("Current".into()),
            network_is_expensive: Some(true),
            ..Default::default()
        });
        let current = provider.shared_snapshot();
        assert!(Arc::ptr_eq(&current, &published()));
        assert!(!Arc::ptr_eq(&previous, &current));
        assert_eq!(previous.wifi_ssid.as_deref(), Some("Previous"));
        assert_eq!(previous.network_is_expensive, Some(false));
        assert_eq!(current.wifi_ssid.as_deref(), Some("Current"));
        assert_eq!(current.network_is_expensive, Some(true));
        drop(previous);
        assert!(old.upgrade().is_none(), "unreferenced previous view retained");
        let mut owned = provider.snapshot();
        owned.wifi_ssid = None;
        assert!(owned.wifi_ssid.is_none());
        assert_eq!(current.wifi_ssid.as_deref(), Some("Current"));
    }

    #[test]
    fn a_fresh_host_view_does_not_serialize_independent_readers() {
        let _guard = HostEnvTestGuard::new();
        let provider = RuntimeHostNetworkEnvProvider::new();
        let now = Instant::now();
        let value = provider.shared_with(|| now, || wifi_snapshot("observed"));
        let pin = provider.cache.read().expect("concurrent reader");
        std::thread::scope(|scope| {
            let (tx, rx) = std::sync::mpsc::channel();
            let shared = &provider;
            scope.spawn(move || {
                let snap = shared.shared_with(|| now, || panic!("unexpected refresh"));
                tx.send(snap).expect("send shared view");
            });
            let observed = rx.recv_timeout(Duration::from_secs(30));
            // Release the lock even on failure so the reader can be joined.
            drop(pin);
            assert!(Arc::ptr_eq(&value, &observed.expect("concurrent cache hit")));
        });
    }

    #[test]
    fn host_network_attributes_override_applies_immediately_and_clears_cleanly() {
        let guard = HostEnvTestGuard::new();

        let provider = RuntimeHostNetworkEnvProvider::new();
        let start = Instant::now();
        let clock = || start;
        let baseline = provider.snapshot_with(clock, || wifi_snapshot("Native"));
        let snapshot = || provider.snapshot_with(clock, || panic!("unexpected native probe"));

        // Push host attributes override; MUST take effect immediately without waiting for TTL.
        guard.set_override(HostNetworkAttributesOverride {
            network_type: Some(HostNetworkType::Wifi),
            wifi_ssid: Some(Box::from("CorpWiFi-5G")),
            wifi_bssid: Some(Box::from("aa:bb:cc:dd:ee:ff")),
            network_is_expensive: Some(true),
            network_is_constrained: Some(true),
        });
        assert_eq!(
            current_host_network_attributes_override()
                .as_deref()
                .and_then(|o| o.wifi_ssid.as_deref()),
            Some("CorpWiFi-5G")
        );
        let overridden = snapshot();
        assert_eq!(overridden.network_type, Some(HostNetworkType::Wifi));
        assert_eq!(overridden.wifi_ssid.as_deref(), Some("CorpWiFi-5G"));
        assert_eq!(overridden.wifi_bssid.as_deref(), Some("aa:bb:cc:dd:ee:ff"));
        assert_eq!(overridden.network_is_expensive, Some(true));
        assert_eq!(overridden.network_is_constrained, Some(true));

        // Partial override overlays only non-None fields; empty strings normalize to None.
        guard.set_override(HostNetworkAttributesOverride {
            network_type: None,
            wifi_ssid: Some(Box::from("")),
            wifi_bssid: None,
            network_is_expensive: Some(false),
            network_is_constrained: None,
        });
        let partial = snapshot();
        assert_eq!(partial.network_type, baseline.network_type);
        assert_eq!(partial.wifi_ssid, baseline.wifi_ssid);
        assert_eq!(partial.wifi_bssid, baseline.wifi_bssid);
        assert_eq!(partial.network_is_expensive, Some(false));
        assert_eq!(partial.network_is_constrained, baseline.network_is_constrained);

        // Clearing override immediately restores baseline native snapshot.
        guard.clear_override();
        assert!(current_host_network_attributes_override().is_none());
        let restored = snapshot();
        assert_eq!(restored.network_type, baseline.network_type);
        assert_eq!(restored.wifi_ssid, baseline.wifi_ssid);
        assert_eq!(restored.wifi_bssid, baseline.wifi_bssid);
        assert_eq!(restored.network_is_expensive, baseline.network_is_expensive);
        assert_eq!(restored.network_is_constrained, baseline.network_is_constrained);
    }

    fn wifi_snapshot(ssid: &str) -> HostNetworkSnapshot {
        HostNetworkSnapshot {
            network_type: Some(HostNetworkType::Wifi),
            wifi_ssid: Some(ssid.into()),
            network_is_expensive: Some(false),
            ..HostNetworkSnapshot::default()
        }
    }

    #[test]
    fn late_probe_cannot_replace_a_newer_native_sample_or_its_timestamp() {
        use std::sync::mpsc;
        use std::thread;

        let _guard = HostEnvTestGuard::new();
        let provider = RuntimeHostNetworkEnvProvider::new();
        let start = Instant::now();
        let millis = AtomicU64::new(0);
        let clock = || start + Duration::from_millis(millis.load(Ordering::Relaxed));
        let wait = Duration::from_secs(5);
        let (captured, started) = mpsc::channel();
        let (release, resume) = mpsc::channel();

        thread::scope(|scope| {
            let provider_ref = &provider;
            let old_reader = scope.spawn(move || {
                provider_ref.snapshot_with(clock, || {
                    let old = wifi_snapshot("Old");
                    captured.send(()).expect("report old sample");
                    resume.recv_timeout(wait).expect("release old probe");
                    old
                })
            });
            started.recv_timeout(wait).expect("old probe started");
            millis.store(10, Ordering::Relaxed);
            let new = wifi_snapshot("New");
            let winner = provider.snapshot_with(clock, || new.clone());
            // Advance again to catch a regression that stamps probes on completion.
            millis.store(20, Ordering::Relaxed);
            release.send(()).expect("resume old probe");
            let late = old_reader.join().expect("old probe completed");

            assert_eq!(winner, new);
            assert_eq!(late, new);
            let cache = provider
                .cache
                .read()
                .unwrap_or_else(PoisonError::into_inner);
            assert_eq!(
                cache.native,
                Some((start + Duration::from_millis(10), new.clone()))
            );
            assert_eq!(
                cache.merged.as_ref().map(|(_, snap)| snap.as_ref()),
                Some(&new)
            );
        });
        assert_eq!(
            provider.snapshot_with(clock, || panic!("warm cache unexpectedly probed")),
            wifi_snapshot("New"),
        );
    }

    #[test]
    fn delayed_refresh_applies_current_override_before_publishing() {
        use std::sync::mpsc;
        use std::thread;

        let guard = HostEnvTestGuard::new();
        let provider = RuntimeHostNetworkEnvProvider::new();
        let t0 = Instant::now();
        let t1 = t0 + Duration::from_millis(1);
        let wait = Duration::from_secs(5);
        let (started, pending) = mpsc::channel();
        let (release_first, resume_first) = mpsc::channel();
        let (release_second, resume_second) = mpsc::channel();

        guard.set_override(HostNetworkAttributesOverride {
            wifi_ssid: Some("Old override".into()),
            network_is_expensive: Some(false),
            ..HostNetworkAttributesOverride::default()
        });

        thread::scope(|scope| {
            let provider = &provider;
            let first_started = started.clone();
            let first = scope.spawn(move || {
                provider.snapshot_with(
                    || t0,
                    || {
                        first_started.send(()).expect("first probe started");
                        resume_first
                            .recv_timeout(wait)
                            .expect("release first probe");
                        wifi_snapshot("First native")
                    },
                )
            });
            pending.recv_timeout(wait).expect("first probe is blocked");
            let second = scope.spawn(move || {
                provider.snapshot_with(
                    || t1,
                    || {
                        started.send(()).expect("second probe started");
                        resume_second
                            .recv_timeout(wait)
                            .expect("release second probe");
                        let mut sample = wifi_snapshot("Second native");
                        sample.wifi_bssid = Some("01:02:03:04:05:06".into());
                        sample
                    },
                )
            });
            pending.recv_timeout(wait).expect("second probe is blocked");

            guard.set_override(HostNetworkAttributesOverride {
                wifi_ssid: Some("New override".into()),
                network_is_expensive: Some(true),
                ..HostNetworkAttributesOverride::default()
            });
            let expected_gen = read_host_network_attributes_override_with_gen().0;
            release_first.send(()).expect("resume first probe");
            let first_read = first.join().expect("first reader");
            release_second.send(()).expect("resume second probe");
            let final_read = second.join().expect("second reader");

            // Inspect the cache directly; another snapshot() could repair stale state.
            let cache = provider
                .cache
                .read()
                .unwrap_or_else(PoisonError::into_inner);
            assert_eq!(
                cache
                    .native
                    .as_ref()
                    .map(|(ts, snap)| (*ts, snap.wifi_ssid.as_deref())),
                Some((t1, Some("Second native")))
            );
            assert_eq!(
                cache
                    .merged
                    .as_ref()
                    .map(|(generation, snap)| (*generation, snap.as_ref())),
                Some((expected_gen, &final_read))
            );
            assert_eq!(final_read.wifi_ssid.as_deref(), Some("New override"));
            assert_eq!(final_read.network_is_expensive, Some(true));
            assert_eq!(final_read.wifi_bssid.as_deref(), Some("01:02:03:04:05:06"));
            assert_eq!(first_read.wifi_ssid.as_deref(), Some("New override"));
        });
    }

    #[test]
    fn override_reuses_fresh_native_cache_and_expiry_replaces_merged_snapshot() {
        use std::cell::Cell;

        let guard = HostEnvTestGuard::new();
        let provider = RuntimeHostNetworkEnvProvider::new();
        let start = Instant::now();
        let elapsed = Cell::new(Duration::ZERO);
        let clock = || start + elapsed.get();
        let probes = Cell::new(0);
        let probe = |ssid| {
            probes.set(probes.get() + 1);
            wifi_snapshot(ssid)
        };
        let assert_cache = |ts| {
            let cache = provider
                .cache
                .read()
                .unwrap_or_else(PoisonError::into_inner);
            assert_eq!(cache.native.as_ref().map(|(instant, _)| *instant), Some(ts));
        };

        let baseline = provider.snapshot_with(clock, || probe("Base"));
        elapsed.set(
            HOST_ENV_CACHE_TTL
                .checked_sub(Duration::from_millis(1))
                .expect("host environment cache TTL must exceed one millisecond"),
        );
        guard.set_override(HostNetworkAttributesOverride {
            network_type: Some(HostNetworkType::Cellular),
            wifi_ssid: Some("Override".into()),
            network_is_expensive: Some(true),
            ..HostNetworkAttributesOverride::default()
        });
        let overridden = provider.snapshot_with(clock, || probe("Unexpected"));
        assert_eq!(overridden.network_type, Some(HostNetworkType::Cellular));
        assert_eq!(overridden.wifi_ssid.as_deref(), Some("Override"));
        assert_eq!(overridden.network_is_expensive, Some(true));

        guard.set_override(HostNetworkAttributesOverride {
            wifi_ssid: Some("".into()),
            network_is_expensive: Some(false),
            ..HostNetworkAttributesOverride::default()
        });
        assert_eq!(
            provider.snapshot_with(clock, || probe("Unexpected")),
            baseline
        );
        guard.clear_override();
        assert_eq!(
            provider.snapshot_with(clock, || probe("Unexpected")),
            baseline
        );
        assert_eq!(probes.get(), 1);
        assert_cache(start);

        elapsed.set(HOST_ENV_CACHE_TTL);
        let refreshed = wifi_snapshot("Fresh");
        assert_eq!(provider.snapshot_with(clock, || probe("Fresh")), refreshed);
        // Same override generation: the previous merged result must not survive refresh.
        assert_eq!(
            provider.snapshot_with(clock, || probe("Unexpected")),
            refreshed
        );
        assert_eq!(probes.get(), 2);
        assert_cache(start + HOST_ENV_CACHE_TTL);
    }

    #[test]
    fn host_network_attributes_concurrent_updates_never_poison_cache_generation() {
        const READERS: usize = 4;
        struct StopReaders<'a>(&'a std::sync::atomic::AtomicBool);
        impl Drop for StopReaders<'_> {
            fn drop(&mut self) {
                self.0.store(true, Ordering::Release);
            }
        }

        let guard = HostEnvTestGuard::new();
        let provider = RuntimeHostNetworkEnvProvider::new();
        let _ = provider.snapshot();
        let stop = std::sync::atomic::AtomicBool::new(false);
        std::thread::scope(|scope| {
            // Signal readers before the scope joins them even if the writer unwinds.
            let _stop = StopReaders(&stop);
            let (started, ready) = std::sync::mpsc::channel();
            for _ in 0..READERS {
                let started = started.clone();
                let (provider, stop) = (&provider, &stop);
                scope.spawn(move || {
                    let _ = provider.snapshot();
                    started.send(()).unwrap();
                    drop(started);
                    while !stop.load(Ordering::Acquire) {
                        let _ = provider.snapshot();
                    }
                });
            }
            drop(started);
            for _ in 0..READERS {
                ready.recv().expect("reader exited before taking a snapshot");
            }
            for idx in 0..200_u32 {
                guard.set_override(HostNetworkAttributesOverride {
                    network_type: Some(HostNetworkType::Wifi),
                    wifi_ssid: Some(format!("RaceNet-{idx}").into_boxed_str()),
                    wifi_bssid: None,
                    network_is_expensive: Some(idx % 2 == 0),
                    network_is_constrained: Some(false),
                });
            }
            guard.set_override(HostNetworkAttributesOverride {
                network_type: Some(HostNetworkType::Cellular),
                wifi_ssid: Some(Box::from("FinalNet")),
                wifi_bssid: Some(Box::from("11:22:33:44:55:66")),
                network_is_expensive: Some(true),
                network_is_constrained: Some(true),
            });
        });

        // After writers settle, the cache must serve the final generation immediately, never stale data.
        let final_snap = provider.snapshot();
        assert_eq!(final_snap.network_type, Some(HostNetworkType::Cellular));
        assert_eq!(final_snap.wifi_ssid.as_deref(), Some("FinalNet"));
        assert_eq!(final_snap.wifi_bssid.as_deref(), Some("11:22:33:44:55:66"));
        assert_eq!(final_snap.network_is_expensive, Some(true));
        assert_eq!(final_snap.network_is_constrained, Some(true));
    }
}
