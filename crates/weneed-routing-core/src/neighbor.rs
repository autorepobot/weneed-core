// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! LAN neighbor discovery (cross-platform ARP/NDP, multi-format DHCP lease parser
//! with mtime hot-reload, SLAAC MAC-to-hostname correlation, and dynamic `findNeighbor`
//! gating shared across `ruleSets`, `dns`, and `route`).

use std::collections::HashMap;
#[cfg(any(windows, test))]
use std::collections::HashSet;
use std::fmt;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU8, Ordering};
use std::sync::{Arc, Mutex, OnceLock, RwLock, Weak};
use std::time::{Duration, Instant, SystemTime};

use crate::dial_overrides::HostNetworkType;
use crate::live_rule_set::LiveRuleSet;

mod host_inputs;

/// Policy governing LAN neighbor (`sourceMacAddress` / `sourceHostname` / `neighborDomain`) collection.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Hash)]
pub enum FindNeighborMode {
    /// Collect only when an active rule, dynamic ruleSet, or `neighborDomain` needs it.
    #[default]
    Auto,
    /// Always collect LAN neighbor metadata.
    Always,
    /// Force neighbor collection off (`sourceMacAddress`/`sourceHostname` evaluate `UNKNOWN`).
    Off,
}

impl FindNeighborMode {
    /// Parses `"auto"`, `"always"`, or `"off"`.
    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "auto" => Some(Self::Auto),
            "always" => Some(Self::Always),
            "off" => Some(Self::Off),
            _ => None,
        }
    }

    /// Returns the canonical lowercase string form.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::Always => "always",
            Self::Off => "off",
        }
    }

    const fn to_u8(self) -> u8 {
        match self {
            Self::Auto => 0,
            Self::Always => 1,
            Self::Off => 2,
        }
    }

    const fn from_u8(value: u8) -> Self {
        match value {
            1 => Self::Always,
            2 => Self::Off,
            _ => Self::Auto,
        }
    }
}

/// Snapshot of host OS network interface classification and addresses.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct HostInterfaceSnapshot {
    /// Interface name (e.g. `"eth0"`, `"wlan0"`, `"en0"`, `"Ethernet"`).
    pub name: Box<str>,
    /// Classified host network type.
    pub network_type: HostNetworkType,
    /// Unicast IP addresses currently bound to this physical interface.
    pub addresses: Box<[IpAddr]>,
    /// Whether this interface is currently the OS default physical route interface.
    pub is_default: bool,
    /// Whether the OS marks the connection as metered/expensive.
    pub is_expensive: bool,
    /// Whether the OS marks the connection as constrained/low-data mode.
    pub is_constrained: bool,
    /// Active Wi-Fi SSID when `network_type == Wifi`.
    pub wifi_ssid: Option<Box<str>>,
    /// Active Wi-Fi BSSID (normalized `aa:bb:cc:dd:ee:ff` or uppercase MAC) when `Wifi`.
    pub wifi_bssid: Option<Box<str>>,
}

/// Snapshot of host OS network state used by environment routing/DNS predicates.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct HostNetworkSnapshot {
    /// Active default interface network type, if known.
    pub network_type: Option<HostNetworkType>,
    /// Active Wi-Fi SSID, if known.
    pub wifi_ssid: Option<Box<str>>,
    /// Active Wi-Fi BSSID, if known.
    pub wifi_bssid: Option<Box<str>>,
    /// Whether current network is metered/expensive (`None` = `UNKNOWN`).
    pub network_is_expensive: Option<bool>,
    /// Whether current network is constrained/low-data (`None` = `UNKNOWN`).
    pub network_is_constrained: Option<bool>,
    /// Default physical egress interface addresses.
    pub default_interface_addresses: Box<[IpAddr]>,
    /// All active non-TUN interface snapshots.
    pub interfaces: Box<[HostInterfaceSnapshot]>,
}

/// A ready host observation or a cancellable wait for one shared collection.
/// Dropping an individual wait never owns the lifetime of the collector.
pub enum HostNetworkRead {
    Ready(Arc<HostNetworkSnapshot>),
    Pending(std::pin::Pin<Box<dyn Future<Output = Arc<HostNetworkSnapshot>> + Send>>),
}

/// Runtime callback trait providing live host network interface / Wi-Fi state.
pub trait HostNetworkEnvProvider: Send + Sync + std::fmt::Debug {
    /// Returns a fresh snapshot of host network environment metadata.
    fn snapshot(&self) -> HostNetworkSnapshot;

    /// Returns a snapshot that can be pinned for the lifetime of one decision.
    /// Caching providers may share an immutable generation with other readers.
    fn shared_snapshot(&self) -> Arc<HostNetworkSnapshot> {
        Arc::new(self.snapshot())
    }

    /// Providers doing blocking collection may defer a miss without involving
    /// the runtime in cache hits. In-memory providers need no asynchronous work.
    fn begin_read(&self) -> HostNetworkRead {
        HostNetworkRead::Ready(self.shared_snapshot())
    }
}

/// Static predicate flags aggregated from `route`, `dns`, and `ruleSets` parsing.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
#[allow(
    clippy::struct_excessive_bools,
    reason = "public gate summary exposes four orthogonal static routing feature flags"
)]
pub struct StaticRouteEnvGates {
    /// Route rules reference neighbor predicates.
    pub route_neighbor: bool,
    /// DNS rules reference neighbor predicates.
    pub dns_neighbor: bool,
    /// `dns` `system.settings.neighborDomain` is configured.
    pub neighbor_domain: bool,
    /// Route rules reference `httpAttrs`.
    pub http_attrs: bool,
}

struct ClockReader(Box<dyn Fn() -> i64 + Send + Sync>);

impl fmt::Debug for ClockReader {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("ClockReader(..)")
    }
}

/// Shared runtime coordination handle connecting `ruleSets`, `dns`, and `route`.
#[derive(Debug)]
pub struct SharedRouteEnv {
    find_neighbor: AtomicU8,
    dhcp_lease_files: RwLock<Box<[PathBuf]>>,
    static_route_uses_neighbor: AtomicBool,
    static_dns_uses_neighbor: AtomicBool,
    has_neighbor_domain_resolver: AtomicBool,
    live_uses_neighbor: AtomicBool,
    neighbor_active: AtomicBool,
    http_attrs_enabled: AtomicBool,
    ntp_offset_ms: AtomicI64,
    watched_rule_sets: Mutex<Vec<Weak<LiveRuleSet>>>,
    neighbor_resolver: OnceLock<Arc<NeighborResolver>>,
    host_env_provider: OnceLock<Arc<dyn HostNetworkEnvProvider>>,
    host_inputs: host_inputs::HostInputs,
    clock_reader: OnceLock<ClockReader>,
    local_time: OnceLock<Arc<crate::LocalTimeZone>>,
}

impl Default for SharedRouteEnv {
    fn default() -> Self {
        Self::new(FindNeighborMode::Auto, Vec::new())
    }
}

impl SharedRouteEnv {
    /// Creates a new shared routing environment coordinator.
    #[must_use]
    pub fn new(find_neighbor: FindNeighborMode, dhcp_lease_files: Vec<PathBuf>) -> Self {
        let active = matches!(find_neighbor, FindNeighborMode::Always);
        Self {
            find_neighbor: AtomicU8::new(find_neighbor.to_u8()),
            dhcp_lease_files: RwLock::new(dhcp_lease_files.into_boxed_slice()),
            static_route_uses_neighbor: AtomicBool::new(false),
            static_dns_uses_neighbor: AtomicBool::new(false),
            has_neighbor_domain_resolver: AtomicBool::new(false),
            live_uses_neighbor: AtomicBool::new(false),
            neighbor_active: AtomicBool::new(active),
            http_attrs_enabled: AtomicBool::new(false),
            ntp_offset_ms: AtomicI64::new(0),
            watched_rule_sets: Mutex::new(Vec::new()),
            neighbor_resolver: OnceLock::new(),
            host_env_provider: OnceLock::new(),
            host_inputs: host_inputs::HostInputs::default(),
            clock_reader: OnceLock::new(),
            local_time: OnceLock::new(),
        }
    }

    /// Configured `route.findNeighbor` policy.
    #[must_use]
    pub fn find_neighbor_mode(&self) -> FindNeighborMode {
        FindNeighborMode::from_u8(self.find_neighbor.load(Ordering::Acquire))
    }

    /// Updates `route.findNeighbor` policy (e.g. from `route` finalization) and recomputes gates.
    pub fn set_find_neighbor_mode(&self, mode: FindNeighborMode) {
        self.find_neighbor.store(mode.to_u8(), Ordering::Release);
        self.recompute_dynamic_gates();
    }

    /// Returns whether any static or currently loaded dynamic ruleSet, DNS rule, or `neighborDomain`
    /// references neighbor discovery (used to emit `findNeighbor: "off"` startup warnings).
    #[must_use]
    pub fn has_any_neighbor_usage(&self) -> bool {
        self.static_route_uses_neighbor.load(Ordering::Acquire)
            || self.static_dns_uses_neighbor.load(Ordering::Acquire)
            || self.has_neighbor_domain_resolver.load(Ordering::Acquire)
            || self.live_uses_neighbor.load(Ordering::Acquire)
    }

    /// Returns configured explicit DHCP lease file paths.
    #[must_use]
    pub fn dhcp_lease_files(&self) -> Box<[PathBuf]> {
        self.dhcp_lease_files
            .read()
            .map_or_else(|_| Box::default(), |guard| guard.clone())
    }

    /// Replaces configured explicit DHCP lease file paths (e.g. from `route` finalization).
    pub fn set_dhcp_lease_files(&self, paths: Vec<PathBuf>) {
        if let Ok(mut guard) = self.dhcp_lease_files.write() {
            *guard = paths.clone().into_boxed_slice();
        }
        if let Some(resolver) = self.neighbor_resolver.get() {
            resolver.set_lease_files(paths);
        }
    }

    /// Updates static usage flags discovered while parsing `dns`, `route`, or `ruleSets`.
    pub fn set_static_gates(&self, gates: StaticRouteEnvGates) {
        if gates.route_neighbor {
            self.static_route_uses_neighbor.store(true, Ordering::Release);
        }
        if gates.dns_neighbor {
            self.static_dns_uses_neighbor.store(true, Ordering::Release);
        }
        if gates.neighbor_domain {
            self.has_neighbor_domain_resolver.store(true, Ordering::Release);
        }
        if gates.http_attrs {
            self.http_attrs_enabled.store(true, Ordering::Release);
        }
        self.recompute_dynamic_gates();
    }

    /// Registers a `LiveRuleSet` referenced by `dns`/`route` so hot updates trigger gate recompute.
    pub fn watch_live_rule_set(&self, set: &Arc<LiveRuleSet>) {
        if let Ok(mut guard) = self.watched_rule_sets.lock() {
            guard.retain(|w| w.strong_count() > 0);
            let target = Arc::as_ptr(set);
            if !guard.iter().any(|w| w.as_ptr() == target) {
                guard.push(Arc::downgrade(set));
            }
        }
        self.recompute_dynamic_gates();
    }

    /// Recomputes dynamic neighbor/attribute collection gates after ruleSet hot-reload.
    pub fn recompute_dynamic_gates(&self) {
        let mut live_neighbor = false;
        let mut live_http_attrs = false;
        if let Ok(mut guard) = self.watched_rule_sets.lock() {
            guard.retain(|weak| {
                if let Some(strong) = weak.upgrade() {
                    if strong.uses_neighbor_predicate() {
                        live_neighbor = true;
                    }
                    if strong.uses_http_attrs_predicate() {
                        live_http_attrs = true;
                    }
                    true
                } else {
                    false
                }
            });
        }

        self.live_uses_neighbor.store(live_neighbor, Ordering::Release);
        let active = match self.find_neighbor_mode() {
            FindNeighborMode::Always => true,
            FindNeighborMode::Off => false,
            FindNeighborMode::Auto => self.has_any_neighbor_usage(),
        };
        self.neighbor_active.store(active, Ordering::Release);
        if live_http_attrs {
            self.http_attrs_enabled.store(true, Ordering::Release);
        }
    }

    /// Returns whether neighbor discovery is currently active.
    #[must_use]
    pub fn is_neighbor_collection_active(&self) -> bool {
        self.neighbor_active.load(Ordering::Acquire)
    }

    /// Returns whether HTTP request attribute capture (`httpAttrs`) is needed.
    #[must_use]
    pub fn is_http_attrs_enabled(&self) -> bool {
        self.http_attrs_enabled.load(Ordering::Acquire)
    }

    /// Updates the in-process `general.ntp` clock offset in milliseconds (`ntp - system`).
    pub fn set_ntp_offset_ms(&self, offset_ms: i64) {
        self.ntp_offset_ms.store(offset_ms, Ordering::Release);
    }

    /// Register a local time predicate while compiling the configuration.
    pub fn require_local_time(&self) {
        self.local_time.get_or_init(Arc::default);
    }

    #[must_use]
    pub fn local_time(&self) -> Option<&Arc<crate::LocalTimeZone>> {
        self.local_time.get()
    }

    /// Pin both the effective POSIX time and the corresponding local offset.
    #[must_use]
    pub fn route_time(&self) -> crate::RouteTime {
        let now = self.current_unix_ms();
        let zone = self.local_time().and_then(|slot| slot.snapshot());
        crate::RouteTime::new(now, zone.as_deref())
    }

    /// Installs a live synchronized clock callback (e.g., backed by runtime NTP clock).
    pub fn install_unix_ms_clock(&self, reader: impl Fn() -> i64 + Send + Sync + 'static) {
        self.clock_reader.get_or_init(|| ClockReader(Box::new(reader)));
    }

    /// Returns the effective current Unix timestamp in milliseconds with `general.ntp` offset applied.
    #[must_use]
    pub fn current_unix_ms(&self) -> i64 {
        if let Some(reader) = self.clock_reader.get() {
            return (reader.0)();
        }
        let sys_ms = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .map_or(0, |d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX));
        sys_ms.saturating_add(self.ntp_offset_ms.load(Ordering::Acquire))
    }

    /// Installs or retrieves the shared [`NeighborResolver`] lazily.
    #[must_use]
    pub fn neighbor_resolver(&self) -> &Arc<NeighborResolver> {
        self.neighbor_resolver.get_or_init(|| {
            Arc::new(NeighborResolver::new(self.dhcp_lease_files().into_vec()))
        })
    }

    /// Registers the runtime host network interface provider (once).
    pub fn install_host_env_provider(&self, provider: Arc<dyn HostNetworkEnvProvider>) {
        let _ = self.host_env_provider.set(provider);
    }

    /// Install one lazy source per environment, preserving explicit host sources.
    pub fn ensure_host_env_provider(&self, make: impl FnOnce() -> Arc<dyn HostNetworkEnvProvider>) {
        self.host_env_provider.get_or_init(make);
    }

    /// Reads the latest host network snapshot if a provider has been installed.
    #[must_use]
    pub fn host_network_snapshot(&self) -> Option<HostNetworkSnapshot> {
        self.host_env_provider.get().map(|p| p.snapshot())
    }
}

/// Normalizes dual-stack IPv4-mapped IPv6 addresses (`::ffff:a.b.c.d`) to plain IPv4.
#[must_use]
pub const fn canonicalize_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V4(v4) => IpAddr::V4(v4),
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => IpAddr::V6(v6),
        },
    }
}

/// Parses standard IEEE 802 MAC address strings (`aa:bb:cc:dd:ee:ff`, `aa-bb-cc-dd-ee-ff`, `aabb.ccdd.eeff`).
#[must_use]
pub fn parse_mac_address(raw: &str) -> Option<[u8; 6]> {
    let trimmed = raw.trim();
    if let Ok(bytes) = <[u8; 17]>::try_from(trimmed.as_bytes()) {
        let sep = bytes[2];
        if sep != b':' && sep != b'-' {
            return None;
        }
        let mut out = [0_u8; 6];
        let mut parts = trimmed.split(char::from(sep));
        for slot in &mut out {
            let part = parts.next()?;
            if part.len() != 2 || !part.bytes().all(|byte| byte.is_ascii_hexdigit()) {
                return None;
            }
            *slot = u8::from_str_radix(part, 16).ok()?;
        }
        return parts.next().is_none().then_some(out);
    }
    if let Ok(bytes) = <[u8; 14]>::try_from(trimmed.as_bytes())
        && bytes[4] == b'.'
        && bytes[9] == b'.'
    {
        let clean: String = trimmed.chars().filter(|&c| c != '.').collect();
        return parse_hex_mac12(&clean);
    }
    None
}

/// Formats a 6-byte MAC address as lowercase colon-separated `"aa:bb:cc:dd:ee:ff"`.
#[must_use]
pub fn format_mac_address(mac: [u8; 6]) -> String {
    format!(
        "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
        mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]
    )
}

/// Normalized host label validation helper (`dns` local neighbor hostname sanitization).
fn sanitize_dhcp_hostname(raw: &str) -> Option<String> {
    let trimmed = raw.trim().trim_matches('"').trim_end_matches('.');
    if trimmed.is_empty() || trimmed == "*" || trimmed == "?" || trimmed.len() > 253 {
        return None;
    }
    if trimmed
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        Some(trimmed.to_ascii_lowercase())
    } else {
        None
    }
}

/// Resolved neighbor entry for a LAN client IP.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct NeighborEntry {
    /// Hardware MAC address if discovered via ARP/NDP or DHCP lease.
    pub mac: Option<[u8; 6]>,
    /// Unqualified or relative client hostname discovered via DHCP leases.
    pub hostname: Option<Box<str>>,
}

#[derive(Clone, Debug, Default)]
struct NeighborTableState {
    by_ip: HashMap<IpAddr, NeighborEntry>,
    mac_to_hostname: HashMap<[u8; 6], Box<str>>,
    mac_to_ips: HashMap<[u8; 6], Vec<IpAddr>>,
    hostname_to_ips: HashMap<Box<str>, Vec<IpAddr>>,
    file_stamps: HashMap<PathBuf, Option<(SystemTime, u64)>>,
    last_arp_poll: Option<Instant>,
    last_dir_poll: Option<Instant>,
}

type StaticNeighborList = Vec<(IpAddr, Option<[u8; 6]>, Option<String>)>;

/// Stateful cross-platform LAN neighbor resolver supporting ARP/NDP, 6 DHCP lease formats,
/// file change hot-reload, and SLAAC MAC-to-hostname correlation.
#[derive(Debug)]
pub struct NeighborResolver {
    explicit_lease_files: RwLock<Vec<PathBuf>>,
    include_host_arp: AtomicBool,
    static_entries: RwLock<StaticNeighborList>,
    state: RwLock<NeighborTableState>,
}

impl Default for NeighborResolver {
    fn default() -> Self {
        Self::new(Vec::new())
    }
}

impl NeighborResolver {
    /// Creates a new resolver with explicit `route.dhcpLeaseFiles` (empty = auto-detect OS paths).
    #[must_use]
    pub fn new(lease_files: Vec<PathBuf>) -> Self {
        Self {
            explicit_lease_files: RwLock::new(lease_files),
            include_host_arp: AtomicBool::new(true),
            static_entries: RwLock::new(Vec::new()),
            state: RwLock::new(NeighborTableState::default()),
        }
    }

    /// Disables OS `arp`/`ndp`/`/proc/net/arp` commands (useful for deterministic unit tests).
    pub fn set_include_host_arp(&self, enabled: bool) {
        self.include_host_arp.store(enabled, Ordering::Release);
    }

    /// Replaces the configured explicit DHCP lease file list and forces immediate refresh.
    pub fn set_lease_files(&self, paths: Vec<PathBuf>) {
        if let Ok(mut guard) = self.explicit_lease_files.write() {
            *guard = paths;
        }
        if let Ok(mut guard) = self.state.write() {
            guard.file_stamps.clear();
            guard.last_dir_poll = None;
        }
    }

    /// Injects synthetic neighbor entries (useful for hermetic runtime/SLAAC tests).
    pub fn inject_static_entry(&self, ip: IpAddr, mac: Option<[u8; 6]>, hostname: Option<String>) {
        if let Ok(mut guard) = self.static_entries.write() {
            guard.push((canonicalize_ip(ip), mac, hostname));
        }
        if let Ok(mut st) = self.state.write() {
            st.last_arp_poll = None;
            st.file_stamps.clear();
        }
    }

    /// Looks up MAC + hostname for a LAN source IP, refreshing stale or modified sources on demand.
    #[must_use]
    pub fn lookup_ip(&self, ip: IpAddr) -> NeighborEntry {
        let ip = canonicalize_ip(ip);
        self.ensure_fresh();
        let Ok(guard) = self.state.read() else {
            return NeighborEntry::default();
        };
        if let Some(entry) = guard.by_ip.get(&ip) {
            let mut out = entry.clone();
            if out.hostname.is_none()
                && let Some(mac) = out.mac
                && let Some(host) = guard.mac_to_hostname.get(&mac)
            {
                out.hostname = Some(host.clone());
            }
            return out;
        }
        NeighborEntry::default()
    }

    /// Resolves a LAN neighbor hostname (case-insensitive) to all known IPv4/IPv6 addresses.
    #[must_use]
    pub fn lookup_hostname_ips(&self, hostname: &str) -> Vec<IpAddr> {
        let Some(norm) = sanitize_dhcp_hostname(hostname) else {
            return Vec::new();
        };
        self.ensure_fresh();
        let Ok(guard) = self.state.read() else {
            return Vec::new();
        };
        let mut ips = Vec::new();
        if let Some(direct) = guard.hostname_to_ips.get(norm.as_str()) {
            for &ip in direct {
                if !ips.contains(&ip) {
                    ips.push(ip);
                }
            }
        }
        ips
    }

    /// Checks whether configured explicit lease files exist right now (used for startup warnings).
    #[must_use]
    pub fn missing_explicit_lease_files(&self) -> Vec<PathBuf> {
        let Ok(guard) = self.explicit_lease_files.read() else {
            return Vec::new();
        };
        guard
            .iter()
            .filter(|path| !path.exists())
            .cloned()
            .collect()
    }

    fn ensure_fresh(&self) {
        const ARP_REFRESH_INTERVAL: Duration = Duration::from_secs(2);
        const AUTO_DIR_INTERVAL: Duration = Duration::from_secs(5);

        let now = Instant::now();
        let explicit = self
            .explicit_lease_files
            .read()
            .map_or_else(|_| Vec::new(), |g| g.clone());

        let (arp_stale, files_changed) = {
            let Ok(guard) = self.state.read() else {
                return;
            };
            let arp_stale = guard
                .last_arp_poll
                .is_none_or(|t| now.saturating_duration_since(t) >= ARP_REFRESH_INTERVAL);
            let mut files_changed = false;
            if explicit.is_empty() {
                if guard
                    .last_dir_poll
                    .is_none_or(|t| now.saturating_duration_since(t) >= AUTO_DIR_INTERVAL)
                {
                    files_changed = true;
                }
            } else {
                for path in &explicit {
                    let stamp = file_stamp(path);
                    if guard.file_stamps.get(path) != Some(&stamp) {
                        files_changed = true;
                        break;
                    }
                }
            }
            (arp_stale, files_changed)
        };

        if !arp_stale && !files_changed {
            return;
        }

        let mut next = NeighborTableState {
            last_arp_poll: Some(now),
            last_dir_poll: Some(now),
            ..NeighborTableState::default()
        };

        // 1. OS ARP/NDP table (if enabled).
        if self.include_host_arp.load(Ordering::Acquire) {
            for (ip, mac) in probe_os_arp_ndp() {
                insert_neighbor_raw(&mut next, ip, Some(mac), None);
            }
        }

        // 2. Lease files (explicit list or platform auto-discovery).
        let candidate_paths = if explicit.is_empty() {
            discover_default_dhcp_lease_paths()
        } else {
            explicit
        };

        for path in candidate_paths {
            let stamp = file_stamp(&path);
            next.file_stamps.insert(path.clone(), stamp);
            load_lease_path_into_state(&path, &mut next);
        }

        // 3. Static test/runtime injections win last.
        if let Ok(statics) = self.static_entries.read() {
            for (ip, mac, host) in statics.iter() {
                insert_neighbor_raw(&mut next, *ip, *mac, host.as_deref());
            }
        }

        // 4. Cross-correlate SLAAC / multi-IP hosts by MAC -> hostname.
        correlate_mac_hostnames(&mut next);

        if let Ok(mut guard) = self.state.write() {
            *guard = next;
        }
    }
}

fn file_stamp(path: &Path) -> Option<(SystemTime, u64)> {
    let meta = std::fs::metadata(path).ok()?;
    let modified = meta.modified().unwrap_or(SystemTime::UNIX_EPOCH);
    Some((modified, meta.len()))
}

fn insert_neighbor_raw(
    state: &mut NeighborTableState,
    ip: IpAddr,
    mac: Option<[u8; 6]>,
    hostname: Option<&str>,
) {
    let ip = canonicalize_ip(ip);
    if ip.is_unspecified() || ip.is_multicast() {
        return;
    }
    let clean_host = hostname.and_then(sanitize_dhcp_hostname);
    let entry = state.by_ip.entry(ip).or_default();
    if let Some(m) = mac {
        entry.mac = Some(m);
        let ips = state.mac_to_ips.entry(m).or_default();
        if !ips.contains(&ip) {
            ips.push(ip);
        }
        if let Some(ref host) = clean_host {
            state
                .mac_to_hostname
                .insert(m, host.as_str().into());
        }
    }
    if let Some(ref host) = clean_host {
        let boxed: Box<str> = host.as_str().into();
        entry.hostname = Some(boxed.clone());
        let ips = state.hostname_to_ips.entry(boxed).or_default();
        if !ips.contains(&ip) {
            ips.push(ip);
        }
    }
}

fn correlate_mac_hostnames(state: &mut NeighborTableState) {
    let ip_mac_pairs: Vec<(IpAddr, [u8; 6])> = state
        .by_ip
        .iter()
        .filter_map(|(&ip, entry)| entry.mac.map(|m| (ip, m)))
        .collect();

    for (ip, mac) in ip_mac_pairs {
        if let Some(host) = state.mac_to_hostname.get(&mac).cloned() {
            if let Some(entry) = state.by_ip.get_mut(&ip)
                && entry.hostname.is_none()
            {
                entry.hostname = Some(host.clone());
            }
            let ips = state.hostname_to_ips.entry(host).or_default();
            if !ips.contains(&ip) {
                ips.push(ip);
            }
        }
    }
}

fn load_lease_path_into_state(path: &Path, state: &mut NeighborTableState) {
    if path.is_dir() {
        if let Ok(entries) = std::fs::read_dir(path) {
            for item in entries.flatten() {
                let child = item.path();
                if child.is_file()
                    && let Ok(text) = std::fs::read_to_string(&child)
                {
                    parse_lease_text(&text, state);
                }
            }
        }
        return;
    }

    if let Ok(text) = std::fs::read_to_string(path) {
        parse_lease_text(&text, state);
    }
}

/// Parses all supported DHCP lease formats (`dnsmasq`, ISC `dhcpd`, Kea v4/v6 CSV,
/// `systemd-networkd`, `odhcpd`) into `NeighborTableState`.
fn parse_lease_text(text: &str, state: &mut NeighborTableState) {
    let lines = text.lines().peekable();
    let Some(first_non_empty) = lines
        .clone()
        .find(|line| !line.trim().is_empty())
        .map(str::trim)
    else {
        return;
    };

    // Detect Kea CSV by header or comma-separated IP/MAC columns.
    if first_non_empty.starts_with("address,") && first_non_empty.contains("hostname") {
        parse_kea_csv(text, state);
        return;
    }

    // Detect ISC dhcpd block format (`lease 192.168.x.x { ... }` / `ia-na` blocks).
    if text.lines().any(|l| {
        let t = l.trim_start();
        t.starts_with("lease ") && t.ends_with('{')
    }) {
        parse_isc_dhcpd_leases(text, state);
        return;
    }

    // Detect systemd-networkd key=value lease files (`ADDRESS=...`).
    if text
        .lines()
        .any(|l| l.trim_start().starts_with("ADDRESS="))
    {
        parse_systemd_networkd_lease(text, state);
        return;
    }

    // Fallback: line-based formats (`dnsmasq`, `odhcpd`, generic hosts/lease lines).
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Some(after_hash) = trimmed.strip_prefix('#') {
            parse_odhcpd_line(after_hash.trim(), state);
            continue;
        }
        let tokens: Vec<&str> = trimmed.split_whitespace().collect();
        // dnsmasq: <expiry> <mac> <ip> <hostname|*> [<client_id>]
        if let [expiry, mac_str, ip_str, host_tok, ..] = tokens.as_slice()
            && expiry.bytes().all(|b| b.is_ascii_digit())
            && let Some(mac) = parse_mac_address(mac_str)
            && let Ok(ip) = ip_str.parse::<IpAddr>()
        {
            let host = (*host_tok != "*").then_some(*host_tok);
            insert_neighbor_raw(state, ip, Some(mac), host);
            continue;
        }
        // Alternative whitespace hosts-like format: <ip> <hostname> [# mac]
        if let [ip_str, host_str, ..] = tokens.as_slice()
            && let Ok(ip) = ip_str.parse::<IpAddr>()
            && let Some(host) = sanitize_dhcp_hostname(host_str)
        {
            insert_neighbor_raw(state, ip, None, Some(&host));
        }
    }
}

fn parse_kea_csv(text: &str, state: &mut NeighborTableState) {
    let mut lines = text.lines().filter(|l| !l.trim().is_empty());
    let Some(header) = lines.next() else {
        return;
    };
    let cols: Vec<&str> = header.split(',').map(str::trim).collect();
    let idx_addr = cols.iter().position(|&c| c == "address");
    let idx_hwaddr = cols.iter().position(|&c| c == "hwaddr");
    let idx_hostname = cols.iter().position(|&c| c == "hostname");
    let idx_state = cols.iter().position(|&c| c == "state");

    let Some(i_addr) = idx_addr else {
        return;
    };
    for line in lines {
        let fields: Vec<&str> = line.split(',').map(str::trim).collect();
        let Some(ip_str) = fields.get(i_addr) else {
            continue;
        };
        let Ok(ip) = ip_str.parse::<IpAddr>() else {
            continue;
        };
        if let Some(i_st) = idx_state
            && let Some(&st) = fields.get(i_st)
            && (st == "2" || st.eq_ignore_ascii_case("expired-reclaimed"))
        {
            continue;
        }
        let mac = idx_hwaddr
            .and_then(|i| fields.get(i))
            .and_then(|s| parse_mac_address(s));
        let host = idx_hostname.and_then(|i| fields.get(i).copied());
        insert_neighbor_raw(state, ip, mac, host);
    }
}

fn parse_isc_dhcpd_leases(text: &str, state: &mut NeighborTableState) {
    let mut cur_ip: Option<IpAddr> = None;
    let mut cur_mac: Option<[u8; 6]> = None;
    let mut cur_host: Option<String> = None;
    let mut inactive = false;

    for raw_line in text.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if let Some(rest) = line.strip_prefix("lease ")
            && let Some(ip_part) = rest.strip_suffix('{').map(str::trim)
        {
            cur_ip = ip_part.parse::<IpAddr>().ok();
            cur_mac = None;
            cur_host = None;
            inactive = false;
            continue;
        }
        if cur_ip.is_none() {
            continue;
        }
        if line == "}" {
            if !inactive && let Some(ip) = cur_ip {
                insert_neighbor_raw(state, ip, cur_mac, cur_host.as_deref());
            }
            cur_ip = None;
            continue;
        }
        let clean = line.trim_end_matches(';').trim();
        if let Some(mac_str) = clean.strip_prefix("hardware ethernet ") {
            cur_mac = parse_mac_address(mac_str);
        } else if let Some(host_str) = clean.strip_prefix("client-hostname ") {
            cur_host = sanitize_dhcp_hostname(host_str);
        } else if clean == "abandoned"
            || clean == "binding state free"
            || clean == "binding state expired"
        {
            inactive = true;
        }
    }
}

fn parse_systemd_networkd_lease(text: &str, state: &mut NeighborTableState) {
    let mut ip: Option<IpAddr> = None;
    let mut host: Option<String> = None;
    let mut mac: Option<[u8; 6]> = None;

    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let Some((k, v)) = trimmed.split_once('=') else {
            continue;
        };
        match k.trim() {
            "ADDRESS" => ip = v.trim().parse::<IpAddr>().ok(),
            "HOSTNAME" => host = sanitize_dhcp_hostname(v),
            "CLIENTID" => {
                // RFC 2132 / systemd-networkd client IDs sometimes carry hardware type 01 + 6 MAC bytes.
                let hex = v.trim().trim_start_matches("01:");
                if let Some(parsed) = parse_mac_address(hex) {
                    mac = Some(parsed);
                }
            }
            _ => {}
        }
    }
    if let Some(ip) = ip {
        insert_neighbor_raw(state, ip, mac, host.as_deref());
    }
}

fn parse_odhcpd_line(after_hash: &str, state: &mut NeighborTableState) {
    // OpenWrt odhcpd: <iface> <duid> <iaid> <hostname> <ts> <id> <len> <ip/prefix...>
    let tokens: Vec<&str> = after_hash.split_whitespace().collect();
    let [_iface, duid, _iaid, host_tok, _ts, _id, _len, addrs @ ..] = tokens.as_slice() else {
        return;
    };
    if addrs.is_empty() {
        return;
    }
    let host = (*host_tok != "-").then_some(*host_tok);
    let mac = extract_mac_from_duid(duid);
    for tok in addrs {
        let addr_part = tok.split('/').next().unwrap_or(tok);
        if let Ok(ip) = addr_part.parse::<IpAddr>() {
            insert_neighbor_raw(state, ip, mac, host);
        }
    }
}

fn extract_mac_from_duid(duid_hex: &str) -> Option<[u8; 6]> {
    // DUID-LLT (0001 + hwtype 0001 + 4B time + 6B MAC = 28 hex) or DUID-LL (0003 + 0001 + 6B MAC = 20 hex)
    let clean = duid_hex.trim();
    if clean.len() == 28 && (clean.starts_with("00010001") || clean.starts_with("00010006")) {
        return clean.get(16..28).and_then(parse_hex_mac12);
    }
    if clean.len() == 20 && (clean.starts_with("00030001") || clean.starts_with("00030006")) {
        return clean.get(8..20).and_then(parse_hex_mac12);
    }
    None
}

fn parse_hex_mac12(hex: &str) -> Option<[u8; 6]> {
    if hex.len() != 12 || !hex.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return None;
    }
    let mut out = [0_u8; 6];
    let (chunks, rem) = hex.as_bytes().as_chunks::<2>();
    if !rem.is_empty() || chunks.len() != 6 {
        return None;
    }
    for (slot, chunk) in out.iter_mut().zip(chunks) {
        let s = std::str::from_utf8(chunk).ok()?;
        *slot = u8::from_str_radix(s, 16).ok()?;
    }
    Some(out)
}

fn discover_default_dhcp_lease_paths() -> Vec<PathBuf> {
    let candidates = [
        "/tmp/dhcp.leases",
        "/tmp/hosts/odhcpd",
        "/var/lib/misc/dnsmasq.leases",
        "/var/run/dnsmasq.leases",
        "/var/lib/dhcp/dhcpd.leases",
        "/var/db/dhcpd.leases",
        "/var/lib/kea/kea-leases4.csv",
        "/var/lib/kea/kea-leases6.csv",
        "/run/systemd/netif/leases",
    ];
    candidates
        .iter()
        .map(PathBuf::from)
        .filter(|p| p.exists())
        .collect()
}

fn probe_os_arp_ndp() -> Vec<(IpAddr, [u8; 6])> {
    #[cfg(any(
        target_os = "linux",
        target_os = "android",
        target_os = "macos",
        target_os = "freebsd",
        windows
    ))]
    {
        let mut results = Vec::new();
        #[cfg(any(target_os = "linux", target_os = "android"))]
        {
            if let Ok(arp) = std::fs::read_to_string("/proc/net/arp") {
                results.extend(parse_proc_net_arp(&arp));
            }
            if let Ok(out) = std::process::Command::new("ip")
                .args(["neigh", "show"])
                .output()
                && out.status.success()
            {
                let text = String::from_utf8_lossy(&out.stdout);
                results.extend(parse_ip_neigh_show(&text));
            }
        }
        #[cfg(any(target_os = "macos", target_os = "freebsd"))]
        {
            if let Ok(out) = std::process::Command::new("arp").arg("-an").output()
                && out.status.success()
            {
                let text = String::from_utf8_lossy(&out.stdout);
                results.extend(parse_bsd_arp_an(&text));
            }
            if let Ok(out) = std::process::Command::new("ndp").arg("-an").output()
                && out.status.success()
            {
                let text = String::from_utf8_lossy(&out.stdout);
                results.extend(parse_bsd_ndp_an(&text));
            }
        }
        #[cfg(windows)]
        {
            if let Ok(out) = std::process::Command::new("arp.exe").arg("-a").output()
                && out.status.success()
            {
                let text = String::from_utf8_lossy(&out.stdout);
                results.extend(parse_windows_arp_a(&text));
            }
            if let Ok(out) = std::process::Command::new("netsh.exe")
                .args(["interface", "ipv6", "show", "neighbors"])
                .output()
                && out.status.success()
            {
                let text = String::from_utf8_lossy(&out.stdout);
                results.extend(parse_windows_arp_a(&text));
            }
        }
        results
    }
    #[cfg(not(any(
        target_os = "linux",
        target_os = "android",
        target_os = "macos",
        target_os = "freebsd",
        windows
    )))]
    {
        Vec::new()
    }
}

/// Parses Linux `/proc/net/arp`.
#[cfg(any(target_os = "linux", target_os = "android", test))]
fn parse_proc_net_arp(text: &str) -> Vec<(IpAddr, [u8; 6])> {
    let mut out = Vec::new();
    for line in text.lines().skip(1) {
        let mut cols = line.split_whitespace();
        let (Some(ip_col), Some(_hw_type), Some(flags_col), Some(mac_col)) =
            (cols.next(), cols.next(), cols.next(), cols.next())
        else {
            continue;
        };
        // Flags == 0x0 means incomplete ARP resolution.
        if flags_col == "0x0" {
            continue;
        }
        if let Ok(ip) = ip_col.parse::<IpAddr>()
            && let Some(mac) = parse_mac_address(mac_col)
            && mac != [0_u8; 6]
        {
            out.push((canonicalize_ip(ip), mac));
        }
    }
    out
}

/// Parses `ip neigh show` output (`192.168.1.1 dev eth0 lladdr aa:bb:cc:dd:ee:ff REACHABLE`).
#[cfg(any(target_os = "linux", target_os = "android", test))]
fn parse_ip_neigh_show(text: &str) -> Vec<(IpAddr, [u8; 6])> {
    let mut out = Vec::new();
    for line in text.lines() {
        let tokens: Vec<&str> = line.split_whitespace().collect();
        let Some(ip_str) = tokens.first() else {
            continue;
        };
        let ip_clean = ip_str.split('%').next().unwrap_or(ip_str);
        let Ok(ip) = ip_clean.parse::<IpAddr>() else {
            continue;
        };
        if tokens
            .iter()
            .any(|&t| matches!(t, "FAILED" | "INCOMPLETE" | "NONE"))
        {
            continue;
        }
        if let Some(pos) = tokens.iter().position(|&t| t == "lladdr")
            && let Some(&mac_str) = tokens.get(pos + 1)
            && let Some(mac) = parse_mac_address(mac_str)
            && mac != [0_u8; 6]
        {
            out.push((canonicalize_ip(ip), mac));
        }
    }
    out
}

#[cfg(any(target_os = "macos", target_os = "freebsd"))]
fn parse_bsd_arp_an(text: &str) -> Vec<(IpAddr, [u8; 6])> {
    let mut out = Vec::new();
    for line in text.lines() {
        let Some((_, after_open)) = line.split_once('(') else {
            continue;
        };
        let Some((ip_str, after)) = after_open.split_once(')') else {
            continue;
        };
        let Ok(ip) = ip_str.parse::<IpAddr>() else {
            continue;
        };
        let Some((_, after_at)) = after.split_once(" at ") else {
            continue;
        };
        let mac_token = after_at.split_whitespace().next().unwrap_or("");
        if let Some(mac) = parse_mac_address(mac_token)
            && mac != [0_u8; 6]
        {
            out.push((canonicalize_ip(ip), mac));
        }
    }
    out
}

#[cfg(any(target_os = "macos", target_os = "freebsd"))]
fn parse_bsd_ndp_an(text: &str) -> Vec<(IpAddr, [u8; 6])> {
    let mut out = Vec::new();
    for line in text.lines().skip(1) {
        let mut cols = line.split_whitespace();
        let (Some(ip_col), Some(mac_col)) = (cols.next(), cols.next()) else {
            continue;
        };
        let ip_clean = ip_col.split('%').next().unwrap_or(ip_col);
        if let Ok(ip) = ip_clean.parse::<IpAddr>()
            && let Some(mac) = parse_mac_address(mac_col)
            && mac != [0_u8; 6]
        {
            out.push((canonicalize_ip(ip), mac));
        }
    }
    out
}

#[cfg(any(windows, test))]
fn parse_windows_arp_a(text: &str) -> Vec<(IpAddr, [u8; 6])> {
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    for line in text.lines() {
        let tokens: Vec<&str> = line.split_whitespace().collect();
        if tokens.len() < 2 {
            continue;
        }
        let mut found_ip: Option<IpAddr> = None;
        let mut found_mac: Option<[u8; 6]> = None;
        for tok in tokens {
            if found_ip.is_none()
                && let Ok(ip) = tok.split('%').next().unwrap_or(tok).parse::<IpAddr>()
            {
                found_ip = Some(canonicalize_ip(ip));
                continue;
            }
            if found_mac.is_none()
                && let Some(mac) = parse_mac_address(tok)
                && mac != [0_u8; 6]
            {
                found_mac = Some(mac);
            }
        }
        if let (Some(ip), Some(mac)) = (found_ip, found_mac)
            && !ip.is_multicast()
            && !matches!(ip, IpAddr::V4(v4) if v4.is_broadcast())
            && seen.insert((ip, mac))
        {
            out.push((ip, mac));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::net::{Ipv4Addr, Ipv6Addr};

    #[test]
    fn parses_mac_formats_and_canonicalizes() {
        let expected = [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x01];
        assert_eq!(parse_mac_address("AA:BB:CC:DD:EE:01"), Some(expected));
        assert_eq!(parse_mac_address("aa-bb-cc-dd-ee-01"), Some(expected));
        assert_eq!(parse_mac_address("aabb.ccdd.ee01"), Some(expected));
        assert_eq!(format_mac_address(expected), "aa:bb:cc:dd:ee:01");
        assert_eq!(parse_mac_address("invalid"), None);
    }

    #[test]
    fn parses_all_dhcp_and_os_arp_formats_with_slaac_correlation() {
        let mut st = NeighborTableState::default();

        // 1. dnsmasq + SLAAC IPv6 NDP correlation
        parse_lease_text("1790000000 aa:bb:cc:00:11:22 192.168.1.42 iphone-pro\n", &mut st);
        for (ip, mac) in parse_ip_neigh_show(
            "2001:db8::42 dev eth0 lladdr aa:bb:cc:00:11:22 REACHABLE\n\
             2001:db8::99 dev eth0 FAILED\n",
        ) {
            insert_neighbor_raw(&mut st, ip, Some(mac), None);
        }
        correlate_mac_hostnames(&mut st);

        let v6_entry = st
            .by_ip
            .get(&IpAddr::V6("2001:db8::42".parse::<Ipv6Addr>().expect("v6")))
            .expect("v6 present");
        assert_eq!(v6_entry.hostname.as_deref(), Some("iphone-pro"));
        assert!(!st.by_ip.contains_key(&IpAddr::V6("2001:db8::99".parse::<Ipv6Addr>().expect("v6"))));

        let arp_sample = parse_proc_net_arp(
            "IP address       HW type     Flags       HW address            Mask     Device\n\
             192.168.1.55     0x1         0x2         aa:bb:cc:dd:ee:02     *        eth0\n\
             192.168.1.56     0x1         0x0         00:00:00:00:00:00     *        eth0\n",
        );
        assert_eq!(arp_sample.len(), 1);

        // 2. ISC dhcpd
        parse_lease_text(
            "lease 10.0.0.5 {\n  hardware ethernet 11:22:33:44:55:66;\n  client-hostname \"nas\";\n  binding state active;\n}\n",
            &mut st,
        );
        assert_eq!(
            st.by_ip[&IpAddr::V4(Ipv4Addr::new(10, 0, 0, 5))].hostname.as_deref(),
            Some("nas")
        );

        // 3. Kea CSV (including state=2 skip)
        parse_lease_text(
            "address,hwaddr,client_id,valid_lifetime,expire,subnet_id,fqdn_fwd,fqdn_rev,hostname,state\n\
             10.0.1.8,66:55:44:33:22:11,01,3600,100,1,0,0,workstation,0\n\
             10.0.1.9,66:55:44:33:22:99,01,3600,100,1,0,0,stale-box,2\n",
            &mut st,
        );
        assert_eq!(
            st.by_ip[&IpAddr::V4(Ipv4Addr::new(10, 0, 1, 8))].hostname.as_deref(),
            Some("workstation")
        );
        assert!(!st.by_ip.contains_key(&IpAddr::V4(Ipv4Addr::new(10, 0, 1, 9))));

        // 4. systemd-networkd & odhcpd & Windows localized ARP
        parse_lease_text("ADDRESS=172.16.0.22\nHOSTNAME=systemd-client\n", &mut st);
        assert_eq!(
            st.by_ip[&IpAddr::V4(Ipv4Addr::new(172, 16, 0, 22))].hostname.as_deref(),
            Some("systemd-client")
        );
        parse_lease_text(
            "# br-lan 00030001deadbeef0001 1 openwrt-pc 1790000 1 64 fd00::77/64\n",
            &mut st,
        );
        assert_eq!(
            st.by_ip[&IpAddr::V6("fd00::77".parse::<Ipv6Addr>().expect("v6"))].hostname.as_deref(),
            Some("openwrt-pc")
        );

        let win = parse_windows_arp_a(
            "Interface: 192.168.1.2 --- 0x5\r\n  192.168.1.1           00-11-22-33-44-55     dynamic\r\n  224.0.0.22            01-00-5e-00-00-16     static\r\n",
        );
        assert_eq!(win.len(), 1);
        assert_eq!(win[0].0, IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1)));
    }

    #[test]
    fn hot_reloads_when_lease_file_appears_or_changes() {
        let dir = std::env::temp_dir().join(format!(
            "weneed-neighbor-test-{}",
            std::process::id()
        ));
        let _ = fs::create_dir_all(&dir);
        let lease_file = dir.join("dhcp.leases");
        let _ = fs::remove_file(&lease_file);

        let resolver = NeighborResolver::new(vec![lease_file.clone()]);
        resolver.set_include_host_arp(false);
        assert_eq!(resolver.missing_explicit_lease_files(), vec![lease_file.clone()]);
        let v4_client = IpAddr::V4(Ipv4Addr::new(192, 168, 50, 10));
        assert!(resolver.lookup_ip(v4_client).hostname.is_none());

        fs::write(&lease_file, "1800000000 02:aa:bb:cc:dd:ee 192.168.50.10 laptop-a\n")
            .expect("write lease");
        let found = resolver.lookup_ip(v4_client);
        assert_eq!(found.hostname.as_deref(), Some("laptop-a"));
        assert_eq!(resolver.lookup_hostname_ips("LAPTOP-A"), vec![v4_client]);

        // Dual-stack v4-mapped IPv6 normalizes to v4 cleanly.
        let v4_mapped = IpAddr::V6(Ipv4Addr::new(192, 168, 50, 10).to_ipv6_mapped());
        assert_eq!(resolver.lookup_ip(v4_mapped).hostname.as_deref(), Some("laptop-a"));

        let _ = fs::remove_dir_all(&dir);
    }
}

#[cfg(test)]
#[path = "unit_tests/mac_address_hex_format_tests.rs"]
mod mac_address_hex_format_tests;
