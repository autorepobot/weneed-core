// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Shared DNS anti-self-loop screening, TUN hijack escape proofs, Unix socket
//! identity checks, and bounded 1-hop in-flight 4-tuple loop detection.

use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::{Arc, Mutex, RwLock, Weak};
use std::time::{Duration, Instant};

use weneed_config_adapter::NativeDnsPlan;

const MAX_INFLIGHT_FOUR_TUPLES: usize = 4096;
const INFLIGHT_FOUR_TUPLE_TTL: Duration = Duration::from_secs(30);
const MAX_QUARANTINED_ENDPOINTS: usize = 1024;
const QUARANTINE_TTL: Duration = Duration::from_secs(30);

const TUN_DNS_MODE_SYSTEM_AND_HIJACK: u8 = 2;
const TUN_DNS_MODE_HIJACK_ONLY: u8 = 3;

/// Three-state local escape proof outcome for direct DNS sockets.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EscapeProof {
    /// Egress bypasses local DNS ingress listeners and active TUN capture.
    ProvenExternal,
    /// Target or egress enters Weneed Core's own DNS listener / TUN fast path /
    /// active Unix DNS socket.
    ProvenLocal,
    /// Active TUN hijack captures external DNS in this routing domain and no
    /// provable bypass (`bindInterface` / `routingMark` / `routingTable` /
    /// distinct `netns` / `protect`) is present.
    Unknown,
}

/// Dial surface parameters needed to prove whether a DNS upstream escapes
/// local listeners and TUN hijacks.
#[derive(Clone, Copy, Debug, Default)]
pub struct UpstreamDialSurface<'a> {
    pub detour: Option<&'a str>,
    pub bind_interface: Option<&'a str>,
    pub routing_mark: u32,
    pub routing_table: Option<i32>,
    pub netns: Option<&'a str>,
    pub auto_detect_interface: bool,
    pub protect_verified: bool,
}

/// Snapshot of active TUN DNS boundaries captured during plan validation.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TunOverlayView {
    pub tag: Box<str>,
    pub netns: Option<Box<str>>,
    pub interface_name: Option<Box<str>>,
    pub is_darwin_utun: bool,
    pub dns_mode: u8,
    pub output_mark: u32,
    pub ipv4_addresses: Box<[(Ipv4Addr, u8)]>,
    pub ipv6_addresses: Box<[(Ipv6Addr, u8)]>,
    pub published_dns_ips: Box<[IpAddr]>,
    pub virtual_dns_ips: Box<[IpAddr]>,
    pub external_dns_ips: Box<[IpAddr]>,
}

/// Canonical filesystem/abstract identity of a local Unix stream DNS socket.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LocalUnixSocketIdentity {
    pub raw_path: Box<str>,
    pub normalized_abstract: Option<Box<[u8]>>,
    pub canonical_path: Option<PathBuf>,
    pub dev_ino: Option<(u64, u64)>,
}

impl LocalUnixSocketIdentity {
    #[must_use]
    pub fn from_target(raw: &str) -> Self {
        let trimmed = raw.trim();
        if let Some(rest) = trimmed.strip_prefix("@@") {
            let mut bytes = Vec::with_capacity(1 + rest.len());
            bytes.push(0);
            bytes.extend_from_slice(rest.as_bytes());
            return Self {
                raw_path: Box::from(trimmed),
                normalized_abstract: Some(bytes.into_boxed_slice()),
                canonical_path: None,
                dev_ino: None,
            };
        }
        if let Some(rest) = trimmed.strip_prefix('@') {
            return Self {
                raw_path: Box::from(trimmed),
                normalized_abstract: Some(rest.as_bytes().to_vec().into_boxed_slice()),
                canonical_path: None,
                dev_ino: None,
            };
        }
        let path = PathBuf::from(trimmed);
        let canonical_path = std::fs::canonicalize(&path).ok();
        let dev_ino = query_unix_dev_ino(canonical_path.as_ref().unwrap_or(&path));
        Self {
            raw_path: Box::from(trimmed),
            normalized_abstract: None,
            canonical_path,
            dev_ino,
        }
    }

    #[must_use]
    pub fn matches(&self, other: &Self) -> bool {
        if let (Some(a), Some(b)) = (&self.normalized_abstract, &other.normalized_abstract) {
            return a == b;
        }
        if self.normalized_abstract.is_some() || other.normalized_abstract.is_some() {
            return false;
        }
        if let (Some(a), Some(b)) = (self.dev_ino, other.dev_ino)
            && a == b
        {
            return true;
        }
        if let (Some(a), Some(b)) = (&self.canonical_path, &other.canonical_path)
            && a == b
        {
            return true;
        }
        self.raw_path == other.raw_path
    }
}

#[cfg(unix)]
fn query_unix_dev_ino(path: &std::path::Path) -> Option<(u64, u64)> {
    use std::os::unix::fs::MetadataExt as _;
    let meta = std::fs::metadata(path).ok()?;
    Some((meta.dev(), meta.ino()))
}

#[cfg(not(unix))]
fn query_unix_dev_ino(_path: &std::path::Path) -> Option<(u64, u64)> {
    None
}

#[derive(Clone, Debug, Eq, Hash, PartialEq)]
struct InFlightKey {
    capture_domain: Box<str>,
    is_udp: bool,
    local_addr: SocketAddr,
    upstream_addr: SocketAddr,
}

#[derive(Clone)]
struct InFlightEntry {
    id: u64,
    expires: Instant,
    dynamic_quarantine: Option<(Box<str>, u64)>,
    loop_hit: std::sync::Arc<std::sync::atomic::AtomicBool>,
}

enum InboundLoopMatch {
    None,
    Matched {
        quarantine: Option<(Box<str>, SocketAddr, u64)>,
    },
}

#[derive(Default)]
struct InFlightFourTupleTable {
    entries: HashMap<InFlightKey, InFlightEntry>,
    order: VecDeque<(InFlightKey, u64, Instant)>,
    next_id: u64,
}

impl InFlightFourTupleTable {
    fn prune(&mut self, now: Instant) {
        while let Some((_, _, front_exp)) = self.order.front() {
            if *front_exp > now
                && self.entries.len() <= MAX_INFLIGHT_FOUR_TUPLES
                && self.order.len() <= MAX_INFLIGHT_FOUR_TUPLES.saturating_mul(2)
            {
                break;
            }
            let Some((key, id, exp)) = self.order.pop_front() else {
                break;
            };
            if self.entries.get(&key).is_some_and(|entry| entry.id == id && entry.expires == exp) {
                self.entries.remove(&key);
            }
        }
        if self.order.len() > MAX_INFLIGHT_FOUR_TUPLES.saturating_mul(2) {
            // Compaction is amortized over a burst; old IDs cannot evict a new generation.
            let entries = &self.entries;
            self.order.retain(|(key, id, _)| {
                entries.get(key).is_some_and(|entry| entry.id == *id)
            });
        }
    }

    fn insert(
        &mut self,
        capture_domain: &str,
        is_udp: bool,
        local_addr: SocketAddr,
        upstream_addr: SocketAddr,
        dynamic_quarantine: Option<(Box<str>, u64)>,
        now: Instant,
    ) -> (u64, std::sync::Arc<std::sync::atomic::AtomicBool>) {
        let key = InFlightKey {
            capture_domain: Box::from(normalize_inflight_domain(capture_domain)),
            is_udp,
            local_addr: canonicalize_socket_addr(local_addr),
            upstream_addr: canonicalize_socket_addr(upstream_addr),
        };
        let id = self.next_id;
        self.next_id = self.next_id.wrapping_add(1);
        let expires = now + INFLIGHT_FOUR_TUPLE_TTL;
        let loop_hit = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        self.entries.insert(
            key.clone(),
            InFlightEntry {
                id,
                expires,
                dynamic_quarantine,
                loop_hit: std::sync::Arc::clone(&loop_hit),
            },
        );
        self.order.push_back((key, id, expires));
        self.prune(now);
        (id, loop_hit)
    }

    fn remove(&mut self, capture_domain: &str, is_udp: bool, local_addr: SocketAddr, upstream_addr: SocketAddr, id: u64) {
        let key = InFlightKey {
            capture_domain: Box::from(normalize_inflight_domain(capture_domain)),
            is_udp,
            local_addr: canonicalize_socket_addr(local_addr),
            upstream_addr: canonicalize_socket_addr(upstream_addr),
        };
        if self.entries.get(&key).is_some_and(|entry| entry.id == id) {
            self.entries.remove(&key);
        }
    }

    /// Checks whether an inbound DNS packet hits an active outbound 4-tuple, returning
    /// `InboundLoopMatch::Matched` when matched and flagging `loop_hit` on the guard.
    fn matches_inbound_hop(
        &mut self,
        capture_domain: &str,
        is_udp: bool,
        peer_src: SocketAddr,
        target_dst: SocketAddr,
        now: Instant,
    ) -> InboundLoopMatch {
        self.prune(now);
        let norm_domain = normalize_inflight_domain(capture_domain);
        let peer_src = canonicalize_socket_addr(peer_src);
        let target_dst = canonicalize_socket_addr(target_dst);
        let exact = InFlightKey {
            capture_domain: Box::from(norm_domain.as_str()),
            is_udp,
            local_addr: peer_src,
            upstream_addr: target_dst,
        };
        if let Some(entry) = self.entries.get(&exact)
            && entry.expires > now
        {
            entry
                .loop_hit
                .store(true, std::sync::atomic::Ordering::Release);
            let quarantine = entry
                .dynamic_quarantine
                .as_ref()
                .map(|(tag, scope_gen)| (tag.clone(), exact.upstream_addr, *scope_gen));
            return InboundLoopMatch::Matched { quarantine };
        }
        for (key, entry) in &self.entries {
            let upstream_match = key.upstream_addr == target_dst
                || (target_dst.ip().is_unspecified()
                    && key.upstream_addr.port() == target_dst.port());
            if entry.expires > now
                && key.is_udp == is_udp
                && key.capture_domain.as_ref() == norm_domain
                && upstream_match
                && key.local_addr.port() == peer_src.port()
                && (key.local_addr.ip() == peer_src.ip() || key.local_addr.ip().is_unspecified())
            {
                entry
                    .loop_hit
                    .store(true, std::sync::atomic::Ordering::Release);
                let quarantine = entry
                    .dynamic_quarantine
                    .as_ref()
                    .map(|(tag, scope_gen)| (tag.clone(), key.upstream_addr, *scope_gen));
                return InboundLoopMatch::Matched { quarantine };
            }
        }
        InboundLoopMatch::None
    }
}

fn normalize_inflight_domain(domain: &str) -> String {
    let trimmed = domain.trim().trim_end_matches('.');
    if trimmed.is_empty() {
        ".".to_owned()
    } else {
        trimmed.to_ascii_lowercase()
    }
}

#[derive(Clone, Debug, Eq, Hash, PartialEq)]
struct QuarantineKey {
    resolver_tag: Box<str>,
    endpoint: SocketAddr,
}

#[derive(Default)]
struct EndpointQuarantine {
    scope_gen: u64,
    entries: HashMap<QuarantineKey, Instant>,
}

impl EndpointQuarantine {
    fn sync_gen(&mut self, scope_gen: u64) {
        if self.scope_gen != scope_gen {
            self.scope_gen = scope_gen;
            self.entries.clear();
        }
    }

    fn is_quarantined(&mut self, resolver_tag: &str, endpoint: SocketAddr, scope_gen: u64, now: Instant) -> bool {
        self.sync_gen(scope_gen);
        let key = QuarantineKey {
            resolver_tag: Box::from(resolver_tag),
            endpoint: canonicalize_socket_addr(endpoint),
        };
        if let Some(until) = self.entries.get(&key).copied() {
            if until > now {
                return true;
            }
            self.entries.remove(&key);
        }
        false
    }

    fn mark_quarantined(&mut self, resolver_tag: &str, endpoint: SocketAddr, scope_gen: u64, now: Instant) {
        self.sync_gen(scope_gen);
        if self.entries.len() >= MAX_QUARANTINED_ENDPOINTS {
            self.entries.retain(|_, exp| *exp > now);
            if self.entries.len() >= MAX_QUARANTINED_ENDPOINTS
                && let Some(oldest) = self
                    .entries
                    .iter()
                    .min_by_key(|(_, exp)| **exp)
                    .map(|(k, _)| k.clone())
            {
                self.entries.remove(&oldest);
            }
        }
        self.entries.insert(
            QuarantineKey {
                resolver_tag: Box::from(resolver_tag),
                endpoint: canonicalize_socket_addr(endpoint),
            },
            now + QUARANTINE_TTL,
        );
    }
}

/// RAII guard removing an active outbound 4-tuple on drop.
pub struct InFlightFourTupleGuard {
    id: u64,
    registry: Option<std::sync::Weak<LocalDnsIngressRegistry>>,
    capture_domain: Box<str>,
    is_udp: bool,
    local_addr: SocketAddr,
    upstream_addr: SocketAddr,
    loop_hit: std::sync::Arc<std::sync::atomic::AtomicBool>,
}

impl InFlightFourTupleGuard {
    /// Returns whether an inbound DNS listener observed this outbound 4-tuple looping back.
    #[must_use]
    pub fn was_loop_detected(&self) -> bool {
        self.loop_hit.load(std::sync::atomic::Ordering::Acquire)
    }
}

impl Drop for InFlightFourTupleGuard {
    fn drop(&mut self) {
        if let Some(reg) = self.registry.as_ref().and_then(std::sync::Weak::upgrade)
            && let Ok(mut table) = reg.in_flight.lock()
        {
            table.remove(&self.capture_domain, self.is_udp, self.local_addr, self.upstream_addr, self.id);
        }
    }
}

/// Captured OS-level filesystem and peer identity snapshot for a Unix-domain DNS socket.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct UnixPeerSnapshot {
    #[cfg(unix)]
    dev: u64,
    #[cfg(unix)]
    ino: u64,
    uid: u32,
    gid: u32,
    socket_mode: u32,
    parent_mode: u32,
}

#[derive(Default)]
struct UnixPeerRecord {
    generation: u64,
    snapshot: Option<UnixPeerSnapshot>,
}

#[cfg(test)]
type TestPeerRecheckFn = std::sync::Arc<dyn Fn(&str) -> Result<u64, ()> + Send + Sync>;

/// Error returned when a trusted Unix socket peer fails credential or filesystem ownership checks.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct UnixPeerTrustError;

impl std::fmt::Display for UnixPeerTrustError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("trusted Unix peer verification failed")
    }
}

impl std::error::Error for UnixPeerTrustError {}

/// Unified runtime local-DNS ingress registry, escape-proof engine, and 1-hop loop guard.
pub struct LocalDnsIngressRegistry {
    plan_ingress: Box<[SocketAddr]>,
    tun_overlays: Box<[TunOverlayView]>,
    dynamic_ingress: RwLock<Vec<SocketAddr>>,
    local_unix: RwLock<Vec<LocalUnixSocketIdentity>>,
    unix_peers: Mutex<HashMap<Box<str>, UnixPeerRecord>>,
    in_flight: Mutex<InFlightFourTupleTable>,
    quarantine: Mutex<EndpointQuarantine>,
    #[cfg(test)]
    test_trusted_tags: Mutex<HashMap<Box<str>, Box<str>>>,
    #[cfg(test)]
    test_peer_recheck: Mutex<Option<TestPeerRecheckFn>>,
}

impl std::fmt::Debug for LocalDnsIngressRegistry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LocalDnsIngressRegistry")
            .field("plan_ingress", &self.plan_ingress)
            .field("tun_overlays_len", &self.tun_overlays.len())
            .finish_non_exhaustive()
    }
}

impl LocalDnsIngressRegistry {
    #[must_use]
    pub fn empty() -> Self {
        Self {
            plan_ingress: Box::from([]),
            tun_overlays: Box::from([]),
            dynamic_ingress: RwLock::new(Vec::new()),
            local_unix: RwLock::new(Vec::new()),
            unix_peers: Mutex::new(HashMap::new()),
            in_flight: Mutex::new(InFlightFourTupleTable::default()),
            quarantine: Mutex::new(EndpointQuarantine::default()),
            #[cfg(test)]
            test_trusted_tags: Mutex::new(HashMap::new()),
            #[cfg(test)]
            test_peer_recheck: Mutex::new(None),
        }
    }

    #[must_use]
    pub fn from_plan(plan: &NativeDnsPlan) -> Self {
        let plan_ingress = plan
            .local_dns_ingress_endpoints()
            .iter()
            .copied()
            .map(canonicalize_socket_addr)
            .collect::<Vec<_>>()
            .into_boxed_slice();
        let tun_overlays = plan
            .tun_overlay_tuples()
            .into_iter()
            .map(
                |(
                    tag,
                    netns,
                    interface_name,
                    is_darwin_utun,
                    dns_mode,
                    output_mark,
                    ipv4_addresses,
                    ipv6_addresses,
                    published_dns_ips,
                    virtual_dns_ips,
                    external_dns_ips,
                )| TunOverlayView {
                    tag,
                    netns,
                    interface_name,
                    is_darwin_utun,
                    dns_mode,
                    output_mark,
                    ipv4_addresses,
                    ipv6_addresses,
                    published_dns_ips,
                    virtual_dns_ips,
                    external_dns_ips,
                },
            )
            .collect::<Vec<_>>()
            .into_boxed_slice();
        Self {
            plan_ingress,
            tun_overlays,
            dynamic_ingress: RwLock::new(Vec::new()),
            local_unix: RwLock::new(Vec::new()),
            unix_peers: Mutex::new(HashMap::new()),
            in_flight: Mutex::new(InFlightFourTupleTable::default()),
            quarantine: Mutex::new(EndpointQuarantine::default()),
            #[cfg(test)]
            test_trusted_tags: Mutex::new(HashMap::new()),
            #[cfg(test)]
            test_peer_recheck: Mutex::new(None),
        }
    }

    pub fn register_dynamic_ingress(&self, addr: SocketAddr) {
        let canonical = canonicalize_socket_addr(addr);
        let mut guard = self
            .dynamic_ingress
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if !guard.contains(&canonical) {
            guard.push(canonical);
        }
    }

    pub fn register_local_unix_socket(&self, path: &str) {
        let identity = LocalUnixSocketIdentity::from_target(path);
        let mut guard = self
            .local_unix
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if !guard.iter().any(|existing| existing.matches(&identity)) {
            guard.push(identity);
        }
    }

    #[must_use]
    pub fn capture_domain_for_inbound(&self, inbound_tag: &str) -> Option<Box<str>> {
        self.tun_overlays
            .iter()
            .find(|tun| tun.tag.as_ref() == inbound_tag)
            .and_then(|tun| tun.netns.as_deref())
            .map(|ns| Box::from(format!("netns:{ns}")))
    }

    #[must_use]
    pub fn effective_ingress_snapshot(&self) -> Vec<SocketAddr> {
        let dyn_guard = self
            .dynamic_ingress
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut combined = Vec::with_capacity(self.plan_ingress.len() + dyn_guard.len() + self.tun_overlays.len() * 2);
        combined.extend_from_slice(&self.plan_ingress);
        for &addr in dyn_guard.iter() {
            if !combined.contains(&addr) {
                combined.push(addr);
            }
        }
        for tun in &self.tun_overlays {
            for &ip in tun.virtual_dns_ips.iter().chain(tun.published_dns_ips.iter()) {
                let addr = SocketAddr::new(ip.to_canonical(), 53);
                if !combined.contains(&addr) {
                    combined.push(addr);
                }
            }
        }
        combined
    }

    /// Three-state escape judgment for remote or discovered IP endpoints.
    #[must_use]
    pub fn screen_static_ip_upstream(
        &self,
        endpoint: SocketAddr,
        dial: &UpstreamDialSurface<'_>,
    ) -> EscapeProof {
        let canonical = canonicalize_socket_addr(endpoint);
        let ip = canonical.ip();

        // Always allow explicitly detoured remote resolvers past local TUN hijack
        // checks; actual loopbacks over detour are bounded by 1-hop 4-tuple and
        // recursion depth checks.
        if dial.detour.is_some() {
            if hits_direct_local_listener(canonical, &self.effective_ingress_snapshot())
                && dial.bind_interface.is_none()
            {
                return EscapeProof::ProvenLocal;
            }
            return EscapeProof::ProvenExternal;
        }

        if hits_direct_local_listener(canonical, &self.effective_ingress_snapshot()) {
            return EscapeProof::ProvenLocal;
        }

        for tun in &self.tun_overlays {
            let same_netns = tun.netns.as_deref() == dial.netns;
            if !same_netns {
                continue;
            }
            if canonical.port() == 53
                && (tun.virtual_dns_ips.iter().any(|v| v.to_canonical() == ip)
                    || tun.published_dns_ips.iter().any(|v| v.to_canonical() == ip))
            {
                return EscapeProof::ProvenLocal;
            }
            let captures_dns_port53 = canonical.port() == 53
                && matches!(
                    tun.dns_mode,
                    TUN_DNS_MODE_SYSTEM_AND_HIJACK | TUN_DNS_MODE_HIJACK_ONLY
                );
            let inside_tun_subnet = ip_hits_tun_subnet(ip, tun);
            let targets_tun_external = canonical.port() == 53
                && tun.external_dns_ips.iter().any(|v| v.to_canonical() == ip);

            if !(captures_dns_port53 || inside_tun_subnet || targets_tun_external) {
                continue;
            }

            // Explicit TUN interface binding on same netns enters TUN unless bypassing.
            if let Some(bind_iface) = dial.bind_interface
                && tun.interface_name.as_deref() == Some(bind_iface)
            {
                return EscapeProof::ProvenLocal;
            }

            if (tun.output_mark != 0 && dial.routing_mark == tun.output_mark)
                || dial.routing_table.is_some()
                || dial.protect_verified
                || (dial.bind_interface.is_some()
                    && !dial.auto_detect_interface
                    && tun.interface_name.as_deref() != dial.bind_interface)
            {
                continue;
            }

            if inside_tun_subnet && tun.dns_mode != 0 {
                return EscapeProof::ProvenLocal;
            }
            return EscapeProof::Unknown;
        }

        EscapeProof::ProvenExternal
    }

    /// Runtime `(dev, ino)` / canonical path / abstract byte verification for
    /// `server.unixPath` DNS resolvers.
    #[must_use]
    pub fn screen_unix_upstream(&self, unix_path: &str) -> EscapeProof {
        let target = LocalUnixSocketIdentity::from_target(unix_path);
        let guard = self
            .local_unix
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if guard.iter().any(|local| local.matches(&target)) {
            EscapeProof::ProvenLocal
        } else {
            EscapeProof::ProvenExternal
        }
    }

    /// Filter discovered dynamic candidates (`system` / `dhcp` / `resolved`),
    /// stripping local DNS listeners, systemd-resolved stub (`127.0.0.53`),
    /// Windows site-local DNS FEC0, and unproven/quarantined endpoints.
    #[must_use]
    pub fn screen_dynamic_candidates(
        &self,
        resolver_tag: &str,
        candidates: Vec<SocketAddr>,
        dial: &UpstreamDialSurface<'_>,
        scope_gen: u64,
    ) -> (Vec<SocketAddr>, usize) {
        let now = Instant::now();
        let filtered_local = filter_local_dns_endpoints(candidates, &self.effective_ingress_snapshot());
        let mut accepted = Vec::with_capacity(filtered_local.len());
        let mut rejected_loop = 0usize;
        for addr in filtered_local {
            if is_systemd_resolved_stub(addr) {
                rejected_loop += 1;
                continue;
            }
            if matches!(
                self.screen_static_ip_upstream(addr, dial),
                EscapeProof::ProvenLocal | EscapeProof::Unknown
            ) {
                rejected_loop += 1;
                continue;
            }
            if let Ok(mut q) = self.quarantine.lock()
                && q.is_quarantined(resolver_tag, addr, scope_gen, now)
            {
                rejected_loop += 1;
                continue;
            }
            accepted.push(addr);
        }
        (accepted, rejected_loop)
    }

    pub fn register_in_flight(
        self: &std::sync::Arc<Self>,
        capture_domain: &str,
        is_udp: bool,
        local_addr: SocketAddr,
        upstream_addr: SocketAddr,
    ) -> InFlightFourTupleGuard {
        self.register_in_flight_inner(capture_domain, is_udp, local_addr, upstream_addr, None)
    }

    pub fn register_in_flight_for_dynamic(
        self: &std::sync::Arc<Self>,
        capture_domain: &str,
        is_udp: bool,
        local_addr: SocketAddr,
        upstream_addr: SocketAddr,
        resolver_tag: &str,
        scope_gen: u64,
    ) -> InFlightFourTupleGuard {
        self.register_in_flight_inner(
            capture_domain,
            is_udp,
            local_addr,
            upstream_addr,
            Some((Box::from(resolver_tag), scope_gen)),
        )
    }

    fn register_in_flight_inner(
        self: &std::sync::Arc<Self>,
        capture_domain: &str,
        is_udp: bool,
        local_addr: SocketAddr,
        upstream_addr: SocketAddr,
        dynamic_quarantine: Option<(Box<str>, u64)>,
    ) -> InFlightFourTupleGuard {
        let now = Instant::now();
        let (id, loop_hit, registry) = if let Ok(mut table) = self.in_flight.lock() {
            let (id, loop_hit) = table.insert(
                capture_domain,
                is_udp,
                local_addr,
                upstream_addr,
                dynamic_quarantine,
                now,
            );
            (id, loop_hit, Some(std::sync::Arc::downgrade(self)))
        } else {
            (0, std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false)), None)
        };
        InFlightFourTupleGuard {
            id,
            registry,
            capture_domain: Box::from(capture_domain),
            is_udp,
            local_addr,
            upstream_addr,
            loop_hit,
        }
    }

    #[must_use]
    pub fn detect_inbound_loop(
        &self,
        capture_domain: &str,
        is_udp: bool,
        peer_src: SocketAddr,
        target_dst: SocketAddr,
    ) -> bool {
        let now = Instant::now();
        let matched = self
            .in_flight
            .lock()
            .ok()
            .map_or(InboundLoopMatch::None, |mut table| {
                table.matches_inbound_hop(capture_domain, is_udp, peer_src, target_dst, now)
            });
        let InboundLoopMatch::Matched { quarantine } = matched else {
            return false;
        };
        if let Some((resolver_tag, upstream_addr, scope_gen)) = quarantine {
            self.quarantine_endpoint(&resolver_tag, upstream_addr, scope_gen);
        }
        true
    }

    pub fn quarantine_endpoint(&self, resolver_tag: &str, endpoint: SocketAddr, scope_gen: u64) {
        let now = Instant::now();
        if let Ok(mut q) = self.quarantine.lock() {
            q.mark_quarantined(resolver_tag, endpoint, scope_gen, now);
        }
    }

    #[must_use]
    pub fn unix_peer_generation(&self, unix_path: &str) -> u64 {
        let key = Box::from(unix_path);
        self.unix_peers
            .lock()
            .ok()
            .and_then(|map| map.get(&key).map(|rec| rec.generation))
            .unwrap_or(0)
    }

    pub fn bump_unix_peer_generation(&self, unix_path: &str) -> u64 {
        let Ok(mut map) = self.unix_peers.lock() else {
            return 1;
        };
        let rec = map.entry(Box::from(unix_path)).or_default();
        rec.generation = rec.generation.saturating_add(1);
        rec.snapshot = None;
        rec.generation
    }

    #[cfg(test)]
    pub(crate) fn set_test_trusted_peer_hook(
        &self,
        tag_keys: impl IntoIterator<Item = (&'static str, &'static str)>,
        recheck: impl Fn(&str) -> Result<u64, ()> + Send + Sync + 'static,
    ) {
        if let Ok(mut tags) = self.test_trusted_tags.lock() {
            tags.clear();
            for (tag, key) in tag_keys {
                tags.insert(Box::from(tag), Box::from(key));
            }
        }
        if let Ok(mut hook) = self.test_peer_recheck.lock() {
            *hook = Some(std::sync::Arc::new(recheck));
        }
    }

    #[cfg(test)]
    pub(crate) fn test_trusted_key_for_tag(&self, tag: &str) -> Option<Box<str>> {
        self.test_trusted_tags
            .lock()
            .ok()
            .and_then(|tags| tags.get(tag).cloned())
    }

    /// Re-checks the filesystem ownership and metadata of a trusted Unix socket peer.
    ///
    /// # Errors
    /// Returns [`UnixPeerTrustError`] if the socket fails policy validation, changed identity since
    /// the last snapshot, or if the peer-state mutex is poisoned.
    #[cfg(unix)]
    pub fn recheck_unix_trusted_peer(
        &self,
        unix_path: &str,
        expected_uid: Option<u32>,
        expected_group: Option<u32>,
    ) -> Result<u64, UnixPeerTrustError> {
        #[cfg(test)]
        if let Some(hook) = self.test_peer_recheck.lock().ok().and_then(|g| g.clone()) {
            return hook(unix_path).map_err(|()| UnixPeerTrustError);
        }
        let current = inspect_unix_socket_path(unix_path, expected_uid, expected_group)?;
        let Ok(mut map) = self.unix_peers.lock() else {
            return Err(UnixPeerTrustError);
        };
        let rec = map.entry(Box::from(unix_path)).or_default();
        if let Some(prev) = rec.snapshot.as_ref()
            && *prev != current
        {
            rec.generation = rec.generation.saturating_add(1);
            rec.snapshot = Some(current);
            return Err(UnixPeerTrustError);
        }
        rec.snapshot = Some(current);
        Ok(rec.generation)
    }

    /// Re-checks the filesystem ownership and metadata of a trusted Unix socket peer.
    ///
    /// # Errors
    /// Always returns [`UnixPeerTrustError`] on non-Unix platforms (unless a test hook is installed).
    #[cfg(not(unix))]
    pub fn recheck_unix_trusted_peer(
        &self,
        unix_path: &str,
        _expected_uid: Option<u32>,
        _expected_gid: Option<u32>,
    ) -> Result<u64, UnixPeerTrustError> {
        #[cfg(test)]
        if let Some(hook) = self.test_peer_recheck.lock().ok().and_then(|g| g.clone()) {
            return hook(unix_path).map_err(|()| UnixPeerTrustError);
        }
        let _ = unix_path;
        Err(UnixPeerTrustError)
    }

    /// Verifies live `SO_PEERCRED` and filesystem ownership for a connected Unix stream peer.
    ///
    /// # Errors
    /// Returns [`UnixPeerTrustError`] if no UID/GID constraint is configured, peer credentials or
    /// socket path metadata do not match policy, or the peer-state mutex is poisoned.
    #[cfg(unix)]
    pub fn verify_unix_trusted_peer(
        &self,
        unix_path: &str,
        stream: &tokio::net::UnixStream,
        expected_uid: Option<u32>,
        expected_group: Option<u32>,
        _policy_digest: [u8; 32],
    ) -> Result<u64, UnixPeerTrustError> {
        if expected_uid.is_none() && expected_group.is_none() {
            return Err(UnixPeerTrustError);
        }
        let cred = stream.peer_cred().map_err(|_| UnixPeerTrustError)?;
        if let Some(uid) = expected_uid
            && cred.uid() != uid
        {
            return Err(UnixPeerTrustError);
        }
        if let Some(gid) = expected_group
            && cred.gid() != gid
        {
            return Err(UnixPeerTrustError);
        }
        let current = inspect_unix_socket_path(unix_path, expected_uid, expected_group)?;
        let Ok(mut map) = self.unix_peers.lock() else {
            return Err(UnixPeerTrustError);
        };
        let rec = map.entry(Box::from(unix_path)).or_default();
        if rec.snapshot.as_ref().is_some_and(|prev| *prev != current) {
            rec.generation = rec.generation.saturating_add(1);
        }
        rec.snapshot = Some(current);
        Ok(rec.generation)
    }
}

#[cfg(unix)]
fn inspect_unix_socket_path(
    unix_path: &str,
    expected_uid: Option<u32>,
    expected_group: Option<u32>,
) -> Result<UnixPeerSnapshot, UnixPeerTrustError> {
    use std::os::unix::fs::{FileTypeExt, MetadataExt};
    if unix_path.is_empty() || unix_path.starts_with('@') {
        return Err(UnixPeerTrustError);
    }
    let path = std::path::Path::new(unix_path);
    let sock_meta = std::fs::symlink_metadata(path).map_err(|_| UnixPeerTrustError)?;
    if sock_meta.file_type().is_symlink() || !sock_meta.file_type().is_socket() {
        return Err(UnixPeerTrustError);
    }
    let parent = path.parent().ok_or(UnixPeerTrustError)?;
    let parent_meta = std::fs::symlink_metadata(parent).map_err(|_| UnixPeerTrustError)?;
    if parent_meta.file_type().is_symlink() || !parent_meta.file_type().is_dir() {
        return Err(UnixPeerTrustError);
    }
    let sock_uid = sock_meta.uid();
    let sock_group = sock_meta.gid();
    let sock_mode = sock_meta.mode();
    let parent_uid = parent_meta.uid();
    let parent_mode = parent_meta.mode();

    // Parent directory must not be unsticky world-writable and must be owned by root or socket owner.
    if (parent_mode & 0o002 != 0 && parent_mode & 0o1000 == 0)
        || (parent_uid != 0 && parent_uid != sock_uid && expected_uid != Some(parent_uid))
    {
        return Err(UnixPeerTrustError);
    }
    // Socket ownership / ACL check against policy expectations.
    if let Some(uid) = expected_uid
        && sock_uid != 0
        && sock_uid != uid
    {
        return Err(UnixPeerTrustError);
    }
    // If only GID constraint is present and socket is not root-owned, require matching group when group-writable.
    if let Some(gid) = expected_group
        && expected_uid.is_none()
        && sock_uid != 0
        && sock_mode & 0o020 != 0
        && sock_group != gid
    {
        return Err(UnixPeerTrustError);
    }
    Ok(UnixPeerSnapshot {
        dev: sock_meta.dev(),
        ino: sock_meta.ino(),
        uid: sock_uid,
        gid: sock_group,
        socket_mode: sock_mode,
        parent_mode,
    })
}

/// Filter out unspecified, multicast, Windows site-local FEC0, and any socket
/// overlapping Weneed Core's own bound local DNS ingress endpoints.
#[must_use]
pub fn filter_local_dns_endpoints(
    candidates: Vec<SocketAddr>,
    local_ingress: &[SocketAddr],
) -> Vec<SocketAddr> {
    let mut out = Vec::with_capacity(candidates.len());
    for addr in candidates {
        let canonical = canonicalize_socket_addr(addr);
        let ip = canonical.ip();
        if ip.is_unspecified() || ip.is_multicast() || is_windows_site_local_dns(ip) {
            continue;
        }
        if hits_direct_local_listener(canonical, local_ingress) {
            continue;
        }
        if !out.contains(&canonical) {
            out.push(canonical);
        }
    }
    out
}

#[must_use]
pub fn canonicalize_socket_addr(addr: SocketAddr) -> SocketAddr {
    SocketAddr::new(addr.ip().to_canonical(), addr.port())
}

#[must_use]
pub fn is_systemd_resolved_stub(addr: SocketAddr) -> bool {
    let ip = addr.ip().to_canonical();
    addr.port() == 53 && ip == IpAddr::V4(Ipv4Addr::new(127, 0, 0, 53))
}

#[must_use]
fn hits_direct_local_listener(target: SocketAddr, local_ingress: &[SocketAddr]) -> bool {
    let target_ip = target.ip().to_canonical();
    local_ingress.iter().any(|local| {
        let local_canon = canonicalize_socket_addr(*local);
        let local_ip = local_canon.ip();
        local_canon.port() == target.port()
            && (local_ip == target_ip
                || (local_ip.is_unspecified()
                    && target_ip.is_loopback()
                    && ((local_ip.is_ipv4() && target_ip.is_ipv4())
                        || (local_ip.is_ipv6() && (target_ip.is_ipv6() || target_ip.is_ipv4())))))
    })
}

fn ip_hits_tun_subnet(ip: IpAddr, tun: &TunOverlayView) -> bool {
    match ip.to_canonical() {
        IpAddr::V4(v4) => tun.ipv4_addresses.iter().any(|(net, prefix)| {
            let mask = if *prefix == 0 {
                0_u32
            } else {
                !0_u32 << (32 - (*prefix).min(32))
            };
            (u32::from(v4) & mask) == (u32::from(*net) & mask)
        }),
        IpAddr::V6(v6) => tun.ipv6_addresses.iter().any(|(net, prefix)| {
            let mask = if *prefix == 0 {
                0_u128
            } else {
                !0_u128 << (128 - (*prefix).min(128))
            };
            (u128::from(v6) & mask) == (u128::from(*net) & mask)
        }),
    }
}

fn is_windows_site_local_dns(ip: IpAddr) -> bool {
    let IpAddr::V6(v6) = ip else {
        return false;
    };
    matches!(v6.segments(), [0xfec0, 0, 0, 0xffff, 0, 0, 0, _])
}

static ACTIVE_INGRESS_REGISTRIES: Mutex<Vec<Weak<LocalDnsIngressRegistry>>> =
    Mutex::new(Vec::new());

pub fn register_active_ingress_registry(registry: &Arc<LocalDnsIngressRegistry>) {
    let Ok(mut guard) = ACTIVE_INGRESS_REGISTRIES.lock() else {
        return;
    };
    guard.retain(|w| w.strong_count() > 0);
    if !guard
        .iter()
        .any(|existing| Weak::ptr_eq(existing, &Arc::downgrade(registry)))
    {
        guard.push(Arc::downgrade(registry));
    }
}

#[must_use]
pub fn any_active_inbound_loop(
    capture_domain: &str,
    is_udp: bool,
    peer_src: SocketAddr,
    target_dst: SocketAddr,
) -> bool {
    let snapshot: Vec<Arc<LocalDnsIngressRegistry>> = {
        let Ok(mut guard) = ACTIVE_INGRESS_REGISTRIES.lock() else {
            return false;
        };
        guard.retain(|w| w.strong_count() > 0);
        guard.iter().filter_map(Weak::upgrade).collect()
    };
    snapshot
        .into_iter()
        .any(|reg| reg.detect_inbound_loop(capture_domain, is_udp, peer_src, target_dst))
}

/// Parses QNAME and question end offset (just past QNAME/QTYPE/QCLASS) from an uncompressed
/// wire DNS query message (at least 12 bytes, QDCOUNT >= 1).
#[must_use]
pub fn extract_dns_wire_qname(message: &[u8]) -> Option<String> {
    let (_, qname, _) = parse_dns_question_span(message)?;
    Some(qname)
}

/// Builds an immediate RFC 1035 SERVFAIL (`RCODE = 2`) DNS reply preserving TXID, `RD`, `AD`,
/// `CD` flags and the first question entry.
#[must_use]
pub fn build_dns_servfail_reply(query: &[u8]) -> Option<Vec<u8>> {
    let (_, _, q_end) = parse_dns_question_span(query)?;
    let prefix = query.get(..q_end)?;
    let mut reply = prefix.to_vec();
    let hdr = reply.first_chunk_mut::<12>()?;
    // Set QR = 1, preserve OPCODE + RD, clear AA/TC, set RA = 1 + Z=0 + RCODE = 2 (SERVFAIL).
    hdr[2] = (hdr[2] & 0x79) | 0x80;
    hdr[3] = (hdr[3] & 0x30) | 0x82;
    // QDCOUNT = 1, ANCOUNT/NSCOUNT/ARCOUNT = 0.
    hdr[4] = 0;
    hdr[5] = 1;
    hdr[6] = 0;
    hdr[7] = 0;
    hdr[8] = 0;
    hdr[9] = 0;
    hdr[10] = 0;
    hdr[11] = 0;
    Some(reply)
}

fn parse_dns_question_span(message: &[u8]) -> Option<(usize, String, usize)> {
    if message.len() < 17 {
        return None;
    }
    let hdr = message.first_chunk::<12>()?;
    let flags = u16::from_be_bytes([hdr[2], hdr[3]]);
    if flags & 0x8000 != 0 {
        return None;
    }
    let qdcount = u16::from_be_bytes([hdr[4], hdr[5]]);
    if qdcount == 0 {
        return None;
    }
    let mut cursor = 12_usize;
    let mut labels = String::new();
    for _ in 0..128 {
        let len = *message.get(cursor)?;
        cursor = cursor.checked_add(1)?;
        if len == 0 {
            let q_end = cursor.checked_add(4)?;
            if q_end > message.len() {
                return None;
            }
            let domain = if labels.is_empty() {
                ".".to_owned()
            } else {
                labels.to_ascii_lowercase()
            };
            return Some((12, domain, q_end));
        }
        if len > 63 {
            return None;
        }
        let next = cursor.checked_add(usize::from(len))?;
        let seg = message.get(cursor..next)?;
        let label = std::str::from_utf8(seg).ok()?;
        if !labels.is_empty() {
            labels.push('.');
        }
        labels.push_str(label);
        cursor = next;
    }
    None
}

#[cfg(test)]
mod in_flight_table_tests {
    use super::*;

    fn endpoints() -> (SocketAddr, SocketAddr) {
        ("127.0.0.1:53000".parse().unwrap(), "192.0.2.1:53".parse().unwrap())
    }

    #[test]
    fn older_guard_drop_does_not_remove_new_generation() {
        let now = Instant::now();
        let (local, upstream) = endpoints();
        let mut table = InFlightFourTupleTable::default();
        let (first_id, _) = table.insert("example.com", true, local, upstream, None, now);
        let (second_id, _) = table.insert("example.com", true, local, upstream, None, now);
        assert_ne!(first_id, second_id);
        table.remove("example.com", true, local, upstream, first_id);
        assert_eq!(table.entries.values().next().map(|entry| entry.id), Some(second_id));
    }

    #[test]
    fn expired_generations_leave_no_live_or_fifo_entries() {
        let now = Instant::now();
        let (local, upstream) = endpoints();
        let mut table = InFlightFourTupleTable::default();
        table.insert("example.com", true, local, upstream, None, now);
        table.insert("example.com", true, local, upstream, None, now);
        table.prune(now + INFLIGHT_FOUR_TUPLE_TTL);
        assert!(table.entries.is_empty());
        assert!(table.order.is_empty());
    }
}
