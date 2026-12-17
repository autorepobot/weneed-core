// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Cross-platform host on-link prefixes and non-default/static route table queries
//! supporting fine-grained outbound selection (`autoDetectInterface` / `networkSelection`).

use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddrV6};

use crate::HostInterfaceKind;

/// One unicast IP address and its on-link subnet prefix length configured on a host interface.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct HostPrefixAddress {
    pub addr: IpAddr,
    pub prefix_len: u8,
}

/// Host network interface metadata including on-link address prefixes and IPv4/IPv6 indices.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct HostInterfaceRouteInfo {
    pub index: u32,
    pub ipv6_index: u32,
    pub name: String,
    pub friendly_name: Option<String>,
    pub is_up: bool,
    pub is_loopback: bool,
    pub is_tunnel: bool,
    pub kind: HostInterfaceKind,
    pub ipv4_metric: u32,
    pub ipv6_metric: u32,
    pub addresses: Vec<HostPrefixAddress>,
}

/// One OS routing table entry normalized across Windows, Linux/Android, Darwin, and FreeBSD.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct HostRouteEntry {
    pub destination: IpAddr,
    pub prefix_len: u8,
    pub interface_index: u32,
    pub interface_name: Option<String>,
    pub metric: u32,
    pub is_on_link: bool,
    pub is_default: bool,
}

/// Combined host interface prefix inventory and OS routing table snapshot.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct HostRoutingSnapshot {
    pub interfaces: Vec<HostInterfaceRouteInfo>,
    pub routes: Vec<HostRouteEntry>,
    /// Use the route table for on-link prefixes, in IPv4 then IPv6 order.
    pub routes_define_on_link: [bool; 2],
}

impl HostRoutingSnapshot {
    fn inferred_on_link_prefixes<'a>(
        &self,
        iface: &'a HostInterfaceRouteInfo,
        want_v6: bool,
    ) -> &'a [HostPrefixAddress] {
        if self.routes_define_on_link[usize::from(want_v6)] {
            &[]
        } else {
            &iface.addresses
        }
    }
}

/// How a route selection matched an egress interface.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RouteMatchKind {
    OnLinkPrefix,
    StaticRoute,
    DefaultRoute,
}

/// Result of deterministic fine-grained host route selection.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum RouteSelectionOutcome {
    /// Target is loopback, multicast, unspecified, or one of the host's own active non-TUN IPs.
    ExemptLocal,
    /// Target matched an eligible interface via on-link prefix, non-default static LPM, or default route.
    Selected {
        interface_name: String,
        interface_index: u32,
        ipv6_index: u32,
        match_kind: RouteMatchKind,
        prefix_len: u8,
        metric: u32,
    },
    /// No eligible interface matched.
    NoMatch,
}

/// Fail-closed error when resolving an IPv6 link-local (`fe80::/10`) target zone (`scope_id`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum LinkLocalZoneError {
    /// Explicit `scope_id != 0` does not match any host interface.
    UnknownZone(u32),
    /// Explicit `scope_id != 0` matches an interface that is down, loopback, or tunnel.
    UnavailableZone { scope_id: u32, interface_name: String },
    /// Explicit `scope_id != 0` matches an excluded or disallowed interface.
    ExcludedZone { scope_id: u32, interface_name: String },
    /// Explicit `scope_id != 0` disagrees with explicit `bindInterface`.
    BindInterfaceMismatch {
        expected_bind_interface: String,
        zone_interface: String,
        scope_id: u32,
    },
    /// Explicit `bindInterface` was not found or is not usable for IPv6 link-local.
    UnknownBindInterface(String),
    /// Selected interface lacks a non-zero IPv6 interface index (`scope_id`).
    MissingIpv6Index(String),
    /// Multiple eligible IPv6 interfaces exist with no unique or selected egress route.
    AmbiguousZone,
    /// No eligible IPv6 interface exists on the host.
    NoEligibleInterface,
}

impl std::fmt::Display for LinkLocalZoneError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::UnknownZone(id) => {
                write!(f, "IPv6 link-local scope_id {id} matches no host interface")
            }
            Self::UnavailableZone {
                scope_id,
                interface_name,
            } => write!(
                f,
                "IPv6 link-local scope_id {scope_id} references unavailable/tunnel interface '{interface_name}'"
            ),
            Self::ExcludedZone {
                scope_id,
                interface_name,
            } => write!(
                f,
                "IPv6 link-local scope_id {scope_id} references excluded interface '{interface_name}'"
            ),
            Self::BindInterfaceMismatch {
                expected_bind_interface,
                zone_interface,
                scope_id,
            } => write!(
                f,
                "IPv6 link-local scope_id {scope_id} ('{zone_interface}') conflicts with explicit bindInterface '{expected_bind_interface}'"
            ),
            Self::UnknownBindInterface(name) => write!(
                f,
                "IPv6 link-local explicit bindInterface '{name}' is unavailable or unknown"
            ),
            Self::MissingIpv6Index(name) => write!(
                f,
                "IPv6 link-local interface '{name}' has no non-zero IPv6 scope_id"
            ),
            Self::AmbiguousZone => write!(
                f,
                "IPv6 link-local target with scope_id=0 is ambiguous across multiple interfaces"
            ),
            Self::NoEligibleInterface => write!(
                f,
                "IPv6 link-local target has no eligible active IPv6 host interface"
            ),
        }
    }
}

impl std::error::Error for LinkLocalZoneError {}

/// Policy constraints applied by the pure fine-grained route and zone resolvers.
#[derive(Clone, Debug, Default)]
pub struct RouteSelectionPolicy<'a> {
    pub excluded_ifnames: &'a [Box<str>],
    pub extra_excluded_ifname: Option<&'a str>,
    pub override_android_vpn: bool,
    pub apply_android_vpn_filter: bool,
    pub explicit_bind_interface: Option<&'a str>,
    pub allowed_interfaces: Option<&'a [&'a str]>,
}

/// One candidate interface ranked for a target IP / address family.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RankedHostInterface {
    pub interface_name: String,
    pub index: u32,
    pub ipv6_index: u32,
    pub kind: HostInterfaceKind,
    pub match_kind: Option<RouteMatchKind>,
    pub prefix_len: u8,
    pub metric: u32,
}

/// Clears BSD/Darwin KAME-embedded scope IDs from bytes `[2..4]` of `fe80::/10` addresses.
#[must_use]
pub fn normalize_ipv6_addr(addr: Ipv6Addr) -> Ipv6Addr {
    let mut octets = addr.octets();
    if octets[0] == 0xfe && (octets[1] & 0xc0) == 0x80 && (octets[2] != 0 || octets[3] != 0) {
        octets[2] = 0;
        octets[3] = 0;
        Ipv6Addr::from(octets)
    } else {
        addr
    }
}

/// Normalizes an IP address to canonical IPv4/IPv6 with any BSD KAME embedded link-local scope cleared.
#[must_use]
pub fn normalize_ip_addr(ip: IpAddr) -> IpAddr {
    match ip.to_canonical() {
        IpAddr::V4(v4) => IpAddr::V4(v4),
        IpAddr::V6(v6) => IpAddr::V6(normalize_ipv6_addr(v6)),
    }
}

/// Returns `true` if `ip` belongs to the subnet `net/prefix_len` (same address family).
#[must_use]
pub fn ip_in_prefix(ip: IpAddr, net: IpAddr, prefix_len: u8) -> bool {
    match (normalize_ip_addr(ip), normalize_ip_addr(net)) {
        (IpAddr::V4(a), IpAddr::V4(b)) => {
            if prefix_len > 32 {
                return false;
            }
            if prefix_len == 0 {
                return true;
            }
            let shift = 32_u32 - u32::from(prefix_len);
            let mask = u32::MAX.checked_shl(shift).unwrap_or(0);
            (u32::from(a) & mask) == (u32::from(b) & mask)
        }
        (IpAddr::V6(a), IpAddr::V6(b)) => {
            if prefix_len > 128 {
                return false;
            }
            if prefix_len == 0 {
                return true;
            }
            let shift = 128_u32 - u32::from(prefix_len);
            let mask = u128::MAX.checked_shl(shift).unwrap_or(0);
            (u128::from(a) & mask) == (u128::from(b) & mask)
        }
        _ => false,
    }
}

/// Matches a configured interface name against `iface.name` or Windows `friendly_name`.
#[must_use]
pub fn interface_matches_name(iface: &HostInterfaceRouteInfo, query: &str) -> bool {
    if iface.name == query {
        return true;
    }
    if iface
        .friendly_name
        .as_deref()
        .is_some_and(|friendly| friendly == query || friendly.eq_ignore_ascii_case(query))
    {
        return true;
    }
    iface.friendly_name.is_some() && iface.name.eq_ignore_ascii_case(query)
}

fn is_interface_excluded(iface: &HostInterfaceRouteInfo, policy: &RouteSelectionPolicy<'_>) -> bool {
    if policy
        .excluded_ifnames
        .iter()
        .any(|ex| interface_matches_name(iface, ex.as_ref()))
    {
        return true;
    }
    if policy
        .extra_excluded_ifname
        .is_some_and(|ex| interface_matches_name(iface, ex))
    {
        return true;
    }
    if policy.apply_android_vpn_filter && !policy.override_android_vpn {
        let lower = iface.name.to_ascii_lowercase();
        if lower.starts_with("tun") || lower.starts_with("ppp") {
            return true;
        }
    }
    false
}

fn is_interface_allowed(iface: &HostInterfaceRouteInfo, policy: &RouteSelectionPolicy<'_>) -> bool {
    policy.allowed_interfaces.is_none_or(|allowed| {
        allowed
            .iter()
            .any(|name| interface_matches_name(iface, name))
    })
}

fn is_interface_eligible(iface: &HostInterfaceRouteInfo, policy: &RouteSelectionPolicy<'_>) -> bool {
    iface.is_up
        && !iface.is_loopback
        && !iface.is_tunnel
        && !is_interface_excluded(iface, policy)
        && is_interface_allowed(iface, policy)
}

/// Returns `true` if `iface` has a usable address for `target_ip` (or for `is_ipv6` when `target_ip` is `None`).
#[must_use]
pub fn interface_supports_family(
    iface: &HostInterfaceRouteInfo,
    target_ip: Option<IpAddr>,
    is_ipv6: bool,
) -> bool {
    match target_ip.map(normalize_ip_addr) {
        Some(IpAddr::V4(_)) => iface.addresses.iter().any(|a| a.addr.is_ipv4()),
        Some(IpAddr::V6(v6)) if v6.is_unicast_link_local() => {
            iface.ipv6_index != 0 && iface.addresses.iter().any(|a| a.addr.is_ipv6())
        }
        Some(IpAddr::V6(_)) => iface.addresses.iter().any(|a| match a.addr {
            IpAddr::V6(addr6) => !addr6.is_unicast_link_local(),
            IpAddr::V4(_) => false,
        }),
        None => {
            if is_ipv6 {
                iface.addresses.iter().any(|a| match a.addr {
                    IpAddr::V6(addr6) => !addr6.is_unicast_link_local(),
                    IpAddr::V4(_) => false,
                })
            } else {
                iface.addresses.iter().any(|a| a.addr.is_ipv4())
            }
        }
    }
}

/// Selects a preferred source IP configured on `iface` for the requested address family.
#[must_use]
pub fn select_interface_source_ip(
    iface: &HostInterfaceRouteInfo,
    want_v6: bool,
    prefer_link_local: bool,
) -> Option<IpAddr> {
    if !want_v6 {
        return iface
            .addresses
            .iter()
            .find_map(|entry| match normalize_ip_addr(entry.addr) {
                IpAddr::V4(v4)
                    if !v4.is_unspecified() && !v4.is_loopback() && !v4.is_multicast() =>
                {
                    Some(IpAddr::V4(v4))
                }
                _ => None,
            });
    }
    if prefer_link_local
        && let Some(ll) = iface
            .addresses
            .iter()
            .find_map(|entry| match normalize_ip_addr(entry.addr) {
                IpAddr::V6(v6) if v6.is_unicast_link_local() => Some(IpAddr::V6(v6)),
                _ => None,
            })
    {
        return Some(ll);
    }
    iface
        .addresses
        .iter()
        .find_map(|entry| match normalize_ip_addr(entry.addr) {
            IpAddr::V6(v6)
                if !v6.is_unspecified()
                    && !v6.is_loopback()
                    && !v6.is_multicast()
                    && !v6.is_unicast_link_local() =>
            {
                Some(IpAddr::V6(v6))
            }
            _ => None,
        })
}

fn find_route_interface<'a>(
    snapshot: &'a HostRoutingSnapshot,
    route: &HostRouteEntry,
) -> Option<&'a HostInterfaceRouteInfo> {
    if let Some(name) = route.interface_name.as_deref()
        && let Some(found) = snapshot
            .interfaces
            .iter()
            .find(|iface| interface_matches_name(iface, name))
    {
        return Some(found);
    }
    if route.interface_index != 0 {
        let want_v6 = route.destination.is_ipv6();
        if let Some(found) = snapshot.interfaces.iter().find(|iface| {
            if want_v6 {
                iface.ipv6_index == route.interface_index || iface.index == route.interface_index
            } else {
                iface.index == route.interface_index
            }
        }) {
            return Some(found);
        }
    }
    None
}

fn is_special_non_routable_prefix(dest: IpAddr) -> bool {
    match normalize_ip_addr(dest) {
        IpAddr::V4(v4) => v4.is_loopback() || v4.is_multicast() || v4.is_broadcast(),
        IpAddr::V6(v6) => v6.is_loopback() || v6.is_multicast() || v6.is_unicast_link_local(),
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct CandidateMatch<'a> {
    iface: &'a HostInterfaceRouteInfo,
    match_kind: RouteMatchKind,
    prefix_len: u8,
    is_on_link: bool,
    metric: u32,
}

fn is_better_specific_match(cand: &CandidateMatch<'_>, best: &CandidateMatch<'_>) -> bool {
    // 1. Longest prefix length wins (LPM).
    if cand.prefix_len != best.prefix_len {
        return cand.prefix_len > best.prefix_len;
    }
    // 2. Direct on-link subnet beats gateway static route at equal prefix length.
    if cand.is_on_link != best.is_on_link {
        return cand.is_on_link;
    }
    // 3. Lower route/interface metric wins.
    if cand.metric != best.metric {
        return cand.metric < best.metric;
    }
    // 4. Deterministic tie-breaker: interface index, then name.
    let cand_idx = if cand.iface.index != 0 {
        cand.iface.index
    } else {
        cand.iface.ipv6_index
    };
    let best_idx = if best.iface.index != 0 {
        best.iface.index
    } else {
        best.iface.ipv6_index
    };
    if cand_idx != best_idx {
        return cand_idx < best_idx;
    }
    cand.iface.name < best.iface.name
}

fn is_better_default_match(cand: &CandidateMatch<'_>, best: &CandidateMatch<'_>) -> bool {
    if cand.metric != best.metric {
        return cand.metric < best.metric;
    }
    let cand_idx = if cand.iface.index != 0 {
        cand.iface.index
    } else {
        cand.iface.ipv6_index
    };
    let best_idx = if best.iface.index != 0 {
        best.iface.index
    } else {
        best.iface.ipv6_index
    };
    if cand_idx != best_idx {
        return cand_idx < best_idx;
    }
    cand.iface.name < best.iface.name
}

fn best_specific_match_for_ip<'a>(
    snapshot: &'a HostRoutingSnapshot,
    target_ip: IpAddr,
    policy: &RouteSelectionPolicy<'_>,
) -> Option<CandidateMatch<'a>> {
    let target = normalize_ip_addr(target_ip);
    let want_v6 = target.is_ipv6();
    let max_plen = if want_v6 { 128 } else { 32 };
    let mut best: Option<CandidateMatch<'a>> = None;

    // 1. On-link direct subnet prefixes from active, non-TUN, non-excluded interfaces.
    for iface in &snapshot.interfaces {
        if !is_interface_eligible(iface, policy) {
            continue;
        }
        let iface_metric = if want_v6 {
            iface.ipv6_metric
        } else {
            iface.ipv4_metric
        };
        for addr in snapshot.inferred_on_link_prefixes(iface, want_v6) {
            let norm = normalize_ip_addr(addr.addr);
            if norm.is_ipv6() != want_v6
                || addr.prefix_len == 0
                || addr.prefix_len > max_plen
                || is_special_non_routable_prefix(norm)
            {
                continue;
            }
            if ip_in_prefix(target, norm, addr.prefix_len) {
                let cand = CandidateMatch {
                    iface,
                    match_kind: RouteMatchKind::OnLinkPrefix,
                    prefix_len: addr.prefix_len,
                    is_on_link: true,
                    metric: iface_metric,
                };
                if best
                    .as_ref()
                    .is_none_or(|cur| is_better_specific_match(&cand, cur))
                {
                    best = Some(cand);
                }
            }
        }
    }

    // 2. Non-default OS routing table entries (static & non-default LPM).
    for route in &snapshot.routes {
        if route.is_default || route.prefix_len == 0 || route.prefix_len > max_plen {
            continue;
        }
        let dest = normalize_ip_addr(route.destination);
        if dest.is_ipv6() != want_v6 || is_special_non_routable_prefix(dest) {
            continue;
        }
        if !ip_in_prefix(target, dest, route.prefix_len) {
            continue;
        }
        let Some(iface) = find_route_interface(snapshot, route) else {
            continue;
        };
        if !is_interface_eligible(iface, policy) {
            continue;
        }
        let cand = CandidateMatch {
            iface,
            match_kind: if route.is_on_link {
                RouteMatchKind::OnLinkPrefix
            } else {
                RouteMatchKind::StaticRoute
            },
            prefix_len: route.prefix_len,
            is_on_link: route.is_on_link,
            metric: route.metric,
        };
        if best
            .as_ref()
            .is_none_or(|cur| is_better_specific_match(&cand, cur))
        {
            best = Some(cand);
        }
    }

    best
}

fn best_default_match_for_family<'a>(
    snapshot: &'a HostRoutingSnapshot,
    want_v6: bool,
    policy: &RouteSelectionPolicy<'_>,
) -> Option<CandidateMatch<'a>> {
    let mut best: Option<CandidateMatch<'a>> = None;
    for route in &snapshot.routes {
        if !route.is_default && route.prefix_len != 0 {
            continue;
        }
        if route.destination.is_ipv6() != want_v6 {
            continue;
        }
        let Some(iface) = find_route_interface(snapshot, route) else {
            continue;
        };
        if !is_interface_eligible(iface, policy) {
            continue;
        }
        let cand = CandidateMatch {
            iface,
            match_kind: RouteMatchKind::DefaultRoute,
            prefix_len: 0,
            is_on_link: false,
            metric: route.metric,
        };
        if best
            .as_ref()
            .is_none_or(|cur| is_better_default_match(&cand, cur))
        {
            best = Some(cand);
        }
    }
    best
}

/// Runs pure, deterministic fine-grained host route selection against `snapshot`:
/// 1. Exempts loopback/multicast/unspecified and the host's own active non-TUN interface IPs.
/// 2. Matches on-link prefixes and non-default OS routes by longest prefix.
///    Skips TUN, loopback, down, and excluded interfaces.
/// 3. Falls back to the lowest-metric default route on an eligible interface.
#[must_use]
pub fn select_host_route_for_ip(
    snapshot: &HostRoutingSnapshot,
    target_ip: Option<IpAddr>,
    is_ipv6: bool,
    policy: &RouteSelectionPolicy<'_>,
) -> RouteSelectionOutcome {
    if let Some(raw_ip) = target_ip {
        let target = normalize_ip_addr(raw_ip);
        if target.is_loopback() || target.is_multicast() || target.is_unspecified() {
            return RouteSelectionOutcome::ExemptLocal;
        }
        if matches!(target, IpAddr::V6(v6) if v6.is_unicast_link_local()) {
            // Link-local targets must go through `resolve_ipv6_link_local_zone`.
            return RouteSelectionOutcome::NoMatch;
        }
        // Local address exemption: target matches a non-excluded, active non-TUN interface IP.
        if snapshot.interfaces.iter().any(|iface| {
            iface.is_up
                && !iface.is_tunnel
                && !is_interface_excluded(iface, policy)
                && iface
                    .addresses
                    .iter()
                    .any(|a| normalize_ip_addr(a.addr) == target)
        }) {
            return RouteSelectionOutcome::ExemptLocal;
        }
        if let Some(best) = best_specific_match_for_ip(snapshot, target, policy) {
            return RouteSelectionOutcome::Selected {
                interface_name: best.iface.name.clone(),
                interface_index: best.iface.index,
                ipv6_index: best.iface.ipv6_index,
                match_kind: best.match_kind,
                prefix_len: best.prefix_len,
                metric: best.metric,
            };
        }
    }

    let want_v6 = target_ip.map_or(is_ipv6, |ip| ip.to_canonical().is_ipv6());
    if let Some(best) = best_default_match_for_family(snapshot, want_v6, policy) {
        return RouteSelectionOutcome::Selected {
            interface_name: best.iface.name.clone(),
            interface_index: best.iface.index,
            ipv6_index: best.iface.ipv6_index,
            match_kind: RouteMatchKind::DefaultRoute,
            prefix_len: 0,
            metric: best.metric,
        };
    }

    RouteSelectionOutcome::NoMatch
}

fn best_specific_for_iface(
    snapshot: &HostRoutingSnapshot,
    iface: &HostInterfaceRouteInfo,
    target: IpAddr,
    want_v6: bool,
    max_plen: u8,
    iface_metric: u32,
) -> Option<(u8, bool, u32, RouteMatchKind)> {
    let mut best: Option<(u8, bool, u32, RouteMatchKind)> = None;
    let is_better = |cand: (u8, bool, u32, RouteMatchKind), cur: (u8, bool, u32, RouteMatchKind)| {
        cand.0 > cur.0
            || (cand.0 == cur.0 && (cand.1 && !cur.1 || (cand.1 == cur.1 && cand.2 < cur.2)))
    };
    for addr in snapshot.inferred_on_link_prefixes(iface, want_v6) {
        let norm = normalize_ip_addr(addr.addr);
        if norm.is_ipv6() != want_v6
            || addr.prefix_len == 0
            || addr.prefix_len > max_plen
            || is_special_non_routable_prefix(norm)
            || !ip_in_prefix(target, norm, addr.prefix_len)
        {
            continue;
        }
        let cand = (addr.prefix_len, true, iface_metric, RouteMatchKind::OnLinkPrefix);
        if best.is_none_or(|cur| is_better(cand, cur)) {
            best = Some(cand);
        }
    }
    for route in &snapshot.routes {
        if route.is_default || route.prefix_len == 0 || route.prefix_len > max_plen {
            continue;
        }
        let dest = normalize_ip_addr(route.destination);
        if dest.is_ipv6() != want_v6
            || is_special_non_routable_prefix(dest)
            || !ip_in_prefix(target, dest, route.prefix_len)
        {
            continue;
        }
        if find_route_interface(snapshot, route).is_none_or(|r| r.name != iface.name) {
            continue;
        }
        let kind = if route.is_on_link {
            RouteMatchKind::OnLinkPrefix
        } else {
            RouteMatchKind::StaticRoute
        };
        let cand = (route.prefix_len, route.is_on_link, route.metric, kind);
        if best.is_none_or(|cur| is_better(cand, cur)) {
            best = Some(cand);
        }
    }
    best
}

fn best_default_metric_for_iface(
    snapshot: &HostRoutingSnapshot,
    iface_name: &str,
    want_v6: bool,
) -> Option<u32> {
    let mut best: Option<u32> = None;
    for route in &snapshot.routes {
        if (!route.is_default && route.prefix_len != 0) || route.destination.is_ipv6() != want_v6 {
            continue;
        }
        if find_route_interface(snapshot, route).is_some_and(|r| r.name == iface_name) {
            best = Some(best.map_or(route.metric, |m| m.min(route.metric)));
        }
    }
    best
}

/// Ranks all eligible matching-family interfaces in `snapshot` for `target_ip` (for `networkSelection`),
/// prioritizing:
/// 1. Direct on-link / static LPM match (longest prefix first, on-link before gateway, lowest metric)
/// 2. Interfaces with a matching-family default route (lowest metric first)
/// 3. Remaining eligible interfaces (lowest interface metric, then index, then name)
#[must_use]
pub fn rank_interfaces_for_target(
    snapshot: &HostRoutingSnapshot,
    target_ip: Option<IpAddr>,
    is_ipv6: bool,
    policy: &RouteSelectionPolicy<'_>,
) -> Vec<RankedHostInterface> {
    let norm_target = target_ip.map(normalize_ip_addr);
    let want_v6 = norm_target.map_or(is_ipv6, |ip| ip.is_ipv6());
    let is_link_local_target =
        matches!(norm_target, Some(IpAddr::V6(v6)) if v6.is_unicast_link_local());
    let max_plen = if want_v6 { 128 } else { 32 };

    let mut ranked: Vec<(u8, u8, bool, u32, u32, RankedHostInterface)> = Vec::new();
    for iface in &snapshot.interfaces {
        if !is_interface_eligible(iface, policy)
            || !interface_supports_family(iface, norm_target, want_v6)
        {
            continue;
        }
        let iface_metric = if want_v6 {
            iface.ipv6_metric
        } else {
            iface.ipv4_metric
        };
        let best_specific = norm_target
            .filter(|_| !is_link_local_target)
            .and_then(|t| best_specific_for_iface(snapshot, iface, t, want_v6, max_plen, iface_metric));
        let best_default_metric = best_default_metric_for_iface(snapshot, &iface.name, want_v6);
        let sort_idx = if want_v6 && iface.ipv6_index != 0 {
            iface.ipv6_index
        } else if iface.index != 0 {
            iface.index
        } else {
            iface.ipv6_index
        };
        let (tier, neg_plen, not_on_link, metric, match_kind, prefix_len) =
            if let Some((plen, is_on_link, m, kind)) = best_specific {
                (0_u8, max_plen.saturating_sub(plen), !is_on_link, m, Some(kind), plen)
            } else if let Some(m) = best_default_metric {
                (1_u8, max_plen, true, m, Some(RouteMatchKind::DefaultRoute), 0)
            } else {
                (2_u8, max_plen, true, iface_metric, None, 0)
            };
        ranked.push((
            tier,
            neg_plen,
            not_on_link,
            metric,
            sort_idx,
            RankedHostInterface {
                interface_name: iface.name.clone(),
                index: iface.index,
                ipv6_index: iface.ipv6_index,
                kind: iface.kind,
                match_kind,
                prefix_len,
                metric,
            },
        ));
    }

    ranked.sort_by(|a, b| {
        a.0.cmp(&b.0)
            .then_with(|| a.1.cmp(&b.1))
            .then_with(|| a.2.cmp(&b.2))
            .then_with(|| a.3.cmp(&b.3))
            .then_with(|| a.4.cmp(&b.4))
            .then_with(|| a.5.interface_name.cmp(&b.5.interface_name))
    });
    ranked.into_iter().map(|entry| entry.5).collect()
}

fn find_interface_by_ipv6_scope(
    snapshot: &HostRoutingSnapshot,
    scope_id: u32,
) -> Option<&HostInterfaceRouteInfo> {
    snapshot
        .interfaces
        .iter()
        .find(|iface| iface.ipv6_index == scope_id)
        .or_else(|| {
            snapshot
                .interfaces
                .iter()
                .find(|iface| iface.ipv6_index == 0 && iface.index == scope_id)
        })
}

fn best_specific_link_local_route<'a>(
    snapshot: &'a HostRoutingSnapshot,
    target_v6: Ipv6Addr,
    policy: &RouteSelectionPolicy<'_>,
) -> Option<&'a HostInterfaceRouteInfo> {
    let mut best: Option<(&'a HostInterfaceRouteInfo, u8, u32)> = None;
    for route in &snapshot.routes {
        // Ignore default routes and generic fe80::/10../64 on-link entries present on every NIC;
        // only honor more-specific static link-local routes (e.g. /128 host routes).
        if route.is_default || route.prefix_len <= 64 || route.prefix_len > 128 {
            continue;
        }
        let IpAddr::V6(dest6) = normalize_ip_addr(route.destination) else {
            continue;
        };
        if !dest6.is_unicast_link_local()
            || !ip_in_prefix(IpAddr::V6(target_v6), IpAddr::V6(dest6), route.prefix_len)
        {
            continue;
        }
        let Some(iface) = find_route_interface(snapshot, route) else {
            continue;
        };
        if !is_interface_eligible(iface, policy) || iface.ipv6_index == 0 {
            continue;
        }
        let better = best.is_none_or(|(b_iface, b_plen, b_metric)| {
            route.prefix_len > b_plen
                || (route.prefix_len == b_plen && route.metric < b_metric)
                || (route.prefix_len == b_plen
                    && route.metric == b_metric
                    && iface.ipv6_index < b_iface.ipv6_index)
        });
        if better {
            best = Some((iface, route.prefix_len, route.metric));
        }
    }
    best.map(|(iface, _, _)| iface)
}

/// Resolves and validates an IPv6 link-local (`fe80::/10`) target's zone (`scope_id`) and egress interface.
///
/// - When `target.scope_id() != 0`: validates that the zone references an active, non-loopback,
///   non-tunnel, non-excluded interface (and matches `policy.explicit_bind_interface` if set),
///   failing closed on unknown/unavailable/excluded/mismatched zones.
/// - When `target.scope_id() == 0`: resolves `scope_id` from `explicit_bind_interface`, unique
///   eligible IPv6 interface, specific static link-local route (`> /64`), or default egress route
///   (IPv6 default first, then IPv4 default on an IPv6-capable interface), and returns an updated
///   `SocketAddrV6` with `set_scope_id(...)` populated.
///
/// # Errors
/// Returns [`LinkLocalZoneError`] fail-closed if the explicit zone is invalid/mismatched/excluded
/// or if an unscoped `fe80::/10` target has no unambiguous/selected IPv6 interface.
pub fn resolve_ipv6_link_local_zone(
    snapshot: &HostRoutingSnapshot,
    target: SocketAddrV6,
    policy: &RouteSelectionPolicy<'_>,
) -> Result<(SocketAddrV6, String), LinkLocalZoneError> {
    let norm_ip = normalize_ipv6_addr(*target.ip());
    let mut resolved_addr =
        SocketAddrV6::new(norm_ip, target.port(), target.flowinfo(), target.scope_id());

    if target.scope_id() != 0 {
        let scope_id = target.scope_id();
        let Some(iface) = find_interface_by_ipv6_scope(snapshot, scope_id) else {
            return Err(LinkLocalZoneError::UnknownZone(scope_id));
        };
        if !iface.is_up || iface.is_loopback || iface.is_tunnel {
            return Err(LinkLocalZoneError::UnavailableZone {
                scope_id,
                interface_name: iface.name.clone(),
            });
        }
        if is_interface_excluded(iface, policy) || !is_interface_allowed(iface, policy) {
            return Err(LinkLocalZoneError::ExcludedZone {
                scope_id,
                interface_name: iface.name.clone(),
            });
        }
        if let Some(explicit) = policy.explicit_bind_interface
            && !interface_matches_name(iface, explicit)
        {
            return Err(LinkLocalZoneError::BindInterfaceMismatch {
                expected_bind_interface: explicit.to_owned(),
                zone_interface: iface.name.clone(),
                scope_id,
            });
        }
        return Ok((resolved_addr, iface.name.clone()));
    }

    // `scope_id == 0`: auto-populate from explicit bindInterface, unique interface, or selected egress.
    if let Some(explicit) = policy.explicit_bind_interface {
        let Some(iface) = snapshot
            .interfaces
            .iter()
            .find(|iface| interface_matches_name(iface, explicit))
        else {
            return Err(LinkLocalZoneError::UnknownBindInterface(
                explicit.to_owned(),
            ));
        };
        if !iface.is_up || iface.is_loopback {
            return Err(LinkLocalZoneError::UnknownBindInterface(
                explicit.to_owned(),
            ));
        }
        if iface.ipv6_index == 0 {
            return Err(LinkLocalZoneError::MissingIpv6Index(iface.name.clone()));
        }
        resolved_addr.set_scope_id(iface.ipv6_index);
        return Ok((resolved_addr, iface.name.clone()));
    }

    let eligible: Vec<&HostInterfaceRouteInfo> = snapshot
        .interfaces
        .iter()
        .filter(|iface| {
            is_interface_eligible(iface, policy)
                && iface.ipv6_index != 0
                && iface.addresses.iter().any(|a| a.addr.is_ipv6())
        })
        .collect();

    if eligible.is_empty() {
        return Err(LinkLocalZoneError::NoEligibleInterface);
    }

    // 1. Unique eligible IPv6 interface.
    if let [only] = eligible.as_slice() {
        resolved_addr.set_scope_id(only.ipv6_index);
        return Ok((resolved_addr, only.name.clone()));
    }

    // 2. Specific static link-local host/sub-prefix route (> /64).
    if let Some(specific) = best_specific_link_local_route(snapshot, norm_ip, policy) {
        resolved_addr.set_scope_id(specific.ipv6_index);
        return Ok((resolved_addr, specific.name.clone()));
    }

    // 3. Selected egress via IPv6 default route, else IPv4 default route on an IPv6-capable NIC.
    if let Some(v6_def) = best_default_match_for_family(snapshot, true, policy)
        && v6_def.iface.ipv6_index != 0
        && eligible.iter().any(|e| e.name == v6_def.iface.name)
    {
        resolved_addr.set_scope_id(v6_def.iface.ipv6_index);
        return Ok((resolved_addr, v6_def.iface.name.clone()));
    }
    if let Some(v4_def) = best_default_match_for_family(snapshot, false, policy)
        && v4_def.iface.ipv6_index != 0
        && eligible.iter().any(|e| e.name == v4_def.iface.name)
    {
        resolved_addr.set_scope_id(v4_def.iface.ipv6_index);
        return Ok((resolved_addr, v4_def.iface.name.clone()));
    }

    // 4. If allowed_interfaces explicitly lists a single preferred interface order (e.g. networkSelection),
    // pick the first eligible interface matching the allowed priority list.
    if let Some(allowed) = policy.allowed_interfaces {
        for wanted in allowed {
            if let Some(iface) = eligible.iter().find(|i| interface_matches_name(i, wanted)) {
                resolved_addr.set_scope_id(iface.ipv6_index);
                return Ok((resolved_addr, iface.name.clone()));
            }
        }
    }

    Err(LinkLocalZoneError::AmbiguousZone)
}

/// Parses Linux `/proc/net/route` into normalized IPv4 [`HostRouteEntry`] rows (pure safe parser).
#[must_use]
pub fn parse_proc_net_route_v4(content: &str) -> Vec<HostRouteEntry> {
    const RTF_UP: u32 = 0x1;
    const RTF_GATEWAY: u32 = 0x2;
    const RTF_REJECT: u32 = 0x200;

    let mut out = Vec::new();
    for line in content.lines().skip(1) {
        let mut cols = line.split_whitespace();
        let (
            Some(iface),
            Some(dest_hex),
            Some(_gw_hex),
            Some(flags_hex),
            Some(_refcnt),
            Some(_use_cnt),
            Some(metric_str),
            Some(mask_hex),
        ) = (
            cols.next(),
            cols.next(),
            cols.next(),
            cols.next(),
            cols.next(),
            cols.next(),
            cols.next(),
            cols.next(),
        )
        else {
            continue;
        };
        let Ok(flags) = u32::from_str_radix(flags_hex, 16) else {
            continue;
        };
        if (flags & RTF_UP) == 0 || (flags & RTF_REJECT) != 0 {
            continue;
        }
        let Ok(dest_raw) = u32::from_str_radix(dest_hex, 16) else {
            continue;
        };
        let Ok(mask_raw) = u32::from_str_radix(mask_hex, 16) else {
            continue;
        };
        let dest_ip = Ipv4Addr::from(dest_raw.to_ne_bytes());
        let mask_ip = Ipv4Addr::from(mask_raw.to_ne_bytes());
        let mask_be = u32::from(mask_ip);
        if mask_be.leading_ones() + mask_be.trailing_zeros() != 32 {
            continue;
        }
        let prefix_len = u8::try_from(mask_be.leading_ones()).unwrap_or(32);
        let metric = metric_str.parse::<u32>().unwrap_or(u32::MAX);
        out.push(HostRouteEntry {
            destination: IpAddr::V4(dest_ip),
            prefix_len,
            interface_index: 0,
            interface_name: Some(iface.to_owned()),
            metric,
            is_on_link: (flags & RTF_GATEWAY) == 0,
            is_default: prefix_len == 0 && dest_ip.is_unspecified(),
        });
    }
    out
}

/// Parses Linux `/proc/net/ipv6_route` into normalized IPv6 [`HostRouteEntry`] rows (pure safe parser).
/// Excludes source-specific routes because `HostRouteEntry` cannot represent their source prefix.
#[must_use]
pub fn parse_proc_net_route_v6(content: &str) -> Vec<HostRouteEntry> {
    const RTF_UP: u32 = 0x1;
    const RTF_GATEWAY: u32 = 0x2;
    const RTF_REJECT: u32 = 0x200;

    let mut out = Vec::new();
    for line in content.lines() {
        let cols: Vec<&str> = line.split_whitespace().collect();
        let [dest_col, plen_col, _, "00", next_hop_col, metric_col, _, _, flags_col, iface, ..] =
            cols.as_slice()
        else {
            continue;
        };
        let Ok(flags) = u32::from_str_radix(flags_col, 16) else {
            continue;
        };
        if (flags & RTF_UP) == 0 || (flags & RTF_REJECT) != 0 {
            continue;
        }
        let Ok(dest_raw) = u128::from_str_radix(dest_col, 16) else {
            continue;
        };
        let Ok(prefix_len) = u8::from_str_radix(plen_col, 16) else {
            continue;
        };
        if prefix_len > 128 {
            continue;
        }
        let dest_ip = Ipv6Addr::from(dest_raw);
        let next_hop = u128::from_str_radix(next_hop_col, 16)
            .ok()
            .map_or(Ipv6Addr::UNSPECIFIED, Ipv6Addr::from);
        let metric = u32::from_str_radix(metric_col, 16).unwrap_or(u32::MAX);
        if iface.is_empty() {
            continue;
        }
        out.push(HostRouteEntry {
            destination: IpAddr::V6(dest_ip),
            prefix_len,
            interface_index: 0,
            interface_name: Some((*iface).to_owned()),
            metric,
            is_on_link: (flags & RTF_GATEWAY) == 0 && next_hop.is_unspecified(),
            is_default: prefix_len == 0 && dest_ip.is_unspecified(),
        });
    }
    out
}

/// Parses Linux/Android `/proc/net/if_inet6` into `(ifname, ifindex, addr, prefix_len)` tuples.
#[must_use]
pub fn parse_proc_net_if_inet6(content: &str) -> Vec<(String, u32, Ipv6Addr, u8)> {
    let mut out = Vec::new();
    for line in content.lines() {
        let cols: Vec<&str> = line.split_whitespace().collect();
        let [addr_col, ifindex_col, plen_col, _, _, iface, ..] = cols.as_slice() else {
            continue;
        };
        let Ok(addr_u128) = u128::from_str_radix(addr_col, 16) else {
            continue;
        };
        let Ok(ifindex) = u32::from_str_radix(ifindex_col, 16) else {
            continue;
        };
        let Ok(prefix_len) = u8::from_str_radix(plen_col, 16) else {
            continue;
        };
        if prefix_len > 128 || iface.is_empty() {
            continue;
        }
        out.push(((*iface).to_owned(), ifindex, Ipv6Addr::from(addr_u128), prefix_len));
    }
    out
}

/// Kernel ABI layout for BSD/Darwin `sysctl([CTL_NET, PF_ROUTE, 0, 0, NET_RT_DUMP, 0])` RIB messages.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct BsdRouteLayout {
    pub rt_msghdr_size: usize,
    pub sa_align: usize,
    pub af_inet6: u8,
    pub rtm_version: u8,
    pub is_darwin: bool,
}

impl BsdRouteLayout {
    /// Darwin (`macOS` / `iOS`) `rt_msghdr` layout (`sizeof(rt_msghdr) == 92`, 4-byte `SA_SIZE`).
    #[must_use]
    pub const fn darwin() -> Self {
        Self {
            rt_msghdr_size: 92,
            sa_align: 4,
            af_inet6: 30,
            rtm_version: 5,
            is_darwin: true,
        }
    }

    /// FreeBSD `rt_msghdr` layout (`sizeof(rt_msghdr) == 152` on 64-bit, `c_long` `SA_SIZE`).
    #[must_use]
    pub const fn freebsd(pointer_bytes: usize) -> Self {
        Self {
            rt_msghdr_size: if pointer_bytes >= 8 { 152 } else { 92 },
            sa_align: if pointer_bytes >= 8 { 8 } else { 4 },
            af_inet6: 28,
            rtm_version: 5,
            is_darwin: false,
        }
    }
}

fn bsd_roundup(sa_len: usize, align: usize) -> usize {
    let step = align.max(4);
    if sa_len == 0 {
        step
    } else {
        let rem = sa_len % step;
        if rem == 0 {
            sa_len
        } else {
            sa_len.saturating_add(step - rem)
        }
    }
}

fn parse_bsd_sockaddr_ip(sa: &[u8], af_inet6: u8) -> Option<IpAddr> {
    const AF_INET: u8 = 2;
    let sa_len = usize::from(*sa.first()?);
    if sa_len < 2 || sa.len() < sa_len {
        return None;
    }
    let family = *sa.get(1)?;
    if family == AF_INET && sa_len >= 8 {
        let octets: [u8; 4] = sa.get(4..8)?.try_into().ok()?;
        Some(IpAddr::V4(Ipv4Addr::from(octets)))
    } else if family == af_inet6 && sa_len >= 24 {
        let octets: [u8; 16] = sa.get(8..24)?.try_into().ok()?;
        Some(IpAddr::V6(normalize_ipv6_addr(Ipv6Addr::from(octets))))
    } else {
        None
    }
}

fn parse_bsd_netmask_prefix_len(sa: &[u8], is_ipv4: bool, af_inet6: u8) -> u8 {
    const AF_INET: u8 = 2;
    let Some(&raw_len) = sa.first() else {
        return 0;
    };
    let sa_len = usize::from(raw_len);
    if sa_len == 0 {
        return 0;
    }
    let usable = sa_len.min(sa.len());
    let Some(&family) = sa.get(1) else {
        return 0;
    };
    if usable < 2 {
        return 0;
    }
    if is_ipv4 && (family == AF_INET || family == 0) {
        let mut mask = [0_u8; 4];
        let copy_len = usable.saturating_sub(4).min(4);
        if copy_len > 0
            && let (Some(dst), Some(src)) = (mask.get_mut(..copy_len), sa.get(4..4 + copy_len))
        {
            dst.copy_from_slice(src);
        }
        u8::try_from(u32::from_be_bytes(mask).leading_ones()).unwrap_or(32)
    } else if !is_ipv4 && (family == af_inet6 || family == 0) {
        let mut mask = [0_u8; 16];
        let copy_len = usable.saturating_sub(8).min(16);
        if copy_len > 0
            && let (Some(dst), Some(src)) = (mask.get_mut(..copy_len), sa.get(8..8 + copy_len))
        {
            dst.copy_from_slice(src);
        }
        u8::try_from(u128::from_be_bytes(mask).leading_ones()).unwrap_or(128)
    } else if is_ipv4 {
        32
    } else {
        128
    }
}

fn parse_one_bsd_rt_msg(msg: &[u8], layout: BsdRouteLayout) -> Option<HostRouteEntry> {
    const RTF_UP: i32 = 0x1;
    const RTF_GATEWAY: i32 = 0x2;
    const RTF_HOST: i32 = 0x4;
    const RTF_REJECT: i32 = 0x8;
    const RTF_BLACKHOLE: i32 = 0x1000;
    const RTF_WASCLONED: i32 = 0x2_0000;
    const RTF_LOCAL: i32 = 0x20_0000;
    const RTF_BROADCAST: i32 = 0x40_0000;
    const RTF_MULTICAST: i32 = 0x80_0000;
    const RTF_IFSCOPE: i32 = 0x100_0000;
    const RTA_DST: i32 = 0x1;

    let hdr = msg.get(..layout.rt_msghdr_size)?;
    let &[_, _, version, _, if0, if1, _, _, fl0, fl1, fl2, fl3, ad0, ad1, ad2, ad3, ..] = hdr else {
        return None;
    };
    if version != layout.rtm_version {
        return None;
    }
    let if_index = u32::from(u16::from_ne_bytes([if0, if1]));
    let flags = i32::from_ne_bytes([fl0, fl1, fl2, fl3]);
    let addrs = i32::from_ne_bytes([ad0, ad1, ad2, ad3]);

    let skip_mask = RTF_REJECT | RTF_BLACKHOLE | RTF_LOCAL | RTF_BROADCAST | RTF_MULTICAST;
    if (flags & RTF_UP) == 0 || (flags & skip_mask) != 0 {
        return None;
    }
    if layout.is_darwin && (flags & RTF_WASCLONED) != 0 {
        return None;
    }
    if (addrs & RTA_DST) == 0 {
        return None;
    }

    let mut sa_off = layout.rt_msghdr_size;
    let mut dst_ip: Option<IpAddr> = None;
    let mut netmask_slice: Option<&[u8]> = None;

    for bit in 0_u32..3_u32 {
        if (addrs & (1_i32 << bit)) == 0 {
            continue;
        }
        let &raw_sa_len = msg.get(sa_off..).and_then(<[u8]>::first)?;
        let sa_len = usize::from(raw_sa_len);
        let step = bsd_roundup(sa_len, layout.sa_align);
        let end = sa_off.checked_add(step)?;
        if end > msg.len() {
            break;
        }
        let Some(slice) = msg.get(sa_off..sa_off.saturating_add(sa_len.min(step))) else {
            break;
        };
        if bit == 0 {
            dst_ip = parse_bsd_sockaddr_ip(slice, layout.af_inet6);
        } else if bit == 2 {
            netmask_slice = Some(slice);
        }
        sa_off = end;
    }

    let destination = dst_ip?;
    let is_v4 = destination.is_ipv4();
    let prefix_len = if (flags & RTF_HOST) != 0 {
        if is_v4 { 32 } else { 128 }
    } else if let Some(mask_sa) = netmask_slice {
        parse_bsd_netmask_prefix_len(mask_sa, is_v4, layout.af_inet6)
    } else if destination.is_unspecified() {
        0
    } else if is_v4 {
        32
    } else {
        128
    };

    // On Darwin, prefer unscoped global routes over RTF_IFSCOPE per-interface routes.
    let metric = if layout.is_darwin && (flags & RTF_IFSCOPE) != 0 {
        10_000
    } else {
        0
    };

    Some(HostRouteEntry {
        destination,
        prefix_len,
        interface_index: if_index,
        interface_name: None,
        metric,
        is_on_link: (flags & RTF_GATEWAY) == 0,
        is_default: prefix_len == 0 && destination.is_unspecified(),
    })
}

/// Parses a raw BSD/Darwin `NET_RT_DUMP` RIB byte buffer into normalized [`HostRouteEntry`] rows
/// using pure bounds-checked slice parsing (0 `unsafe`).
#[must_use]
pub fn parse_bsd_rt_dump(buf: &[u8], layout: BsdRouteLayout) -> Vec<HostRouteEntry> {
    let mut routes = Vec::new();
    let mut offset = 0_usize;
    let mut iterations = 0_usize;

    while offset.checked_add(layout.rt_msghdr_size).is_some_and(|end| end <= buf.len()) {
        iterations += 1;
        if iterations > 65_536 {
            break;
        }
        let Some(hdr) = buf.get(offset..offset + layout.rt_msghdr_size) else {
            break;
        };
        let &[len0, len1, ..] = hdr else {
            break;
        };
        let msglen = usize::from(u16::from_ne_bytes([len0, len1]));
        if msglen < layout.rt_msghdr_size {
            break;
        }
        let Some(msg_end) = offset.checked_add(msglen) else {
            break;
        };
        let Some(msg) = buf.get(offset..msg_end) else {
            break;
        };
        offset = msg_end;
        if let Some(entry) = parse_one_bsd_rt_msg(msg, layout) {
            routes.push(entry);
        }
    }

    routes
}

/// Queries the host OS for active interfaces (with on-link subnet prefixes) and the IPv4/IPv6
/// routing table.
///
/// # Errors
/// Returns an OS I/O error if interface enumeration fails.
pub fn query_host_routing_snapshot() -> io::Result<HostRoutingSnapshot> {
    #[cfg(windows)]
    {
        windows_routes::query_windows_routing_snapshot()
    }
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        linux_routes::query_linux_routing_snapshot()
    }
    #[cfg(any(target_os = "macos", target_os = "ios"))]
    {
        bsd_routes::query_darwin_routing_snapshot()
    }
    #[cfg(target_os = "freebsd")]
    {
        bsd_routes::query_freebsd_routing_snapshot()
    }
    #[cfg(not(any(
        windows,
        target_os = "linux",
        target_os = "android",
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd"
    )))]
    {
        Ok(HostRoutingSnapshot::default())
    }
}

#[cfg(windows)]
mod windows_routes {
    use std::collections::BTreeMap;
    use std::ffi::c_void;
    use std::io;
    use std::mem::{align_of, size_of};
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
    use std::ptr::{null, null_mut};

    use windows_sys::Win32::Foundation::{ERROR_BUFFER_OVERFLOW, NO_ERROR};
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        FreeMibTable, GAA_FLAG_INCLUDE_ALL_INTERFACES, GAA_FLAG_INCLUDE_PREFIX,
        GetAdaptersAddresses, GetIpForwardTable2, IP_ADAPTER_ADDRESSES_LH,
        IP_ADAPTER_UNICAST_ADDRESS_LH, MIB_IPFORWARD_ROW2, MIB_IPFORWARD_TABLE2,
    };
    use windows_sys::Win32::NetworkManagement::Ndis::NET_LUID_LH;
    use windows_sys::Win32::Networking::WinSock::{
        AF_INET, AF_INET6, AF_UNSPEC, SOCKADDR_IN, SOCKADDR_IN6, SOCKADDR_INET, SOCKET_ADDRESS,
    };

    use super::{HostInterfaceRouteInfo, HostPrefixAddress, HostRouteEntry, HostRoutingSnapshot};
    use crate::HostInterfaceKind;

    struct MibForwardTableGuard(*mut MIB_IPFORWARD_TABLE2);
    impl Drop for MibForwardTableGuard {
        fn drop(&mut self) {
            if !self.0.is_null() {
                // SAFETY: `self.0` was allocated by `GetIpForwardTable2` and is uniquely owned here.
                unsafe { FreeMibTable(self.0.cast::<c_void>()) };
            }
        }
    }

    fn luid_value(luid: NET_LUID_LH) -> u64 {
        // SAFETY: `NET_LUID_LH` is a C union over `Value: u64` and its 64-bit `Info` bitfield;
        // every initialized `NET_LUID_LH` has a valid `u64` representation in `Value`.
        unsafe { luid.Value }
    }

    fn in_buf(addr: usize, bytes: usize, start: usize, end: usize) -> bool {
        addr >= start && addr.checked_add(bytes).is_some_and(|last| last <= end)
    }

    /// Validates that `ptr` is non-null and wholly within `[start, end)`, then reads `T` unaligned.
    ///
    /// Windows `GetAdaptersAddresses` may pack adapter and unicast records inside a flat buffer
    /// without guaranteeing `align_of::<T>()` (8 bytes on 32-bit `i686` targets).
    ///
    /// # Safety
    /// `[start, end)` must delimit a live, zero-initialized allocation containing valid bit
    /// patterns for `T` at `ptr` whenever `ptr` lies in bounds.
    unsafe fn checked_buf_read_unaligned<T: Copy>(
        ptr: *const T,
        start: usize,
        end: usize,
    ) -> io::Result<T> {
        if ptr.is_null() || !in_buf(ptr.addr(), size_of::<T>(), start, end) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "Win32 adapter pointer outside buffer",
            ));
        }
        // SAFETY: Pointer is non-null and verified wholly within `[start, end)`, and
        // `read_unaligned` requires no alignment beyond byte addressability.
        Ok(unsafe { ptr.read_unaligned() })
    }

    fn fetch_adapters_buffer(flags: u32) -> io::Result<Vec<u64>> {
        const {
            assert!(align_of::<IP_ADAPTER_ADDRESSES_LH>() <= align_of::<u64>());
        }
        let mut bytes = 0_u32;
        // SAFETY: Sizing query passes null output buffer and valid writable `&raw mut bytes`.
        let first = unsafe {
            GetAdaptersAddresses(
                u32::from(AF_UNSPEC),
                flags,
                null(),
                null_mut(),
                &raw mut bytes,
            )
        };
        if first == NO_ERROR && bytes == 0 {
            return Ok(Vec::new());
        }
        if first != ERROR_BUFFER_OVERFLOW && first != NO_ERROR {
            return Err(io::Error::from_raw_os_error(first.cast_signed()));
        }
        for _ in 0..4 {
            if bytes == 0 {
                return Ok(Vec::new());
            }
            if bytes > 16 * 1024 * 1024 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "adapter inventory exceeds 16MiB cap",
                ));
            }
            let mut storage = vec![0_u64; (bytes as usize).div_ceil(size_of::<u64>())];
            let mut actual = bytes;
            // SAFETY: `storage` is zero-initialized, 8-byte aligned (>= align of
            // `IP_ADAPTER_ADDRESSES_LH`), and at least `actual` bytes long.
            let code = unsafe {
                GetAdaptersAddresses(
                    u32::from(AF_UNSPEC),
                    flags,
                    null(),
                    storage.as_mut_ptr().cast::<IP_ADAPTER_ADDRESSES_LH>(),
                    &raw mut actual,
                )
            };
            if code == ERROR_BUFFER_OVERFLOW {
                bytes = actual;
                continue;
            }
            if code != NO_ERROR {
                return Err(io::Error::from_raw_os_error(code.cast_signed()));
            }
            return Ok(storage);
        }
        Err(io::Error::other("adapter inventory changed during retries"))
    }

    fn cstr_bounded(ptr: *const u8, start: usize, end: usize) -> String {
        if ptr.is_null() || !in_buf(ptr.addr(), 1, start, end) {
            return String::new();
        }
        let max_len = (end - ptr.addr()).min(4096);
        // SAFETY: `ptr` lies within `[start, end)` with at least `max_len` initialized bytes.
        let raw = unsafe { std::slice::from_raw_parts(ptr, max_len) };
        let len = raw.iter().position(|&b| b == 0).unwrap_or(raw.len());
        String::from_utf8_lossy(raw.get(..len).unwrap_or_default()).into_owned()
    }

    fn wstr_bounded(ptr: *const u16, start: usize, end: usize) -> String {
        if ptr.is_null() || !ptr.is_aligned() || !in_buf(ptr.addr(), size_of::<u16>(), start, end) {
            return String::new();
        }
        let max_units = ((end - ptr.addr()) / size_of::<u16>()).min(4096);
        // SAFETY: `ptr` is non-null, aligned for `u16`, and has `max_units` initialized elements.
        let raw = unsafe { std::slice::from_raw_parts(ptr, max_units) };
        let len = raw.iter().position(|&u| u == 0).unwrap_or(raw.len());
        String::from_utf16_lossy(raw.get(..len).unwrap_or_default())
    }

    fn ip_from_socket_address(address: &SOCKET_ADDRESS, start: usize, end: usize) -> Option<IpAddr> {
        let ptr = address.lpSockaddr.cast_const();
        if ptr.is_null() {
            return None;
        }
        let sa_len = usize::try_from(address.iSockaddrLength).unwrap_or(0);
        if sa_len < size_of::<u16>() || !in_buf(ptr.addr(), sa_len, start, end) {
            return None;
        }
        // SAFETY: `ptr` has at least `sa_len >= 2` readable bytes inside `[start, end)`.
        let family = unsafe { std::ptr::read_unaligned(ptr.cast::<u16>()) };
        match family {
            AF_INET if sa_len >= size_of::<SOCKADDR_IN>() => {
                // SAFETY: Verified `sa_len >= size_of::<SOCKADDR_IN>()` inside `[start, end)`.
                let ipv4 = unsafe { std::ptr::read_unaligned(ptr.cast::<SOCKADDR_IN>()) };
                // SAFETY: `S_un_b` reads the 4-byte IPv4 octets from initialized `IN_ADDR`.
                let octets = unsafe { ipv4.sin_addr.S_un.S_un_b };
                Some(IpAddr::V4(Ipv4Addr::new(
                    octets.s_b1,
                    octets.s_b2,
                    octets.s_b3,
                    octets.s_b4,
                )))
            }
            AF_INET6 if sa_len >= size_of::<SOCKADDR_IN6>() => {
                // SAFETY: Verified `sa_len >= size_of::<SOCKADDR_IN6>()` inside `[start, end)`.
                let ipv6 = unsafe { std::ptr::read_unaligned(ptr.cast::<SOCKADDR_IN6>()) };
                // SAFETY: `sin6_addr.u.Byte` reads the 16-byte IPv6 octets.
                let bytes = unsafe { ipv6.sin6_addr.u.Byte };
                Some(IpAddr::V6(Ipv6Addr::from(bytes)))
            }
            _ => None,
        }
    }

    fn ip_from_sockaddr_inet(addr: &SOCKADDR_INET) -> Option<IpAddr> {
        // SAFETY: `si_family` discriminates the active union member of `SOCKADDR_INET`.
        let family = unsafe { addr.si_family };
        match family {
            AF_INET => {
                // SAFETY: `si_family == AF_INET` selects `addr.Ipv4`.
                let octets = unsafe { addr.Ipv4.sin_addr.S_un.S_un_b };
                Some(IpAddr::V4(Ipv4Addr::new(
                    octets.s_b1,
                    octets.s_b2,
                    octets.s_b3,
                    octets.s_b4,
                )))
            }
            AF_INET6 => {
                // SAFETY: `si_family == AF_INET6` selects `addr.Ipv6`.
                let bytes = unsafe { addr.Ipv6.sin6_addr.u.Byte };
                Some(IpAddr::V6(Ipv6Addr::from(bytes)))
            }
            _ => None,
        }
    }

    struct AdapterMeta {
        name: String,
        ipv4_metric: u32,
        ipv6_metric: u32,
    }

    fn collect_windows_interfaces(
    ) -> io::Result<(Vec<HostInterfaceRouteInfo>, BTreeMap<u64, AdapterMeta>)> {
        let flags = GAA_FLAG_INCLUDE_PREFIX | GAA_FLAG_INCLUDE_ALL_INTERFACES;
        let storage = fetch_adapters_buffer(flags)?;
        let mut interfaces = Vec::new();
        let mut by_luid = BTreeMap::new();
        if storage.is_empty() {
            return Ok((interfaces, by_luid));
        }
        let start = storage.as_ptr().addr();
        let end = start + size_of_val(storage.as_slice());
        let mut adapter = storage.as_ptr().cast::<IP_ADAPTER_ADDRESSES_LH>();
        let mut adapter_count = 0_usize;
        while !adapter.is_null() {
            adapter_count += 1;
            if adapter_count > 4096 {
                return Err(io::Error::other("adapter linked-list safety cap exceeded"));
            }
            // SAFETY: `storage` backing `[start, end)` is live and zero-initialized.
            let row =
                unsafe { checked_buf_read_unaligned::<IP_ADAPTER_ADDRESSES_LH>(adapter, start, end) }?;
            let luid = luid_value(row.Luid);
            let mut addresses = Vec::new();
            let mut unicast = row.FirstUnicastAddress.cast_const();
            let mut unicast_count = 0_usize;
            while !unicast.is_null() {
                unicast_count += 1;
                if unicast_count > 4096 {
                    return Err(io::Error::other("unicast linked-list safety cap exceeded"));
                }
                // SAFETY: `storage` backing `[start, end)` is live and zero-initialized.
                let item = unsafe {
                    checked_buf_read_unaligned::<IP_ADAPTER_UNICAST_ADDRESS_LH>(unicast, start, end)
                }?;
                if let Some(ip) = ip_from_socket_address(&item.Address, start, end) {
                    let keep = match ip {
                        IpAddr::V4(v4) => !v4.is_unspecified() && !v4.is_multicast(),
                        IpAddr::V6(v6) => !v6.is_unspecified() && !v6.is_multicast(),
                    };
                    if keep {
                        let max_plen = if ip.is_ipv4() { 32 } else { 128 };
                        let prefix_len = item.OnLinkPrefixLength.min(max_plen);
                        addresses.push(HostPrefixAddress {
                            addr: ip,
                            prefix_len,
                        });
                    }
                }
                unicast = item.Next.cast_const();
            }
            let name = cstr_bounded(row.AdapterName, start, end);
            let friendly = wstr_bounded(row.FriendlyName, start, end);
            let description = wstr_bounded(row.Description, start, end);
            let is_tunnel = row.IfType == 53
                || row.IfType == 131
                || name.starts_with("WeneedTcp-")
                || friendly.starts_with("WeneedTcp-")
                || description.to_ascii_lowercase().contains("wintun");
            let kind = match row.IfType {
                6 => HostInterfaceKind::Ethernet,
                71 => HostInterfaceKind::Wifi,
                243 | 244 => HostInterfaceKind::Cellular,
                _ => HostInterfaceKind::Other,
            };
            // SAFETY: `Anonymous1.Anonymous.IfIndex` is populated by `GetAdaptersAddresses`.
            let if_index = unsafe { row.Anonymous1.Anonymous.IfIndex };
            by_luid.insert(
                luid,
                AdapterMeta {
                    name: name.clone(),
                    ipv4_metric: row.Ipv4Metric,
                    ipv6_metric: row.Ipv6Metric,
                },
            );
            interfaces.push(HostInterfaceRouteInfo {
                index: if_index,
                ipv6_index: row.Ipv6IfIndex,
                name,
                friendly_name: (!friendly.is_empty()).then_some(friendly),
                is_up: row.OperStatus == 1,
                is_loopback: row.IfType == 24,
                is_tunnel,
                kind,
                ipv4_metric: row.Ipv4Metric,
                ipv6_metric: row.Ipv6Metric,
                addresses,
            });
            adapter = row.Next.cast_const();
        }
        Ok((interfaces, by_luid))
    }

    pub(super) fn query_windows_routing_snapshot() -> io::Result<HostRoutingSnapshot> {
        let (interfaces, by_luid) = collect_windows_interfaces()?;
        let mut routes = Vec::new();
        let mut table = null_mut();
        // SAFETY: `&raw mut table` is valid writable storage for `GetIpForwardTable2`.
        let code = unsafe { GetIpForwardTable2(AF_UNSPEC, &raw mut table) };
        if code == NO_ERROR && !table.is_null() {
            let _guard = MibForwardTableGuard(table);
            // SAFETY: `table` is non-null, Windows-allocated `MIB_IPFORWARD_TABLE2`, kept live by `_guard`.
            let count = unsafe { (*table).NumEntries as usize };
            if count > 65_536 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("implausible Windows route count {count}"),
                ));
            }
            // SAFETY: `GetIpForwardTable2` allocates `count` contiguous `MIB_IPFORWARD_ROW2` rows
            // starting at `Table`; `&raw const (*table).Table` avoids creating a 1-element array ref,
            // and `_guard` keeps `table` live for the slice's lifetime.
            let rows = unsafe {
                let rows_ptr = (&raw const (*table).Table).cast::<MIB_IPFORWARD_ROW2>();
                std::slice::from_raw_parts(rows_ptr, count)
            };
            for row in rows {
                if row.Loopback {
                    continue;
                }
                let Some(destination) = ip_from_sockaddr_inet(&row.DestinationPrefix.Prefix) else {
                    continue;
                };
                let max_plen = if destination.is_ipv4() { 32 } else { 128 };
                let prefix_len = row.DestinationPrefix.PrefixLength;
                if prefix_len > max_plen {
                    continue;
                }
                let next_hop = ip_from_sockaddr_inet(&row.NextHop);
                let is_on_link = next_hop.is_none_or(|ip| ip.is_unspecified());
                let luid = luid_value(row.InterfaceLuid);
                let (interface_name, iface_metric) = by_luid.get(&luid).map_or((None, 0_u32), |meta| {
                    let base = if destination.is_ipv6() {
                        meta.ipv6_metric
                    } else {
                        meta.ipv4_metric
                    };
                    (Some(meta.name.clone()), base)
                });
                routes.push(HostRouteEntry {
                    destination,
                    prefix_len,
                    interface_index: row.InterfaceIndex,
                    interface_name,
                    metric: iface_metric.saturating_add(row.Metric),
                    is_on_link,
                    is_default: prefix_len == 0 && destination.is_unspecified(),
                });
            }
        }
        Ok(HostRoutingSnapshot {
            interfaces, routes, ..HostRoutingSnapshot::default()
        })
    }
}

#[cfg(any(target_os = "linux", target_os = "android"))]
mod linux_routes {
    use std::collections::BTreeMap;
    use std::io;
    use std::net::IpAddr;

    use super::{
        HostInterfaceRouteInfo, HostPrefixAddress, HostRoutingSnapshot, parse_proc_net_if_inet6,
        parse_proc_net_route_v4, parse_proc_net_route_v6,
    };

    fn read_proc_net_file(thread_path: &str, fallback_path: &str) -> Option<String> {
        match std::fs::read_to_string(thread_path) {
            Ok(text) => Some(text),
            Err(err) if err.kind() == io::ErrorKind::NotFound => {
                std::fs::read_to_string(fallback_path).ok()
            }
            Err(_) => None,
        }
    }

    fn synthesize_linux_iface(name: &str, index_hint: u32) -> HostInterfaceRouteInfo {
        let index = if index_hint != 0 {
            index_hint
        } else {
            crate::linux::if_name_to_index(name).unwrap_or(0)
        };
        let flags = crate::linux::get_if_flags(name)
            .ok()
            .map_or(crate::linux::IFF_UP, |f| u32::from(f.cast_unsigned()));
        let (is_tunnel, kind) =
            crate::classify_unix_interface(name, flags, crate::linux::IFF_POINTOPOINT);
        HostInterfaceRouteInfo {
            index,
            ipv6_index: index,
            name: name.to_owned(),
            friendly_name: None,
            is_up: (flags & crate::linux::IFF_UP) != 0,
            is_loopback: (flags & crate::linux::IFF_LOOPBACK) != 0,
            is_tunnel,
            kind,
            ipv4_metric: 0,
            ipv6_metric: 0,
            addresses: Vec::new(),
        }
    }

    pub(super) fn query_linux_routing_snapshot() -> io::Result<HostRoutingSnapshot> {
        let raw_ifaces = crate::linux::query_linux_interfaces()?;
        let mut by_name: BTreeMap<String, HostInterfaceRouteInfo> = BTreeMap::new();

        for iface in raw_ifaces {
            let (is_tunnel, kind) =
                crate::classify_unix_interface(&iface.name, iface.flags, crate::linux::IFF_POINTOPOINT);
            let is_up = iface.is_up();
            let is_loopback = iface.is_loopback();
            let addresses = iface
                .addresses
                .into_iter()
                .map(|a| HostPrefixAddress {
                    addr: a.addr,
                    prefix_len: a.prefix_len,
                })
                .collect();
            by_name.insert(
                iface.name.clone(),
                HostInterfaceRouteInfo {
                    index: iface.index,
                    ipv6_index: iface.index,
                    name: iface.name,
                    friendly_name: None,
                    is_up,
                    is_loopback,
                    is_tunnel,
                    kind,
                    ipv4_metric: 0,
                    ipv6_metric: 0,
                    addresses,
                },
            );
        }

        if let Some(if_inet6) =
            read_proc_net_file("/proc/thread-self/net/if_inet6", "/proc/net/if_inet6")
        {
            for (name, ifindex, addr6, prefix_len) in parse_proc_net_if_inet6(&if_inet6) {
                let entry = by_name
                    .entry(name.clone())
                    .or_insert_with(|| synthesize_linux_iface(&name, ifindex));
                if entry.index == 0 {
                    entry.index = ifindex;
                }
                if entry.ipv6_index == 0 {
                    entry.ipv6_index = ifindex;
                }
                let ip = IpAddr::V6(addr6);
                if !entry
                    .addresses
                    .iter()
                    .any(|a| a.addr == ip && a.prefix_len == prefix_len)
                {
                    entry.addresses.push(HostPrefixAddress {
                        addr: ip,
                        prefix_len,
                    });
                }
            }
        }

        let v4 = read_proc_net_file("/proc/thread-self/net/route", "/proc/net/route");
        let v6 = read_proc_net_file("/proc/thread-self/net/ipv6_route", "/proc/net/ipv6_route");
        let mut routes = Vec::new();
        if let Some(text) = &v4 {
            routes.extend(parse_proc_net_route_v4(text));
        }
        if let Some(text) = &v6 {
            routes.extend(parse_proc_net_route_v6(text));
        }

        for route in &mut routes {
            let Some(ref name) = route.interface_name else {
                continue;
            };
            let entry = by_name
                .entry(name.clone())
                .or_insert_with(|| synthesize_linux_iface(name, 0));
            route.interface_index = entry.index;
        }

        let mut interfaces: Vec<HostInterfaceRouteInfo> = by_name.into_values().collect();
        interfaces.sort_by(|a, b| a.index.cmp(&b.index).then_with(|| a.name.cmp(&b.name)));
        Ok(HostRoutingSnapshot {
            interfaces,
            routes,
            // A readable empty table still disproves a route inferred from an address.
            routes_define_on_link: [v4.is_some(), v6.is_some()]
                .map(|read| cfg!(target_os = "linux") && read),
        })
    }
}

#[cfg(any(target_os = "macos", target_os = "ios", target_os = "freebsd"))]
mod bsd_routes {
    use std::collections::BTreeMap;
    use std::ffi::{c_int, c_uint, c_void};
    use std::io;

    use super::{
        BsdRouteLayout, HostInterfaceRouteInfo, HostPrefixAddress, HostRouteEntry,
        HostRoutingSnapshot, normalize_ip_addr, parse_bsd_rt_dump,
    };

    const CTL_NET: c_int = 4;
    const PF_ROUTE: c_int = 17;
    const NET_RT_DUMP: c_int = 1;
    const MAX_RIB_BYTES: usize = 16 * 1024 * 1024;
    const ENOMEM: i32 = 12;

    unsafe extern "C" {
        fn sysctl(
            name: *const c_int,
            namelen: c_uint,
            oldp: *mut c_void,
            oldlenp: *mut usize,
            newp: *const c_void,
            newlen: usize,
        ) -> c_int;
    }

    fn fetch_bsd_rt_dump() -> io::Result<Vec<u8>> {
        let mib: [c_int; 6] = [CTL_NET, PF_ROUTE, 0, 0, NET_RT_DUMP, 0];
        let mib_len = u32::try_from(mib.len()).unwrap_or(6);
        for _ in 0..4 {
            let mut needed: usize = 0;
            // SAFETY: Sizing query passes null `oldp` and valid writable `&raw mut needed`; `mib` has `mib_len` elements.
            if unsafe {
                sysctl(
                    mib.as_ptr(),
                    mib_len,
                    std::ptr::null_mut(),
                    &raw mut needed,
                    std::ptr::null(),
                    0,
                )
            } != 0
            {
                return Err(io::Error::last_os_error());
            }
            if needed == 0 {
                return Ok(Vec::new());
            }
            if needed > MAX_RIB_BYTES {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("BSD routing table dump exceeds 16MiB cap ({needed} bytes)"),
                ));
            }
            let mut buf = vec![0_u8; needed];
            let mut actual = needed;
            // SAFETY: `buf` provides `actual` writable bytes and `mib` has `mib_len` elements.
            let rc = unsafe {
                sysctl(
                    mib.as_ptr(),
                    mib_len,
                    buf.as_mut_ptr().cast::<c_void>(),
                    &raw mut actual,
                    std::ptr::null(),
                    0,
                )
            };
            if rc == 0 {
                buf.truncate(actual.min(buf.len()));
                return Ok(buf);
            }
            let err = io::Error::last_os_error();
            if err.raw_os_error() == Some(ENOMEM) {
                continue;
            }
            return Err(err);
        }
        Err(io::Error::other("BSD routing table changed during retries"))
    }

    fn attach_interface_names(
        interfaces: &[HostInterfaceRouteInfo],
        routes: &mut [HostRouteEntry],
    ) {
        let by_idx: BTreeMap<u32, &str> = interfaces
            .iter()
            .filter(|i| i.index != 0)
            .map(|i| (i.index, i.name.as_str()))
            .collect();
        for route in routes {
            if route.interface_name.is_none()
                && let Some(&name) = by_idx.get(&route.interface_index)
            {
                route.interface_name = Some(name.to_owned());
            }
        }
    }

    #[cfg(any(target_os = "macos", target_os = "ios"))]
    pub(super) fn query_darwin_routing_snapshot() -> io::Result<HostRoutingSnapshot> {
        let raw_ifaces = crate::darwin::query_darwin_interfaces()?;
        let interfaces: Vec<HostInterfaceRouteInfo> = raw_ifaces
            .into_iter()
            .map(|iface| {
                let (is_tunnel, kind) = crate::classify_unix_interface(
                    &iface.name,
                    iface.flags,
                    crate::darwin::IFF_POINTOPOINT,
                );
                let is_up = iface.is_up();
                let is_loopback = (iface.flags & crate::darwin::IFF_LOOPBACK) != 0;
                let addresses = iface
                    .addresses
                    .into_iter()
                    .map(|a| HostPrefixAddress {
                        addr: normalize_ip_addr(a.addr),
                        prefix_len: a.prefix_len,
                    })
                    .collect();
                HostInterfaceRouteInfo {
                    index: iface.index,
                    ipv6_index: iface.index,
                    name: iface.name,
                    friendly_name: None,
                    is_up,
                    is_loopback,
                    is_tunnel,
                    kind,
                    ipv4_metric: 0,
                    ipv6_metric: 0,
                    addresses,
                }
            })
            .collect();
        let mut routes = fetch_bsd_rt_dump()
            .map_or_default(|buf| parse_bsd_rt_dump(&buf, BsdRouteLayout::darwin()));
        attach_interface_names(&interfaces, &mut routes);
        Ok(HostRoutingSnapshot {
            interfaces, routes, ..HostRoutingSnapshot::default()
        })
    }

    #[cfg(target_os = "freebsd")]
    pub(super) fn query_freebsd_routing_snapshot() -> io::Result<HostRoutingSnapshot> {
        let raw_ifaces = crate::freebsd::query_freebsd_interfaces()?;
        let interfaces: Vec<HostInterfaceRouteInfo> = raw_ifaces
            .into_iter()
            .map(|iface| {
                let (is_tunnel, kind) = crate::classify_unix_interface(
                    &iface.name,
                    iface.flags,
                    crate::freebsd::IFF_POINTOPOINT,
                );
                let is_up = iface.is_up();
                let is_loopback = (iface.flags & crate::freebsd::IFF_LOOPBACK) != 0;
                let addresses = iface
                    .addresses
                    .into_iter()
                    .map(|a| HostPrefixAddress {
                        addr: normalize_ip_addr(a.addr),
                        prefix_len: a.prefix_len,
                    })
                    .collect();
                HostInterfaceRouteInfo {
                    index: iface.index,
                    ipv6_index: iface.index,
                    name: iface.name,
                    friendly_name: None,
                    is_up,
                    is_loopback,
                    is_tunnel,
                    kind,
                    ipv4_metric: 0,
                    ipv6_metric: 0,
                    addresses,
                }
            })
            .collect();
        let mut routes = fetch_bsd_rt_dump().map_or_default(|buf| {
            parse_bsd_rt_dump(
                &buf,
                BsdRouteLayout::freebsd(std::mem::size_of::<std::ffi::c_long>()),
            )
        });
        attach_interface_names(&interfaces, &mut routes);
        Ok(HostRoutingSnapshot {
            interfaces, routes, ..HostRoutingSnapshot::default()
        })
    }
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddrV6};

    use super::*;

    fn mk_iface(
        index: u32,
        name: &str,
        kind: HostInterfaceKind,
        is_tunnel: bool,
        metric: u32,
        addrs: Vec<(IpAddr, u8)>,
    ) -> HostInterfaceRouteInfo {
        HostInterfaceRouteInfo {
            index,
            ipv6_index: index,
            name: name.to_owned(),
            friendly_name: None,
            is_up: true,
            is_loopback: false,
            is_tunnel,
            kind,
            ipv4_metric: metric,
            ipv6_metric: metric,
            addresses: addrs
                .into_iter()
                .map(|(addr, prefix_len)| HostPrefixAddress { addr, prefix_len })
                .collect(),
        }
    }

    #[test]
    fn on_link_direct_subnet_prefers_non_default_nic() {
        let snapshot = HostRoutingSnapshot {
            routes_define_on_link: [false; 2],
            interfaces: vec![
                mk_iface(
                    2,
                    "eth0",
                    HostInterfaceKind::Ethernet,
                    false,
                    10,
                    vec![(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 10)), 24)],
                ),
                mk_iface(
                    3,
                    "eth1",
                    HostInterfaceKind::Ethernet,
                    false,
                    50,
                    vec![(IpAddr::V4(Ipv4Addr::new(10, 50, 0, 2)), 24)],
                ),
            ],
            routes: vec![HostRouteEntry {
                destination: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
                prefix_len: 0,
                interface_index: 2,
                interface_name: Some("eth0".to_owned()),
                metric: 10,
                is_on_link: false,
                is_default: true,
            }],
        };

        // Target on eth1's directly connected 10.50.0.0/24 hits eth1, NOT default eth0.
        let res = select_host_route_for_ip(
            &snapshot,
            Some(IpAddr::V4(Ipv4Addr::new(10, 50, 0, 99))),
            false,
            &RouteSelectionPolicy::default(),
        );
        assert_eq!(
            res,
            RouteSelectionOutcome::Selected {
                interface_name: "eth1".to_owned(),
                interface_index: 3,
                ipv6_index: 3,
                match_kind: RouteMatchKind::OnLinkPrefix,
                prefix_len: 24,
                metric: 50,
            }
        );

        // Only fall back to interface prefixes for the family whose table was unreadable.
        let mut linux = snapshot.clone();
        linux.interfaces[0].addresses.push(HostPrefixAddress {
            addr: "2001:db8:1::2".parse().unwrap(),
            prefix_len: 64,
        });
        linux.interfaces[1].addresses.push(HostPrefixAddress {
            addr: "2001:db8:2::2".parse().unwrap(),
            prefix_len: 64,
        });
        let policy = RouteSelectionPolicy::default();
        for available in [[false, false], [true, false], [false, true], [true, true]] {
            linux.routes_define_on_link = available;
            for (family, (addr, default)) in [
                ("10.50.0.99", "0.0.0.0"),
                ("2001:db8:2::99", "::"),
            ].into_iter().enumerate() {
                let target = Some(addr.parse().unwrap());
                let is_v6 = family == 1;
                let expected = if available[family] { "eth0" } else { "eth1" };
                let mut fixture = linux.clone();
                fixture.routes[0].destination = default.parse().unwrap();
                assert!(matches!(
                    select_host_route_for_ip(&fixture, target, is_v6, &policy),
                    RouteSelectionOutcome::Selected { interface_name, .. } if interface_name == expected
                ));
                assert_eq!(
                    rank_interfaces_for_target(&fixture, target, is_v6, &policy)[0].interface_name,
                    expected
                );
            }
        }

        // Public target falls back to default route eth0.
        let pub_res = select_host_route_for_ip(
            &snapshot,
            Some(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1))),
            false,
            &RouteSelectionPolicy::default(),
        );
        assert_eq!(
            pub_res,
            RouteSelectionOutcome::Selected {
                interface_name: "eth0".to_owned(),
                interface_index: 2,
                ipv6_index: 2,
                match_kind: RouteMatchKind::DefaultRoute,
                prefix_len: 0,
                metric: 10,
            }
        );

        // Host's own IP on active non-TUN interface is exempt.
        assert_eq!(
            select_host_route_for_ip(
                &snapshot,
                Some(IpAddr::V4(Ipv4Addr::new(10, 50, 0, 2))),
                false,
                &RouteSelectionPolicy::default(),
            ),
            RouteSelectionOutcome::ExemptLocal
        );
    }

    fn mk_route(
        destination: IpAddr,
        prefix_len: u8,
        interface_index: u32,
        interface_name: &str,
        metric: u32,
        is_on_link: bool,
    ) -> HostRouteEntry {
        HostRouteEntry {
            destination,
            prefix_len,
            interface_index,
            interface_name: Some(interface_name.to_owned()),
            metric,
            is_on_link,
            is_default: prefix_len == 0 && destination.is_unspecified(),
        }
    }

    #[test]
    fn static_route_lpm_beats_shorter_prefix_and_default_while_skipping_tun_and_excluded() {
        let snapshot = HostRoutingSnapshot {
            routes_define_on_link: [false; 2],
            interfaces: vec![
                mk_iface(2, "eth0", HostInterfaceKind::Ethernet, false, 10, vec![(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 10)), 24)]),
                mk_iface(3, "eth1", HostInterfaceKind::Ethernet, false, 20, vec![(IpAddr::V4(Ipv4Addr::new(192, 168, 2, 10)), 24)]),
                mk_iface(4, "eth2", HostInterfaceKind::Ethernet, false, 30, vec![(IpAddr::V4(Ipv4Addr::new(192, 168, 3, 10)), 24)]),
                mk_iface(9, "tun0", HostInterfaceKind::Other, true, 1, vec![(IpAddr::V4(Ipv4Addr::new(172, 19, 0, 1)), 30)]),
            ],
            routes: vec![
                mk_route(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0, 2, "eth0", 10, false),
                mk_route(IpAddr::V4(Ipv4Addr::new(10, 20, 0, 0)), 16, 3, "eth1", 15, false),
                mk_route(IpAddr::V4(Ipv4Addr::new(10, 20, 30, 0)), 24, 4, "eth2", 50, false),
                // Longer /28 and split-default 0.0.0.0/1 on TUN MUST be skipped.
                mk_route(IpAddr::V4(Ipv4Addr::new(10, 20, 30, 0)), 28, 9, "tun0", 1, false),
                mk_route(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 1, 9, "tun0", 1, false),
            ],
        };

        let res = select_host_route_for_ip(
            &snapshot,
            Some(IpAddr::V4(Ipv4Addr::new(10, 20, 30, 5))),
            false,
            &RouteSelectionPolicy::default(),
        );
        assert_eq!(
            res,
            RouteSelectionOutcome::Selected {
                interface_name: "eth2".to_owned(),
                interface_index: 4,
                ipv6_index: 4,
                match_kind: RouteMatchKind::StaticRoute,
                prefix_len: 24,
                metric: 50,
            }
        );

        let excluded = [Box::from("eth2")];
        let res_ex = select_host_route_for_ip(
            &snapshot,
            Some(IpAddr::V4(Ipv4Addr::new(10, 20, 30, 5))),
            false,
            &RouteSelectionPolicy {
                excluded_ifnames: &excluded,
                ..RouteSelectionPolicy::default()
            },
        );
        assert_eq!(
            res_ex,
            RouteSelectionOutcome::Selected {
                interface_name: "eth1".to_owned(),
                interface_index: 3,
                ipv6_index: 3,
                match_kind: RouteMatchKind::StaticRoute,
                prefix_len: 16,
                metric: 15,
            }
        );

        let pub_res = select_host_route_for_ip(
            &snapshot,
            Some(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8))),
            false,
            &RouteSelectionPolicy::default(),
        );
        assert_eq!(
            pub_res,
            RouteSelectionOutcome::Selected {
                interface_name: "eth0".to_owned(),
                interface_index: 2,
                ipv6_index: 2,
                match_kind: RouteMatchKind::DefaultRoute,
                prefix_len: 0,
                metric: 10,
            }
        );
    }

    #[test]
    fn ipv6_link_local_zone_auto_binds_and_rejects_wrong_or_excluded_explicit_zones() {
        let ll_unscoped = SocketAddrV6::new("fe80::1234".parse().unwrap(), 443, 0, 0);
        let single_snapshot = HostRoutingSnapshot {
            routes_define_on_link: [false; 2],
            interfaces: vec![
                mk_iface(7, "eth0", HostInterfaceKind::Ethernet, false, 10, vec![(IpAddr::V6("fe80::1".parse().unwrap()), 64)]),
                mk_iface(9, "tun0", HostInterfaceKind::Other, true, 1, vec![(IpAddr::V6("fe80::9".parse().unwrap()), 64)]),
            ],
            routes: Vec::new(),
        };
        let (resolved, ifname) = resolve_ipv6_link_local_zone(
            &single_snapshot,
            ll_unscoped,
            &RouteSelectionPolicy::default(),
        )
        .expect("unique IPv6 NIC must auto-populate scope_id");
        assert_eq!((resolved.scope_id(), ifname.as_str()), (7, "eth0"));

        let mut multi_snapshot = HostRoutingSnapshot {
            routes_define_on_link: [false; 2],
            interfaces: vec![
                mk_iface(7, "eth0", HostInterfaceKind::Ethernet, false, 10, vec![(IpAddr::V6("fe80::1".parse().unwrap()), 64)]),
                mk_iface(12, "wlan0", HostInterfaceKind::Wifi, false, 20, vec![(IpAddr::V6("fe80::2".parse().unwrap()), 64)]),
            ],
            routes: vec![mk_route(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0, 12, "wlan0", 20, false)],
        };
        let (resolved_def, ifname_def) = resolve_ipv6_link_local_zone(
            &multi_snapshot,
            ll_unscoped,
            &RouteSelectionPolicy::default(),
        )
        .expect("default egress interface must supply scope_id");
        assert_eq!((resolved_def.scope_id(), ifname_def.as_str()), (12, "wlan0"));

        let ll_scoped_7 = SocketAddrV6::new("fe80::1234".parse().unwrap(), 443, 0, 7);
        let (ok_addr, ok_iface) = resolve_ipv6_link_local_zone(
            &multi_snapshot,
            ll_scoped_7,
            &RouteSelectionPolicy {
                explicit_bind_interface: Some("eth0"),
                ..RouteSelectionPolicy::default()
            },
        )
        .expect("matching explicit bindInterface and scope_id must succeed");
        assert_eq!((ok_addr.scope_id(), ok_iface.as_str()), (7, "eth0"));

        assert!(matches!(
            resolve_ipv6_link_local_zone(
                &multi_snapshot,
                ll_scoped_7,
                &RouteSelectionPolicy {
                    explicit_bind_interface: Some("wlan0"),
                    ..RouteSelectionPolicy::default()
                },
            ),
            Err(LinkLocalZoneError::BindInterfaceMismatch { scope_id: 7, .. })
        ));
        assert_eq!(
            resolve_ipv6_link_local_zone(
                &multi_snapshot,
                SocketAddrV6::new("fe80::1234".parse().unwrap(), 443, 0, 999),
                &RouteSelectionPolicy::default(),
            ),
            Err(LinkLocalZoneError::UnknownZone(999))
        );
        let excluded = [Box::from("eth0")];
        assert!(matches!(
            resolve_ipv6_link_local_zone(
                &multi_snapshot,
                ll_scoped_7,
                &RouteSelectionPolicy {
                    excluded_ifnames: &excluded,
                    ..RouteSelectionPolicy::default()
                },
            ),
            Err(LinkLocalZoneError::ExcludedZone { scope_id: 7, .. })
        ));
        multi_snapshot.routes.clear();
        assert_eq!(
            resolve_ipv6_link_local_zone(
                &multi_snapshot,
                ll_unscoped,
                &RouteSelectionPolicy::default(),
            ),
            Err(LinkLocalZoneError::AmbiguousZone)
        );
    }

    #[test]
    fn parses_linux_proc_route_tables_and_if_inet6() {
        // Little-endian style hex representation tested via native byte order roundtrip.
        let dest_10_20_30 = u32::from_ne_bytes([10, 20, 30, 0]);
        let mask_24 = u32::from_ne_bytes([255, 255, 255, 0]);
        let gw = u32::from_ne_bytes([192, 168, 1, 1]);
        let v4_table = format!(
            "Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\tMTU\tWindow\tIRTT\n\
             eth0\t00000000\t{gw:08X}\t0003\t0\t0\t100\t00000000\t0\t0\t0\n\
             eth1\t{dest_10_20_30:08X}\t{gw:08X}\t0003\t0\t0\t25\t{mask_24:08X}\t0\t0\t0\n\
             eth2\t{dest_10_20_30:08X}\t00000000\t0001\t0\t0\t10\t{mask_24:08X}\t0\t0\t0\n"
        );
        let parsed_v4 = parse_proc_net_route_v4(&v4_table);
        assert_eq!(parsed_v4.len(), 3);
        assert!(parsed_v4[0].is_default);
        assert_eq!(parsed_v4[0].interface_name.as_deref(), Some("eth0"));
        assert_eq!(parsed_v4[1].destination, IpAddr::V4(Ipv4Addr::new(10, 20, 30, 0)));
        assert_eq!(parsed_v4[1].prefix_len, 24);
        assert!(!parsed_v4[1].is_on_link);
        assert!(parsed_v4[2].is_on_link);

        let v6_table = "\
            00000000000000000000000000000000 00 00000000000000000000000000000000 00 fe800000000000000000000000000001 00000064 00000001 00000000 00000003 eth0\n\
            00000000000000000000000000000000 00 20010db8000200000000000000000000 40 fe800000000000000000000000000001 00000001 00000001 00000000 00000003 eth2\n\
            20010db8abcd00000000000000000000 30 00000000000000000000000000000000 00 20010db8000000000000000000000001 00000010 00000001 00000000 00000003 eth1\n";
        let parsed_v6 = parse_proc_net_route_v6(v6_table);
        assert_eq!(parsed_v6.len(), 2);
        assert!(parsed_v6[0].is_default);
        assert_eq!(parsed_v6[0].interface_name.as_deref(), Some("eth0"));
        #[cfg(target_os = "linux")]
        assert_eq!(
            crate::linux::parse_proc_net_ipv6_route_default(v6_table).map(|(_, name, _)| name),
            Some("eth0".to_owned())
        );
        assert_eq!(parsed_v6[1].prefix_len, 48);
        assert_eq!(parsed_v6[1].interface_name.as_deref(), Some("eth1"));

        let inet6 = "fe800000000000000000000000000001 03 40 20 80 eth1\n";
        let parsed_inet6 = parse_proc_net_if_inet6(inet6);
        assert_eq!(parsed_inet6.len(), 1);
        assert_eq!(parsed_inet6[0].0, "eth1");
        assert_eq!(parsed_inet6[0].1, 3);
        assert_eq!(parsed_inet6[0].3, 64);
    }

    #[test]
    fn parses_bsd_and_darwin_rt_dump_binary_messages_safely() {
        for layout in [BsdRouteLayout::darwin(), BsdRouteLayout::freebsd(8)] {
            let mut buf = Vec::new();
            // Build one static IPv4 /24 route message on if_index=5 (10.88.0.0/24 via gateway).
            let mut sa_dst = vec![16_u8, 2, 0, 0, 10, 88, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
            let mut sa_gw = vec![16_u8, 2, 0, 0, 192, 168, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0];
            // Truncated BSD netmask: sa_len=7 (covers 255.255.255.0 -> /24)
            let mut sa_mask = vec![7_u8, 2, 0, 0, 255, 255, 255];
            sa_mask.resize(bsd_roundup(7, layout.sa_align), 0);
            sa_dst.resize(bsd_roundup(16, layout.sa_align), 0);
            sa_gw.resize(bsd_roundup(16, layout.sa_align), 0);

            let msglen = layout.rt_msghdr_size + sa_dst.len() + sa_gw.len() + sa_mask.len();
            let mut hdr = vec![0_u8; layout.rt_msghdr_size];
            hdr[0..2].copy_from_slice(&(u16::try_from(msglen).unwrap()).to_ne_bytes());
            hdr[2] = layout.rtm_version;
            hdr[4..6].copy_from_slice(&5_u16.to_ne_bytes());
            // RTF_UP | RTF_GATEWAY = 0x3
            hdr[8..12].copy_from_slice(&3_i32.to_ne_bytes());
            // RTA_DST | RTA_GATEWAY | RTA_NETMASK = 0x7
            hdr[12..16].copy_from_slice(&7_i32.to_ne_bytes());
            buf.extend_from_slice(&hdr);
            buf.extend_from_slice(&sa_dst);
            buf.extend_from_slice(&sa_gw);
            buf.extend_from_slice(&sa_mask);

            // Also append a truncated trailing message to verify bounds-safe stop.
            buf.extend_from_slice(&[0xff, 0xff, 5, 0]);

            let parsed = parse_bsd_rt_dump(&buf, layout);
            assert_eq!(parsed.len(), 1);
            assert_eq!(parsed[0].destination, IpAddr::V4(Ipv4Addr::new(10, 88, 0, 0)));
            assert_eq!(parsed[0].prefix_len, 24);
            assert_eq!(parsed[0].interface_index, 5);
            assert!(!parsed[0].is_on_link);
            assert!(!parsed[0].is_default);
        }
    }

    #[cfg(windows)]
    #[test]
    fn windows_live_routing_snapshot_queries_cleanly() {
        let snap = query_host_routing_snapshot().expect("Windows routing snapshot must succeed");
        assert!(
            !snap.interfaces.is_empty(),
            "Windows host must report at least one adapter"
        );
    }
}
