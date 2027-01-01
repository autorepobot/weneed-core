// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Outbound bind-source selection, fine-grained host routing (on-link / static LPM / IPv6 Zone),
//! interface auto-detection, and anti-DPI policy resolution.

use std::borrow::Cow;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV6};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};
use std::sync::atomic::{AtomicU64, Ordering};

use weneed_network_source::host_routes::{
    HostRoutingSnapshot, RankedHostInterface, RouteMatchKind, RouteSelectionOutcome,
    RouteSelectionPolicy, interface_matches_name, normalize_ip_addr,
    query_host_routing_snapshot, rank_interfaces_for_target, resolve_ipv6_link_local_zone,
    select_host_route_for_ip, select_interface_source_ip,
};

#[cfg(target_os = "linux")]
use super::LinuxOutboundDialConfig;
use super::{
    NetworkSelectionCandidates, OutboundDialConfig, PlatformIoErrorKind, PlatformNetwork,
    PlatformNetworkError, current_inbound_source_context,
};

/// Resolved egress interface, optional local source IP, and optional IPv6 link-local `scope_id`
/// for a client UDP socket (e.g. `WireGuard`).
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct ResolvedUdpClientBind {
    pub bind_interface: Option<Box<str>>,
    pub source_ip: Option<IpAddr>,
    pub source_scope_id: Option<u32>,
}

fn scope_id_for_link_local_source(
    snapshot: &HostRoutingSnapshot,
    source_ip: Option<IpAddr>,
    preferred_iface: Option<&str>,
) -> Option<u32> {
    let Some(IpAddr::V6(v6)) = source_ip.map(normalize_ip_addr) else {
        return None;
    };
    if !v6.is_unicast_link_local() {
        return None;
    }
    if let Some(name) = preferred_iface
        && let Some(iface) = snapshot
            .interfaces
            .iter()
            .find(|i| interface_matches_name(i, name) && i.ipv6_index != 0)
    {
        return Some(iface.ipv6_index);
    }
    snapshot
        .interfaces
        .iter()
        .find(|iface| {
            iface.is_up
                && !iface.is_loopback
                && iface.ipv6_index != 0
                && iface
                    .addresses
                    .iter()
                    .any(|a| normalize_ip_addr(a.addr) == IpAddr::V6(v6))
        })
        .map(|iface| iface.ipv6_index)
}

fn match_host_interface_kind(
    kind: weneed_network_source::HostInterfaceKind,
    target: weneed_routing_core::HostNetworkType,
) -> bool {
    matches!(
        (kind, target),
        (
            weneed_network_source::HostInterfaceKind::Wifi,
            weneed_routing_core::HostNetworkType::Wifi
        ) | (
            weneed_network_source::HostInterfaceKind::Cellular,
            weneed_routing_core::HostNetworkType::Cellular
        ) | (
            weneed_network_source::HostInterfaceKind::Ethernet,
            weneed_routing_core::HostNetworkType::Ethernet
        ) | (
            weneed_network_source::HostInterfaceKind::Other,
            weneed_routing_core::HostNetworkType::Other
        )
    )
}

fn collect_ranked_for_types(
    candidates: &[RankedHostInterface],
    types: &[weneed_routing_core::HostNetworkType],
) -> Vec<Box<str>> {
    let mut out: Vec<Box<str>> = Vec::new();
    for &ty in types {
        for iface in candidates {
            if match_host_interface_kind(iface.kind, ty)
                && !out.iter().any(|name| name.as_ref() == iface.interface_name.as_str())
            {
                out.push(Box::from(iface.interface_name.as_str()));
            }
        }
    }
    out
}

fn order_ranked_selection_candidates(
    candidates: &[RankedHostInterface],
    plan: &weneed_routing_core::NetworkSelectionPlan,
    fallback_until_ms: Option<&AtomicU64>,
    promote_specific_lpm: bool,
) -> NetworkSelectionCandidates {
    let mut primary: Vec<Box<str>> = match &plan.types {
        Some(types) => collect_ranked_for_types(candidates, types),
        None => match plan.strategy {
            weneed_routing_core::NetworkSelectionStrategy::Hybrid => candidates
                .iter()
                .map(|i| Box::from(i.interface_name.as_str()))
                .collect(),
            weneed_routing_core::NetworkSelectionStrategy::Default
            | weneed_routing_core::NetworkSelectionStrategy::Fallback => {
                if candidates.len() <= 1 {
                    candidates
                        .iter()
                        .map(|i| Box::from(i.interface_name.as_str()))
                        .collect()
                } else {
                    candidates
                        .first()
                        .map_or_default(|first| vec![Box::from(first.interface_name.as_str())])
                }
            }
        },
    };
    let mut fallback: Vec<Box<str>> =
        if plan.strategy == weneed_routing_core::NetworkSelectionStrategy::Fallback {
            match &plan.fallback_types {
                Some(fb_types) => {
                    // Overlapping types must not spend a fallback slot on
                    // an interface already racing for this same address.
                    let mut alternatives = collect_ranked_for_types(candidates, fb_types);
                    alternatives.retain(|iface| !primary.contains(iface));
                    alternatives
                }
                None => candidates
                    .iter()
                    .filter(|iface| {
                        !primary
                            .iter()
                            .any(|p| p.as_ref() == iface.interface_name.as_str())
                    })
                    .map(|iface| Box::from(iface.interface_name.as_str()))
                    .collect(),
            }
        } else {
            Vec::new()
        };
    if plan.strategy == weneed_routing_core::NetworkSelectionStrategy::Fallback
        && let Some(until) = fallback_until_ms
    {
        let active_until = until.load(Ordering::Acquire);
        if !fallback.is_empty() && fallback_active_at(active_until, fallback_elapsed()) {
            std::mem::swap(&mut primary, &mut fallback);
        }
    }
    if primary.is_empty() && fallback.is_empty() {
        return NetworkSelectionCandidates::NoMatchingInterface;
    }

    // If the target matched a specific on-link subnet or static LPM route (`prefix_len > 0`) on
    // an interface already permitted by `plan`, promote it to the head of `primary` so local/static
    // routes are preferred over an unrelated default gateway interface without violating type filters.
    if promote_specific_lpm
        && let Some(lpm_iface) = candidates.iter().find(|cand| {
            matches!(
                cand.match_kind,
                Some(RouteMatchKind::OnLinkPrefix | RouteMatchKind::StaticRoute)
            ) && cand.prefix_len > 0
                && (primary.iter().any(|n| n.as_ref() == cand.interface_name.as_str())
                    || fallback
                        .iter()
                        .any(|n| n.as_ref() == cand.interface_name.as_str()))
        })
    {
        let target_name = lpm_iface.interface_name.as_str();
        primary.retain(|n| n.as_ref() != target_name);
        fallback.retain(|n| n.as_ref() != target_name);
        primary.insert(0, Box::from(target_name));
    }

    NetworkSelectionCandidates::Ordered {
        primary,
        fallback,
        strategy: plan.strategy,
        fallback_delay_ms: plan.fallback_delay_ms.max(1),
    }
}

/// Pure, deterministic `networkSelection` candidate resolver operating on a [`HostRoutingSnapshot`].
///
/// Honors local-IP exemptions, ranks candidates by on-link subnet / static LPM / default
/// route metric, promotes specific LPM matches within the permitted candidate set, and fails closed
/// with [`NetworkSelectionCandidates::NoMatchingInterface`] when no eligible interface matches.
#[must_use]
pub fn resolve_network_selection_from_snapshot(
    snapshot: &HostRoutingSnapshot,
    target_ip: Option<IpAddr>,
    is_ipv6: bool,
    plan: &weneed_routing_core::NetworkSelectionPlan,
    policy: &RouteSelectionPolicy<'_>,
    fallback_until_ms: Option<&AtomicU64>,
) -> NetworkSelectionCandidates {
    if let Some(ip) = target_ip {
        let canon = normalize_ip_addr(ip);
        if canon.is_loopback() || canon.is_multicast() || canon.is_unspecified() {
            return NetworkSelectionCandidates::NoneNeeded;
        }
        let is_ll = matches!(canon, IpAddr::V6(v6) if v6.is_unicast_link_local());
        if !is_ll
            && snapshot.interfaces.iter().any(|iface| {
                iface.is_up
                    && !iface.is_tunnel
                    && iface
                        .addresses
                        .iter()
                        .any(|entry| normalize_ip_addr(entry.addr) == canon)
            })
        {
            return NetworkSelectionCandidates::NoneNeeded;
        }
    }
    if snapshot.interfaces.is_empty() {
        return NetworkSelectionCandidates::NoneNeeded;
    }
    let ranked = rank_interfaces_for_target(snapshot, target_ip, is_ipv6, policy);
    if ranked.is_empty() {
        return NetworkSelectionCandidates::NoMatchingInterface;
    }
    let promote_specific = target_ip.is_some_and(|ip| {
        !matches!(normalize_ip_addr(ip), IpAddr::V6(v6) if v6.is_unicast_link_local())
    });
    order_ranked_selection_candidates(&ranked, plan, fallback_until_ms, promote_specific)
}

/// Pure, deterministic IPv6 link-local (`fe80::/10`) zone (`scope_id`) resolver against a synthetic
/// or live [`HostRoutingSnapshot`], optionally constrained by `networkSelection`.
///
/// # Errors
/// Returns `io::ErrorKind::AddrNotAvailable` (fail-closed) when `scope_id` is invalid, excluded,
/// mismatched with explicit `bindInterface`, or ambiguous/unresolvable.
pub fn resolve_link_local_socket_addr_from_snapshot(
    snapshot: &HostRoutingSnapshot,
    target: SocketAddrV6,
    route_ns: Option<&weneed_routing_core::NetworkSelectionPlan>,
    policy: &RouteSelectionPolicy<'_>,
    fallback_until_ms: Option<&AtomicU64>,
) -> io::Result<(SocketAddrV6, String)> {
    let mut allowed_owned: Vec<Box<str>> = Vec::new();
    let mut use_allowed = false;
    if policy.explicit_bind_interface.is_none()
        && let Some(plan) = route_ns
    {
        match resolve_network_selection_from_snapshot(
            snapshot,
            Some(IpAddr::V6(*target.ip())),
            true,
            plan,
            policy,
            fallback_until_ms,
        ) {
            NetworkSelectionCandidates::NoMatchingInterface => {
                return Err(io::Error::new(
                    io::ErrorKind::AddrNotAvailable,
                    "IPv6 link-local blocked: networkSelection matched no interface",
                ));
            }
            NetworkSelectionCandidates::Ordered {
                primary, fallback, ..
            } => {
                allowed_owned.extend(primary);
                allowed_owned.extend(fallback);
                use_allowed = true;
            }
            NetworkSelectionCandidates::NoneNeeded => {}
        }
    }
    let allowed_refs: Vec<&str> = allowed_owned.iter().map(Box::as_ref).collect();
    let eff_policy = RouteSelectionPolicy {
        allowed_interfaces: if use_allowed {
            Some(&allowed_refs)
        } else {
            policy.allowed_interfaces
        },
        ..policy.clone()
    };
    resolve_ipv6_link_local_zone(snapshot, target, &eff_policy)
        .map_err(|err| io::Error::new(io::ErrorKind::AddrNotAvailable, err.to_string()))
}

fn make_udp_client_bind(
    snapshot: &HostRoutingSnapshot,
    bind_interface: Option<&str>,
    source_ip: Option<IpAddr>,
    fallback_scope_id: Option<u32>,
) -> ResolvedUdpClientBind {
    let source_scope_id = scope_id_for_link_local_source(snapshot, source_ip, bind_interface)
        .or_else(|| {
            source_ip
                .is_some_and(|ip| matches!(ip, IpAddr::V6(s) if s.is_unicast_link_local()))
                .then_some(fallback_scope_id)
                .flatten()
                .filter(|&id| id != 0)
        });
    ResolvedUdpClientBind {
        bind_interface: bind_interface.map(Box::from),
        source_ip,
        source_scope_id,
    }
}

/// Pure, deterministic client UDP bind target resolver (used by `WireGuard` & direct UDP/ICMP)
/// honoring explicit `bindInterface`, `networkSelection` (Fail-Closed on `NoMatchingInterface`),
/// fine-grained on-link / static LPM / IPv6 Zone routing, and `autoDetectInterface`.
///
/// # Errors
/// Returns `io::ErrorKind::AddrNotAvailable` when `networkSelection` matches no eligible interface
/// or an IPv6 link-local target cannot be unambiguously bound.
#[allow(
    clippy::too_many_arguments,
    reason = "pure deterministic resolver takes explicit snapshot, selection plan, source/target hints, and policy"
)]
pub fn resolve_udp_client_bind_from_snapshot(
    snapshot: &HostRoutingSnapshot,
    route_ns: Option<&weneed_routing_core::NetworkSelectionPlan>,
    explicit_source: Option<IpAddr>,
    target_ip: Option<IpAddr>,
    is_ipv6: bool,
    auto_detect_interface: bool,
    policy: &RouteSelectionPolicy<'_>,
    fallback_until_ms: Option<&AtomicU64>,
) -> io::Result<ResolvedUdpClientBind> {
    let explicit_source = explicit_source.map(|ip| ip.to_canonical());
    let norm_target = target_ip.map(normalize_ip_addr);
    let want_v6 = norm_target.map_or(is_ipv6, |ip| ip.is_ipv6());
    let prefer_link_local =
        matches!(norm_target, Some(IpAddr::V6(v6)) if v6.is_unicast_link_local());

    if let Some(ip) = norm_target
        && (ip.is_loopback() || ip.is_multicast() || ip.is_unspecified())
    {
        return Ok(make_udp_client_bind(snapshot, None, explicit_source, None));
    }
    if let Some(explicit_iface) = policy.explicit_bind_interface {
        return Ok(make_udp_client_bind(snapshot, Some(explicit_iface), explicit_source, None));
    }
    if let Some(plan) = route_ns {
        return match resolve_network_selection_from_snapshot(
            snapshot,
            norm_target,
            want_v6,
            plan,
            policy,
            fallback_until_ms,
        ) {
            NetworkSelectionCandidates::NoMatchingInterface => Err(io::Error::new(
                io::ErrorKind::AddrNotAvailable,
                "UDP outbound blocked: networkSelection matched no interface",
            )),
            selection @ NetworkSelectionCandidates::Ordered { .. } => {
                let best = selection.single_best_interface();
                let source_ip = explicit_source.or_else(|| {
                    let name = best?;
                    let iface = snapshot
                        .interfaces
                        .iter()
                        .find(|i| interface_matches_name(i, name))?;
                    select_interface_source_ip(iface, want_v6, prefer_link_local)
                });
                Ok(make_udp_client_bind(snapshot, best, source_ip, None))
            }
            NetworkSelectionCandidates::NoneNeeded => {
                Ok(make_udp_client_bind(snapshot, None, explicit_source, None))
            }
        };
    }
    if let Some(IpAddr::V6(v6)) = norm_target
        && v6.is_unicast_link_local()
    {
        let (resolved_v6, ifname) = resolve_link_local_socket_addr_from_snapshot(
            snapshot,
            SocketAddrV6::new(v6, 0, 0, 0),
            None,
            policy,
            fallback_until_ms,
        )?;
        let source_ip = explicit_source.or_else(|| {
            let iface = snapshot
                .interfaces
                .iter()
                .find(|i| interface_matches_name(i, &ifname))?;
            select_interface_source_ip(iface, true, true)
        });
        return Ok(make_udp_client_bind(
            snapshot,
            Some(&ifname),
            source_ip,
            Some(resolved_v6.scope_id()),
        ));
    }
    if auto_detect_interface
        && let RouteSelectionOutcome::Selected { interface_name, .. } =
            select_host_route_for_ip(snapshot, norm_target, want_v6, policy)
    {
        return Ok(make_udp_client_bind(snapshot, Some(&interface_name), explicit_source, None));
    }
    Ok(make_udp_client_bind(snapshot, None, explicit_source, None))
}

/// Pure, deterministic builder for [`crate::anti_dpi::TcpSpoofBindContext`] from a
/// [`HostRoutingSnapshot`], propagating `netns` and dynamically resolved egress interface
/// (`bindInterface` > `networkSelection` > IPv6 link-local Zone / `autoDetectInterface`).
#[must_use]
pub fn build_tcp_spoof_bind_context_from_snapshot(
    snapshot: &HostRoutingSnapshot,
    cfg: Option<&OutboundDialConfig>,
    explicit_bind_interface: Option<&str>,
    routing_mark: u32,
    netns: Option<Box<str>>,
    target: Option<SocketAddr>,
    route_ns: Option<&weneed_routing_core::NetworkSelectionPlan>,
) -> crate::anti_dpi::TcpSpoofBindContext {
    let excluded: &[Box<str>] = cfg.map_or(&[], |c| c.excluded_ifnames.as_ref());
    let policy = RouteSelectionPolicy {
        excluded_ifnames: excluded,
        extra_excluded_ifname: None,
        override_android_vpn: cfg.is_some_and(|c| c.override_android_vpn),
        apply_android_vpn_filter: cfg!(target_os = "android"),
        explicit_bind_interface,
        allowed_interfaces: None,
    };
    let effective_ns = route_ns.or_else(|| cfg.and_then(|c| c.network_selection.as_ref()));
    let auto_detect = cfg.is_some_and(|c| c.auto_detect_interface);
    let fallback_until = cfg.and_then(|c| c.fallback_until_ms.as_deref());

    let bind_interface = if let Some(explicit) = explicit_bind_interface {
        Some(Box::from(explicit))
    } else if let Some(SocketAddr::V6(v6)) = target
        && v6.ip().is_unicast_link_local()
    {
        resolve_link_local_socket_addr_from_snapshot(
            snapshot,
            v6,
            effective_ns,
            &policy,
            fallback_until,
        )
        .ok()
        .map(|(_, ifname)| ifname.into_boxed_str())
    } else if let Some(plan) = effective_ns {
        match resolve_network_selection_from_snapshot(
            snapshot,
            target.map(|t| t.ip()),
            target.is_some_and(|t| t.is_ipv6()),
            plan,
            &policy,
            fallback_until,
        ) {
            selection @ NetworkSelectionCandidates::Ordered { .. } => {
                selection.single_best_interface().map(Box::from)
            }
            NetworkSelectionCandidates::NoneNeeded
            | NetworkSelectionCandidates::NoMatchingInterface => None,
        }
    } else if auto_detect {
        match select_host_route_for_ip(
            snapshot,
            target.map(|t| t.ip()),
            target.is_some_and(|t| t.is_ipv6()),
            &policy,
        ) {
            RouteSelectionOutcome::Selected { interface_name, .. } => {
                Some(interface_name.into_boxed_str())
            }
            RouteSelectionOutcome::ExemptLocal | RouteSelectionOutcome::NoMatch => None,
        }
    } else {
        None
    };

    crate::anti_dpi::TcpSpoofBindContext {
        bind_interface,
        routing_mark,
        routing_table: cfg.and_then(|c| c.routing_table),
        netns,
    }
}

impl PlatformNetwork {
    #[cfg_attr(
        not(target_os = "linux"),
        allow(
            clippy::unused_self,
            reason = "Linux queries the routing snapshot inside self.linux_dial.netns"
        )
    )]
    pub(super) fn query_routing_snapshot(&self) -> io::Result<HostRoutingSnapshot> {
        #[cfg(target_os = "linux")]
        if let Some(cfg) = self.linux_dial.as_ref() {
            return query_linux_routing_snapshot(cfg);
        }
        query_host_routing_snapshot()
    }

    pub(super) fn explicit_bind_interface_name(&self) -> Option<&str> {
        #[cfg(target_os = "linux")]
        {
            self.linux_dial
                .as_ref()
                .and_then(|l| l.bind_interface.as_deref())
                .or_else(|| {
                    self.outbound_dial
                        .as_ref()
                        .and_then(|d| d.bind_interface.as_deref())
                })
        }
        #[cfg(not(target_os = "linux"))]
        {
            self.outbound_dial
                .as_ref()
                .and_then(|d| d.bind_interface.as_deref())
        }
    }

    fn build_route_selection_policy<'a>(&'a self, explicit: Option<&'a str>) -> RouteSelectionPolicy<'a> {
        let excluded: &[Box<str>] = self
            .outbound_dial
            .as_ref()
            .map_or(&[], |c| c.excluded_ifnames.as_ref());
        #[cfg(target_os = "linux")]
        let excluded: &[Box<str>] = if excluded.is_empty() {
            self.linux_dial
                .as_ref()
                .map_or(&[], |l| l.excluded_ifnames.as_ref())
        } else {
            excluded
        };
        RouteSelectionPolicy {
            excluded_ifnames: excluded,
            extra_excluded_ifname: None,
            override_android_vpn: self
                .outbound_dial
                .as_ref()
                .is_some_and(|c| c.override_android_vpn),
            apply_android_vpn_filter: cfg!(target_os = "android"),
            explicit_bind_interface: explicit,
            allowed_interfaces: None,
        }
    }

    #[must_use]
    pub fn resolve_outbound_bind_source(
        &self,
        explicit_source: Option<IpAddr>,
        target_is_ipv4: bool,
    ) -> (Option<IpAddr>, bool) {
        let Some(cfg) = self.outbound_dial.as_ref() else {
            return (explicit_source, false);
        };
        if let Some(mode) = cfg.bind_source_mode {
            match mode {
                weneed_config_adapter::NativeBindSourceMode::None => {}
                weneed_config_adapter::NativeBindSourceMode::InboundClient => {
                    if let Some(ip) = current_inbound_source_context()
                        .and_then(|ctx| ctx.client_peer_ip)
                        .map(|ip| ip.to_canonical())
                        .filter(|ip| !ip.is_unspecified() && ip.is_ipv4() == target_is_ipv4)
                    {
                        return (Some(ip), true);
                    }
                }
                weneed_config_adapter::NativeBindSourceMode::InboundLocal => {
                    if let Some(ip) = current_inbound_source_context()
                        .and_then(|ctx| ctx.inbound_local_ip)
                        .map(|ip| ip.to_canonical())
                        .filter(|ip| !ip.is_unspecified() && ip.is_ipv4() == target_is_ipv4)
                    {
                        return (Some(ip), false);
                    }
                }
            }
        }
        if let Some(ip) = explicit_source {
            return (Some(ip), false);
        }
        let prefix = if target_is_ipv4 {
            cfg.bind_v4
        } else {
            cfg.bind_v6
        };
        if let Some(prefix) = prefix {
            let max_prefix = if target_is_ipv4 { 32 } else { 128 };
            if prefix.prefix_len() >= max_prefix {
                return (Some(prefix.network()), false);
            }
            if let Ok(sampled) = sample_ip_prefix_csprng(prefix) {
                return (Some(sampled), true);
            }
        }
        (None, false)
    }

    #[must_use]
    pub fn resolve_network_selection_interfaces(
        &self,
        override_plan: Option<&weneed_routing_core::NetworkSelectionPlan>,
        target_ip: IpAddr,
    ) -> NetworkSelectionCandidates {
        self.resolve_network_selection_interfaces_cached(override_plan, target_ip, &mut None)
    }

    /// Resolves each target independently against one lazily acquired routing snapshot.
    #[must_use]
    pub fn resolve_network_selection_interfaces_for_targets(
        &self,
        override_plan: Option<&weneed_routing_core::NetworkSelectionPlan>,
        target_ips: impl IntoIterator<Item = IpAddr>,
    ) -> Vec<NetworkSelectionCandidates> {
        let mut snapshot = None;
        target_ips
            .into_iter()
            .map(|ip| {
                self.resolve_network_selection_interfaces_cached(override_plan, ip, &mut snapshot)
            })
            .collect()
    }

    fn resolve_network_selection_interfaces_cached(
        &self,
        override_plan: Option<&weneed_routing_core::NetworkSelectionPlan>,
        target_ip: IpAddr,
        snapshot: &mut Option<io::Result<HostRoutingSnapshot>>,
    ) -> NetworkSelectionCandidates {
        if self.tcp_detour_dialer().is_some() {
            return NetworkSelectionCandidates::NoneNeeded;
        }
        let Some(plan) = override_plan.or_else(|| {
            self.outbound_dial
                .as_ref()
                .and_then(|cfg| cfg.network_selection.as_ref())
        }) else {
            return NetworkSelectionCandidates::NoneNeeded;
        };
        if self.explicit_bind_interface_name().is_some() {
            return NetworkSelectionCandidates::NoneNeeded;
        }
        #[cfg(target_os = "linux")]
        if self.linux_dial.as_ref().is_some_and(|c| c.netns.is_some()) {
            return NetworkSelectionCandidates::NoneNeeded;
        }
        let canon = normalize_ip_addr(target_ip);
        if canon.is_loopback() || canon.is_multicast() || canon.is_unspecified() {
            return NetworkSelectionCandidates::NoneNeeded;
        }
        let Ok(snapshot) = snapshot.get_or_insert_with(|| self.query_routing_snapshot()) else {
            self.emit_dial_warning_once(
                "networkSelection: host interface enumeration failed; falling back to default routing",
            );
            return NetworkSelectionCandidates::NoneNeeded;
        };
        if snapshot.interfaces.is_empty() {
            self.emit_dial_warning_once(
                "networkSelection: host reported no interfaces; falling back to default routing",
            );
            return NetworkSelectionCandidates::NoneNeeded;
        }
        let policy = self.build_route_selection_policy(None);
        let fallback_until = self
            .outbound_dial
            .as_ref()
            .and_then(|c| c.fallback_until_ms.as_deref());
        resolve_network_selection_from_snapshot(
            snapshot,
            Some(canon),
            canon.is_ipv6(),
            plan,
            &policy,
            fallback_until,
        )
    }

    /// Validates and auto-populates `scope_id` for IPv6 link-local (`fe80::/10`) targets.
    ///
    /// Non-link-local addresses are returned unchanged with `None`.
    ///
    /// # Errors
    /// Returns `io::ErrorKind::AddrNotAvailable` (fail-closed) when a link-local target specifies
    /// an unknown/excluded/mismatched `scope_id` or an unscoped `fe80::/10` target cannot be
    /// unambiguously mapped to an eligible IPv6 interface.
    pub fn resolve_socket_addr_scope_id(
        &self,
        target: SocketAddr,
        override_plan: Option<&weneed_routing_core::NetworkSelectionPlan>,
    ) -> io::Result<(SocketAddr, Option<String>)> {
        let SocketAddr::V6(v6) = target else {
            return Ok((target, None));
        };
        if !v6.ip().is_unicast_link_local() {
            return Ok((target, None));
        }
        if self.tcp_detour_dialer().is_some() {
            return Ok((target, None));
        }
        let snapshot = self.query_routing_snapshot()?;
        let explicit = self.explicit_bind_interface_name();
        let policy = self.build_route_selection_policy(explicit);
        let effective_ns = override_plan.or_else(|| {
            self.outbound_dial
                .as_ref()
                .and_then(|c| c.network_selection.as_ref())
        });
        let fallback_until = self
            .outbound_dial
            .as_ref()
            .and_then(|c| c.fallback_until_ms.as_deref());
        let (resolved_v6, ifname) = resolve_link_local_socket_addr_from_snapshot(
            &snapshot,
            v6,
            effective_ns,
            &policy,
            fallback_until,
        )?;
        Ok((SocketAddr::V6(resolved_v6), Some(ifname)))
    }

    /// Preserves non-zero `scope_id` on an IPv6 link-local (`fe80::/10`) local bind address,
    /// or populates it from `fallback_scope_id` / the host interface owning that address.
    pub(super) fn resolve_link_local_bind_socket_addr(
        &self,
        bind_address: SocketAddr,
        fallback_scope_id: Option<u32>,
    ) -> SocketAddr {
        let SocketAddr::V6(v6) = bind_address else {
            return bind_address;
        };
        if v6.scope_id() != 0 || !v6.ip().is_unicast_link_local() {
            return SocketAddr::V6(v6);
        }
        let resolved_scope = fallback_scope_id.filter(|&id| id != 0).or_else(|| {
            let snapshot = self.query_routing_snapshot().ok()?;
            scope_id_for_link_local_source(
                &snapshot,
                Some(IpAddr::V6(*v6.ip())),
                self.explicit_bind_interface_name(),
            )
        });
        match resolved_scope {
            Some(scope_id) => SocketAddr::V6(SocketAddrV6::new(
                *v6.ip(),
                v6.port(),
                v6.flowinfo(),
                scope_id,
            )),
            None => SocketAddr::V6(v6),
        }
    }

    /// Resolves the egress interface and optional local source IP for a client UDP socket
    /// (such as `WireGuard` outer UDP sockets) across Windows, macOS, iOS, FreeBSD, Android, and Linux.
    ///
    /// # Errors
    /// Returns `io::ErrorKind::AddrNotAvailable` when `networkSelection` is active and matches no
    /// usable host interface (Fail-Closed).
    pub fn resolve_udp_client_bind(
        &self,
        override_plan: Option<&weneed_routing_core::NetworkSelectionPlan>,
        explicit_source: Option<IpAddr>,
        target_ip: Option<IpAddr>,
        is_ipv6: bool,
    ) -> io::Result<ResolvedUdpClientBind> {
        let explicit_source = explicit_source.map(|ip| ip.to_canonical());
        if self.tcp_detour_dialer().is_some() {
            return Ok(ResolvedUdpClientBind {
                bind_interface: None,
                source_ip: explicit_source,
                source_scope_id: None,
            });
        }
        let explicit_iface = self.explicit_bind_interface_name();
        let effective_ns = override_plan.or_else(|| {
            self.outbound_dial
                .as_ref()
                .and_then(|c| c.network_selection.as_ref())
        });
        #[cfg(target_os = "linux")]
        let auto_detect = self
            .linux_dial
            .as_ref()
            .is_some_and(|l| l.auto_detect_interface)
            || self
                .outbound_dial
                .as_ref()
                .is_some_and(|d| d.auto_detect_interface);
        #[cfg(not(target_os = "linux"))]
        let auto_detect = self
            .outbound_dial
            .as_ref()
            .is_some_and(|d| d.auto_detect_interface);
        let source_is_link_local = explicit_source.is_some_and(|ip| {
            matches!(normalize_ip_addr(ip), IpAddr::V6(v6) if v6.is_unicast_link_local())
        });

        if explicit_iface.is_some() && !source_is_link_local {
            return Ok(ResolvedUdpClientBind {
                bind_interface: explicit_iface.map(Box::from),
                source_ip: explicit_source,
                source_scope_id: None,
            });
        }
        if effective_ns.is_none()
            && !auto_detect
            && !source_is_link_local
            && !target_ip.is_some_and(|ip| {
                matches!(normalize_ip_addr(ip), IpAddr::V6(v6) if v6.is_unicast_link_local())
            })
        {
            return Ok(ResolvedUdpClientBind {
                bind_interface: None,
                source_ip: explicit_source,
                source_scope_id: None,
            });
        }

        let snapshot = match self.query_routing_snapshot() {
            Ok(snap) => snap,
            Err(_) if effective_ns.is_none() => {
                return Ok(ResolvedUdpClientBind {
                    bind_interface: explicit_iface.map(Box::from),
                    source_ip: explicit_source,
                    source_scope_id: None,
                });
            }
            Err(err) => return Err(err),
        };
        let policy = self.build_route_selection_policy(explicit_iface);
        let fallback_until = self
            .outbound_dial
            .as_ref()
            .and_then(|c| c.fallback_until_ms.as_deref());
        resolve_udp_client_bind_from_snapshot(
            &snapshot,
            effective_ns,
            explicit_source,
            target_ip,
            is_ipv6,
            auto_detect,
            &policy,
            fallback_until,
        )
    }

    pub fn record_network_selection_fallback(&self, entered_fallback: bool) {
        let Some(slot) = self
            .outbound_dial
            .as_ref()
            .and_then(|c| c.fallback_until_ms.as_ref())
        else {
            return;
        };
        if entered_fallback {
            // Fast-fallback probe window of 5 seconds until preferred interface recovers.
            slot.store(fallback_deadline_ms(fallback_elapsed()), Ordering::Release);
        } else {
            slot.store(0, Ordering::Release);
        }
    }

    #[must_use]
    pub fn select_udp_outbound_platform<'a>(
        &'a self,
        route_ns: Option<&weneed_routing_core::NetworkSelectionPlan>,
        target_ip: IpAddr,
    ) -> Cow<'a, PlatformNetwork> {
        let selection = self.resolve_network_selection_interfaces(route_ns, target_ip);
        if let Some(ifname) = selection.single_best_interface() {
            Cow::Owned(self.with_interface_override(ifname))
        } else {
            Cow::Borrowed(self)
        }
    }

    /// Resolves the effective bind interface and optional source IP for a direct ICMP Echo probe,
    /// honoring explicit `bindInterface`, `networkSelection` (Fail-Closed on `NoMatchingInterface`),
    /// fine-grained on-link/LPM/Zone routing, and `autoDetectInterface` across platforms.
    ///
    /// # Errors
    /// Returns `io::ErrorKind::AddrNotAvailable` when `networkSelection` is active and matches no
    /// usable host interface.
    pub fn resolve_icmp_bind_target(
        &self,
        route_ns: Option<&weneed_routing_core::NetworkSelectionPlan>,
        explicit_source: Option<IpAddr>,
        target_ip: IpAddr,
    ) -> io::Result<(Option<String>, Option<IpAddr>)> {
        let target_ip = normalize_ip_addr(target_ip);
        let explicit_iface = self.explicit_bind_interface_name().map(str::to_owned);
        let bind_interface = if let Some(iface) = explicit_iface {
            Some(iface)
        } else {
            match self.resolve_network_selection_interfaces(route_ns, target_ip) {
                NetworkSelectionCandidates::NoMatchingInterface => {
                    return Err(io::Error::new(
                        io::ErrorKind::AddrNotAvailable,
                        "direct ICMP blocked: networkSelection matched no interface",
                    ));
                }
                selection @ NetworkSelectionCandidates::Ordered { .. } => {
                    selection.single_best_interface().map(str::to_owned)
                }
                NetworkSelectionCandidates::NoneNeeded => self.auto_detect_icmp_interface(target_ip),
            }
        };

        #[cfg(windows)]
        let source_ip = explicit_source.map(|ip| ip.to_canonical()).or_else(|| {
            bind_interface
                .as_deref()
                .and_then(|ifname| resolve_windows_interface_source_ip(ifname, target_ip.is_ipv6()))
        });
        #[cfg(not(windows))]
        let source_ip = explicit_source.map(|ip| ip.to_canonical());
        Ok((bind_interface, source_ip))
    }

    #[allow(
        clippy::unused_self,
        reason = "self is used on Windows, Linux, Darwin, and Android targets"
    )]
    fn auto_detect_icmp_interface(&self, target_ip: IpAddr) -> Option<String> {
        let is_v6 = target_ip.is_ipv6();
        #[cfg(windows)]
        {
            let cfg = self.outbound_dial.as_ref()?;
            select_windows_bind_interface(cfg, Some(target_ip), is_v6)
        }
        #[cfg(target_os = "linux")]
        {
            let cfg = self.linux_dial.as_ref()?;
            select_linux_bind_interface(cfg, Some(target_ip), is_v6)
        }
        #[cfg(any(target_os = "macos", target_os = "ios"))]
        {
            let cfg = self.outbound_dial.as_ref()?;
            select_darwin_bind_interface(cfg, Some(target_ip), is_v6)
        }
        #[cfg(target_os = "android")]
        {
            let cfg = self.outbound_dial.as_ref()?;
            select_android_bind_interface(cfg, Some(target_ip), is_v6).map(|(name, _)| name)
        }
        #[cfg(not(any(
            windows,
            target_os = "linux",
            target_os = "macos",
            target_os = "ios",
            target_os = "android"
        )))]
        {
            let _ = is_v6;
            None
        }
    }

    #[must_use]
    pub fn effective_protect_path(&self) -> Option<&str> {
        let generic = self
            .outbound_dial
            .as_ref()
            .and_then(|d| d.protect_path.as_deref())
            .filter(|p| !p.is_empty());
        #[cfg(target_os = "linux")]
        {
            generic.or_else(|| {
                self.linux_dial
                    .as_ref()
                    .and_then(|l| l.protect_path.as_deref())
                    .filter(|p| !p.is_empty())
            })
        }
        #[cfg(not(target_os = "linux"))]
        {
            generic
        }
    }

    /// Invokes the configured Unix `protectPath` socket protection hook on an OS socket fd
    /// (no-op when `protectPath` is unset or on non-Unix hosts).
    ///
    /// # Errors
    /// Propagates any Unix domain socket protection failure on Unix hosts.
    pub fn protect_unix_fd(&self, fd: i32) -> io::Result<()> {
        let Some(path) = self.effective_protect_path() else {
            return Ok(());
        };
        #[cfg(unix)]
        {
            weneed_network_source::unix_protect::protect_fd_via_unix_socket(path, fd)
        }
        #[cfg(not(unix))]
        {
            let _ = (path, fd);
            Ok(())
        }
    }

    #[must_use]
    pub fn effective_tcp_anti_dpi(
        &self,
        is_direct: bool,
        route_frag: Option<&weneed_routing_core::TcpFragmentPlan>,
        route_spoof: Option<&weneed_routing_core::TlsSpoofPlan>,
    ) -> Option<crate::anti_dpi::AntiDpiTcpConfig> {
        self.effective_tcp_anti_dpi_for_target(is_direct, route_frag, route_spoof, None, None)
    }

    /// Resolves effective TCP anti-DPI configuration, populating `TcpSpoofBindContext` with both
    /// `netns` and the dynamically resolved egress interface (`bindInterface`, `networkSelection`,
    /// IPv6 link-local Zone, or `autoDetectInterface`).
    #[must_use]
    pub fn effective_tcp_anti_dpi_for_target(
        &self,
        is_direct: bool,
        route_frag: Option<&weneed_routing_core::TcpFragmentPlan>,
        route_spoof: Option<&weneed_routing_core::TlsSpoofPlan>,
        target: Option<SocketAddr>,
        route_ns: Option<&weneed_routing_core::NetworkSelectionPlan>,
    ) -> Option<crate::anti_dpi::AntiDpiTcpConfig> {
        if self.tcp_detour_dialer().is_some() {
            return None;
        }
        let cfg = self.outbound_dial.as_deref();
        let fragment = if is_direct {
            route_frag
                .cloned()
                .or_else(|| cfg.and_then(|c| c.tcp_fragment.clone()))
        } else {
            cfg.and_then(|c| c.tcp_fragment.clone())
        }
        .filter(|f| f.enabled);
        let tls_spoof = if is_direct {
            route_spoof
                .cloned()
                .or_else(|| cfg.and_then(|c| c.tls_spoof.clone()))
        } else {
            cfg.and_then(|c| c.tls_spoof.clone())
        }
        .filter(|s| s.enabled);
        if fragment.is_none() && tls_spoof.is_none() {
            return None;
        }
        #[cfg(target_os = "linux")]
        let routing_mark = self
            .linux_dial
            .as_ref()
            .map(|c| c.routing_mark)
            .filter(|&m| m != 0)
            .unwrap_or_else(|| cfg.map_or(0, |c| c.routing_mark));
        #[cfg(not(target_os = "linux"))]
        let routing_mark = cfg.map_or(0, |c| c.routing_mark);

        let netns = self.effective_netns_name();
        let bind_interface = self.resolve_spoof_bind_interface_for_target(
            cfg,
            routing_mark,
            netns.as_deref(),
            target,
            route_ns,
        );

        Some(crate::anti_dpi::AntiDpiTcpConfig {
            fragment,
            tls_spoof,
            is_direct,
            spoof_bind: crate::anti_dpi::TcpSpoofBindContext {
                bind_interface,
                routing_mark,
                routing_table: cfg.and_then(|c| c.routing_table),
                netns,
            },
        })
    }

    fn resolve_spoof_bind_interface_for_target(
        &self,
        cfg: Option<&OutboundDialConfig>,
        routing_mark: u32,
        netns: Option<&str>,
        target: Option<SocketAddr>,
        route_ns: Option<&weneed_routing_core::NetworkSelectionPlan>,
    ) -> Option<Box<str>> {
        if let Some(explicit) = self.explicit_bind_interface_name() {
            return Some(Box::from(explicit));
        }
        if let Some(target_addr) = target {
            if let Ok(snapshot) = self.query_routing_snapshot() {
                return build_tcp_spoof_bind_context_from_snapshot(
                    &snapshot,
                    cfg,
                    None,
                    routing_mark,
                    netns.map(Box::from),
                    Some(target_addr),
                    route_ns,
                )
                .bind_interface;
            }
            return self.last_resolved_bind_interface();
        }
        self.last_resolved_bind_interface().or_else(|| {
            #[cfg(target_os = "linux")]
            let auto_enabled = self
                .linux_dial
                .as_ref()
                .is_some_and(|l| l.auto_detect_interface)
                || cfg.is_some_and(|c| c.auto_detect_interface);
            #[cfg(not(target_os = "linux"))]
            let auto_enabled = cfg.is_some_and(|c| c.auto_detect_interface);
            if !auto_enabled {
                return None;
            }
            let snapshot = self.query_routing_snapshot().ok()?;
            build_tcp_spoof_bind_context_from_snapshot(
                &snapshot,
                cfg,
                None,
                routing_mark,
                None,
                None,
                route_ns,
            )
            .bind_interface
        })
    }

    #[must_use]
    pub fn effective_udp_noise(
        &self,
        is_direct: bool,
        route_noise: Option<&weneed_routing_core::UdpNoisePlan>,
    ) -> Option<Arc<weneed_routing_core::UdpNoisePlan>> {
        if self.tcp_detour_dialer().is_some() {
            return None;
        }
        let cfg = self.outbound_dial.as_ref();
        let plan = if is_direct {
            route_noise
                .cloned()
                .or_else(|| cfg.and_then(|c| c.udp_noise.clone()))
        } else {
            cfg.and_then(|c| c.udp_noise.clone())
        };
        plan.filter(|p| p.enabled).map(Arc::new)
    }
}

#[cfg(windows)]
pub(super) fn select_windows_bind_interface(
    cfg: &OutboundDialConfig,
    target_ip: Option<IpAddr>,
    is_ipv6: bool,
) -> Option<String> {
    if let Some(ip) = target_ip {
        let canon = normalize_ip_addr(ip);
        if canon.is_loopback() || canon.is_multicast() || canon.is_unspecified() {
            return None;
        }
    }
    if let Some(explicit) = cfg.bind_interface.as_deref() {
        return Some(explicit.to_owned());
    }
    if !cfg.auto_detect_interface {
        return None;
    }
    if let Ok(snapshot) = query_host_routing_snapshot() {
        let policy = RouteSelectionPolicy {
            excluded_ifnames: cfg.excluded_ifnames.as_ref(),
            extra_excluded_ifname: None,
            override_android_vpn: false,
            apply_android_vpn_filter: false,
            explicit_bind_interface: None,
            allowed_interfaces: None,
        };
        match select_host_route_for_ip(&snapshot, target_ip, is_ipv6, &policy) {
            RouteSelectionOutcome::ExemptLocal => return None,
            RouteSelectionOutcome::Selected { interface_name, .. } => return Some(interface_name),
            RouteSelectionOutcome::NoMatch => {}
        }
    }
    let adapters = weneed_network_source::query_adapter_dns_info().ok()?;
    if let Some(ip) = target_ip {
        let canon = ip.to_canonical();
        let matches_host_ip = adapters.iter().any(|adapter| {
            adapter.is_up
                && !adapter.is_tunnel
                && match canon {
                    IpAddr::V4(v4) => adapter.ipv4_addresses.contains(&v4),
                    IpAddr::V6(v6) => adapter.ipv6_addresses.contains(&v6),
                }
        });
        if matches_host_ip {
            return None;
        }
    }
    let want_v6 = target_ip.map_or(is_ipv6, |ip| ip.is_ipv6());
    let mut best: Option<(&weneed_network_source::AdapterDnsInfo, u32)> = None;
    for adapter in &adapters {
        if !adapter.is_up
            || adapter.is_loopback
            || adapter.is_tunnel
            || cfg.excluded_ifnames.iter().any(|ex| {
                ex.as_ref() == adapter.name || ex.as_ref().eq_ignore_ascii_case(&adapter.friendly_name)
            })
        {
            continue;
        }
        let metric = if want_v6 {
            if !adapter.has_default_route_v6 || adapter.ipv6_if_index == 0 {
                continue;
            }
            adapter.ipv6_metric
        } else {
            if !adapter.has_default_route_v4 || adapter.if_index == 0 {
                continue;
            }
            adapter.ipv4_metric
        };
        if best.is_none_or(|(_, best_metric)| metric < best_metric) {
            best = Some((adapter, metric));
        }
    }
    best.map(|(adapter, _)| adapter.name.clone())
}

#[cfg(windows)]
fn resolve_windows_interface_source_ip(ifname: &str, want_v6: bool) -> Option<IpAddr> {
    let adapters = weneed_network_source::query_adapter_dns_info().ok()?;
    let adapter = adapters.iter().find(|a| {
        a.is_up
            && (a.name.eq_ignore_ascii_case(ifname)
                || a.friendly_name.eq_ignore_ascii_case(ifname))
    })?;
    if want_v6 {
        adapter.ipv6_addresses.first().copied().map(IpAddr::V6)
    } else {
        adapter.ipv4_addresses.first().copied().map(IpAddr::V4)
    }
}

fn fallback_elapsed() -> Duration {
    static ORIGIN: OnceLock<Instant> = OnceLock::new();
    ORIGIN.get_or_init(Instant::now).elapsed()
}

fn fallback_deadline_ms(elapsed: Duration) -> u64 {
    let deadline = elapsed.saturating_add(Duration::from_secs(5));
    u64::try_from(deadline.as_nanos().div_ceil(1_000_000)).unwrap_or(u64::MAX)
}

fn fallback_active_at(until_ms: u64, elapsed: Duration) -> bool {
    // Compare the floor of now with the ceiling of the deadline. This also
    // keeps the zero sentinel inactive at the process clock's origin.
    elapsed.as_millis() < u128::from(until_ms)
}

#[cfg(test)]
mod fallback_window_tests {
    use super::*;

    #[test]
    fn monotonic_window_rounds_only_its_deadline_up() {
        assert!(!fallback_active_at(0, Duration::ZERO));
        assert_eq!(fallback_deadline_ms(Duration::ZERO), 5_000);
        for (start_ns, end_ms) in [(1_000_000, 5_001), (1_000_001, 5_002), (1_999_999, 5_002)] {
            let start = Duration::from_nanos(start_ns);
            let deadline = fallback_deadline_ms(start);
            assert_eq!(deadline, end_ms);
            let last = Duration::from_millis(deadline)
                .checked_sub(Duration::from_nanos(1))
                .expect("positive fallback deadline");
            assert!(fallback_active_at(deadline, last));
            assert!(!fallback_active_at(
                deadline,
                Duration::from_millis(deadline)
            ));
            assert!(last < start + Duration::from_secs(5) + Duration::from_millis(1));
        }
        assert_eq!(fallback_deadline_ms(Duration::MAX), u64::MAX);
    }

    #[test]
    fn clones_share_the_window_and_clear_it_with_zero() {
        let slot = Arc::new(AtomicU64::new(0));
        let config = OutboundDialConfig {
            network_selection: Some(weneed_routing_core::NetworkSelectionPlan {
                strategy: weneed_routing_core::NetworkSelectionStrategy::Fallback,
                types: None,
                fallback_types: None,
                fallback_delay_ms: 300,
            }),
            fallback_until_ms: Some(Arc::clone(&slot)),
            ..OutboundDialConfig::default()
        };
        let platform = PlatformNetwork::default().with_outbound_dial(config);
        let before = fallback_elapsed();
        platform.record_network_selection_fallback(true);
        let deadline = slot.load(Ordering::Acquire);
        assert!(
            (fallback_deadline_ms(before)..=fallback_deadline_ms(fallback_elapsed()))
                .contains(&deadline)
        );
        platform.clone().record_network_selection_fallback(false);
        assert_eq!(slot.load(Ordering::Acquire), 0);
    }
}

/// Samples a pseudo-random host address inside `prefix` using `aws-lc-rs` CSPRNG.
///
/// # Errors
/// Returns [`PlatformNetworkError::Create`] if the platform CSPRNG fails to generate random bytes.
pub fn sample_ip_prefix_csprng(
    prefix: weneed_routing_core::IpPrefix,
) -> Result<IpAddr, PlatformNetworkError> {
    let mut rng_bytes = [0_u8; 16];
    aws_lc_rs::rand::fill(&mut rng_bytes)
        .map_err(|_| PlatformNetworkError::Create { kind: PlatformIoErrorKind::Other })?;
    let plen = prefix.prefix_len();
    match prefix.network() {
        IpAddr::V4(net) => {
            if plen >= 32 {
                return Ok(IpAddr::V4(net));
            }
            let net_u32 = u32::from(net);
            let host_bits = 32 - plen;
            let host_mask = if host_bits == 32 {
                u32::MAX
            } else {
                (1_u32 << host_bits) - 1
            };
            let mut host = u32::from_be_bytes([rng_bytes[0], rng_bytes[1], rng_bytes[2], rng_bytes[3]])
                & host_mask;
            // Avoid network (all-0) and broadcast (all-1) for /30 or wider IPv4 subnets.
            if plen <= 30 && (host == 0 || host == host_mask) {
                host = 1;
            }
            Ok(IpAddr::V4(Ipv4Addr::from(net_u32 | host)))
        }
        IpAddr::V6(net) => {
            if plen >= 128 {
                return Ok(IpAddr::V6(net));
            }
            let net_u128 = u128::from(net);
            let host_bits = 128 - plen;
            let host_mask = if host_bits == 128 {
                u128::MAX
            } else {
                (1_u128 << host_bits) - 1
            };
            let mut host = u128::from_be_bytes(rng_bytes) & host_mask;
            // Avoid all-0 Subnet-Router Anycast address when >= 2 addresses exist.
            if plen <= 127 && host == 0 {
                host = 1;
            }
            Ok(IpAddr::V6(Ipv6Addr::from(net_u128 | host)))
        }
    }
}

#[cfg(target_os = "android")]
pub(super) fn select_android_bind_interface(
    cfg: &OutboundDialConfig,
    target_ip: Option<IpAddr>,
    is_ipv6: bool,
) -> Option<(String, bool)> {
    if let Some(ip) = target_ip {
        let canon = normalize_ip_addr(ip);
        if canon.is_loopback() || canon.is_multicast() || canon.is_unspecified() {
            return None;
        }
    }
    if let Some(explicit) = cfg.bind_interface.as_deref() {
        return Some((explicit.to_owned(), true));
    }
    if !cfg.auto_detect_interface {
        return None;
    }
    if let Ok(snapshot) = query_host_routing_snapshot() {
        let policy = RouteSelectionPolicy {
            excluded_ifnames: cfg.excluded_ifnames.as_ref(),
            extra_excluded_ifname: None,
            override_android_vpn: cfg.override_android_vpn,
            apply_android_vpn_filter: true,
            explicit_bind_interface: None,
            allowed_interfaces: None,
        };
        match select_host_route_for_ip(&snapshot, target_ip, is_ipv6, &policy) {
            RouteSelectionOutcome::ExemptLocal => return None,
            RouteSelectionOutcome::Selected { interface_name, .. } => {
                return Some((interface_name, false));
            }
            RouteSelectionOutcome::NoMatch => {}
        }
    }
    let ifname = if target_ip.map_or(is_ipv6, |ip| ip.is_ipv6()) {
        weneed_network_source::linux::detect_default_ipv6_interface()
            .ok()
            .flatten()
            .map(|r| r.interface.name)
            .or_else(|| {
                weneed_network_source::linux::detect_default_ipv4_interface()
                    .ok()
                    .flatten()
                    .map(|r| r.interface.name)
            })?
    } else {
        weneed_network_source::linux::detect_default_ipv4_interface()
            .ok()
            .flatten()
            .map(|r| r.interface.name)
            .or_else(|| {
                weneed_network_source::linux::detect_default_ipv6_interface()
                    .ok()
                    .flatten()
                    .map(|r| r.interface.name)
            })?
    };
    if cfg
        .excluded_ifnames
        .iter()
        .any(|ex| ex.as_ref() == ifname.as_str())
    {
        return None;
    }
    if !cfg.override_android_vpn && (ifname.starts_with("tun") || ifname.starts_with("ppp")) {
        return None;
    }
    Some((ifname, false))
}

#[cfg(any(target_os = "macos", target_os = "ios"))]
pub(super) fn select_darwin_bind_interface(
    cfg: &OutboundDialConfig,
    target_ip: Option<IpAddr>,
    is_ipv6: bool,
) -> Option<String> {
    if let Some(ip) = target_ip {
        let canon = normalize_ip_addr(ip);
        if canon.is_loopback() || canon.is_multicast() || canon.is_unspecified() {
            return None;
        }
    }
    if let Some(explicit) = cfg.bind_interface.as_deref() {
        return Some(explicit.to_owned());
    }
    if !cfg.auto_detect_interface {
        return None;
    }
    if let Ok(snapshot) = query_host_routing_snapshot() {
        let policy = RouteSelectionPolicy {
            excluded_ifnames: cfg.excluded_ifnames.as_ref(),
            extra_excluded_ifname: None,
            override_android_vpn: false,
            apply_android_vpn_filter: false,
            explicit_bind_interface: None,
            allowed_interfaces: None,
        };
        match select_host_route_for_ip(&snapshot, target_ip, is_ipv6, &policy) {
            RouteSelectionOutcome::ExemptLocal => return None,
            RouteSelectionOutcome::Selected { interface_name, .. } => return Some(interface_name),
            RouteSelectionOutcome::NoMatch => {}
        }
    }
    #[cfg(target_os = "macos")]
    {
        let ifname = weneed_network_source::darwin::detect_default_darwin_interface(is_ipv6)
            .ok()
            .flatten()?;
        if ifname.strip_prefix("utun").is_some_and(|unit| {
            !unit.is_empty() && unit.bytes().all(|byte| byte.is_ascii_digit())
        }) || cfg
            .excluded_ifnames
            .iter()
            .any(|ex| ex.as_ref() == ifname.as_str())
        {
            return None;
        }
        Some(ifname)
    }
    #[cfg(target_os = "ios")]
    {
        None
    }
}

#[cfg(target_os = "linux")]
fn query_linux_routing_snapshot(cfg: &LinuxOutboundDialConfig) -> io::Result<HostRoutingSnapshot> {
    let query = || {
        let mut snapshot = query_host_routing_snapshot()?;
        if let Some(exclusions) = cfg.extra_excluded_ifname.as_ref().and_then(|slot| slot.get()) {
            exclusions.mark_tunnels(cfg.netns.as_ref(), &mut snapshot);
        }
        Ok(snapshot)
    };
    cfg.netns.as_ref().map_or_else(query, |ns| ns.run(query))
}

#[cfg(target_os = "linux")]
pub(super) fn select_linux_bind_interface(
    cfg: &LinuxOutboundDialConfig,
    target_ip: Option<IpAddr>,
    is_ipv6: bool,
) -> Option<String> {
    use weneed_network_source::linux::{
        IFF_POINTOPOINT, LinuxInterfaceInfo, detect_default_ipv4_interface,
        detect_default_ipv6_interface,
    };

    if let Some(ip) = target_ip {
        let canon = normalize_ip_addr(ip);
        if canon.is_loopback() || canon.is_multicast() || canon.is_unspecified() {
            return None;
        }
    }
    if let Some(explicit) = cfg.bind_interface.as_deref() {
        return Some(explicit.to_owned());
    }
    if !cfg.auto_detect_interface {
        return None;
    }
    let exclusions = cfg.extra_excluded_ifname.as_ref().and_then(|slot| slot.get());
    if let Ok(snapshot) = query_linux_routing_snapshot(cfg) {
        let policy = RouteSelectionPolicy {
            excluded_ifnames: cfg.excluded_ifnames.as_ref(),
            extra_excluded_ifname: None,
            override_android_vpn: cfg.override_android_vpn,
            apply_android_vpn_filter: false,
            explicit_bind_interface: None,
            allowed_interfaces: None,
        };
        match select_host_route_for_ip(&snapshot, target_ip, is_ipv6, &policy) {
            RouteSelectionOutcome::ExemptLocal => return None,
            RouteSelectionOutcome::Selected { interface_name, .. } => return Some(interface_name),
            RouteSelectionOutcome::NoMatch => {}
        }
    }
    let is_excluded = |iface: &LinuxInterfaceInfo| {
        let name = iface.name.as_str();
        cfg.excluded_ifnames.iter().any(|ex| ex.as_ref() == name)
            || (iface.flags & IFF_POINTOPOINT != 0
                && exclusions.is_some_and(|ex| ex.contains(cfg.netns.as_ref(), iface.index, name)))
    };
    let detect = || {
        let iface = if target_ip.map_or(is_ipv6, |ip| ip.is_ipv6()) {
            detect_default_ipv6_interface()?.map(|entry| entry.interface)
        } else {
            detect_default_ipv4_interface()?.map(|entry| entry.interface)
        };
        Ok(iface.filter(|iface| !is_excluded(iface)).map(|iface| iface.name))
    };
    cfg.netns.as_ref().map_or_else(detect, |ns| ns.run(detect)).ok().flatten()
}

#[cfg(test)]
mod icmp_dial_selection_tests {
    use super::*;

    #[test]
    fn resolve_icmp_bind_target_honors_explicit_interface_and_protect_path() {
        let cfg = OutboundDialConfig {
            bind_interface: Some(Box::from("eth-explicit")),
            protect_path: Some(Box::from("/tmp/vpn-protect.sock")),
            ..OutboundDialConfig::default()
        };
        let platform = PlatformNetwork::default().with_outbound_dial(cfg);

        // Positive: explicit bindInterface takes precedence and protectPath is exposed.
        let (iface, _) = platform
            .resolve_icmp_bind_target(None, None, IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)))
            .expect("explicit bindInterface must succeed");
        assert_eq!(iface.as_deref(), Some("eth-explicit"));
        assert_eq!(platform.effective_protect_path(), Some("/tmp/vpn-protect.sock"));

        // Negative: empty protectPath is ignored.
        let empty_protect = OutboundDialConfig {
            protect_path: Some(Box::from("")),
            ..OutboundDialConfig::default()
        };
        let platform_empty = PlatformNetwork::default().with_outbound_dial(empty_protect);
        assert_eq!(platform_empty.effective_protect_path(), None);
        assert!(platform_empty.protect_unix_fd(3).is_ok());
    }

    #[test]
    fn resolve_icmp_bind_target_honors_network_selection_and_loopback_exemption() {
        let ns_impossible = weneed_routing_core::NetworkSelectionPlan {
            strategy: weneed_routing_core::NetworkSelectionStrategy::Default,
            types: Some(Box::new([weneed_routing_core::HostNetworkType::Cellular])),
            fallback_types: None,
            fallback_delay_ms: 300,
        };
        let cfg = OutboundDialConfig {
            network_selection: Some(ns_impossible),
            ..OutboundDialConfig::default()
        };
        let platform = PlatformNetwork::default().with_outbound_dial(cfg);

        // Positive exemption: loopback bypasses networkSelection and autoDetectInterface.
        let (lo_iface, lo_src) = platform
            .resolve_icmp_bind_target(None, None, IpAddr::V4(Ipv4Addr::LOCALHOST))
            .expect("loopback ICMP must bypass networkSelection");
        assert!(lo_iface.is_none());
        assert!(lo_src.is_none());

        // Fail-Closed check: when resolve_network_selection_interfaces returns NoMatchingInterface,
        // resolve_icmp_bind_target must return Err(AddrNotAvailable) rather than silently leaking.
        let dst = IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8));
        match platform.resolve_network_selection_interfaces(None, dst) {
            NetworkSelectionCandidates::NoMatchingInterface => {
                let err = platform
                    .resolve_icmp_bind_target(None, None, dst)
                    .unwrap_err();
                assert_eq!(err.kind(), std::io::ErrorKind::AddrNotAvailable);
            }
            NetworkSelectionCandidates::Ordered { .. } => {
                let (iface, _) = platform.resolve_icmp_bind_target(None, None, dst).unwrap();
                assert!(iface.is_some());
            }
            NetworkSelectionCandidates::NoneNeeded => {
                // Host reported no enumerable interfaces; fallback to default routing is expected.
                let _ = platform.resolve_icmp_bind_target(None, None, dst).unwrap();
            }
        }
    }
}
