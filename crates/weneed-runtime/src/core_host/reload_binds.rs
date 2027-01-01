// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Typed bind-endpoint inventory and overlap classification for atomic hot-reloads.
//!
//! Separates accept-stoppable stream listeners (proxy TCP, ACME challenge TCP,
//! DNS TCP/DoT/DoH, Unix domain sockets) from shared-FD UDP listeners (proxy UDP,
//! QUIC/H3, Hysteria 2, TUIC, mKCP, DNS UDP/DoQ/DoH3, `WireGuard`), management API
//! endpoints, and TUN interfaces so `CoreReloadHost` can pick the exact cutover
//! strategy without false-positive TCP/UDP collisions or `AddrInUse` double-death.

use std::net::{IpAddr, Ipv6Addr, SocketAddr};

use weneed_config_adapter::{CoreConfigPlan, NativeApiListenEndpoint};

use crate::dns_inbound::DnsPlannedBindEndpoints;

/// Resource requiring a stop before a replacement can start. No paths, addresses
/// or configuration contents are included in the management receipt.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CoreReloadResource {
    SharedDatagram,
    Tun,
    ApiListener,
    RecoveryDatagram,
    NonResumableListener,
}

impl std::fmt::Display for CoreReloadResource {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::SharedDatagram => "overlapping shared UDP listener",
            Self::Tun => "overlapping TUN device or associated listener",
            Self::ApiListener => "incompatible management listener",
            Self::RecoveryDatagram => "shared UDP listener needed for recovery",
            Self::NonResumableListener => "non-resumable listener",
        })
    }
}

/// High-level cutover strategy required when transitioning from an older generation
/// (active or draining) to a candidate generation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum ReloadOverlapKind {
    /// No OS socket/interface collision; candidate may bind and start before retiring old.
    None,
    /// Only accept-stoppable stream listeners collide (TCP / ACME / DNS-TCP / Unix, or
    /// old business TCP/Unix repurposed by candidate API). Stopping accept loops on the
    /// older generation releases the colliding FDs while live sessions continue draining.
    StoppableOnly,
    /// At least one shared-FD UDP/QUIC/WireGuard endpoint, TUN device, or non-stoppable
    /// active API endpoint collides; the older generation must stop completely before
    /// the candidate binds.
    RequiresFullCutover(CoreReloadResource),
}

/// Complete overlap assessment between an older generation and a candidate generation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct ReloadOverlapAssessment {
    pub(crate) kind: ReloadOverlapKind,
    /// `true` when holding the older generation's `ApiHandoffHandle` across shutdown
    /// would keep an OS socket open that blocks the candidate from binding (for example,
    /// old API TCP/Unix repurposed as a business listener, or API bind-address widening
    /// such as `127.0.0.1:P` -> `0.0.0.0:P` that exact-key handoff cannot adopt).
    pub(crate) api_handoff_incompatible: bool,
}

/// Protocol-aware inventory of every OS socket or interface bound by one Core generation.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub(crate) struct ReloadBindInventory {
    pub(crate) tcp_stoppable: Vec<SocketAddr>,
    pub(crate) tcp_stoppable_port_ranges: Vec<(u16, u16)>,
    pub(crate) udp_shared_fd: Vec<SocketAddr>,
    pub(crate) udp_shared_port_ranges: Vec<(u16, u16)>,
    pub(crate) unix_stoppable: Vec<(Box<str>, bool)>,
    pub(crate) api_tcp: Vec<SocketAddr>,
    api_tcp_keys: Vec<(SocketAddr, u32, Option<i32>)>,
    pub(crate) api_unix: Vec<(Box<str>, bool)>,
    api_unix_modes: Vec<(Box<str>, u32)>,
    pub(crate) has_tun: bool,
}

impl ReloadBindInventory {
    pub(crate) fn extend_tcp_stoppable(&mut self, addrs: &[SocketAddr]) {
        for &addr in addrs {
            if !self.tcp_stoppable.contains(&addr) {
                self.tcp_stoppable.push(addr);
            }
        }
    }

    pub(crate) fn extend_udp_shared_fd(&mut self, addrs: &[SocketAddr]) {
        for &addr in addrs {
            if !self.udp_shared_fd.contains(&addr) {
                self.udp_shared_fd.push(addr);
            }
        }
    }

    pub(crate) fn extend_tcp_port_ranges(&mut self, ranges: &[(u16, u16)]) {
        for &range in ranges {
            if !self.tcp_stoppable_port_ranges.contains(&range) {
                self.tcp_stoppable_port_ranges.push(range);
            }
        }
    }

    pub(crate) fn extend_udp_port_ranges(&mut self, ranges: &[(u16, u16)]) {
        for &range in ranges {
            if !self.udp_shared_port_ranges.contains(&range) {
                self.udp_shared_port_ranges.push(range);
            }
        }
    }

    pub(crate) fn extend_unix_stoppable(&mut self, endpoints: &[(Box<str>, bool)]) {
        for ep in endpoints {
            if !self.unix_stoppable.contains(ep) {
                self.unix_stoppable.push(ep.clone());
            }
        }
    }

    pub(crate) fn extend_from_dns_planned(&mut self, dns: &DnsPlannedBindEndpoints) {
        self.extend_tcp_stoppable(&dns.tcp_addrs);
        self.extend_udp_shared_fd(&dns.udp_addrs);
        self.extend_tcp_port_ranges(&dns.tcp_host_selection_ports);
        self.extend_udp_port_ranges(&dns.udp_host_selection_ports);
        self.extend_unix_stoppable(&dns.unix_endpoints);
    }

    pub(crate) fn extend_from_api_plan(&mut self, config: &CoreConfigPlan) {
        let api = config.api();
        if !api.enabled {
            return;
        }
        for listener in &api.listeners {
            match &listener.endpoint {
                NativeApiListenEndpoint::Tcp { address, routing_mark, routing_table, .. } => {
                    if !self.api_tcp.contains(address) {
                        self.api_tcp.push(*address);
                    }
                    let key = (*address, *routing_mark, *routing_table);
                    if !self.api_tcp_keys.contains(&key) {
                        self.api_tcp_keys.push(key);
                    }
                }
                NativeApiListenEndpoint::Unix {
                    path, is_abstract, mode,
                } => {
                    if !*is_abstract {
                        self.api_unix_modes.push((path.clone(), mode.unwrap_or(0o600)));
                    }
                    let ep = (path.clone(), *is_abstract);
                    if !self.api_unix.contains(&ep) {
                        self.api_unix.push(ep);
                    }
                }
                NativeApiListenEndpoint::Pipe { .. } => {}
            }
        }
    }

    pub(crate) fn extend_from_wireguard_config(&mut self, config: &CoreConfigPlan) {
        for ep in config.wireguard_endpoints() {
            if ep.dial.options.detour_index.is_some() {
                continue;
            }
            for listen in &ep.settings.listen {
                let addr = SocketAddr::new(listen.address, listen.port);
                if !self.udp_shared_fd.contains(&addr) {
                    self.udp_shared_fd.push(addr);
                }
            }
        }
    }

    pub(crate) fn extend_from_inbound_unix_config(&mut self, config: &CoreConfigPlan) {
        for inbound in config.inbounds() {
            for unix_sock in inbound.unix_listeners() {
                let ep = (Box::from(unix_sock.path()), unix_sock.is_abstract());
                if !self.unix_stoppable.contains(&ep) {
                    self.unix_stoppable.push(ep);
                }
            }
        }
    }

    pub(crate) fn replace_api_tcp(&mut self, bound: &[SocketAddr]) {
        self.api_tcp.clear();
        for &addr in bound {
            if !self.api_tcp.contains(&addr) {
                self.api_tcp.push(addr);
            }
        }
    }

    /// Returns a view of this inventory after `stop_accepting_listeners()` has
    /// released all stoppable TCP and Unix listening sockets while draining.
    #[must_use]
    pub(crate) fn with_stoppable_listeners_released(&self) -> Self {
        Self {
            tcp_stoppable: Vec::new(),
            tcp_stoppable_port_ranges: Vec::new(),
            udp_shared_fd: self.udp_shared_fd.clone(),
            udp_shared_port_ranges: self.udp_shared_port_ranges.clone(),
            unix_stoppable: Vec::new(),
            api_tcp: self.api_tcp.clone(),
            api_tcp_keys: self.api_tcp_keys.clone(),
            api_unix: self.api_unix.clone(),
            api_unix_modes: self.api_unix_modes.clone(),
            has_tun: self.has_tun,
        }
    }

    /// Remove the API entries from a temporary inventory after the physical
    /// API listeners have acknowledged release. The original configuration
    /// inventory must be retained for recovery.
    pub(crate) fn clear_released_api_bindings(&mut self) {
        self.api_tcp.clear();
        self.api_tcp_keys.clear();
        self.api_unix.clear();
        self.api_unix_modes.clear();
    }

    /// A draining generation may retain an old inventory after its API
    /// listeners have released their bindings. Do not discard the remaining
    /// traffic bindings, or discard API entries without release confirmation.
    pub(crate) fn assess_overlap_with_api_release(
        &self,
        candidate: &Self,
        api_released: impl FnOnce() -> bool,
    ) -> ReloadOverlapAssessment {
        let overlap = self.assess_overlap(candidate);
        if !overlap.api_handoff_incompatible || !api_released() {
            return overlap;
        }
        let mut bindings = self.clone();
        bindings.clear_released_api_bindings();
        bindings.assess_overlap(candidate)
    }

    /// Whether the configured datagram binds would collide with live ones.
    pub(crate) fn shared_datagrams_overlap(&self, next: &Self) -> bool {
        tcp_sets_overlap(
            &self.udp_shared_fd,
            &self.udp_shared_port_ranges,
            &next.udp_shared_fd,
            &next.udp_shared_port_ranges,
        )
    }

    /// Classifies bind conflicts between `self` (an active or draining older generation)
    /// and `candidate` (the newly prepared generation about to bind).
    #[must_use]
    pub(crate) fn assess_overlap(&self, candidate: &Self) -> ReloadOverlapAssessment {
        let api_cross_from_old =
            tcp_sets_overlap(&self.api_tcp, &[], &candidate.tcp_stoppable, &candidate.tcp_stoppable_port_ranges)
                || unix_sets_overlap(&self.api_unix, &candidate.unix_stoppable);
        let api_non_exact_self_overlap = self.api_tcp.iter().any(|old_addr| {
            candidate.api_tcp.iter().any(|new_addr| {
                socket_addrs_overlap(*old_addr, *new_addr)
                    && (old_addr.ip().to_canonical() != new_addr.ip().to_canonical()
                        || self.api_tcp_keys.iter().find(|key| key.0 == *old_addr)
                            != candidate.api_tcp_keys.iter().find(|key| key.0 == *new_addr))
            })
        });
        let unix_needs_rebind = self.api_unix_modes.iter().any(|(old_path, old_mode)| {
            candidate.api_unix_modes.iter().any(|(new_path, new_mode)| {
                old_path == new_path && *new_mode & !*old_mode != 0
            })
        });
        let api_handoff_incompatible = api_cross_from_old || api_non_exact_self_overlap || unix_needs_rebind;

        let udp_overlap = self.shared_datagrams_overlap(candidate);
        let tun_overlap = self.has_tun && candidate.has_tun;

        let stoppable_overlap = tcp_sets_overlap(
            &self.tcp_stoppable,
            &self.tcp_stoppable_port_ranges,
            &candidate.tcp_stoppable,
            &candidate.tcp_stoppable_port_ranges,
        ) || unix_sets_overlap(&self.unix_stoppable, &candidate.unix_stoppable)
            || tcp_sets_overlap(
                &self.tcp_stoppable,
                &self.tcp_stoppable_port_ranges,
                &candidate.api_tcp,
                &[],
            )
            || unix_sets_overlap(&self.unix_stoppable, &candidate.api_unix);

        let kind = if udp_overlap {
            ReloadOverlapKind::RequiresFullCutover(CoreReloadResource::SharedDatagram)
        } else if tun_overlap || (self.has_tun && stoppable_overlap) {
            ReloadOverlapKind::RequiresFullCutover(CoreReloadResource::Tun)
        } else if api_handoff_incompatible {
            ReloadOverlapKind::RequiresFullCutover(CoreReloadResource::ApiListener)
        } else if stoppable_overlap {
            ReloadOverlapKind::StoppableOnly
        } else {
            ReloadOverlapKind::None
        };

        ReloadOverlapAssessment {
            kind,
            api_handoff_incompatible,
        }
    }
}

fn socket_addrs_overlap(x: SocketAddr, y: SocketAddr) -> bool {
    if x.port() == 0 || y.port() == 0 || x.port() != y.port() {
        return false;
    }
    let x_ip = x.ip().to_canonical();
    let y_ip = y.ip().to_canonical();
    if x_ip == y_ip {
        return true;
    }
    let x_v6_wild = x_ip == IpAddr::V6(Ipv6Addr::UNSPECIFIED);
    let y_v6_wild = y_ip == IpAddr::V6(Ipv6Addr::UNSPECIFIED);
    if x_v6_wild || y_v6_wild {
        return true;
    }
    x_ip.is_ipv4() && y_ip.is_ipv4() && (x_ip.is_unspecified() || y_ip.is_unspecified())
}

fn port_in_ranges(port: u16, ranges: &[(u16, u16)]) -> bool {
    port != 0 && ranges.iter().any(|&(from, to)| from != 0 && port >= from && port <= to)
}

fn ranges_overlap(a: &[(u16, u16)], b: &[(u16, u16)]) -> bool {
    a.iter().any(|&(a_from, a_to)| {
        a_from != 0
            && b.iter().any(|&(b_from, b_to)| {
                b_from != 0 && a_from <= b_to && b_from <= a_to
            })
    })
}

fn tcp_sets_overlap(
    a_addrs: &[SocketAddr],
    a_ranges: &[(u16, u16)],
    b_addrs: &[SocketAddr],
    b_ranges: &[(u16, u16)],
) -> bool {
    if a_addrs
        .iter()
        .any(|&x| b_addrs.iter().any(|&y| socket_addrs_overlap(x, y)))
    {
        return true;
    }
    if a_addrs.iter().any(|addr| port_in_ranges(addr.port(), b_ranges)) {
        return true;
    }
    if b_addrs.iter().any(|addr| port_in_ranges(addr.port(), a_ranges)) {
        return true;
    }
    ranges_overlap(a_ranges, b_ranges)
}

fn unix_sets_overlap(a: &[(Box<str>, bool)], b: &[(Box<str>, bool)]) -> bool {
    a.iter().any(|x| b.contains(x))
}

#[cfg(test)]
mod tests {
    use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};

    use super::{CoreReloadResource, ReloadBindInventory, ReloadOverlapKind};

    fn v4(port: u16) -> SocketAddr {
        SocketAddr::from((Ipv4Addr::LOCALHOST, port))
    }

    fn v4_any(port: u16) -> SocketAddr {
        SocketAddr::from((Ipv4Addr::UNSPECIFIED, port))
    }

    fn v6_any(port: u16) -> SocketAddr {
        SocketAddr::from((Ipv6Addr::UNSPECIFIED, port))
    }

    #[test]
    fn same_port_across_tcp_and_udp_is_disjoint() {
        let mut active = ReloadBindInventory::default();
        active.extend_tcp_stoppable(&[v4(1080)]);
        let mut candidate = ReloadBindInventory::default();
        candidate.extend_udp_shared_fd(&[v4(1080)]);
        let res = active.assess_overlap(&candidate);
        assert_eq!(res.kind, ReloadOverlapKind::None);
        assert!(!res.api_handoff_incompatible);
    }

    #[test]
    fn ephemeral_port_zero_never_collides() {
        let mut active = ReloadBindInventory::default();
        active.extend_tcp_stoppable(&[v4(0)]);
        active.extend_udp_shared_fd(&[v4(0)]);
        let res = active.assess_overlap(&active);
        assert_eq!(res.kind, ReloadOverlapKind::None);
    }

    #[test]
    fn udp_and_wildcard_udp_require_full_cutover() {
        let mut active = ReloadBindInventory::default();
        active.extend_udp_shared_fd(&[v4(5353)]);
        let mut candidate = ReloadBindInventory::default();
        candidate.extend_udp_shared_fd(&[v6_any(5353)]);
        let res = active.assess_overlap(&candidate);
        assert_eq!(res.kind, ReloadOverlapKind::RequiresFullCutover(CoreReloadResource::SharedDatagram));
        assert!(!res.api_handoff_incompatible);
    }

    #[test]
    fn same_exact_api_tcp_is_handoff_compatible_disjoint() {
        let mut active = ReloadBindInventory::default();
        active.api_tcp.push(v4(9090));
        active.extend_tcp_stoppable(&[v4(1080)]);
        let mut candidate = ReloadBindInventory::default();
        candidate.api_tcp.push(v4(9090));
        candidate.extend_tcp_stoppable(&[v4(1081)]);
        let res = active.assess_overlap(&candidate);
        assert_eq!(res.kind, ReloadOverlapKind::None);
        assert!(!res.api_handoff_incompatible);
    }

    #[test]
    fn api_bind_options_changes_require_rebinding() {
        let addr = v4(9090);
        let mut current = ReloadBindInventory::default();
        current.api_tcp.push(addr);
        current.api_tcp_keys.push((addr, 3, Some(10)));
        assert_eq!(current.assess_overlap(&current).kind, ReloadOverlapKind::None);
        for key in [(addr, 4, Some(10)), (addr, 3, Some(20))] {
            let mut next = current.clone();
            next.api_tcp_keys[0] = key;
            let change = current.assess_overlap(&next);
            assert_eq!(change.kind, ReloadOverlapKind::RequiresFullCutover(CoreReloadResource::ApiListener));
            assert!(change.api_handoff_incompatible);
        }
    }

    #[test]
    fn api_wildcard_widening_requires_full_cutover_without_handoff() {
        let mut active = ReloadBindInventory::default();
        active.api_tcp.push(v4(9090));
        let mut candidate = ReloadBindInventory::default();
        candidate.api_tcp.push(v4_any(9090));
        let res = active.assess_overlap(&candidate);
        assert_eq!(res.kind, ReloadOverlapKind::RequiresFullCutover(CoreReloadResource::ApiListener));
        assert!(res.api_handoff_incompatible);
    }

    #[test]
    fn api_and_business_tcp_cross_role_swap_classified_accurately() {
        let mut active = ReloadBindInventory::default();
        active.api_tcp.push(v4(9090));
        let mut candidate = ReloadBindInventory::default();
        candidate.extend_tcp_stoppable(&[v4(9090)]);
        let res = active.assess_overlap(&candidate);
        assert_eq!(res.kind, ReloadOverlapKind::RequiresFullCutover(CoreReloadResource::ApiListener));
        assert!(res.api_handoff_incompatible);

        // Old business TCP -> new API TCP only needs stopping old business accept loops.
        let reverse = candidate.assess_overlap(&active);
        assert_eq!(reverse.kind, ReloadOverlapKind::StoppableOnly);
        assert!(!reverse.api_handoff_incompatible);
    }

    #[test]
    fn cleared_api_view_preserves_original_inventory_and_traffic_bindings() {
        let mut original = ReloadBindInventory::default();
        original.extend_tcp_stoppable(&[v4(1080)]);
        original.extend_udp_shared_fd(&[v4(5353)]);
        original.api_tcp.push(v4(9090));
        original.api_tcp_keys.push((v4(9090), 3, Some(10)));
        original.api_unix.push((Box::from("test-api.sock"), false));
        original.api_unix_modes.push((Box::from("test-api.sock"), 0o600));
        original.has_tun = true;
        let unchanged = original.clone();
        let mut view = original.clone();

        view.clear_released_api_bindings();

        assert_eq!(view.api_tcp, [] as [SocketAddr; 0]);
        assert_eq!(view.api_tcp_keys, [] as [(SocketAddr, u32, Option<i32>); 0]);
        assert_eq!(view.api_unix, [] as [(Box<str>, bool); 0]);
        assert_eq!(view.api_unix_modes, [] as [(Box<str>, u32); 0]);
        assert_eq!(view.tcp_stoppable, unchanged.tcp_stoppable);
        assert_eq!(view.udp_shared_fd, unchanged.udp_shared_fd);
        assert!(view.has_tun);
        assert_eq!(original, unchanged);
    }

    #[test]
    fn confirmed_api_release_does_not_remove_other_overlap() {
        let mut old = ReloadBindInventory::default();
        old.api_tcp.push(v4(9090));
        old.extend_tcp_stoppable(&[v4(1080)]);
        let mut next = ReloadBindInventory::default();
        next.extend_tcp_stoppable(&[v4(1080), v4(9090)]);

        let pending = old.assess_overlap_with_api_release(&next, || false);
        assert!(pending.api_handoff_incompatible);
        assert_eq!(pending.kind, ReloadOverlapKind::RequiresFullCutover(CoreReloadResource::ApiListener));

        let confirmed = old.assess_overlap_with_api_release(&next, || true);
        assert!(!confirmed.api_handoff_incompatible);
        assert_eq!(confirmed.kind, ReloadOverlapKind::StoppableOnly);
        assert_eq!(old.api_tcp, vec![v4(9090)]);
    }

    #[test]
    fn unix_path_and_releasing_stoppable_listeners_behave_cleanly() {
        let mut active = ReloadBindInventory::default();
        active.extend_unix_stoppable(&[(Box::from("/tmp/weneed-test.sock"), false)]);
        active.extend_tcp_stoppable(&[v4(1080)]);
        let mut candidate = ReloadBindInventory::default();
        candidate.extend_unix_stoppable(&[(Box::from("/tmp/weneed-test.sock"), false)]);
        assert_eq!(
            active.assess_overlap(&candidate).kind,
            ReloadOverlapKind::StoppableOnly
        );
        let released = active.with_stoppable_listeners_released();
        assert_eq!(
            released.assess_overlap(&candidate).kind,
            ReloadOverlapKind::None
        );
    }
}
