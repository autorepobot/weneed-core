#![forbid(unsafe_code)]
// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause


//! Cross-platform FreeBSD multi-FIB route, loopback, resolvconf, and 4-step teardown planner.
//!
//! Pure computation and validation only; OS ioctls and subprocesses remain in
//! `weneed_network_source::freebsd` and `freebsd_tun_runtime`.

use std::fmt::Write as _;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use weneed_config_adapter::{NativeTunDnsMode, NativeTunFreeBsdEscapeMode, NativeTunPlan};

/// Non-TUN `IFF_UP` direct subnet route to mirror into FreeBSD `escapeRoutingTable`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FreeBsdDirectRoute {
    pub cidr: String,
    pub is_ipv6: bool,
    pub ifname: String,
}

/// Result of inspecting an existing FreeBSD FIB routing table (`netstat -rn -F <fib>`).
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct FreeBsdEscapeFibInspection {
    pub foreign_conflicts: Vec<String>,
    pub has_loopback_v4: bool,
    pub has_loopback_v6: bool,
}

/// Observed FreeBSD kernel FIB runtime sysctls and existing interface state.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FreeBsdHostFibState {
    pub host_fibs: u32,
    pub bind_all_fibs: i32,
    pub my_fibnum: u32,
    pub capture_fib: u32,
    pub existing_interface_fib: Option<u32>,
    pub physical_egress_nic_fib: Option<u32>,
    pub inbound_listener_fibs: Vec<u32>,
    pub escape_v4_gateway: Option<String>,
    pub escape_v6_gateway: Option<String>,
    pub escape_v4_iface: Option<String>,
    pub escape_v6_iface: Option<String>,
    pub escape_fib_foreign_conflicts: Vec<String>,
    pub mirror_direct_routes: Vec<FreeBsdDirectRoute>,
    pub escape_fib_has_loopback_v4: bool,
    pub escape_fib_has_loopback_v6: bool,
    pub effective_ipv4_addresses: Option<Vec<(Ipv4Addr, u8)>>,
    pub effective_ipv6_addresses: Option<Vec<(Ipv6Addr, u8)>>,
}

impl Default for FreeBsdHostFibState {
    fn default() -> Self {
        Self {
            host_fibs: 4,
            bind_all_fibs: 1,
            my_fibnum: 0,
            capture_fib: 0,
            existing_interface_fib: None,
            physical_egress_nic_fib: None,
            inbound_listener_fibs: Vec::new(),
            escape_v4_gateway: None,
            escape_v6_gateway: None,
            escape_v4_iface: None,
            escape_v6_iface: None,
            escape_fib_foreign_conflicts: Vec::new(),
            mirror_direct_routes: Vec::new(),
            escape_fib_has_loopback_v4: true,
            escape_fib_has_loopback_v6: true,
            effective_ipv4_addresses: None,
            effective_ipv6_addresses: None,
        }
    }
}

/// Ordered 4-step teardown phases required to release FreeBSD FIB capture state cleanly.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FreeBsdTeardownPhase {
    RemoveDns,
    DeleteCaptureRoutesWhileTunOpen,
    DeleteOwnedEscapeRoutes,
    CloseFdAndDestroyInterface,
}

/// Single deterministic command emitted by the FreeBSD FIB planner.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FreeBsdPlannedCommand {
    /// Zero-based index of the setup command that must acknowledge this
    /// effect. Only device release is independent of command execution.
    pub setup_index: Option<usize>,
    pub phase: FreeBsdTeardownPhase,
    pub program: String,
    pub args: Vec<String>,
    pub stdin: Option<String>,
}

/// Pure setup, route, DNS, and teardown plan for a FreeBSD TUN instance.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FreeBsdFibPlan {
    pub ifname: String,
    pub escape_fib: u32,
    pub capture_fib: u32,
    pub escape_mode: NativeTunFreeBsdEscapeMode,
    pub add_loopback_route_on_escape_fib: bool,
    pub add_loopback_route_on_capture_fib: bool,
    pub capture_v4_routes: Vec<String>,
    pub capture_v6_routes: Vec<String>,
    pub setup_commands: Vec<(String, Vec<String>, Option<String>)>,
    pub teardown_steps: Vec<FreeBsdPlannedCommand>,
    pub warnings: Vec<String>,
}

/// Formats an interface IP + prefix length into a canonical direct-route network CIDR suitable
/// for FreeBSD `escapeMode: "mirror"`, excluding unspecified, loopback, link-local, and `/0`.
#[must_use]
pub fn direct_route_cidr(ip: IpAddr, prefix_len: u8) -> Option<(String, bool)> {
    match ip {
        IpAddr::V4(v4) => {
            if prefix_len == 0
                || prefix_len > 32
                || v4.is_unspecified()
                || v4.is_loopback()
                || v4.is_link_local()
            {
                return None;
            }
            let mask = !0_u32 << (32 - u32::from(prefix_len));
            let net = Ipv4Addr::from(u32::from(v4) & mask);
            Some((format!("{net}/{prefix_len}"), false))
        }
        IpAddr::V6(v6) => {
            if prefix_len == 0
                || prefix_len > 128
                || v6.is_unspecified()
                || v6.is_loopback()
                || v6.is_unicast_link_local()
            {
                return None;
            }
            let mask = !0_u128 << (128 - u32::from(prefix_len));
            let net = Ipv6Addr::from(u128::from(v6) & mask);
            Some((format!("{net}/{prefix_len}"), true))
        }
    }
}

/// Parses `netstat -rn -F <fib>` output to detect foreign `RTF_GATEWAY` (`G`) / `RTF_STATIC`
/// (`S`) routes in `escapeRoutingTable` and verify `127.0.0.1` / `::1` `lo0` reachability.
#[must_use]
pub fn parse_freebsd_netstat_fib_routes(stdout: &str) -> FreeBsdEscapeFibInspection {
    let mut out = FreeBsdEscapeFibInspection::default();
    for raw_line in stdout.lines() {
        let line = raw_line.trim();
        if line.is_empty()
            || line.starts_with("Routing tables")
            || line.starts_with("Internet:")
            || line.starts_with("Internet6:")
            || line.starts_with("Destination")
        {
            continue;
        }
        let cols: Vec<&str> = line.split_whitespace().collect();
        let [dst, gw, flags, netif, ..] = cols.as_slice() else {
            continue;
        };
        let (dst, gw, flags, netif) = (*dst, *gw, *flags, *netif);

        let is_v4_lo = (dst == "127.0.0.1" || dst == "127.0.0.1/32") && netif == "lo0";
        let is_v6_lo = (dst == "::1" || dst == "::1/128") && netif == "lo0";
        if is_v4_lo {
            out.has_loopback_v4 = true;
            continue;
        }
        if is_v6_lo {
            out.has_loopback_v6 = true;
            continue;
        }
        // Foreign gateway (`G` = RTF_GATEWAY) or static (`S` = RTF_STATIC) route on non-loopback
        // conflicts with `escapeMode: "mirror"` — never forcibly delete pre-existing routes.
        // Kernel built-in IPv6 `lo0` reject routes (`::/96`, `fe80::/10`, etc. with `UGRS lo0`)
        // live on `lo0` and are NOT foreign conflicts.
        if (flags.contains('G') || flags.contains('S')) && netif != "lo0" {
            out.foreign_conflicts
                .push(format!("{dst} via {gw} ({flags} {netif})"));
        }
    }
    out
}

/// Verifies post-write that every published TUN DNS IP took effect in `/etc/resolv.conf`
/// (`nameserver <ip>`) or FreeBSD `local_unbound` forwarding (`/var/unbound/forward.conf`
/// `forward-addr: <ip>`).
///
/// # Errors
/// Returns an error listing published DNS IPs missing from both resolver configurations.
pub fn verify_freebsd_resolvconf_applied(
    published_dns_ips: &[IpAddr],
    resolv_conf_content: Option<&str>,
    local_unbound_forward_content: Option<&str>,
) -> Result<(), String> {
    if published_dns_ips.is_empty() {
        return Ok(());
    }
    let mut active_ips: Vec<IpAddr> = Vec::new();
    if let Some(content) = resolv_conf_content {
        for raw_line in content.lines() {
            let line = raw_line.split('#').next().unwrap_or("").trim();
            let mut parts = line.split_whitespace();
            if parts.next() == Some("nameserver")
                && let Some(token) = parts.next()
                && let Ok(ip) = token.parse::<IpAddr>()
            {
                active_ips.push(ip);
            }
        }
    }
    if let Some(content) = local_unbound_forward_content {
        for raw_line in content.lines() {
            let line = raw_line.split('#').next().unwrap_or("").trim();
            if let Some(rest) = line.strip_prefix("forward-addr:") {
                let token = rest.split_whitespace().next().unwrap_or("");
                let ip_part = token.split('@').next().unwrap_or("");
                if let Ok(ip) = ip_part.parse::<IpAddr>() {
                    active_ips.push(ip);
                }
            }
        }
    }
    let missing: Vec<String> = published_dns_ips
        .iter()
        .filter(|ip| !active_ips.contains(ip))
        .map(ToString::to_string)
        .collect();
    if !missing.is_empty() {
        return Err(format!(
            "FreeBSD resolvconf verification failed: published DNS IP(s) [{}] not present in /etc/resolv.conf or local_unbound forward.conf",
            missing.join(", ")
        ));
    }
    Ok(())
}

const fn mask_for(bits: u8, len: u8) -> u128 {
    if len == 0 {
        0
    } else if len >= bits {
        if bits == 32 { u32::MAX as u128 } else { u128::MAX }
    } else {
        let shift = bits - len;
        let full = if bits == 32 { u32::MAX as u128 } else { u128::MAX };
        full << shift
    }
}

fn subtract_cidr(target: (u128, u8), exclude: (u128, u8), bits: u8) -> Vec<(u128, u8)> {
    let t_ip = target.0 & mask_for(bits, target.1);
    let t_len = target.1;
    let e_ip = exclude.0 & mask_for(bits, exclude.1);
    let e_len = exclude.1;
    let common = t_len.min(e_len);
    let cmask = mask_for(bits, common);
    if (t_ip & cmask) != (e_ip & cmask) {
        return vec![(t_ip, t_len)];
    }
    if e_len <= t_len {
        return Vec::new();
    }
    let mut out = Vec::new();
    let mut cur_ip = t_ip;
    let mut cur_len = t_len;
    while cur_len < e_len {
        let bit = 1u128 << (bits - 1 - cur_len);
        let next_len = cur_len + 1;
        if (e_ip & bit) == 0 {
            out.push((cur_ip | bit, next_len));
        } else {
            out.push((cur_ip, next_len));
            cur_ip |= bit;
        }
        cur_len = next_len;
    }
    out
}

fn append_dns_capture_routes(
    tun: &NativeTunPlan,
    eff_v4: &[(Ipv4Addr, u8)],
    eff_v6: &[(Ipv6Addr, u8)],
    has_v4: bool,
    has_v6: bool,
    v4_work: &mut Vec<(u128, u8)>,
    v6_work: &mut Vec<(u128, u8)>,
) {
    let checks_dns = matches!(
        tun.dns_mode(),
        NativeTunDnsMode::Native | NativeTunDnsMode::SystemAndHijack
    );
    if !checks_dns {
        return;
    }
    for &ip in tun.published_dns_ips() {
        match ip {
            IpAddr::V4(v4) if has_v4 => {
                let v4_u = u128::from(u32::from(v4));
                let covered = eff_v4.iter().any(|&(if_v4, if_plen4)| {
                    let m = mask_for(32, if_plen4);
                    (v4_u & m) == (u128::from(u32::from(if_v4)) & m)
                });
                if !covered {
                    v4_work.push((v4_u, 32));
                }
            }
            IpAddr::V6(v6) if has_v6 => {
                let v6_u = u128::from_be_bytes(v6.octets());
                let covered = eff_v6.iter().any(|&(if_v6, if_plen6)| {
                    let m = mask_for(128, if_plen6);
                    (v6_u & m) == (u128::from_be_bytes(if_v6.octets()) & m)
                });
                if !covered {
                    v6_work.push((v6_u, 128));
                }
            }
            _ => {}
        }
    }
}

fn compute_capture_routes(
    tun: &NativeTunPlan,
    eff_v4: &[(Ipv4Addr, u8)],
    eff_v6: &[(Ipv6Addr, u8)],
    has_v4: bool,
    has_v6: bool,
) -> (Vec<String>, Vec<String>) {
    if !tun.route().auto_route() {
        return (Vec::new(), Vec::new());
    }
    let mut v4_work: Vec<(u128, u8)> = Vec::new();
    let mut v6_work: Vec<(u128, u8)> = Vec::new();
    if tun.route().include_addresses().is_empty() {
        if has_v4 {
            v4_work.push((0x0000_0000, 1));
            v4_work.push((0x8000_0000, 1));
        }
        if has_v6 {
            v6_work.push((0, 1));
            v6_work.push((1u128 << 127, 1));
        }
    } else {
        for p in tun.route().include_addresses() {
            match p.network() {
                IpAddr::V4(ip4) if has_v4 => {
                    if p.prefix_len() == 0 {
                        v4_work.push((0, 1));
                        v4_work.push((0x8000_0000, 1));
                    } else {
                        v4_work.push((u128::from(u32::from(ip4)), p.prefix_len()));
                    }
                }
                IpAddr::V6(ip6) if has_v6 => {
                    if p.prefix_len() == 0 {
                        v6_work.push((0, 1));
                        v6_work.push((1u128 << 127, 1));
                    } else {
                        v6_work.push((u128::from_be_bytes(ip6.octets()), p.prefix_len()));
                    }
                }
                _ => {}
            }
        }
    }
    for ex in tun.route().exclude_addresses() {
        match ex.network() {
            IpAddr::V4(ip4) => {
                let ex_pair = (u128::from(u32::from(ip4)), ex.prefix_len());
                v4_work = v4_work
                    .into_iter()
                    .flat_map(|t| subtract_cidr(t, ex_pair, 32))
                    .collect();
            }
            IpAddr::V6(ip6) => {
                let ex_pair = (u128::from_be_bytes(ip6.octets()), ex.prefix_len());
                v6_work = v6_work
                    .into_iter()
                    .flat_map(|t| subtract_cidr(t, ex_pair, 128))
                    .collect();
            }
        }
    }
    append_dns_capture_routes(tun, eff_v4, eff_v6, has_v4, has_v6, &mut v4_work, &mut v6_work);
    let mut v4_out = Vec::new();
    for (net, len) in v4_work {
        let s = format!("{}/{len}", Ipv4Addr::from(u32::try_from(net).unwrap_or(0)));
        if !v4_out.contains(&s) {
            v4_out.push(s);
        }
    }
    let mut v6_out = Vec::new();
    for (net, len) in v6_work {
        let s = format!("{}/{len}", Ipv6Addr::from(net));
        if !v6_out.contains(&s) {
            v6_out.push(s);
        }
    }
    (v4_out, v6_out)
}

fn validate_freebsd_fib_prereqs(
    tun: &NativeTunPlan,
    ifname: &str,
    host: &FreeBsdHostFibState,
    escape_fib: u32,
    capture_fib: u32,
    escape_mode: NativeTunFreeBsdEscapeMode,
) -> Result<(bool, bool, bool), &'static str> {
    if ifname.is_empty() {
        return Err("FreeBSD TUN interface name cannot be empty");
    }
    if host.host_fibs == 0 || escape_fib >= host.host_fibs {
        return Err("FreeBSD platform.freebsd.escapeRoutingTable exceeds net.fibs");
    }
    if capture_fib >= host.host_fibs {
        return Err("FreeBSD capture FIB exceeds net.fibs");
    }
    if tun.route().auto_route() && tun.route().auto_detect_interface() && escape_fib == capture_fib {
        return Err("FreeBSD escapeRoutingTable must differ from capture FIB when autoRoute + autoDetectInterface is enabled");
    }
    if host.bind_all_fibs == 0 {
        if let Some(if_fib) = host.existing_interface_fib
            && if_fib != capture_fib
        {
            return Err("FreeBSD net.inet.udp.bind_all_fibs=0 disagrees with interface SIOCGIFFIB");
        }
        if host.inbound_listener_fibs.iter().any(|&f| f != capture_fib) {
            return Err("FreeBSD net.inet.udp.bind_all_fibs=0 rejects inbound listener in another FIB");
        }
        if tun.route().auto_route()
            && tun.route().auto_detect_interface()
            && let Some(egress_fib) = host.physical_egress_nic_fib
            && egress_fib != escape_fib
        {
            return Err("FreeBSD net.inet.udp.bind_all_fibs=0 requires physical egress NIC SIOCGIFFIB to match escapeRoutingTable");
        }
    }
    if escape_mode == NativeTunFreeBsdEscapeMode::Mirror
        && tun.route().auto_route()
        && tun.route().auto_detect_interface()
        && !host.escape_fib_foreign_conflicts.is_empty()
    {
        return Err("FreeBSD escapeMode \"mirror\" detected foreign RTF_GATEWAY/RTF_STATIC routes in escapeRoutingTable");
    }
    if escape_mode == NativeTunFreeBsdEscapeMode::ReadOnly
        && tun.route().auto_detect_interface()
        && host.escape_v4_gateway.is_none()
        && host.escape_v6_gateway.is_none()
    {
        return Err("FreeBSD escapeMode \"readOnly\" requires pre-existing default gateway on escape FIB");
    }

    let eff_v4 = host
        .effective_ipv4_addresses
        .as_deref()
        .unwrap_or_else(|| tun.ipv4_addresses());
    let eff_v6 = host
        .effective_ipv6_addresses
        .as_deref()
        .unwrap_or_else(|| tun.ipv6_addresses());
    let has_v4 = !eff_v4.is_empty();
    let has_v6 = !eff_v6.is_empty();
    let host_managed_device = tun.external_device() || tun.file_descriptor().is_some();
    if !has_v4 && !has_v6 && !host_managed_device {
        return Err("FreeBSD TUN requires at least one IPv4 or IPv6 address");
    }
    if has_v6 && tun.mtu() < 1280 {
        return Err("FreeBSD TUN requires MTU >= 1280 when IPv6 is enabled");
    }
    Ok((has_v4, has_v6, host_managed_device))
}

fn append_interface_setup_commands(
    tun: &NativeTunPlan,
    ifname: &str,
    capture_fib: u32,
    has_v6: bool,
    setup_commands: &mut Vec<(String, Vec<String>, Option<String>)>,
) {
    for &(ip4, plen4) in tun.ipv4_addresses() {
        let peer4 = weneed_tun_tcp::choose_point_to_point_peer_ipv4(ip4, plen4, &[]).unwrap_or(ip4);
        setup_commands.push((
            "/sbin/ifconfig".to_owned(),
            vec![
                ifname.to_owned(),
                "inet".to_owned(),
                format!("{ip4}/{plen4}"),
                peer4.to_string(),
                "up".to_owned(),
            ],
            None,
        ));
    }
    if has_v6 {
        setup_commands.push((
            "/sbin/ifconfig".to_owned(),
            vec![
                ifname.to_owned(),
                "inet6".to_owned(),
                "-ifdisabled".to_owned(),
                "no_dad".to_owned(),
            ],
            None,
        ));
    }
    for &(ip6, plen6) in tun.ipv6_addresses() {
        let args = if plen6 == 128 {
            let peer6 = weneed_tun_tcp::choose_point_to_point_peer_ipv6(ip6, plen6, &[]).unwrap_or(ip6);
            vec![
                ifname.to_owned(),
                "inet6".to_owned(),
                ip6.to_string(),
                peer6.to_string(),
                "prefixlen".to_owned(),
                "128".to_owned(),
                "no_dad".to_owned(),
                "up".to_owned(),
            ]
        } else {
            vec![
                ifname.to_owned(),
                "inet6".to_owned(),
                format!("{ip6}/{plen6}"),
                "no_dad".to_owned(),
                "up".to_owned(),
            ]
        };
        setup_commands.push(("/sbin/ifconfig".to_owned(), args, None));
    }
    setup_commands.push((
        "/sbin/ifconfig".to_owned(),
        vec![
            ifname.to_owned(),
            "mtu".to_owned(),
            tun.mtu().to_string(),
            "fib".to_owned(),
            capture_fib.to_string(),
            "up".to_owned(),
        ],
        None,
    ));
}

fn append_capture_route_commands(
    ifname: &str,
    capture_fib: u32,
    add_loopback_route_on_capture_fib: bool,
    capture_v4_routes: &[String],
    capture_v6_routes: &[String],
    setup_commands: &mut Vec<(String, Vec<String>, Option<String>)>,
    teardown_steps: &mut Vec<FreeBsdPlannedCommand>,
) {
    if add_loopback_route_on_capture_fib {
        setup_commands.push((
            "/usr/sbin/setfib".to_owned(),
            vec![
                capture_fib.to_string(),
                "/sbin/route".to_owned(),
                "-q".to_owned(),
                "add".to_owned(),
                "-host".to_owned(),
                "127.0.0.1".to_owned(),
                "-iface".to_owned(),
                "lo0".to_owned(),
            ],
            None,
        ));
        setup_commands.push((
            "/usr/sbin/setfib".to_owned(),
            vec![
                capture_fib.to_string(),
                "/sbin/route".to_owned(),
                "-q".to_owned(),
                "add".to_owned(),
                "-inet6".to_owned(),
                "-host".to_owned(),
                "::1".to_owned(),
                "-iface".to_owned(),
                "lo0".to_owned(),
            ],
            None,
        ));
    }
    for cidr in capture_v4_routes {
        setup_commands.push((
            "/usr/sbin/setfib".to_owned(),
            vec![
                capture_fib.to_string(),
                "/sbin/route".to_owned(),
                "-q".to_owned(),
                "add".to_owned(),
                "-net".to_owned(),
                cidr.clone(),
                "-interface".to_owned(),
                ifname.to_owned(),
            ],
            None,
        ));
        teardown_steps.push(FreeBsdPlannedCommand {
            setup_index: Some(setup_commands.len() - 1),
            phase: FreeBsdTeardownPhase::DeleteCaptureRoutesWhileTunOpen,
            program: "/usr/sbin/setfib".to_owned(),
            args: vec![
                capture_fib.to_string(),
                "/sbin/route".to_owned(),
                "-q".to_owned(),
                "delete".to_owned(),
                "-net".to_owned(),
                cidr.clone(),
            ],
            stdin: None,
        });
    }
    for cidr in capture_v6_routes {
        setup_commands.push((
            "/usr/sbin/setfib".to_owned(),
            vec![
                capture_fib.to_string(),
                "/sbin/route".to_owned(),
                "-q".to_owned(),
                "add".to_owned(),
                "-inet6".to_owned(),
                "-net".to_owned(),
                cidr.clone(),
                "-interface".to_owned(),
                ifname.to_owned(),
            ],
            None,
        ));
        teardown_steps.push(FreeBsdPlannedCommand {
            setup_index: Some(setup_commands.len() - 1),
            phase: FreeBsdTeardownPhase::DeleteCaptureRoutesWhileTunOpen,
            program: "/usr/sbin/setfib".to_owned(),
            args: vec![
                capture_fib.to_string(),
                "/sbin/route".to_owned(),
                "-q".to_owned(),
                "delete".to_owned(),
                "-inet6".to_owned(),
                "-net".to_owned(),
                cidr.clone(),
            ],
            stdin: None,
        });
    }
}

#[allow(
    clippy::too_many_lines,
    reason = "emits paired IPv4/IPv6 loopback, direct-route, and default-gateway mirror setup/teardown commands"
)]
fn append_escape_mirror_commands(
    ifname: &str,
    host: &FreeBsdHostFibState,
    escape_fib: u32,
    add_loopback_route_on_escape_fib: bool,
    setup_commands: &mut Vec<(String, Vec<String>, Option<String>)>,
    teardown_steps: &mut Vec<FreeBsdPlannedCommand>,
) {
    if add_loopback_route_on_escape_fib {
        setup_commands.push((
            "/usr/sbin/setfib".to_owned(),
            vec![
                escape_fib.to_string(),
                "/sbin/route".to_owned(),
                "-q".to_owned(),
                "add".to_owned(),
                "-host".to_owned(),
                "127.0.0.1".to_owned(),
                "-iface".to_owned(),
                "lo0".to_owned(),
            ],
            None,
        ));
        teardown_steps.push(FreeBsdPlannedCommand {
            setup_index: Some(setup_commands.len() - 1),
            phase: FreeBsdTeardownPhase::DeleteOwnedEscapeRoutes,
            program: "/usr/sbin/setfib".to_owned(),
            args: vec![
                escape_fib.to_string(),
                "/sbin/route".to_owned(),
                "-q".to_owned(),
                "delete".to_owned(),
                "-host".to_owned(),
                "127.0.0.1".to_owned(),
            ],
            stdin: None,
        });
        setup_commands.push((
            "/usr/sbin/setfib".to_owned(),
            vec![
                escape_fib.to_string(),
                "/sbin/route".to_owned(),
                "-q".to_owned(),
                "add".to_owned(),
                "-inet6".to_owned(),
                "-host".to_owned(),
                "::1".to_owned(),
                "-iface".to_owned(),
                "lo0".to_owned(),
            ],
            None,
        ));
        teardown_steps.push(FreeBsdPlannedCommand {
            setup_index: Some(setup_commands.len() - 1),
            phase: FreeBsdTeardownPhase::DeleteOwnedEscapeRoutes,
            program: "/usr/sbin/setfib".to_owned(),
            args: vec![
                escape_fib.to_string(),
                "/sbin/route".to_owned(),
                "-q".to_owned(),
                "delete".to_owned(),
                "-inet6".to_owned(),
                "-host".to_owned(),
                "::1".to_owned(),
            ],
            stdin: None,
        });
    }
    for direct in &host.mirror_direct_routes {
        if direct.ifname == ifname || direct.ifname == "lo0" {
            continue;
        }
        if direct.is_ipv6 {
            setup_commands.push((
                "/usr/sbin/setfib".to_owned(),
                vec![
                    escape_fib.to_string(),
                    "/sbin/route".to_owned(),
                    "-q".to_owned(),
                    "add".to_owned(),
                    "-inet6".to_owned(),
                    "-net".to_owned(),
                    direct.cidr.clone(),
                    "-interface".to_owned(),
                    direct.ifname.clone(),
                ],
                None,
            ));
            teardown_steps.push(FreeBsdPlannedCommand {
                setup_index: Some(setup_commands.len() - 1),
                phase: FreeBsdTeardownPhase::DeleteOwnedEscapeRoutes,
                program: "/usr/sbin/setfib".to_owned(),
                args: vec![
                    escape_fib.to_string(),
                    "/sbin/route".to_owned(),
                    "-q".to_owned(),
                    "delete".to_owned(),
                    "-inet6".to_owned(),
                    "-net".to_owned(),
                    direct.cidr.clone(),
                ],
                stdin: None,
            });
        } else {
            setup_commands.push((
                "/usr/sbin/setfib".to_owned(),
                vec![
                    escape_fib.to_string(),
                    "/sbin/route".to_owned(),
                    "-q".to_owned(),
                    "add".to_owned(),
                    "-net".to_owned(),
                    direct.cidr.clone(),
                    "-interface".to_owned(),
                    direct.ifname.clone(),
                ],
                None,
            ));
            teardown_steps.push(FreeBsdPlannedCommand {
                setup_index: Some(setup_commands.len() - 1),
                phase: FreeBsdTeardownPhase::DeleteOwnedEscapeRoutes,
                program: "/usr/sbin/setfib".to_owned(),
                args: vec![
                    escape_fib.to_string(),
                    "/sbin/route".to_owned(),
                    "-q".to_owned(),
                    "delete".to_owned(),
                    "-net".to_owned(),
                    direct.cidr.clone(),
                ],
                stdin: None,
            });
        }
    }
    if let Some(gw4) = host.escape_v4_gateway.as_ref()
        && host.escape_v4_iface.as_deref() != Some(ifname)
    {
        setup_commands.push((
            "/usr/sbin/setfib".to_owned(),
            vec![
                escape_fib.to_string(),
                "/sbin/route".to_owned(),
                "-q".to_owned(),
                "add".to_owned(),
                "default".to_owned(),
                gw4.clone(),
            ],
            None,
        ));
        teardown_steps.push(FreeBsdPlannedCommand {
            setup_index: Some(setup_commands.len() - 1),
            phase: FreeBsdTeardownPhase::DeleteOwnedEscapeRoutes,
            program: "/usr/sbin/setfib".to_owned(),
            args: vec![
                escape_fib.to_string(),
                "/sbin/route".to_owned(),
                "-q".to_owned(),
                "delete".to_owned(),
                "default".to_owned(),
            ],
            stdin: None,
        });
    }
    if let Some(gw6) = host.escape_v6_gateway.as_ref()
        && host.escape_v6_iface.as_deref() != Some(ifname)
    {
        setup_commands.push((
            "/usr/sbin/setfib".to_owned(),
            vec![
                escape_fib.to_string(),
                "/sbin/route".to_owned(),
                "-q".to_owned(),
                "add".to_owned(),
                "-inet6".to_owned(),
                "default".to_owned(),
                gw6.clone(),
            ],
            None,
        ));
        teardown_steps.push(FreeBsdPlannedCommand {
            setup_index: Some(setup_commands.len() - 1),
            phase: FreeBsdTeardownPhase::DeleteOwnedEscapeRoutes,
            program: "/usr/sbin/setfib".to_owned(),
            args: vec![
                escape_fib.to_string(),
                "/sbin/route".to_owned(),
                "-q".to_owned(),
                "delete".to_owned(),
                "-inet6".to_owned(),
                "default".to_owned(),
            ],
            stdin: None,
        });
    }
}

/// Validates FreeBSD FIB invariants and constructs setup + 4-phase teardown sequences.
///
/// # Errors
/// Returns an explicit static reason if `net.fibs`, `bind_all_fibs`, `SIOCGIFFIB`,
/// or `escapeMode` prerequisites fail.
#[allow(
    clippy::too_many_lines,
    reason = "orchestrates FreeBSD FIB validation, loopback diagnostics, resolvconf, capture, escape mirror, and 4-phase teardown"
)]
pub fn build_freebsd_fib_plan(
    tun: &NativeTunPlan,
    ifname: &str,
    host: &FreeBsdHostFibState,
) -> Result<FreeBsdFibPlan, &'static str> {
    let fb = tun.freebsd().copied().unwrap_or_default();
    let escape_fib = fb.escape_routing_table;
    let capture_fib = host.capture_fib;
    let (has_v4, has_v6, host_managed_device) = validate_freebsd_fib_prereqs(
        tun,
        ifname,
        host,
        escape_fib,
        capture_fib,
        fb.escape_mode,
    )?;

    let mut setup_commands: Vec<(String, Vec<String>, Option<String>)> = Vec::new();
    let mut teardown_steps: Vec<FreeBsdPlannedCommand> = Vec::new();
    let mut warnings: Vec<String> = Vec::new();

    if !host_managed_device {
        append_interface_setup_commands(tun, ifname, capture_fib, has_v6, &mut setup_commands);
    }

    let add_loopback_route_on_escape_fib = escape_fib != 0 && host.my_fibnum != 0;
    let add_loopback_route_on_capture_fib = capture_fib != 0;

    if fb.escape_mode == NativeTunFreeBsdEscapeMode::ReadOnly
        && host.my_fibnum != 0
        && escape_fib != 0
        && (!host.escape_fib_has_loopback_v4 || !host.escape_fib_has_loopback_v6)
    {
        let mut missing = Vec::new();
        if !host.escape_fib_has_loopback_v4 {
            missing.push("127.0.0.1");
        }
        if !host.escape_fib_has_loopback_v6 {
            missing.push("::1");
        }
        warnings.push(format!(
            "HIGH: FreeBSD escapeMode \"readOnly\" on non-zero net.my_fibnum={} with escapeRoutingTable={} lacks lo0 loopback route(s) [{}]; local loopback reachability in escape FIB may fail",
            host.my_fibnum,
            escape_fib,
            missing.join(", ")
        ));
    }

    let checks_dns = matches!(
        tun.dns_mode(),
        NativeTunDnsMode::Native | NativeTunDnsMode::SystemAndHijack
    );
    if checks_dns && !tun.published_dns_ips().is_empty() {
        let mut resolv_conf = String::new();
        for ip in tun.published_dns_ips() {
            let _ = writeln!(&mut resolv_conf, "nameserver {ip}");
        }
        setup_commands.push((
            "/sbin/resolvconf".to_owned(),
            vec!["-a".to_owned(), ifname.to_owned(), "-x".to_owned()],
            Some(resolv_conf),
        ));
        teardown_steps.push(FreeBsdPlannedCommand {
            setup_index: Some(setup_commands.len() - 1),
            phase: FreeBsdTeardownPhase::RemoveDns,
            program: "/sbin/resolvconf".to_owned(),
            args: vec!["-f".to_owned(), "-d".to_owned(), ifname.to_owned()],
            stdin: None,
        });
    }

    let eff_v4 = host
        .effective_ipv4_addresses
        .as_deref()
        .unwrap_or_else(|| tun.ipv4_addresses());
    let eff_v6 = host
        .effective_ipv6_addresses
        .as_deref()
        .unwrap_or_else(|| tun.ipv6_addresses());
    let (capture_v4_routes, capture_v6_routes) =
        compute_capture_routes(tun, eff_v4, eff_v6, has_v4, has_v6);
    if tun.route().auto_route() {
        append_capture_route_commands(
            ifname,
            capture_fib,
            add_loopback_route_on_capture_fib,
            &capture_v4_routes,
            &capture_v6_routes,
            &mut setup_commands,
            &mut teardown_steps,
        );

        if tun.route().auto_detect_interface() && fb.escape_mode == NativeTunFreeBsdEscapeMode::Mirror {
            append_escape_mirror_commands(
                ifname,
                host,
                escape_fib,
                add_loopback_route_on_escape_fib,
                &mut setup_commands,
                &mut teardown_steps,
            );
        }
    }

    if !host_managed_device {
        teardown_steps.push(FreeBsdPlannedCommand {
            setup_index: None,
            phase: FreeBsdTeardownPhase::CloseFdAndDestroyInterface,
            program: "/sbin/ifconfig".to_owned(),
            args: vec![ifname.to_owned(), "destroy".to_owned()],
            stdin: None,
        });
    }

    Ok(FreeBsdFibPlan {
        ifname: ifname.to_owned(),
        escape_fib,
        capture_fib,
        escape_mode: fb.escape_mode,
        add_loopback_route_on_escape_fib,
        add_loopback_route_on_capture_fib,
        capture_v4_routes,
        capture_v6_routes,
        setup_commands,
        teardown_steps,
        warnings,
    })
}

#[cfg(test)]
#[path = "unit_tests/inline/freebsd_fib_planner_tests.rs"]
mod tests;
