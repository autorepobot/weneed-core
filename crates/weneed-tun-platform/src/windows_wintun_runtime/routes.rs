// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::*;

#[inline]
pub(super) const fn prefix_mask(len: u8) -> u32 {
    if len == 0 {
        0
    } else {
        !0u32 << (32 - len)
    }
}

#[inline]
pub(super) const fn ipv6_prefix_mask(len: u8) -> u128 {
    if len == 0 {
        0
    } else if len >= 128 {
        !0u128
    } else {
        !0u128 << (128 - len)
    }
}

#[inline]
const fn mask_for(bits: u8, len: u8) -> u128 {
    if bits == 32 {
        prefix_mask(len) as u128
    } else {
        ipv6_prefix_mask(len)
    }
}

fn subtract_one_cidr(target: (u128, u8), exclude: (u128, u8), bits: u8) -> Vec<(u128, u8)> {
    let t_ip = target.0 & mask_for(bits, target.1);
    let t_len = target.1;
    let e_ip = exclude.0 & mask_for(bits, exclude.1);
    let e_len = exclude.1;
    let common = t_len.min(e_len);
    let common_mask = mask_for(bits, common);
    if (t_ip & common_mask) != (e_ip & common_mask) {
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
        let zero_branch = cur_ip;
        let one_branch = cur_ip | bit;
        if (e_ip & bit) == 0 {
            out.push((one_branch, next_len));
            cur_ip = zero_branch;
        } else {
            out.push((zero_branch, next_len));
            cur_ip = one_branch;
        }
        cur_len = next_len;
    }
    out
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum TunRouteComputeError {
    Static(&'static str),
    Dynamic(String),
    PublishedDnsEncroached { tag: String, ip: IpAddr },
}

impl std::fmt::Display for TunRouteComputeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Static(msg) => f.write_str(msg),
            Self::Dynamic(msg) => f.write_str(msg),
            Self::PublishedDnsEncroached { tag, ip } => write!(
                f,
                "TUN route excludeRuleSets entry '{tag}' overlaps published TUN DNS server {ip}"
            ),
        }
    }
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct ComputedWindowsRoutes {
    pub prefixes: Vec<String>,
    pub has_v4: bool,
    pub has_v6: bool,
}

fn push_range_as_cidrs(start: u128, end: u128, bits: u8, out: &mut Vec<(u128, u8)>) {
    let max_val = if bits == 32 {
        u128::from(u32::MAX)
    } else {
        u128::MAX
    };
    let bits_u32 = u32::from(bits);
    let half_bit = 1u128 << (bits - 1);
    let mut cur = start;
    loop {
        let trailing = cur.trailing_zeros().min(bits_u32);
        let remaining = end - cur;
        let max_len_log2 = if remaining == max_val {
            bits_u32
        } else {
            (remaining + 1).ilog2()
        };
        let shift = trailing.min(max_len_log2);
        let prefix_len = u8::try_from(bits_u32 - shift).unwrap_or(bits);
        if prefix_len == 0 {
            out.push((0, 1));
            out.push((half_bit, 1));
        } else {
            out.push((cur, prefix_len));
        }
        if shift == bits_u32 {
            break;
        }
        let block_last = cur | ((1u128 << shift) - 1);
        if block_last >= end {
            break;
        }
        cur = block_last + 1;
    }
}

fn collect_ip_set_v4_cidrs(set: &weneed_routing_core::IpSet, out: &mut Vec<(u128, u8)>) {
    for &(start, end) in set.v4_ranges() {
        if start <= end && end <= u128::from(u32::MAX) {
            push_range_as_cidrs(start, end, 32, out);
        }
    }
}

fn collect_ip_set_v6_cidrs(set: &weneed_routing_core::IpSet, out: &mut Vec<(u128, u8)>) {
    for &(start, end) in set.v6_ranges() {
        if start <= end {
            push_range_as_cidrs(start, end, 128, out);
        }
    }
}

fn finalize_family_routes(
    mut work: Vec<(u128, u8)>,
    excludes: &[(u128, u8)],
    extra_hosts: &[u128],
    bits: u8,
    is_auto: impl Fn(u128, u8) -> bool,
) -> Vec<(u128, u8)> {
    for &ex in excludes {
        let mut next = Vec::with_capacity(work.len());
        for cand in work {
            next.extend(subtract_one_cidr(cand, ex, bits));
        }
        work = next;
    }

    for &host in extra_hosts {
        let is_excluded = excludes.iter().any(|ex| {
            let common_mask = mask_for(bits, ex.1);
            (ex.0 & common_mask) == (host & common_mask) && ex.1 <= bits
        });
        if !is_excluded {
            work.push((host, bits));
        }
    }

    let mut out = Vec::new();
    for (net, len) in work {
        let norm = (net & mask_for(bits, len), len);
        if !is_auto(norm.0, norm.1) && !out.contains(&norm) {
            out.push(norm);
        }
    }
    out
}

/// Computes Windows IPv4+IPv6 route prefixes from `tun.route` + materialized
/// `includeRuleSets` / `excludeRuleSets` + published DNS IPs.
///
/// # Errors
///
/// Returns [`TunRouteComputeError`] if interface addresses are invalid, rule sets fail to
/// materialize, or an exclude rule set overlaps a published TUN DNS IP.
pub fn compute_windows_tun_routes_materialized(
    tun: &NativeTunPlan,
) -> Result<ComputedWindowsRoutes, TunRouteComputeError> {
    compute_windows_tun_routes_inner(tun, false)
}

/// Prepare-time route computation checking already-loaded rule sets.
///
/// # Errors
///
/// Returns [`TunRouteComputeError`] if interface addresses are invalid, loaded rule sets fail,
/// or an exclude rule set overlaps a published TUN DNS IP.
pub fn compute_windows_tun_routes_for_prepare(
    tun: &NativeTunPlan,
) -> Result<ComputedWindowsRoutes, TunRouteComputeError> {
    compute_windows_tun_routes_inner(tun, true)
}

/// Convenience wrapper returning just the route prefix list for materialized routes.
///
/// # Errors
///
/// Returns [`TunRouteComputeError`] for the same conditions as [`compute_windows_tun_routes_materialized`].
pub fn compute_windows_tun_ipv4_routes_materialized(
    tun: &NativeTunPlan,
) -> Result<Vec<String>, TunRouteComputeError> {
    Ok(compute_windows_tun_routes_materialized(tun)?.prefixes)
}

fn push_default_v4_routes(strict: bool, work_v4: &mut Vec<(u128, u8)>) {
    work_v4.push((0x0000_0000, 1));
    work_v4.push((0x8000_0000, 1));
    if strict {
        work_v4.extend_from_slice(&[
            (0x0000_0000, 2),
            (0x4000_0000, 2),
            (0x8000_0000, 2),
            (0xc000_0000, 2),
        ]);
    }
}

fn push_default_v6_routes(strict: bool, work_v6: &mut Vec<(u128, u8)>) {
    work_v6.push((0, 1));
    work_v6.push((1u128 << 127, 1));
    if strict {
        work_v6.extend_from_slice(&[
            (0, 2),
            (1u128 << 126, 2),
            (2u128 << 126, 2),
            (3u128 << 126, 2),
        ]);
    }
}

type DualFamilyCidrs = (Vec<(u128, u8)>, Vec<(u128, u8)>);

#[derive(Clone, Copy)]
struct RouteFamilyScope {
    has_v4: bool,
    has_v6: bool,
}

fn collect_include_routes(
    tun: &NativeTunPlan,
    scope: RouteFamilyScope,
    allow_unloaded_live: bool,
) -> Result<DualFamilyCidrs, TunRouteComputeError> {
    let strict = tun.route().strict_route();
    let mut work_v4: Vec<(u128, u8)> = Vec::new();
    let mut work_v6: Vec<(u128, u8)> = Vec::new();

    let include_sources = tun.route().include_rule_set_sources();
    if tun.route().include_addresses().is_empty() && include_sources.is_empty() {
        if scope.has_v4 {
            push_default_v4_routes(strict, &mut work_v4);
        }
        if scope.has_v6 {
            push_default_v6_routes(strict, &mut work_v6);
        }
        return Ok((work_v4, work_v6));
    }

    for prefix in tun.route().include_addresses() {
        match prefix.network() {
            IpAddr::V4(v4) => {
                if !scope.has_v4 {
                    return Err(TunRouteComputeError::Static(
                        "Windows Wintun requires an IPv4 interface address for IPv4 includeAddresses",
                    ));
                }
                if prefix.prefix_len() == 0 {
                    push_default_v4_routes(strict, &mut work_v4);
                } else {
                    work_v4.push((u128::from(u32::from(v4)), prefix.prefix_len()));
                }
            }
            IpAddr::V6(v6) => {
                if !scope.has_v6 {
                    return Err(TunRouteComputeError::Static(
                        "Windows Wintun requires an IPv6 interface address for IPv6 includeAddresses",
                    ));
                }
                if prefix.prefix_len() == 0 {
                    push_default_v6_routes(strict, &mut work_v6);
                } else {
                    work_v6.push((u128::from_be_bytes(v6.octets()), prefix.prefix_len()));
                }
            }
        }
    }
    for src in include_sources {
        let set = if allow_unloaded_live {
            src.current_snapshot_if_loaded()
                .map_err(TunRouteComputeError::Dynamic)?
        } else {
            Some(
                src.materialize_pure_ip()
                    .map_err(TunRouteComputeError::Dynamic)?,
            )
        };
        if let Some(set) = set {
            if scope.has_v4 {
                collect_ip_set_v4_cidrs(&set, &mut work_v4);
            }
            if scope.has_v6 {
                collect_ip_set_v6_cidrs(&set, &mut work_v6);
            }
        }
    }
    Ok((work_v4, work_v6))
}

fn collect_exclude_routes(
    tun: &NativeTunPlan,
    scope: RouteFamilyScope,
    checks_dns: bool,
    allow_unloaded_live: bool,
) -> Result<DualFamilyCidrs, TunRouteComputeError> {
    let mut excludes_v4: Vec<(u128, u8)> = Vec::new();
    let mut excludes_v6: Vec<(u128, u8)> = Vec::new();
    for prefix in tun.route().exclude_addresses() {
        match prefix.network() {
            IpAddr::V4(v4) => excludes_v4.push((u128::from(u32::from(v4)), prefix.prefix_len())),
            IpAddr::V6(v6) => {
                excludes_v6.push((u128::from_be_bytes(v6.octets()), prefix.prefix_len()));
            }
        }
    }

    for src in tun.route().exclude_rule_set_sources() {
        let set = if allow_unloaded_live {
            src.current_snapshot_if_loaded()
                .map_err(TunRouteComputeError::Dynamic)?
        } else {
            Some(
                src.materialize_pure_ip()
                    .map_err(TunRouteComputeError::Dynamic)?,
            )
        };
        if let Some(set) = set {
            if checks_dns {
                for &ip in tun.published_dns_ips() {
                    let check_family = matches!(ip, IpAddr::V4(_)) && scope.has_v4
                        || matches!(ip, IpAddr::V6(_)) && scope.has_v6;
                    if check_family && set.contains(ip) {
                        return Err(TunRouteComputeError::PublishedDnsEncroached {
                            tag: src.tag().to_owned(),
                            ip,
                        });
                    }
                }
            }
            if scope.has_v4 {
                collect_ip_set_v4_cidrs(&set, &mut excludes_v4);
            }
            if scope.has_v6 {
                collect_ip_set_v6_cidrs(&set, &mut excludes_v6);
            }
        }
    }
    Ok((excludes_v4, excludes_v6))
}

fn format_computed_windows_routes(
    out_v4: &[(u128, u8)],
    out_v6: &[(u128, u8)],
) -> ComputedWindowsRoutes {
    let has_v4 = !out_v4.is_empty();
    let has_v6 = !out_v6.is_empty();
    let mut prefixes = Vec::with_capacity(out_v4.len() + out_v6.len());
    for &(net, len) in out_v4 {
        let ip4 = Ipv4Addr::from(u32::try_from(net).unwrap_or(0));
        prefixes.push(format!("{ip4}/{len}"));
    }
    for &(net, len) in out_v6 {
        let ip6 = Ipv6Addr::from(net);
        prefixes.push(format!("{ip6}/{len}"));
    }
    ComputedWindowsRoutes {
        prefixes,
        has_v4,
        has_v6,
    }
}

fn compute_windows_tun_routes_inner(
    tun: &NativeTunPlan,
    allow_unloaded_live: bool,
) -> Result<ComputedWindowsRoutes, TunRouteComputeError> {
    let ipv4_addrs = tun.ipv4_addresses();
    let ipv6_addrs = tun.ipv6_addresses();
    let total_addrs = ipv4_addrs.len().saturating_add(ipv6_addrs.len());
    if !(1..=8).contains(&total_addrs) {
        return Err(TunRouteComputeError::Static(
            "Windows TUN requires between 1 and 8 IPv4/IPv6 interface addresses",
        ));
    }
    for &(_, iface_plen) in ipv4_addrs {
        if !(1..=32).contains(&iface_plen) {
            return Err(TunRouteComputeError::Static(
                "Windows TUN IPv4 prefix length must be within 1..=32",
            ));
        }
    }
    for &(_, iface_plen6) in ipv6_addrs {
        if !(1..=128).contains(&iface_plen6) {
            return Err(TunRouteComputeError::Static(
                "Windows TUN IPv6 prefix length must be within 1..=128",
            ));
        }
    }
    if !tun.route().auto_route() {
        return Ok(ComputedWindowsRoutes::default());
    }

    let scope = RouteFamilyScope {
        has_v4: !ipv4_addrs.is_empty(),
        has_v6: !ipv6_addrs.is_empty(),
    };
    let checks_dns = matches!(
        tun.dns_mode(),
        NativeTunDnsMode::Native | NativeTunDnsMode::SystemAndHijack
    );
    let (work_v4, work_v6) = collect_include_routes(tun, scope, allow_unloaded_live)?;
    let (excludes_v4, excludes_v6) =
        collect_exclude_routes(tun, scope, checks_dns, allow_unloaded_live)?;

    let mut dns_hosts_v4 = Vec::new();
    let mut dns_hosts_v6 = Vec::new();
    if checks_dns {
        for &ip in tun.published_dns_ips() {
            match ip {
                IpAddr::V4(v4) if scope.has_v4 => dns_hosts_v4.push(u128::from(u32::from(v4))),
                IpAddr::V6(v6) if scope.has_v6 => {
                    dns_hosts_v6.push(u128::from_be_bytes(v6.octets()));
                }
                _ => {}
            }
        }
    }

    let out_v4 = if scope.has_v4 {
        let local_v4: Vec<(u128, u8, u128)> = ipv4_addrs
            .iter()
            .map(|&(iface_ip, iface_plen)| {
                let iface_u128 = u128::from(u32::from(iface_ip));
                let net_mask = mask_for(32, iface_plen);
                let iface_net = iface_u128 & net_mask;
                let bcast = iface_net | u128::from(!u32::try_from(net_mask).unwrap_or(u32::MAX));
                (iface_net, iface_plen, bcast)
            })
            .collect();
        finalize_family_routes(work_v4, &excludes_v4, &dns_hosts_v4, 32, |norm_net, len| {
            let pair = (norm_net, len);
            let hits_local = ipv4_addrs.iter().zip(local_v4.iter()).any(
                |(&(iface_ip, _), &(iface_net, iface_plen, bcast))| {
                    let iface_u128 = u128::from(u32::from(iface_ip));
                    pair == (iface_net, iface_plen)
                        || pair == (iface_u128, 32)
                        || (iface_plen < 31 && pair == (bcast, 32))
                },
            );
            hits_local || pair == (0xe000_0000, 4) || pair == (0xffff_ffff, 32)
        })
    } else {
        Vec::new()
    };

    let out_v6 = if scope.has_v6 {
        let local_v6: Vec<(u128, u8, u128)> = ipv6_addrs
            .iter()
            .map(|&(iface_ip6, iface_plen6)| {
                let iface_u128 = u128::from_be_bytes(iface_ip6.octets());
                let iface_net = iface_u128 & ipv6_prefix_mask(iface_plen6);
                (iface_net, iface_plen6, iface_u128)
            })
            .collect();
        let multicast_prefix =
            u128::from_be_bytes(Ipv6Addr::new(0xff00, 0, 0, 0, 0, 0, 0, 0).octets());
        finalize_family_routes(work_v6, &excludes_v6, &dns_hosts_v6, 128, |norm_net, len| {
            let pair = (norm_net, len);
            let hits_local = local_v6.iter().any(|&(iface_net, iface_plen6, iface_u128)| {
                pair == (iface_net, iface_plen6) || pair == (iface_u128, 128)
            });
            hits_local || pair == (multicast_prefix, 8)
        })
    } else {
        Vec::new()
    };

    Ok(format_computed_windows_routes(&out_v4, &out_v6))
}

/// Computes Windows route prefixes (`x.y.z.w/p`, `xxxx::/p`) from `tun.route` + published DNS IPs.
///
/// # Errors
///
/// Returns a static diagnostic string if route computation fails or DNS rules overlap.
#[cfg(any(test, feature = "test-support"))]
pub fn compute_windows_tun_ipv4_routes(tun: &NativeTunPlan) -> Result<Vec<String>, &'static str> {
    compute_windows_tun_routes_materialized(tun)
        .map(|computed| computed.prefixes)
        .map_err(|err| match err {
            TunRouteComputeError::Static(msg) => msg,
            TunRouteComputeError::PublishedDnsEncroached { .. } => {
                "Windows TUN excludeRuleSets overlaps published TUN DNS server"
            }
            TunRouteComputeError::Dynamic(_) => {
                "Windows TUN route rule set could not be materialized"
            }
        })
}

pub(super) fn format_json_string(value: &str) -> String {
    let mut out = String::with_capacity(value.len() + 2);
    out.push('"');
    for ch in value.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

pub(super) fn format_json_string_array(items: &[String]) -> String {
    let mut out = String::from("[");
    for (idx, item) in items.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        out.push_str(&format_json_string(item));
    }
    out.push(']');
    out
}

pub(super) fn format_undo_context_json(
    created: &CreationReceipt,
    action: &str,
    parameters_json: &str,
    before_path: &Path,
    receipt_path: &Path,
) -> String {
    format!(
        "{{\"schema\":\"weneed-tun-undo-v2\",\"operation_schema\":\"weneed-tun-operation-v2\",\"scope\":{{\"interface_guid\":{},\"interface_name\":{},\"interface_index\":{}}},\"action\":{},\"parameters\":{},\"before_path\":{},\"receipt_path\":{}}}",
        format_json_string(&created.guid.to_string()),
        format_json_string(&created.name),
        created.interface_index,
        format_json_string(action),
        parameters_json,
        format_json_string(&before_path.to_string_lossy()),
        format_json_string(&receipt_path.to_string_lossy()),
    )
}

/// Extracts a boolean field at top-level JSON object depth without requiring `serde_json`.
#[must_use]
pub fn json_top_level_bool(raw: &str, key: &str) -> Option<bool> {
    let bytes = raw.as_bytes();
    let mut i = 0usize;
    let mut brace_depth = 0usize;
    let mut bracket_depth = 0usize;

    while let Some(&byte) = bytes.get(i) {
        match byte {
            b'{' => {
                brace_depth += 1;
                i += 1;
            }
            b'}' => {
                brace_depth = brace_depth.saturating_sub(1);
                i += 1;
            }
            b'[' => {
                bracket_depth += 1;
                i += 1;
            }
            b']' => {
                bracket_depth = bracket_depth.saturating_sub(1);
                i += 1;
            }
            b'"' => {
                let is_top_key = brace_depth == 1 && bracket_depth == 0;
                let (parsed, next_i) = parse_json_str(bytes, i)?;
                i = next_i;
                while bytes.get(i).is_some_and(u8::is_ascii_whitespace) {
                    i += 1;
                }
                if is_top_key && bytes.get(i) == Some(&b':') {
                    i += 1;
                    while bytes.get(i).is_some_and(u8::is_ascii_whitespace) {
                        i += 1;
                    }
                    if parsed == key {
                        let tail = bytes.get(i..)?;
                        if tail.starts_with(b"true") {
                            return Some(true);
                        }
                        if tail.starts_with(b"false") {
                            return Some(false);
                        }
                        return None;
                    }
                }
            }
            _ => i += 1,
        }
    }
    None
}

fn parse_json_str(bytes: &[u8], start: usize) -> Option<(String, usize)> {
    let mut i = start.checked_add(1)?;
    let mut out = String::new();
    while let Some(&byte) = bytes.get(i) {
        match byte {
            b'\\' => {
                i += 1;
                let &escaped = bytes.get(i)?;
                match escaped {
                    b'"' => out.push('"'),
                    b'\\' => out.push('\\'),
                    b'/' => out.push('/'),
                    b'n' => out.push('\n'),
                    b'r' => out.push('\r'),
                    b't' => out.push('\t'),
                    _ => {}
                }
                i += 1;
            }
            b'"' => return Some((out, i + 1)),
            b => {
                out.push(b as char);
                i += 1;
            }
        }
    }
    None
}
