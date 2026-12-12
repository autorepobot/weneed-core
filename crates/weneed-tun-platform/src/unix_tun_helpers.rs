#![forbid(unsafe_code)]
// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause


//! Shared Unix TUN helpers (`FakeIP` overlap, 128-bit CIDR math, common config builders, raw fd `PacketIo`).

use std::fs::File;
use std::io::{self, IoSlice, Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Arc;
use std::time::Duration;

use weneed_config_adapter::{
    CoreConfigPlan, NativeDnsResolverKind, NativeTunDnsMode, NativeTunPlan,
    TunRouteRuleSetSource,
};
use weneed_routing_core::{
    AddressSelector, DomainName, IpSet, ResolveError, ResolveQuery, Resolver,
};
use weneed_tun_tcp::{PacketIo, TunInterfaceAddresses, TunTcpConfig};

use crate::tun_core::TunCoreReport;
use crate::tun_dns::TunDnsConfig;
use crate::tun_udp::TunUdpConfig;

pub struct SharedResolver<R>(pub Arc<R>);

impl<R> Clone for SharedResolver<R> {
    fn clone(&self) -> Self {
        Self(Arc::clone(&self.0))
    }
}

impl<R: Resolver + Send + Sync + 'static> Resolver for SharedResolver<R> {
    fn lookup(
        &self,
        domain: &DomainName,
        query: ResolveQuery,
    ) -> Result<Vec<IpAddr>, ResolveError> {
        self.0.lookup(domain, query)
    }
}

pub struct SharedSelector<S>(pub Arc<S>);

impl<S> Clone for SharedSelector<S> {
    fn clone(&self) -> Self {
        Self(Arc::clone(&self.0))
    }
}

impl<S: AddressSelector + Send + Sync + 'static> AddressSelector for SharedSelector<S> {
    fn select(&self, candidates: &[IpAddr]) -> usize {
        self.0.select(candidates)
    }
}

/// Nonblocking FD-backed packet backend shared by Linux, Android, Darwin, and FreeBSD TUNs.
pub struct FdPacketIo {
    file: Option<File>,
    mtu: usize,
    label: &'static str,
}

impl FdPacketIo {
    #[must_use]
    pub const fn new(file: File, mtu: usize, label: &'static str) -> Self {
        Self {
            file: Some(file),
            mtu,
            label,
        }
    }
}

impl PacketIo for FdPacketIo {
    fn mtu(&self) -> usize {
        self.mtu
    }

    fn try_recv(&mut self) -> io::Result<Option<Vec<u8>>> {
        let Some(file) = self.file.as_mut() else {
            return Err(io::Error::new(
                io::ErrorKind::NotConnected,
                format!("{} device closed", self.label),
            ));
        };
        let mut buf = vec![0_u8; self.mtu.saturating_add(128)];
        loop {
            match file.read(&mut buf) {
                Ok(0) => {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        format!("{} file descriptor closed", self.label),
                    ));
                }
                Ok(n) => {
                    buf.truncate(n);
                    return Ok(Some(buf));
                }
                Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => return Ok(None),
                Err(error) => return Err(error),
            }
        }
    }

    fn try_send(&mut self, packet: &[u8]) -> io::Result<()> {
        self.try_send_parts(&[packet])
    }

    fn supports_send_parts(&self) -> bool {
        true
    }

    fn try_send_parts(&mut self, parts: &[&[u8]]) -> io::Result<()> {
        let mut total = 0usize;
        for slice in parts {
            total = total.checked_add(slice.len()).ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("outbound packet length overflow on {} device", self.label),
                )
            })?;
        }
        if total > self.mtu.saturating_add(16) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("outbound packet exceeds {} MTU", self.label),
            ));
        }
        let Some(file) = self.file.as_mut() else {
            return Err(io::Error::new(
                io::ErrorKind::NotConnected,
                format!("{} device closed", self.label),
            ));
        };
        let mut stack_iov = [IoSlice::new(&[]); 4];
        let mut non_empty_count = 0usize;
        for &slice in parts {
            if !slice.is_empty() {
                if let Some(slot) = stack_iov.get_mut(non_empty_count) {
                    *slot = IoSlice::new(slice);
                }
                non_empty_count += 1;
            }
        }
        if non_empty_count == 0 {
            return write_datagram_slice(file, &[], self.label);
        }
        if non_empty_count == 1 {
            let single = stack_iov.first().map_or(&[][..], |slice| &**slice);
            return write_datagram_slice(file, single, self.label);
        }
        if non_empty_count <= stack_iov.len() {
            let bufs = stack_iov.get(..non_empty_count).unwrap_or(&[]);
            return write_datagram_vectored(file, bufs, total, self.label);
        }
        let heap_iov: Vec<IoSlice<'_>> = parts
            .iter()
            .copied()
            .filter(|slice| !slice.is_empty())
            .map(IoSlice::new)
            .collect();
        write_datagram_vectored(file, &heap_iov, total, self.label)
    }

    fn close(&mut self) {
        self.file.take();
    }
}

fn write_datagram_slice(file: &mut File, packet: &[u8], label: &'static str) -> io::Result<()> {
    loop {
        match file.write(packet) {
            Ok(n) if n == packet.len() => return Ok(()),
            Ok(_) => {
                return Err(io::Error::new(
                    io::ErrorKind::WriteZero,
                    format!("short write to {label} device"),
                ));
            }
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(error) => return Err(error),
        }
    }
}

fn write_datagram_vectored(
    file: &mut File,
    bufs: &[IoSlice<'_>],
    total: usize,
    label: &'static str,
) -> io::Result<()> {
    loop {
        match file.write_vectored(bufs) {
            Ok(n) if n == total => return Ok(()),
            Ok(_) => {
                return Err(io::Error::new(
                    io::ErrorKind::WriteZero,
                    format!("short vectored write to {label} device"),
                ));
            }
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(error) => return Err(error),
        }
    }
}

#[derive(Clone, Debug, Default)]
pub struct FakeIpRanges {
    pub v4: Vec<(Ipv4Addr, u8)>,
    pub v6: Vec<(Ipv6Addr, u8)>,
}

#[must_use]
pub fn collect_fake_ip_ranges(config: &CoreConfigPlan) -> FakeIpRanges {
    let mut out = FakeIpRanges::default();
    if let Some(dns) = config.dns().and_then(weneed_config_adapter::DnsPlan::native) {
        for resolver in dns.resolvers() {
            if let NativeDnsResolverKind::FakeIp(plan) = resolver {
                if let Some(prefix) = plan.ipv4_range
                    && let IpAddr::V4(v4) = prefix.network()
                {
                    out.v4.push((v4, prefix.prefix_len()));
                }
                if let Some(prefix) = plan.ipv6_range
                    && let IpAddr::V6(v6) = prefix.network()
                {
                    out.v6.push((v6, prefix.prefix_len()));
                }
            }
        }
    }
    out
}

#[inline]
#[must_use]
pub const fn mask_v4(len: u8) -> u32 {
    if len == 0 {
        0
    } else {
        !0u32 << (32 - len)
    }
}

#[inline]
#[must_use]
pub const fn mask_v6(len: u8) -> u128 {
    if len == 0 {
        0
    } else if len >= 128 {
        !0u128
    } else {
        !0u128 << (128 - len)
    }
}

#[inline]
const fn mask_bits(bits: u8, len: u8) -> u128 {
    if bits == 32 {
        mask_v4(len) as u128
    } else {
        mask_v6(len)
    }
}

/// Checks that an IPv4 TUN interface subnet does not overlap any configured `FakeIP` range.
///
/// # Errors
///
/// Returns an error string if any overlap exists.
pub fn check_fake_ip_v4_overlap(
    iface_ip: Ipv4Addr,
    iface_plen: u8,
    fake_ranges: &[(Ipv4Addr, u8)],
) -> Result<(), &'static str> {
    let iface_u32 = u32::from(iface_ip) & mask_v4(iface_plen);
    for &(fk_ip, fk_plen) in fake_ranges {
        let common = iface_plen.min(fk_plen);
        let fk_u32 = u32::from(fk_ip) & mask_v4(fk_plen);
        if (iface_u32 & mask_v4(common)) == (fk_u32 & mask_v4(common)) {
            return Err("TUN IPv4 prefix overlaps fakeIp inet4Range");
        }
    }
    Ok(())
}

/// Checks that an IPv6 TUN interface subnet does not overlap any configured `FakeIP` range.
///
/// # Errors
///
/// Returns an error string if any overlap exists.
pub fn check_fake_ip_v6_overlap(
    iface_ip: Ipv6Addr,
    iface_plen: u8,
    fake_ranges: &[(Ipv6Addr, u8)],
) -> Result<(), &'static str> {
    let iface_u128 = u128::from_be_bytes(iface_ip.octets()) & mask_v6(iface_plen);
    for &(fk_ip, fk_plen) in fake_ranges {
        let common = iface_plen.min(fk_plen);
        let fk_u128 = u128::from_be_bytes(fk_ip.octets()) & mask_v6(fk_plen);
        if (iface_u128 & mask_v6(common)) == (fk_u128 & mask_v6(common)) {
            return Err("TUN IPv6 prefix overlaps fakeIp inet6Range");
        }
    }
    Ok(())
}

/// Builds and validates [`TunTcpConfig`] from a native TUN plan.
///
/// # Errors
///
/// Returns an error string if TCP limits or loopback addresses are invalid.
pub fn build_tun_tcp_config(tun: &NativeTunPlan) -> Result<TunTcpConfig, &'static str> {
    let mut loopback_ipv4 = Vec::new();
    let mut loopback_ipv6 = Vec::new();
    for &ip in tun.route().loopback_addresses() {
        match ip {
            IpAddr::V4(v4) => loopback_ipv4.push(v4),
            IpAddr::V6(v6) => loopback_ipv6.push(v6),
        }
    }
    let cfg = TunTcpConfig {
        loopback_ipv4,
        loopback_ipv6,
        ..TunTcpConfig::default()
    };
    cfg.validate(usize::from(tun.mtu()))
        .map_err(|_| "TUN TCP limits or route.loopbackAddresses are invalid")?;
    Ok(cfg)
}

/// Builds and validates [`TunUdpConfig`] from a native TUN plan.
///
/// # Errors
///
/// Returns an error string if the configured idle timeout is outside supported bounds.
pub fn build_tun_udp_config(tun: &NativeTunPlan) -> Result<TunUdpConfig, &'static str> {
    let mut udp_config = TunUdpConfig::default();
    if let Some(secs) = tun.udp_timeout_secs() {
        udp_config.idle_timeout = Duration::from_secs(secs);
    }
    if tun.udp_enabled() && udp_config.validate().is_err() {
        return Err("TUN UDP idleTimeout is outside supported limits");
    }
    Ok(udp_config)
}

#[must_use]
pub fn tun_dns_config_for(tun: &NativeTunPlan) -> TunDnsConfig {
    let mut cfg = TunDnsConfig::default();
    if let Some(IpAddr::V4(v4)) = tun
        .virtual_dns_ips()
        .iter()
        .chain(tun.external_dns_ips())
        .find(|ip| ip.is_ipv4())
    {
        cfg.destination = *v4;
    }
    cfg
}

#[must_use]
pub fn tun_addresses_from_plan(tun: &NativeTunPlan) -> TunInterfaceAddresses {
    TunInterfaceAddresses {
        ipv4: tun.ipv4_addresses().first().copied(),
        ipv6: tun.ipv6_addresses().first().copied(),
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum UnixRouteComputeError {
    Static(&'static str),
    Dynamic(String),
    PublishedDnsEncroached { tag: String, ip: IpAddr },
}

impl std::fmt::Display for UnixRouteComputeError {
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
pub struct ComputedUnixRoutes {
    pub v4: Vec<String>,
    pub v6: Vec<String>,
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

fn subtract_one_cidr(target: (u128, u8), exclude: (u128, u8), bits: u8) -> Vec<(u128, u8)> {
    let t_ip = target.0 & mask_bits(bits, target.1);
    let t_len = target.1;
    let e_ip = exclude.0 & mask_bits(bits, exclude.1);
    let e_len = exclude.1;
    let common = t_len.min(e_len);
    let common_mask = mask_bits(bits, common);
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

fn collect_ip_set_v4(set: &IpSet, out: &mut Vec<(u128, u8)>) {
    for &(start, end) in set.v4_ranges() {
        if start <= end && end <= u128::from(u32::MAX) {
            push_range_as_cidrs(start, end, 32, out);
        }
    }
}

fn collect_ip_set_v6(set: &IpSet, out: &mut Vec<(u128, u8)>) {
    for &(start, end) in set.v6_ranges() {
        if start <= end {
            push_range_as_cidrs(start, end, 128, out);
        }
    }
}

fn finalize_family_cidrs(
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
            let cmask = mask_bits(bits, ex.1);
            (ex.0 & cmask) == (host & cmask) && ex.1 <= bits
        });
        if !is_excluded {
            work.push((host, bits));
        }
    }
    let mut out = Vec::new();
    for (net, len) in work {
        let norm = (net & mask_bits(bits, len), len);
        if !is_auto(norm.0, norm.1) && !out.contains(&norm) {
            out.push(norm);
        }
    }
    out
}

/// Computes Unix IPv4/IPv6 TUN route prefixes from `tun.route` and materialized rule sets.
///
/// # Errors
///
/// Returns [`UnixRouteComputeError`] if prefix lengths are invalid, rule sets fail to load,
/// or an exclude rule set overlaps a published TUN DNS IP.
#[allow(
    clippy::too_many_lines,
    reason = "Unix TUN route calculation keeps include, exclude, DNS-overlap validation, and family formatting together"
)]
pub fn compute_unix_tun_routes(
    tun: &NativeTunPlan,
    iface_v4: Option<(Ipv4Addr, u8)>,
    iface_v6: Option<(Ipv6Addr, u8)>,
    allow_unloaded_live: bool,
) -> Result<ComputedUnixRoutes, UnixRouteComputeError> {
    if !tun.route().auto_route() {
        return Ok(ComputedUnixRoutes::default());
    }
    if let Some((_, plen4)) = iface_v4
        && !(1..=32).contains(&plen4)
    {
        return Err(UnixRouteComputeError::Static(
            "TUN IPv4 prefix length must be within 1..=32",
        ));
    }
    if let Some((_, plen6)) = iface_v6
        && !(1..=128).contains(&plen6)
    {
        return Err(UnixRouteComputeError::Static(
            "TUN IPv6 prefix length must be within 1..=128",
        ));
    }

    let has_v4 = iface_v4.is_some();
    let has_v6 = iface_v6.is_some();
    let mut work_v4: Vec<(u128, u8)> = Vec::new();
    let mut work_v6: Vec<(u128, u8)> = Vec::new();
    let include_sources = tun.route().include_rule_set_sources();

    if tun.route().include_addresses().is_empty() && include_sources.is_empty() {
        if has_v4 {
            work_v4.push((0x0000_0000, 1));
            work_v4.push((0x8000_0000, 1));
        }
        if has_v6 {
            work_v6.push((0, 1));
            work_v6.push((1u128 << 127, 1));
        }
    } else {
        for prefix in tun.route().include_addresses() {
            match prefix.network() {
                IpAddr::V4(v4) => {
                    if !has_v4 {
                        return Err(UnixRouteComputeError::Static(
                            "IPv4 includeAddresses requires an IPv4 TUN interface address",
                        ));
                    }
                    if prefix.prefix_len() == 0 {
                        work_v4.push((0x0000_0000, 1));
                        work_v4.push((0x8000_0000, 1));
                    } else {
                        work_v4.push((u128::from(u32::from(v4)), prefix.prefix_len()));
                    }
                }
                IpAddr::V6(v6) => {
                    if !has_v6 {
                        return Err(UnixRouteComputeError::Static(
                            "IPv6 includeAddresses requires an IPv6 TUN interface address",
                        ));
                    }
                    if prefix.prefix_len() == 0 {
                        work_v6.push((0, 1));
                        work_v6.push((1u128 << 127, 1));
                    } else {
                        work_v6.push((u128::from_be_bytes(v6.octets()), prefix.prefix_len()));
                    }
                }
            }
        }
        for src in include_sources {
            let set = if allow_unloaded_live {
                src.current_snapshot_if_loaded()
                    .map_err(UnixRouteComputeError::Dynamic)?
            } else {
                Some(
                    src.materialize_pure_ip()
                        .map_err(UnixRouteComputeError::Dynamic)?,
                )
            };
            if let Some(set) = set {
                if has_v4 {
                    collect_ip_set_v4(&set, &mut work_v4);
                }
                if has_v6 {
                    collect_ip_set_v6(&set, &mut work_v6);
                }
            }
        }
    }

    let mut excludes_v4 = Vec::new();
    let mut excludes_v6 = Vec::new();
    for prefix in tun.route().exclude_addresses() {
        match prefix.network() {
            IpAddr::V4(v4) => excludes_v4.push((u128::from(u32::from(v4)), prefix.prefix_len())),
            IpAddr::V6(v6) => {
                excludes_v6.push((u128::from_be_bytes(v6.octets()), prefix.prefix_len()));
            }
        }
    }

    let checks_dns = matches!(
        tun.dns_mode(),
        NativeTunDnsMode::Native | NativeTunDnsMode::SystemAndHijack
    );
    for src in tun.route().exclude_rule_set_sources() {
        let set = if allow_unloaded_live {
            src.current_snapshot_if_loaded()
                .map_err(UnixRouteComputeError::Dynamic)?
        } else {
            Some(
                src.materialize_pure_ip()
                    .map_err(UnixRouteComputeError::Dynamic)?,
            )
        };
        if let Some(set) = set {
            if checks_dns {
                for &ip in tun.published_dns_ips() {
                    let check_family = matches!(ip, IpAddr::V4(_)) && has_v4
                        || matches!(ip, IpAddr::V6(_)) && has_v6;
                    if check_family && set.contains(ip) {
                        return Err(UnixRouteComputeError::PublishedDnsEncroached {
                            tag: src.tag().to_owned(),
                            ip,
                        });
                    }
                }
            }
            if has_v4 {
                collect_ip_set_v4(&set, &mut excludes_v4);
            }
            if has_v6 {
                collect_ip_set_v6(&set, &mut excludes_v6);
            }
        }
    }

    let mut dns_v4 = Vec::new();
    let mut dns_v6 = Vec::new();
    if checks_dns {
        for &ip in tun.published_dns_ips() {
            match ip {
                IpAddr::V4(v4) if has_v4 => dns_v4.push(u128::from(u32::from(v4))),
                IpAddr::V6(v6) if has_v6 => dns_v6.push(u128::from_be_bytes(v6.octets())),
                _ => {}
            }
        }
    }

    let out_v4 = if let Some((ip4, plen4)) = iface_v4 {
        let u = u128::from(u32::from(ip4));
        let m = u128::from(mask_v4(plen4));
        let net = u & m;
        let bcast = net | u128::from(!mask_v4(plen4));
        finalize_family_cidrs(work_v4, &excludes_v4, &dns_v4, 32, |cand_net, len| {
            let pair = (cand_net, len);
            pair == (net, plen4)
                || pair == (u, 32)
                || (plen4 < 31 && pair == (bcast, 32))
                || pair == (0xe000_0000, 4)
                || pair == (0xffff_ffff, 32)
        })
        .into_iter()
        .map(|(n, len)| format!("{}/{len}", Ipv4Addr::from(u32::try_from(n).unwrap_or(0))))
        .collect()
    } else {
        Vec::new()
    };

    let out_v6 = if let Some((ip6, plen6)) = iface_v6 {
        let u = u128::from_be_bytes(ip6.octets());
        let net = u & mask_v6(plen6);
        let multicast = u128::from_be_bytes(Ipv6Addr::new(0xff00, 0, 0, 0, 0, 0, 0, 0).octets());
        finalize_family_cidrs(work_v6, &excludes_v6, &dns_v6, 128, |cand_net, len| {
            let pair = (cand_net, len);
            pair == (net, plen6) || pair == (u, 128) || pair == (multicast, 8)
        })
        .into_iter()
        .map(|(n, len)| format!("{}/{len}", Ipv6Addr::from(n)))
        .collect()
    } else {
        Vec::new()
    };

    Ok(ComputedUnixRoutes {
        v4: out_v4,
        v6: out_v6,
    })
}

#[must_use]
pub fn route_rule_set_versions(tun: &NativeTunPlan) -> Vec<u64> {
    tun.route()
        .include_rule_set_sources()
        .iter()
        .chain(tun.route().exclude_rule_set_sources())
        .map(TunRouteRuleSetSource::version)
        .collect()
}

#[must_use]
pub fn warn_if_tun_unclean(tag: &str, report: &TunCoreReport) -> bool {
    if report.cleanup_clean {
        return true;
    }
    eprintln!(
        "WARN [{tag}] TunCore cleanup_clean=false (packet_error={:?}, active={}, leases={}, raw_io={}, udp_clean={}, dns_clean={}, drain_timed_out={}, shutdown_bound_exceeded={})",
        report.packet_error,
        report.snapshot.active,
        report.network_active_leases,
        report.raw_io,
        report.udp.clean(),
        report.dns.as_ref().is_none_or(|d| {
            d.active_requests == 0 && d.active_tcp_connections == 0 && d.associations == 0
        }),
        report.drain_timed_out,
        report.shutdown_bound_exceeded,
    );
    false
}

#[cfg(test)]
mod fd_send_parts_tests {
    use super::*;

    #[test]
    fn fd_packet_io_supports_vectored_send_parts_and_bounds() {
        let tmp_path = std::env::temp_dir().join(format!(
            "weneed-step18-fd-send-parts-{}.bin",
            std::process::id()
        ));
        let file = std::fs::OpenOptions::new()
            .create(true)
            .truncate(true)
            .read(true)
            .write(true)
            .open(&tmp_path)
            .unwrap();
        let mut io = FdPacketIo::new(file, 1500, "test TUN");
        assert!(io.supports_send_parts());
        io.try_send_parts(&[b"hdr-", b"body-1", b"-tail"]).unwrap();
        assert_eq!(
            io.try_send_parts(&[&[0u8; 1000], &[1u8; 600]])
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidInput
        );
        io.close();
        assert_eq!(
            io.try_send_parts(&[b"a", b"b"]).unwrap_err().kind(),
            io::ErrorKind::NotConnected
        );
        let written = std::fs::read(&tmp_path).unwrap();
        let _ = std::fs::remove_file(&tmp_path);
        assert_eq!(written, b"hdr-body-1-tail");
    }
}
