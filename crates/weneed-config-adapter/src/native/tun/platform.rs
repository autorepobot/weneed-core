// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! TUN filter, virtual DNS, and OS platform (`windows`, `darwin`, `freebsd`, `httpProxy`) parsers.

use std::collections::HashSet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;

use weneed_routing_core::IpPrefix;

use super::{
    NativeTunDarwinPlan, NativeTunDnsMode, NativeTunDnsPlan, NativeTunFilterPlan,
    NativeTunFilterRange, NativeTunFreeBsdEscapeMode, NativeTunFreeBsdPlan, NativeTunRoutePlan,
    NativeWfpBlockLeakRule, TunHostPlatform, TunModeContext, WfpBlockLeakProtocol,
};
use super::super::rules::{array_entries, nonempty_array, string};
use super::super::system_proxy::NativeSystemProxyPlan;
use super::super::{
    integer, invalid, optional_bool, optional_string, take_array, take_object, wrong_type,
};
use crate::json::JsonObject;
use crate::{ConfigError, ConfigWarning};

fn parse_string_list(obj: &mut JsonObject, field: &str) -> Result<Box<[Box<str>]>, ConfigError> {
    let Some(raw) = obj.take_exact(field) else {
        return Ok(Box::new([]));
    };
    let path = obj.field_path(field);
    array_entries(raw, &path, |val, ep| {
        let s = string(val, ep)?;
        if s.trim().is_empty() {
            return Err(invalid(ep, "filter entry cannot be empty"));
        }
        Ok(s.into_boxed_str())
    })
}

fn parse_range_list(
    obj: &mut JsonObject,
    field: &str,
    min: u32,
    max: u32,
) -> Result<Box<[NativeTunFilterRange]>, ConfigError> {
    let Some(raw) = obj.take_exact(field) else {
        return Ok(Box::new([]));
    };
    let path = obj.field_path(field);
    array_entries(raw, &path, |val, ep| match val {
        serde_json::Value::Number(_) => {
            let n = integer(ep, &val)?;
            let v = u32::try_from(n)
                .ok()
                .filter(|x| (min..=max).contains(x))
                .ok_or_else(|| invalid(ep, "integer filter value out of range"))?;
            Ok(NativeTunFilterRange { start: v, end: v })
        }
        serde_json::Value::String(s) => {
            if let Some((a, b)) = s.split_once('-') {
                let start = a
                    .parse::<u32>()
                    .ok()
                    .filter(|x| (min..=max).contains(x))
                    .ok_or_else(|| invalid(ep, "invalid filter range start"))?;
                let end = b
                    .parse::<u32>()
                    .ok()
                    .filter(|x| (min..=max).contains(x) && *x >= start)
                    .ok_or_else(|| invalid(ep, "invalid filter range end"))?;
                Ok(NativeTunFilterRange { start, end })
            } else {
                let v = s
                    .parse::<u32>()
                    .ok()
                    .filter(|x| (min..=max).contains(x))
                    .ok_or_else(|| invalid(ep, "invalid filter range value"))?;
                Ok(NativeTunFilterRange { start: v, end: v })
            }
        }
        _ => Err(wrong_type(ep, "integer or range string")),
    })
}

fn parse_mac_list(obj: &mut JsonObject, field: &str) -> Result<Box<[[u8; 6]]>, ConfigError> {
    let Some(raw) = obj.take_exact(field) else {
        return Ok(Box::new([]));
    };
    let path = obj.field_path(field);
    array_entries(raw, &path, |val, ep| {
        let s = string(val, ep)?;
        let sep = if s.contains(':') { ':' } else { '-' };
        let parts: Vec<&str> = s.split(sep).collect();
        if parts.len() != 6 || parts.iter().any(|p| p.len() != 2) {
            return Err(invalid(ep, "expected 6-byte MAC address"));
        }
        let mut out = [0u8; 6];
        for (slot, part) in out.iter_mut().zip(parts) {
            *slot = u8::from_str_radix(part, 16)
                .map_err(|_| invalid(ep, "invalid hexadecimal MAC byte"))?;
        }
        Ok(out)
    })
}

#[allow(
    clippy::too_many_lines,
    reason = "4-tier platform matrix check keeps mutually exclusive pairs and mode capability flags in one pass"
)]
pub(super) fn parse_filter(
    filter_obj: Option<JsonObject>,
    mode: TunModeContext,
    auto_redirect_enabled: bool,
) -> Result<NativeTunFilterPlan, ConfigError> {
    let Some(mut obj) = filter_obj else {
        return Ok(NativeTunFilterPlan::default());
    };
    let obj_path = obj.path().to_owned();
    let include_interfaces = parse_string_list(&mut obj, "includeInterfaces")?;
    let exclude_interfaces = parse_string_list(&mut obj, "excludeInterfaces")?;
    if !include_interfaces.is_empty() && !exclude_interfaces.is_empty() {
        return Err(invalid(
            obj.field_path("excludeInterfaces"),
            "includeInterfaces and excludeInterfaces are mutually exclusive",
        ));
    }

    let include_uids = parse_range_list(&mut obj, "includeUids", 0, u32::MAX)?;
    let exclude_uids = parse_range_list(&mut obj, "excludeUids", 0, u32::MAX)?;
    if !include_uids.is_empty() && !exclude_uids.is_empty() {
        return Err(invalid(
            obj.field_path("excludeUids"),
            "includeUids and excludeUids are mutually exclusive",
        ));
    }

    let android_users_path = obj.field_path("includeAndroidUsers");
    let include_android_users = obj
        .take_exact("includeAndroidUsers")
        .map(|raw| {
            array_entries(raw, &android_users_path, |val, ep| {
                let n = integer(ep, &val)?;
                u32::try_from(n).map_err(|_| invalid(ep, "Android user ID must fit u32"))
            })
        })
        .transpose()?
        .unwrap_or_else(|| Box::new([]));

    let include_packages = parse_string_list(&mut obj, "includePackages")?;
    let exclude_packages = parse_string_list(&mut obj, "excludePackages")?;
    if !include_packages.is_empty() && !exclude_packages.is_empty() {
        return Err(invalid(
            obj.field_path("excludePackages"),
            "includePackages and excludePackages are mutually exclusive",
        ));
    }

    let include_mac_addresses = parse_mac_list(&mut obj, "includeMacAddresses")?;
    let exclude_mac_addresses = parse_mac_list(&mut obj, "excludeMacAddresses")?;
    if !include_mac_addresses.is_empty() && !exclude_mac_addresses.is_empty() {
        return Err(invalid(
            obj.field_path("excludeMacAddresses"),
            "includeMacAddresses and excludeMacAddresses are mutually exclusive",
        ));
    }

    let exclude_src_ports = parse_range_list(&mut obj, "excludeSrcPorts", 1, 65535)?;
    let exclude_dst_ports = parse_range_list(&mut obj, "excludeDstPorts", 1, 65535)?;
    let exclude_mptcp = optional_bool(&mut obj, "excludeMptcp")?.unwrap_or(false);
    obj.finish()?;

    let plan = NativeTunFilterPlan {
        include_interfaces,
        exclude_interfaces,
        include_uids,
        exclude_uids,
        include_android_users,
        include_packages,
        exclude_packages,
        include_mac_addresses,
        exclude_mac_addresses,
        exclude_src_ports,
        exclude_dst_ports,
        exclude_mptcp,
    };

    if plan.is_empty_for_tier4() {
        return Ok(plan);
    }

    let has_iface = !plan.include_interfaces.is_empty() || !plan.exclude_interfaces.is_empty();
    let has_uid = !plan.include_uids.is_empty() || !plan.exclude_uids.is_empty();
    let has_android_user = !plan.include_android_users.is_empty();
    let has_pkg = !plan.include_packages.is_empty() || !plan.exclude_packages.is_empty();
    let has_mac = !plan.include_mac_addresses.is_empty() || !plan.exclude_mac_addresses.is_empty();
    let has_port = !plan.exclude_src_ports.is_empty() || !plan.exclude_dst_ports.is_empty();

    if mode.platform == TunHostPlatform::Android && mode.has_fd() {
        if has_iface || has_uid || has_android_user || has_mac || has_port || plan.exclude_mptcp {
            return Err(invalid(
                obj_path,
                "Android VpnService fileDescriptor mode supports only includePackages and excludePackages",
            ));
        }
        return Ok(plan);
    }

    if mode.platform == TunHostPlatform::Android && mode.is_managed_auto_route() {
        if (has_mac || plan.exclude_mptcp) && !auto_redirect_enabled {
            return Err(invalid(
                obj_path,
                "MAC address filters and excludeMptcp require autoRedirect.enabled true",
            ));
        }
        return Ok(plan);
    }

    if mode.platform == TunHostPlatform::Linux && mode.is_managed_auto_route() {
        if has_pkg || has_android_user {
            return Err(invalid(
                obj_path,
                "Android package and user filters are unsupported on non-Android Linux",
            ));
        }
        if (has_mac || plan.exclude_mptcp) && !auto_redirect_enabled {
            return Err(invalid(
                obj_path,
                "MAC address filters and excludeMptcp require autoRedirect.enabled true",
            ));
        }
        return Ok(plan);
    }

    Err(invalid(
        obj_path,
        "tun.settings.filter is not supported for this host platform or TUN mode",
    ))
}

#[allow(
    clippy::too_many_lines,
    reason = "4-enum DNS policy validates mode admission, +1 synthesis, L4 gate, and exclusion conflicts together"
)]
#[allow(clippy::type_complexity, reason = "internal tuple unpacks computed DNS plan and classification vectors")]
pub(super) fn parse_dns(
    dns_obj: Option<JsonObject>,
    mode_ctx: TunModeContext,
    (ipv4_addresses, ipv6_addresses): (&[(Ipv4Addr, u8)], &[(Ipv6Addr, u8)]),
    route: &NativeTunRoutePlan,
    filter: &NativeTunFilterPlan,
    warnings: &mut Vec<ConfigWarning>,
) -> Result<
    (
        NativeTunDnsMode,
        NativeTunDnsPlan,
        Box<[IpAddr]>,
        Box<[IpAddr]>,
        Box<[IpAddr]>,
    ),
    ConfigError,
> {
    let default_mode = if mode_ctx.is_managed_auto_route() {
        NativeTunDnsMode::SystemAndHijack
    } else {
        NativeTunDnsMode::Disabled
    };
    let (mode_path, explicit_mode, addr_path, explicit_addresses) = if let Some(mut dns) = dns_obj
    {
        let mp = dns.field_path("mode");
        let mode = match optional_string(&mut dns, "mode")?.as_deref() {
            None => None,
            Some("disabled") => Some(NativeTunDnsMode::Disabled),
            Some("native") => Some(NativeTunDnsMode::Native),
            Some("systemAndHijack") => Some(NativeTunDnsMode::SystemAndHijack),
            Some("hijackOnly") => Some(NativeTunDnsMode::HijackOnly),
            Some(_) => {
                return Err(invalid(
                    &mp,
                    "TUN DNS mode must be disabled, native, systemAndHijack, or hijackOnly",
                ));
            }
        };
        let ap = dns.field_path("addresses");
        let mut seen = HashSet::new();
        let addresses = dns
            .take_exact("addresses")
            .map(|raw| {
                let items = nonempty_array(raw, &ap)?;
                let mut list = Vec::with_capacity(items.len());
                for (idx, val) in items.into_iter().enumerate() {
                    let ep = format!("{ap}[{idx}]");
                    let ip = string(val, &ep)?
                        .parse::<IpAddr>()
                        .map_err(|_| invalid(&ep, "expected a literal unicast DNS address"))?;
                    if matches!(ip, IpAddr::V6(v6) if v6.to_ipv4_mapped().is_some()) {
                        return Err(invalid(&ep, "IPv4-mapped IPv6 DNS address is disallowed"));
                    }
                    if ip.is_unspecified()
                        || ip.is_multicast()
                        || ip == IpAddr::V4(Ipv4Addr::BROADCAST)
                    {
                        return Err(invalid(&ep, "expected a unicast DNS address"));
                    }
                    if !seen.insert(ip) {
                        return Err(invalid(&ep, "duplicate TUN DNS address"));
                    }
                    list.push(ip);
                }
                Ok::<_, ConfigError>(list)
            })
            .transpose()?;
        dns.finish()?;
        (mp, mode, ap, addresses)
    } else {
        (
            "$.inbound.settings.dns.mode".to_owned(),
            None,
            "$.inbound.settings.dns.addresses".to_owned(),
            None,
        )
    };

    let mode = explicit_mode.unwrap_or(default_mode);

    if matches!(
        mode,
        NativeTunDnsMode::Native | NativeTunDnsMode::SystemAndHijack
    ) {
        let is_ios_embedded_packet_flow = mode_ctx.platform == TunHostPlatform::Ios
            && !mode_ctx.is_external()
            && !mode_ctx.has_fd()
            && !mode_ctx.auto_route;
        let managed = mode_ctx.is_managed_auto_route()
            || (mode_ctx.has_fd() && mode_ctx.platform.is_mobile())
            || is_ios_embedded_packet_flow;
        if !managed {
            return Err(invalid(
                &mode_path,
                "tun.settings.dns mode \"native\" or \"systemAndHijack\" requires managed autoRoute TUN or mobile fileDescriptor/PacketFlow",
            ));
        }
    }

    if mode != NativeTunDnsMode::Disabled && (!mode_ctx.l4.tcp || !mode_ctx.l4.udp) {
        return Err(invalid(
            &mode_path,
            "TUN DNS delivery or interception requires both tcpEnabled and udpEnabled",
        ));
    }

    if mode == NativeTunDnsMode::Disabled {
        if explicit_addresses.is_some() {
            warnings.push(ConfigWarning {
                path: addr_path,
                message: "TUN DNS addresses are ignored while dns.mode is disabled".into(),
            });
        }
        return Ok((
            NativeTunDnsMode::Disabled,
            NativeTunDnsPlan::Disabled,
            Box::new([]),
            Box::new([]),
            Box::new([]),
        ));
    }

    if mode == NativeTunDnsMode::HijackOnly {
        let published = explicit_addresses.clone().unwrap_or_default();
        let plan = match explicit_addresses {
            None => NativeTunDnsPlan::HijackAll,
            Some(addrs) => NativeTunDnsPlan::HijackAddresses(Arc::from(addrs)),
        };
        return Ok((
            mode,
            plan,
            published.into_boxed_slice(),
            Box::new([]),
            Box::new([]),
        ));
    }

    // `native` or `systemAndHijack`
    let mut virtual_ips = Vec::new();
    let mut external_ips = Vec::new();
    let published: Vec<IpAddr> = if let Some(addrs) = explicit_addresses {
        for &ip in &addrs {
            if ip_inside_tun_prefixes(ip, ipv4_addresses, ipv6_addresses) {
                virtual_ips.push(ip);
            } else {
                external_ips.push(ip);
            }
        }
        addrs
    } else {
        if ipv4_addresses.is_empty() && ipv6_addresses.is_empty() {
            return Err(invalid(
                &addr_path,
                "tun.settings.dns requires dns.addresses or tun.settings.address to synthesize virtual DNS",
            ));
        }
        let synth = synthesize_virtual_dns_ips(&mode_path, ipv4_addresses, ipv6_addresses)?;
        virtual_ips.clone_from(&synth);
        synth
    };

    if filter.excludes_dst_port(53) {
        return Err(invalid(
            &mode_path,
            "filter.excludeDstPorts must not exclude port 53 while TUN publishes DNS",
        ));
    }
    for &ip in &published {
        if route.excludes_ip(ip) {
            return Err(invalid(
                &mode_path,
                "route excludeAddresses or excludeRuleSets conflicts with published TUN DNS address",
            ));
        }
    }

    let dataplane_plan = if mode == NativeTunDnsMode::SystemAndHijack {
        NativeTunDnsPlan::HijackAll
    } else if virtual_ips.is_empty() {
        NativeTunDnsPlan::Disabled
    } else {
        NativeTunDnsPlan::HijackAddresses(Arc::from(virtual_ips.as_slice()))
    };

    Ok((
        mode,
        dataplane_plan,
        published.into_boxed_slice(),
        virtual_ips.into_boxed_slice(),
        external_ips.into_boxed_slice(),
    ))
}

fn ip_inside_tun_prefixes(
    ip: IpAddr,
    ipv4_addresses: &[(Ipv4Addr, u8)],
    ipv6_addresses: &[(Ipv6Addr, u8)],
) -> bool {
    match ip {
        IpAddr::V4(v4) => ipv4_addresses.iter().any(|(a, p)| {
            IpPrefix::new(IpAddr::V4(*a), *p).is_ok_and(|pref| pref.contains(IpAddr::V4(v4)))
        }),
        IpAddr::V6(v6) => ipv6_addresses.iter().any(|(a, p)| {
            IpPrefix::new(IpAddr::V6(*a), *p).is_ok_and(|pref| pref.contains(IpAddr::V6(v6)))
        }),
    }
}

fn synthesize_virtual_dns_ips(
    path: &str,
    ipv4_addresses: &[(Ipv4Addr, u8)],
    ipv6_addresses: &[(Ipv6Addr, u8)],
) -> Result<Vec<IpAddr>, ConfigError> {
    let mut own_ips = HashSet::new();
    for &(v4, _) in ipv4_addresses {
        own_ips.insert(IpAddr::V4(v4));
    }
    for &(v6, _) in ipv6_addresses {
        own_ips.insert(IpAddr::V6(v6));
    }
    let mut out = Vec::with_capacity(ipv4_addresses.len() + ipv6_addresses.len());
    let mut seen = HashSet::new();

    for &(v4, plen) in ipv4_addresses {
        let next_raw = u32::from(v4)
            .checked_add(1)
            .ok_or_else(|| invalid(path, "synthesized IPv4 DNS address overflows u32"))?;
        if plen < 31 {
            let mask = if plen == 0 {
                0u32
            } else {
                !0u32 << (32 - u32::from(plen))
            };
            let bcast = u32::from(v4) | !mask;
            if next_raw == bcast {
                return Err(invalid(
                    path,
                    "synthesized IPv4 DNS address collides with subnet broadcast",
                ));
            }
        }
        let next = Ipv4Addr::from(next_raw);
        if next.is_unspecified()
            || next.is_multicast()
            || next.is_broadcast()
            || next.is_loopback()
        {
            return Err(invalid(
                path,
                "synthesized IPv4 DNS address is not a valid unicast address",
            ));
        }
        let ip = IpAddr::V4(next);
        if own_ips.contains(&ip) || !seen.insert(ip) {
            return Err(invalid(
                path,
                "synthesized IPv4 DNS address collides with TUN interface IP or another DNS address",
            ));
        }
        out.push(ip);
    }

    for &(v6, _) in ipv6_addresses {
        let next_raw = u128::from(v6)
            .checked_add(1)
            .ok_or_else(|| invalid(path, "synthesized IPv6 DNS address overflows u128"))?;
        let next = Ipv6Addr::from(next_raw);
        if next.is_unspecified() || next.is_multicast() || next.is_loopback() {
            return Err(invalid(
                path,
                "synthesized IPv6 DNS address is not a valid unicast address",
            ));
        }
        let ip = IpAddr::V6(next);
        if own_ips.contains(&ip) || !seen.insert(ip) {
            return Err(invalid(
                path,
                "synthesized IPv6 DNS address collides with TUN interface IP or another DNS address",
            ));
        }
        out.push(ip);
    }

    Ok(out)
}

#[allow(
    clippy::type_complexity,
    reason = "returns optional per-OS platform sub-plans from tun.settings.platform"
)]
pub(super) fn parse_platform(
    platform_obj: Option<JsonObject>,
    tun_tag: &str,
    mode: TunModeContext,
    dns_mode: NativeTunDnsMode,
    published_dns_ips: &[IpAddr],
    warnings: &mut Vec<ConfigWarning>,
) -> Result<
    (
        Option<NativeSystemProxyPlan>,
        Option<Box<[String]>>,
        Option<Box<[String]>>,
        Box<[NativeWfpBlockLeakRule]>,
        Option<NativeTunDarwinPlan>,
        Option<NativeTunFreeBsdPlan>,
    ),
    ConfigError,
> {
    let Some(mut obj) = platform_obj else {
        return Ok((None, None, None, Box::new([]), None, None));
    };
    let (http_proxy, bypass_domains, match_domains) =
        if let Some(proxy) = take_object(&mut obj, "httpProxy")? {
            if let Some((plan, bypass, matches)) =
                parse_platform_http_proxy(proxy, tun_tag, warnings)?
            {
                (Some(plan), bypass, matches)
            } else {
                (None, None, None)
            }
        } else {
            (None, None, None)
        };
    let wfp_block_leak = take_object(&mut obj, "windows")?
        .map(|win| parse_platform_windows(win, mode, dns_mode, published_dns_ips, warnings))
        .transpose()?
        .unwrap_or_else(|| Box::new([]));
    let darwin = take_object(&mut obj, "darwin")?
        .map(|d| parse_platform_darwin(d, mode.platform, mode.has_fd(), warnings))
        .transpose()?;
    let freebsd = take_object(&mut obj, "freebsd")?
        .map(|f| {
            parse_platform_freebsd(
                f,
                mode.platform,
                mode.auto_route,
                mode.auto_detect_interface,
                warnings,
            )
        })
        .transpose()?;
    obj.finish()?;
    Ok((
        http_proxy,
        bypass_domains,
        match_domains,
        wfp_block_leak,
        darwin,
        freebsd,
    ))
}

#[allow(
    clippy::type_complexity,
    clippy::too_many_lines,
    reason = "returns TUN HTTP proxy plan together with raw bypassDomains and matchDomains after full field validation"
)]
fn parse_platform_http_proxy(
    mut proxy: JsonObject,
    tun_tag: &str,
    warnings: &mut Vec<ConfigWarning>,
) -> Result<
    Option<(
        NativeSystemProxyPlan,
        Option<Box<[String]>>,
        Option<Box<[String]>>,
    )>,
    ConfigError,
> {
    let enabled = optional_bool(&mut proxy, "enabled")?.unwrap_or(false);
    let mut inactive_fields = Vec::new();
    let address_path = proxy.field_path("address");
    let raw_address = optional_string(&mut proxy, "address")?;
    let parsed_ip = if let Some(ref address) = raw_address {
        if address.is_empty() || address.chars().any(char::is_whitespace) {
            return Err(invalid(
                &address_path,
                "TUN HTTP proxy address must be non-empty",
            ));
        }
        inactive_fields.push(address_path.clone());
        if address.eq_ignore_ascii_case("localhost") {
            Some(IpAddr::V4(Ipv4Addr::LOCALHOST))
        } else {
            let ip = address.parse::<IpAddr>().map_err(|_| {
                invalid(
                    &address_path,
                    "TUN HTTP proxy address must be a literal IP or localhost",
                )
            })?;
            if ip.is_unspecified() || ip.is_multicast() {
                return Err(invalid(
                    &address_path,
                    "TUN HTTP proxy address must be a valid host IP",
                ));
            }
            Some(ip)
        }
    } else {
        None
    };

    let port_path = proxy.field_path("port");
    let parsed_port = if let Some(port_value) = proxy.take_exact("port") {
        let p = super::super::rules::port(&port_value, &port_path)?;
        inactive_fields.push(port_path.clone());
        Some(p)
    } else {
        None
    };

    let mut bypass = None;
    let mut match_domains = None;
    for domain_field in ["bypassDomains", "matchDomains"] {
        if proxy.get_exact(domain_field).is_some() {
            let path = proxy.field_path(domain_field);
            let entries = take_array(&mut proxy, domain_field)?;
            let mut list = Vec::with_capacity(entries.len());
            for (index, item) in entries.into_iter().enumerate() {
                let item_path = format!("{path}[{index}]");
                let text = string(item, &item_path)?;
                if text.trim().is_empty()
                    || text.contains('\0')
                    || text.contains('\r')
                    || text.contains('\n')
                {
                    return Err(invalid(
                        item_path,
                        "TUN HTTP proxy domain pattern must be non-empty",
                    ));
                }
                list.push(text);
            }
            if domain_field == "bypassDomains" {
                bypass = Some(list);
            } else {
                match_domains = Some(list.into_boxed_slice());
            }
            inactive_fields.push(path);
        }
    }
    proxy.finish()?;
    if !enabled {
        for path in inactive_fields {
            warnings.push(ConfigWarning {
                path,
                message: "TUN platform.httpProxy is disabled".into(),
            });
        }
        return Ok(None);
    }

    let ip = parsed_ip.ok_or_else(|| {
        invalid(
            address_path,
            "TUN platform.httpProxy requires address when enabled",
        )
    })?;
    let port = parsed_port.ok_or_else(|| {
        invalid(
            port_path,
            "TUN platform.httpProxy requires port when enabled",
        )
    })?;
    let bypass_box = bypass.as_ref().map(|items| items.clone().into_boxed_slice());
    Ok(Some((
        NativeSystemProxyPlan::from_tun_http_proxy(
            tun_tag.to_owned(),
            SocketAddr::new(ip, port),
            bypass,
        ),
        bypass_box,
        match_domains,
    )))
}

fn parse_platform_windows(
    mut win: JsonObject,
    mode: TunModeContext,
    dns_mode: NativeTunDnsMode,
    published_dns_ips: &[IpAddr],
    warnings: &mut Vec<ConfigWarning>,
) -> Result<Box<[NativeWfpBlockLeakRule]>, ConfigError> {
    let list_path = win.field_path("wfpBlockLeak");
    let rules = win
        .take_exact("wfpBlockLeak")
        .map(|raw| {
            array_entries(raw, &list_path, |val, ep| {
                parse_wfp_block_leak_rule(&string(val, ep)?, ep)
            })
        })
        .transpose()?
        .unwrap_or_else(|| Box::new([]));
    win.finish()?;

    if rules.is_empty() {
        return Ok(rules);
    }

    if mode.platform != TunHostPlatform::Windows {
        warnings.push(ConfigWarning {
            path: list_path,
            message: "platform.windows.wfpBlockLeak is ignored on non-Windows hosts".into(),
        });
        return Ok(rules);
    }

    if !mode.auto_route {
        return Err(invalid(
            &list_path,
            "platform.windows.wfpBlockLeak requires route.autoRoute true on Windows",
        ));
    }

    for (idx, rule) in rules.iter().enumerate() {
        let ep = format!("{list_path}[{idx}]");
        let port_hits_53 = rule
            .port_range
            .is_none_or(|(s, e)| (s..=e).contains(&53));
        let cidr_relevant = rule.cidr.is_none_or(|pref| {
            !pref.network().is_loopback()
                || published_dns_ips.iter().any(|ip| pref.contains(*ip))
        });
        if !cidr_relevant {
            continue;
        }
        let blocks_udp53 = match rule.protocol {
            WfpBlockLeakProtocol::All
            | WfpBlockLeakProtocol::AllExceptLan
            | WfpBlockLeakProtocol::Dns
            | WfpBlockLeakProtocol::WinDnsClient => true,
            WfpBlockLeakProtocol::Udp | WfpBlockLeakProtocol::TcpAndUdp => port_hits_53,
            WfpBlockLeakProtocol::MisconfigTun
            | WfpBlockLeakProtocol::Icmp
            | WfpBlockLeakProtocol::Tcp => false,
        };
        let blocks_tcp53 = match rule.protocol {
            WfpBlockLeakProtocol::All
            | WfpBlockLeakProtocol::AllExceptLan
            | WfpBlockLeakProtocol::Dns
            | WfpBlockLeakProtocol::WinDnsClient => true,
            WfpBlockLeakProtocol::Tcp | WfpBlockLeakProtocol::TcpAndUdp => port_hits_53,
            WfpBlockLeakProtocol::MisconfigTun
            | WfpBlockLeakProtocol::Icmp
            | WfpBlockLeakProtocol::Udp => false,
        };
        if blocks_udp53 || blocks_tcp53 {
            if !matches!(
                dns_mode,
                NativeTunDnsMode::Native | NativeTunDnsMode::SystemAndHijack
            ) {
                return Err(invalid(
                    &ep,
                    "wfpBlockLeak rule covering DNS or winDnsClient requires tun.settings.dns.mode \"native\" or \"systemAndHijack\"",
                ));
            }
            if blocks_udp53 && !mode.l4.udp {
                return Err(invalid(
                    &ep,
                    "wfpBlockLeak rule covering UDP 53 or winDnsClient requires udpEnabled true",
                ));
            }
            if blocks_tcp53 && !mode.l4.tcp {
                return Err(invalid(
                    &ep,
                    "wfpBlockLeak rule covering TCP 53 or winDnsClient requires tcpEnabled true",
                ));
            }
        }
    }

    Ok(rules)
}

fn parse_wfp_block_leak_rule(raw: &str, path: &str) -> Result<NativeWfpBlockLeakRule, ConfigError> {
    if raw.is_empty() || raw.chars().any(char::is_whitespace) {
        return Err(invalid(path, "wfpBlockLeak rule cannot be empty or whitespace"));
    }
    let (cidr, body) = if let Some(rest) = raw.strip_prefix('[') {
        let (cidr_str, tail) = rest
            .split_once("]:")
            .ok_or_else(|| invalid(path, "invalid IPv6 CIDR prefix in wfpBlockLeak rule"))?;
        let (ip_str, mask_str) = cidr_str
            .split_once('/')
            .ok_or_else(|| invalid(path, "wfpBlockLeak IPv6 prefix requires /len"))?;
        let ip = ip_str
            .parse::<Ipv6Addr>()
            .ok()
            .filter(|a| a.to_ipv4_mapped().is_none())
            .ok_or_else(|| invalid(path, "invalid IPv6 prefix in wfpBlockLeak rule"))?;
        let plen = mask_str
            .parse::<u8>()
            .ok()
            .filter(|p| *p <= 128)
            .ok_or_else(|| invalid(path, "invalid IPv6 prefix length in wfpBlockLeak rule"))?;
        let prefix = IpPrefix::new(IpAddr::V6(ip), plen)
            .map_err(|_| invalid(path, "invalid IPv6 CIDR prefix"))?;
        (Some(prefix), tail)
    } else if let Some((cidr_str, tail)) = raw.split_once(':') {
        let (ip_str, mask_str) = cidr_str
            .split_once('/')
            .ok_or_else(|| invalid(path, "wfpBlockLeak IPv4 prefix requires /len"))?;
        let ip = ip_str
            .parse::<Ipv4Addr>()
            .map_err(|_| invalid(path, "invalid IPv4 prefix in wfpBlockLeak rule"))?;
        let plen = mask_str
            .parse::<u8>()
            .ok()
            .filter(|p| *p <= 32)
            .ok_or_else(|| invalid(path, "invalid IPv4 prefix length in wfpBlockLeak rule"))?;
        let prefix = IpPrefix::new(IpAddr::V4(ip), plen)
            .map_err(|_| invalid(path, "invalid IPv4 CIDR prefix"))?;
        (Some(prefix), tail)
    } else {
        (None, raw)
    };

    if body.is_empty() {
        return Err(invalid(path, "wfpBlockLeak rule missing protocol or port after CIDR"));
    }

    if let Some((proto_str, port_str)) = body.split_once('/') {
        let protocol = match proto_str {
            "tcp" => WfpBlockLeakProtocol::Tcp,
            "udp" => WfpBlockLeakProtocol::Udp,
            _ => {
                return Err(invalid(
                    path,
                    "only \"tcp\" and \"udp\" accept /<port> suffix in wfpBlockLeak",
                ));
            }
        };
        let port_range = parse_wfp_port_range(port_str, path)?;
        return Ok(NativeWfpBlockLeakRule {
            cidr,
            protocol,
            port_range: Some(port_range),
        });
    }

    let protocol = match body {
        "dns" => WfpBlockLeakProtocol::Dns,
        "winDnsClient" => WfpBlockLeakProtocol::WinDnsClient,
        "misconfigTun" => WfpBlockLeakProtocol::MisconfigTun,
        "all" => WfpBlockLeakProtocol::All,
        "allExceptLan" => WfpBlockLeakProtocol::AllExceptLan,
        "icmp" => WfpBlockLeakProtocol::Icmp,
        "tcp" => WfpBlockLeakProtocol::Tcp,
        "udp" => WfpBlockLeakProtocol::Udp,
        other => {
            let port_range = parse_wfp_port_range(other, path)?;
            return Ok(NativeWfpBlockLeakRule {
                cidr,
                protocol: WfpBlockLeakProtocol::TcpAndUdp,
                port_range: Some(port_range),
            });
        }
    };

    Ok(NativeWfpBlockLeakRule {
        cidr,
        protocol,
        port_range: None,
    })
}

fn parse_wfp_port_range(spec: &str, path: &str) -> Result<(u16, u16), ConfigError> {
    if let Some((a, b)) = spec.split_once('-') {
        let start = a
            .parse::<u16>()
            .ok()
            .filter(|p| *p != 0)
            .ok_or_else(|| invalid(path, "invalid port range start in wfpBlockLeak"))?;
        let end = b
            .parse::<u16>()
            .ok()
            .filter(|p| *p >= start)
            .ok_or_else(|| invalid(path, "invalid port range end in wfpBlockLeak"))?;
        Ok((start, end))
    } else {
        let p = spec
            .parse::<u16>()
            .ok()
            .filter(|p| *p != 0)
            .ok_or_else(|| invalid(path, "invalid port token in wfpBlockLeak"))?;
        Ok((p, p))
    }
}

fn parse_platform_darwin(
    mut obj: JsonObject,
    platform: TunHostPlatform,
    has_fd: bool,
    warnings: &mut Vec<ConfigWarning>,
) -> Result<NativeTunDarwinPlan, ConfigError> {
    let recv_msg_x = optional_bool(&mut obj, "recvMsgX")?.unwrap_or(false);
    let send_msg_x = optional_bool(&mut obj, "sendMsgX")?.unwrap_or(false);
    let pi_path = obj.field_path("packetInformation");
    let packet_information = optional_bool(&mut obj, "packetInformation")?;
    let obj_path = obj.path().to_owned();
    obj.finish()?;

    if !matches!(platform, TunHostPlatform::MacOs | TunHostPlatform::Ios) {
        if recv_msg_x || send_msg_x {
            warnings.push(ConfigWarning {
                path: obj_path,
                message: "platform.darwin is ignored on non-Darwin hosts".into(),
            });
        }
        if packet_information.is_some() {
            warnings.push(ConfigWarning {
                path: pi_path,
                message: "platform.darwin.packetInformation is ignored on non-Darwin hosts".into(),
            });
        }
    } else if !has_fd && packet_information.is_some() {
        warnings.push(ConfigWarning {
            path: pi_path,
            message: "platform.darwin.packetInformation applies only when fileDescriptor is set".into(),
        });
    }

    Ok(NativeTunDarwinPlan {
        recv_msg_x,
        send_msg_x,
        packet_information,
    })
}

fn parse_platform_freebsd(
    mut obj: JsonObject,
    platform: TunHostPlatform,
    auto_route: bool,
    auto_detect_interface: bool,
    warnings: &mut Vec<ConfigWarning>,
) -> Result<NativeTunFreeBsdPlan, ConfigError> {
    let table_path = obj.field_path("escapeRoutingTable");
    let explicit_table = obj.take_exact("escapeRoutingTable");
    let escape_routing_table = if let Some(val) = &explicit_table {
        let n = integer(&table_path, val)?;
        u32::try_from(n)
            .ok()
            .filter(|t| *t <= 2_147_483_647)
            .ok_or_else(|| invalid(&table_path, "escapeRoutingTable must be in 0..=2147483647"))?
    } else {
        1
    };

    let mode_path = obj.field_path("escapeMode");
    let explicit_mode = optional_string(&mut obj, "escapeMode")?;
    let escape_mode = match explicit_mode.as_deref() {
        None | Some("mirror") => NativeTunFreeBsdEscapeMode::Mirror,
        Some("readOnly") => NativeTunFreeBsdEscapeMode::ReadOnly,
        Some(_) => {
            return Err(invalid(
                &mode_path,
                "freebsd.escapeMode must be \"mirror\" or \"readOnly\"",
            ));
        }
    };
    let obj_path = obj.path().to_owned();
    obj.finish()?;

    if (explicit_table.is_some() || explicit_mode.is_some())
        && (platform != TunHostPlatform::FreeBsd || !auto_route || !auto_detect_interface)
    {
        warnings.push(ConfigWarning {
            path: obj_path,
            message: "platform.freebsd is ignored when not running FreeBSD autoRoute + autoDetectInterface".into(),
        });
    }

    Ok(NativeTunFreeBsdPlan {
        escape_routing_table,
        escape_mode,
    })
}

