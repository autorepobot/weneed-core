// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::NativeTunPlan;
#[cfg(not(target_os = "android"))]
use super::{
    Arc, Command, FakeIpRanges, IpAddr, Ipv4Addr, Ipv6Addr, LinuxNetnsHandle, NativeTunFilterPlan,
    NativeTunFilterRange, RollbackCommand, Stdio, Write, check_fake_ip_v4_overlap,
    check_fake_ip_v6_overlap, io, query_linux_interface,
};

#[cfg(not(target_os = "android"))]
pub(super) fn format_uid_range(r: NativeTunFilterRange) -> String {
    format!("{}-{}", r.start, r.end)
}

pub(super) fn effective_linux_table_index_at(tun: &NativeTunPlan, dev_idx: usize) -> u32 {
    let idx = tun.route().table_index();
    if idx == 0 {
        2022_u32.saturating_add(u32::try_from(dev_idx).unwrap_or(16))
    } else {
        idx
    }
}

pub(super) fn effective_linux_rule_index_at(tun: &NativeTunPlan, dev_idx: usize) -> u32 {
    let idx = tun.route().rule_index();
    if idx == 0 {
        9000_u32.saturating_add(u32::try_from(dev_idx).unwrap_or(16).saturating_mul(10))
    } else {
        idx
    }
}

pub(super) fn has_default_capture_for_family(tun: &NativeTunPlan, is_v6: bool) -> bool {
    let route = tun.route();
    (route.include_addresses().is_empty() && route.include_rule_set_sources().is_empty())
        || route.include_addresses().iter().any(|p| {
            p.prefix_len() == 0 && (p.network().is_ipv6() == is_v6)
        })
}

#[cfg(not(target_os = "android"))]
pub(super) fn push_ip_route_unreachable_default_checked(
    netns_ref: Option<&LinuxNetnsHandle>,
    netns: Option<&Arc<LinuxNetnsHandle>>,
    family: &str,
    table_str: &str,
    rollback_cmds: &mut Vec<RollbackCommand>,
) -> io::Result<()> {
    let replace_args = [
        family,
        "route",
        "replace",
        "unreachable",
        "default",
        "metric",
        "4294967294",
        "table",
        table_str,
    ];
    run_ip_in_netns(netns_ref, &replace_args)?;
    rollback_cmds.push(RollbackCommand {
        netns: netns.cloned(),
        program: "ip",
        args: vec![
            family.to_owned(),
            "route".to_owned(),
            "del".to_owned(),
            "unreachable".to_owned(),
            "default".to_owned(),
            "metric".to_owned(),
            "4294967294".to_owned(),
            "table".to_owned(),
            table_str.to_owned(),
        ],
    });
    Ok(())
}

#[cfg(not(target_os = "android"))]
pub(super) fn install_linux_strict_default_reject_routes(
    netns_ref: Option<&LinuxNetnsHandle>,
    netns: Option<&Arc<LinuxNetnsHandle>>,
    table_str: &str,
    tun: &NativeTunPlan,
    has_v4: bool,
    has_v6: bool,
    rollback_cmds: &mut Vec<RollbackCommand>,
) -> io::Result<()> {
    if !(tun.route().exclude_addresses().is_empty()
        && tun.route().exclude_rule_set_sources().is_empty())
    {
        return Ok(());
    }
    if has_v4 && has_default_capture_for_family(tun, false) {
        push_ip_route_unreachable_default_checked(
            netns_ref,
            netns,
            "-4",
            table_str,
            rollback_cmds,
        )?;
    }
    if has_v6 && has_default_capture_for_family(tun, true) {
        push_ip_route_unreachable_default_checked(
            netns_ref,
            netns,
            "-6",
            table_str,
            rollback_cmds,
        )?;
    }
    Ok(())
}

#[cfg(not(target_os = "android"))]
pub(super) fn push_ip_rule_checked(
    netns_ref: Option<&LinuxNetnsHandle>,
    netns: Option<&Arc<LinuxNetnsHandle>>,
    family: &str,
    rule_args: &[String],
    rollback_cmds: &mut Vec<RollbackCommand>,
) -> io::Result<()> {
    let mut add_args: Vec<&str> = Vec::with_capacity(rule_args.len() + 3);
    add_args.push(family);
    add_args.push("rule");
    add_args.push("add");
    for arg in rule_args {
        add_args.push(arg.as_str());
    }
    run_ip_in_netns(netns_ref, &add_args)?;

    let mut del_args = Vec::with_capacity(rule_args.len() + 3);
    del_args.push(family.to_owned());
    del_args.push("rule".to_owned());
    del_args.push("del".to_owned());
    del_args.extend(rule_args.iter().cloned());
    rollback_cmds.push(RollbackCommand {
        netns: netns.cloned(),
        program: "ip",
        args: del_args,
    });
    Ok(())
}

#[cfg(not(target_os = "android"))]
pub(super) fn apply_linux_bypass_rules_for_family(
    netns_ref: Option<&LinuxNetnsHandle>,
    netns: Option<&Arc<LinuxNetnsHandle>>,
    family: &str,
    bypass_pref: &str,
    filter: &NativeTunFilterPlan,
    rollback_cmds: &mut Vec<RollbackCommand>,
) -> io::Result<()> {
    for uid in &filter.exclude_uids {
        push_ip_rule_checked(
            netns_ref,
            netns,
            family,
            &[
                "pref".to_owned(),
                bypass_pref.to_owned(),
                "uidrange".to_owned(),
                format_uid_range(*uid),
                "lookup".to_owned(),
                "main".to_owned(),
            ],
            rollback_cmds,
        )?;
    }
    for iface in &filter.exclude_interfaces {
        push_ip_rule_checked(
            netns_ref,
            netns,
            family,
            &[
                "pref".to_owned(),
                bypass_pref.to_owned(),
                "iif".to_owned(),
                iface.to_string(),
                "lookup".to_owned(),
                "main".to_owned(),
            ],
            rollback_cmds,
        )?;
    }
    for sport in &filter.exclude_src_ports {
        push_ip_rule_checked(
            netns_ref,
            netns,
            family,
            &[
                "pref".to_owned(),
                bypass_pref.to_owned(),
                "sport".to_owned(),
                format_uid_range(*sport),
                "lookup".to_owned(),
                "main".to_owned(),
            ],
            rollback_cmds,
        )?;
    }
    for dport in &filter.exclude_dst_ports {
        push_ip_rule_checked(
            netns_ref,
            netns,
            family,
            &[
                "pref".to_owned(),
                bypass_pref.to_owned(),
                "dport".to_owned(),
                format_uid_range(*dport),
                "lookup".to_owned(),
                "main".to_owned(),
            ],
            rollback_cmds,
        )?;
    }
    Ok(())
}

#[cfg(not(target_os = "android"))]
#[derive(Clone, Copy)]
pub(super) struct LinuxPolicyRouteCtx<'a> {
    pub(super) netns_ref: Option<&'a LinuxNetnsHandle>,
    pub(super) netns: Option<&'a Arc<LinuxNetnsHandle>>,
    pub(super) table_str: &'a str,
    pub(super) rule_idx: u32,
    pub(super) has_v4: bool,
    pub(super) has_v6: bool,
}

#[cfg(not(target_os = "android"))]
pub(super) fn apply_linux_policy_rules(
    ctx: LinuxPolicyRouteCtx<'_>,
    filter: &NativeTunFilterPlan,
    strict_route: bool,
    rollback_cmds: &mut Vec<RollbackCommand>,
) -> io::Result<()> {
    let LinuxPolicyRouteCtx {
        netns_ref,
        netns,
        table_str,
        rule_idx,
        has_v4,
        has_v6,
    } = ctx;
    let bypass_pref = rule_idx.saturating_sub(2).max(1).to_string();
    let suppress_pref = rule_idx.saturating_sub(1).max(1).to_string();
    let capture_pref = rule_idx.to_string();

    for (enabled, family) in [(has_v4, "-4"), (has_v6, "-6")] {
        if !enabled {
            if strict_route {
                apply_linux_bypass_rules_for_family(
                    netns_ref,
                    netns,
                    family,
                    &bypass_pref,
                    filter,
                    rollback_cmds,
                )?;
                push_ip_rule_checked(
                    netns_ref,
                    netns,
                    family,
                    &["pref".to_owned(), capture_pref.clone(), "unreachable".to_owned()],
                    rollback_cmds,
                )?;
            }
            continue;
        }
        apply_linux_bypass_rules_for_family(
            netns_ref,
            netns,
            family,
            &bypass_pref,
            filter,
            rollback_cmds,
        )?;

        if rule_idx > 1 {
            push_ip_rule_checked(
                netns_ref,
                netns,
                family,
                &[
                    "pref".to_owned(),
                    suppress_pref.clone(),
                    "lookup".to_owned(),
                    "main".to_owned(),
                    "suppress_prefixlength".to_owned(),
                    "0".to_owned(),
                ],
                rollback_cmds,
            )?;
        }

        let ifaces: Vec<Option<&str>> = if filter.include_interfaces.is_empty() {
            vec![None]
        } else {
            filter.include_interfaces.iter().map(|s| Some(s.as_ref())).collect()
        };
        let uids: Vec<Option<NativeTunFilterRange>> = if filter.include_uids.is_empty() {
            vec![None]
        } else {
            filter.include_uids.iter().copied().map(Some).collect()
        };

        for maybe_iface in &ifaces {
            for &maybe_uid in &uids {
                let mut args = vec!["pref".to_owned(), capture_pref.clone()];
                if let Some(iface) = maybe_iface {
                    args.push("iif".to_owned());
                    args.push((*iface).to_owned());
                }
                if let Some(uid) = maybe_uid {
                    args.push("uidrange".to_owned());
                    args.push(format_uid_range(uid));
                }
                args.push("lookup".to_owned());
                args.push(table_str.to_owned());
                push_ip_rule_checked(netns_ref, netns, family, &args, rollback_cmds)?;
            }
        }
    }
    Ok(())
}

#[cfg(not(target_os = "android"))]
pub(super) use crate::linux_auto_redirect::{
    build_auto_redirect_ip_rule_args, build_auto_redirect_nft_script, sanitize_nft_table_suffix,
};

#[cfg(not(target_os = "android"))]
pub(super) fn apply_linux_auto_redirect(
    ctx: LinuxPolicyRouteCtx<'_>,
    tun_ifname: &str,
    tun: &NativeTunPlan,
    rollback_cmds: &mut Vec<RollbackCommand>,
) -> io::Result<()> {
    let LinuxPolicyRouteCtx {
        netns_ref,
        netns,
        table_str,
        rule_idx,
        has_v4,
        has_v6,
    } = ctx;
    let ar = tun.auto_redirect();
    let table_name = format!("weneed_tun_{}", sanitize_nft_table_suffix(tun.tag()));
    let script = build_auto_redirect_nft_script(&table_name, tun_ifname, tun.filter(), ar);
    let _ = run_cmd_in_netns(
        netns_ref,
        "nft",
        &["delete", "table", "inet", &table_name],
        None,
    );
    run_cmd_in_netns(netns_ref, "nft", &["-f", "-"], Some(&script))?;
    rollback_cmds.push(RollbackCommand {
        netns: netns.cloned(),
        program: "nft",
        args: vec![
            "delete".to_owned(),
            "table".to_owned(),
            "inet".to_owned(),
            table_name,
        ],
    });

    let bypass_pref = rule_idx.saturating_sub(2).max(1).to_string();
    let rule_pref = rule_idx.to_string();
    let capture_rules = build_auto_redirect_ip_rule_args(rule_idx, table_str, ar);
    let strict_route = tun.route().strict_route();
    for (enabled, family) in [(has_v4, "-4"), (has_v6, "-6")] {
        if !enabled {
            if strict_route {
                apply_linux_bypass_rules_for_family(
                    netns_ref,
                    netns,
                    family,
                    &bypass_pref,
                    tun.filter(),
                    rollback_cmds,
                )?;
                push_ip_rule_checked(
                    netns_ref,
                    netns,
                    family,
                    &["pref".to_owned(), rule_pref.clone(), "unreachable".to_owned()],
                    rollback_cmds,
                )?;
            }
            continue;
        }
        for rule_args in &capture_rules {
            push_ip_rule_checked(netns_ref, netns, family, rule_args, rollback_cmds)?;
        }
    }
    Ok(())
}

#[cfg(not(target_os = "android"))]
pub(super) type ExistingTunInterfaceInfo = (Vec<(Ipv4Addr, u8)>, Vec<(Ipv6Addr, u8)>, u16, u32);

#[cfg(not(target_os = "android"))]
#[allow(
    clippy::too_many_lines,
    reason = "verifies existing Linux TUN interface flags, IPv4/IPv6 addresses, FakeIP overlap, and MTU together"
)]
pub(super) fn inspect_existing_tun_interface(
    netns: Option<&LinuxNetnsHandle>,
    ifname: &str,
    tun: &NativeTunPlan,
    fake_ip_ranges: &FakeIpRanges,
) -> io::Result<ExistingTunInterfaceInfo> {
    let name = ifname.to_owned();
    let iface = in_tun_netns(netns, move || query_linux_interface(&name))?;
    if !iface.is_up() {
        return Err(io::Error::new(
            io::ErrorKind::NotConnected,
            format!("Linux TUN interface {ifname} is not UP"),
        ));
    }

    let mut v4 = Vec::new();
    if !tun.ipv4_addresses().is_empty() {
        for &(expected_ip, expected_plen) in tun.ipv4_addresses() {
            let found = iface.addresses.iter().any(|addr| {
                matches!(addr.addr, IpAddr::V4(ip4) if ip4 == expected_ip && addr.prefix_len == expected_plen)
            });
            if !found {
                return Err(io::Error::new(
                    io::ErrorKind::AddrNotAvailable,
                    format!(
                        "Linux TUN interface {ifname} is missing configured IPv4 {expected_ip}/{expected_plen}"
                    ),
                ));
            }
            v4.push((expected_ip, expected_plen));
        }
    } else if tun.ipv6_addresses().is_empty() {
        for addr in &iface.addresses {
            if let IpAddr::V4(ip4) = addr.addr
                && !ip4.is_link_local()
                && !ip4.is_loopback()
            {
                v4.push((ip4, addr.prefix_len));
            }
        }
    }

    let mut v6 = Vec::new();
    if !tun.ipv6_addresses().is_empty() {
        for &(expected_ip, expected_plen) in tun.ipv6_addresses() {
            let found = iface.addresses.iter().any(|addr| {
                matches!(addr.addr, IpAddr::V6(ip6) if ip6 == expected_ip && addr.prefix_len == expected_plen)
            });
            if !found {
                return Err(io::Error::new(
                    io::ErrorKind::AddrNotAvailable,
                    format!(
                        "Linux TUN interface {ifname} is missing configured IPv6 {expected_ip}/{expected_plen}"
                    ),
                ));
            }
            v6.push((expected_ip, expected_plen));
        }
    } else if tun.ipv4_addresses().is_empty() {
        for addr in &iface.addresses {
            if let IpAddr::V6(ip6) = addr.addr
                && !ip6.is_unicast_link_local()
                && !ip6.is_loopback()
            {
                v6.push((ip6, addr.prefix_len));
            }
        }
    }

    if v4.is_empty() && v6.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::AddrNotAvailable,
            format!("Linux TUN interface {ifname} has no usable IPv4 or IPv6 address"),
        ));
    }
    if v4.len() + v6.len() > 8 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "Linux TUN interface {ifname} has {} addresses (> 8 limit)",
                v4.len() + v6.len()
            ),
        ));
    }

    for &(ip4, plen4) in &v4 {
        check_fake_ip_v4_overlap(ip4, plen4, &fake_ip_ranges.v4)
            .map_err(|msg| io::Error::new(io::ErrorKind::InvalidInput, msg))?;
    }
    for &(ip6, plen6) in &v6 {
        check_fake_ip_v6_overlap(ip6, plen6, &fake_ip_ranges.v6)
            .map_err(|msg| io::Error::new(io::ErrorKind::InvalidInput, msg))?;
    }

    let iface_mtu = u16::try_from(iface.mtu.unwrap_or(1500)).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "Linux TUN MTU overflows u16",
        )
    })?;
    let actual_mtu = if tun.mtu_explicit() {
        if iface_mtu != tun.mtu() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "Linux TUN interface {ifname} MTU {iface_mtu} does not match configured MTU {}",
                    tun.mtu()
                ),
            ));
        }
        tun.mtu()
    } else {
        iface_mtu
    };
    if !v6.is_empty() && actual_mtu < 1280 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("Linux TUN interface {ifname} MTU {actual_mtu} < 1280 with IPv6"),
        ));
    }

    Ok((v4, v6, actual_mtu, iface.index))
}

#[cfg(not(target_os = "android"))]
pub(super) fn in_tun_netns<T, F>(netns: Option<&LinuxNetnsHandle>, f: F) -> io::Result<T>
where
    T: Send + 'static,
    F: FnOnce() -> io::Result<T> + Send + 'static,
{
    match netns {
        Some(ns) => ns.run(f),
        None => f(),
    }
}

#[cfg(not(target_os = "android"))]
pub(super) fn run_ip_in_netns(netns: Option<&LinuxNetnsHandle>, args: &[&str]) -> io::Result<()> {
    run_cmd_in_netns(netns, "ip", args, None)
}

#[cfg(not(target_os = "android"))]
pub(super) fn delete_linux_route(
    netns: Option<&LinuxNetnsHandle>,
    family: &str,
    cidr: &str,
    ifname: &str,
    table: &str,
) -> io::Result<()> {
    run_cmd_in_netns_inner(
        netns,
        "ip",
        &[family, "route", "del", cidr, "dev", ifname, "table", table],
        None,
        true,
    )
}

#[cfg(not(target_os = "android"))]
fn route_delete_reports_missing(status: Option<i32>, stderr: &str) -> bool {
    // iproute2 reports the kernel's ESRCH for a missing route in the C locale.
    // Do not interpret a missing executable or an unrelated failure as success.
    status == Some(2) && stderr.trim() == "RTNETLINK answers: No such process"
}

#[cfg(not(target_os = "android"))]
pub(super) fn run_cmd_in_netns(
    netns: Option<&LinuxNetnsHandle>,
    program: &'static str,
    args: &[&str],
    stdin_data: Option<&str>,
) -> io::Result<()> {
    run_cmd_in_netns_inner(netns, program, args, stdin_data, false)
}

#[cfg(not(target_os = "android"))]
fn run_cmd_in_netns_inner(
    netns: Option<&LinuxNetnsHandle>,
    program: &'static str,
    args: &[&str],
    stdin_data: Option<&str>,
    accept_missing_route: bool,
) -> io::Result<()> {
    let owned_args: Vec<String> = args.iter().map(|arg| (*arg).to_owned()).collect();
    let owned_stdin = stdin_data.map(str::to_owned);
    let desc = owned_args.join(" ");
    in_tun_netns(netns, move || {
        let mut cmd = Command::new(program);
        cmd.args(&owned_args);
        if accept_missing_route {
            cmd.env("LC_ALL", "C");
        }
        if owned_stdin.is_some() {
            cmd.stdin(Stdio::piped());
        }
        let mut child = cmd.stdout(Stdio::piped()).stderr(Stdio::piped()).spawn()?;
        if let Some(ref data) = owned_stdin
            && let Some(mut pipe) = child.stdin.take()
        {
            pipe.write_all(data.as_bytes())?;
        }
        let out = child.wait_with_output()?;
        if out.status.success() {
            return Ok(());
        }
        let err = String::from_utf8_lossy(&out.stderr);
        if accept_missing_route && route_delete_reports_missing(out.status.code(), &err) {
            return Ok(());
        }
        Err(io::Error::other(format!(
            "{program} {desc} failed ({:?}): {}",
            out.status.code(),
            err.trim()
        )))
    })
}

#[cfg(all(test, not(target_os = "android")))]
mod route_delete_tests {
    use super::*;

    #[test]
    fn only_explicit_missing_route_is_accepted() {
        assert!(route_delete_reports_missing(
            Some(2),
            "RTNETLINK answers: No such process\n"
        ));
        assert!(!route_delete_reports_missing(
            Some(2),
            "RTNETLINK answers: Operation not permitted"
        ));
        assert!(!route_delete_reports_missing(
            Some(1),
            "RTNETLINK answers: No such process"
        ));
        assert!(!route_delete_reports_missing(None, ""));
    }
}
