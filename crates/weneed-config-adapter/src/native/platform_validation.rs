// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::collections::{HashMap, HashSet};
use std::net::IpAddr;

use crate::handler::OutboundDialOptions;
use crate::{
    ConfigError, ConfigWarning, InboundHandlerPlan, NativeTunAutoRedirectPlan, NativeTunDnsMode,
    OutboundHandlerPlan, OutboundProtocolPlan,
};

use super::tun::{NativeTunPlan, TunHostPlatform};
use super::{api, dns, dns_inbound, invalid};

pub(super) fn validate_freebsd_escape_routing_table(
    tuns: &[NativeTunPlan],
    defaults: &OutboundDialOptions,
    tun_platform: TunHostPlatform,
) -> Result<(), ConfigError> {
    if tun_platform != TunHostPlatform::FreeBsd {
        return Ok(());
    }
    let mut expected_escape_table: Option<u32> = None;
    for tun in tuns {
        if !tun.route().auto_route() || !tun.route().auto_detect_interface() {
            continue;
        }
        let escape_table = tun.freebsd().map_or(1u32, |f| f.escape_routing_table);
        if let Some(prev) = expected_escape_table {
            if prev != escape_table {
                return Err(invalid(
                    "$.inbound",
                    "multiple FreeBSD TUN inbounds with autoRoute and autoDetectInterface must agree on platform.freebsd.escapeRoutingTable",
                ));
            }
        } else {
            expected_escape_table = Some(escape_table);
        }
        if let Some(default_table) = defaults.routing_table
            && u32::try_from(default_table).ok() != Some(escape_table)
        {
            return Err(invalid(
                "$.general.defaults.outbound.routingTable",
                "FreeBSD TUN platform.freebsd.escapeRoutingTable conflicts with general.defaults.outbound.routingTable",
            ));
        }
    }
    Ok(())
}

pub(super) fn validate_tun_group(tuns: &[NativeTunPlan]) -> Result<(), ConfigError> {
    if tuns.is_empty() {
        return Ok(());
    }
    let mut seen_fds = HashSet::new();
    let mut seen_ifaces = HashMap::new();
    let mut seen_ips: HashSet<(Option<&str>, IpAddr)> = HashSet::new();
    let mut http_proxy_count = 0usize;
    let mut auto_redirect_netns = HashSet::new();
    let mut system_dns_netns = HashSet::new();
    for tun in tuns {
        let ns = tun.netns();
        if let Some(fd) = tun.file_descriptor()
            && !seen_fds.insert(fd)
        {
            return Err(invalid(
                "$.inbound",
                "multiple TUN inbounds cannot share the same fileDescriptor",
            ));
        }
        let template = tun.linux_tun_name_template() == Some(true);
        if let Some(iface) = tun.interface_name()
            && seen_ifaces
                .insert((ns, iface), template)
                .is_some_and(|first| !(first && template))
        {
            return Err(invalid(
                "$.inbound",
                "duplicate TUN interfaceName in the same network namespace",
            ));
        }
        for &(v4, _) in tun.ipv4_addresses() {
            if !seen_ips.insert((ns, IpAddr::V4(v4))) {
                return Err(invalid(
                    "$.inbound",
                    "duplicate TUN IPv4 address in the same network namespace",
                ));
            }
        }
        for &(v6, _) in tun.ipv6_addresses() {
            if !seen_ips.insert((ns, IpAddr::V6(v6))) {
                return Err(invalid(
                    "$.inbound",
                    "duplicate TUN IPv6 address in the same network namespace",
                ));
            }
        }
        if tun.platform_http_proxy_enabled() {
            http_proxy_count += 1;
            if http_proxy_count > 1 {
                return Err(invalid(
                    "$.inbound",
                    "only one TUN inbound may enable platform.httpProxy",
                ));
            }
        }
        if tun.auto_redirect().enabled && !auto_redirect_netns.insert(ns) {
            return Err(invalid(
                "$.inbound",
                "only one TUN inbound per network namespace may enable autoRedirect",
            ));
        }
        if matches!(
            tun.dns_mode(),
            NativeTunDnsMode::Native | NativeTunDnsMode::SystemAndHijack
        ) && !system_dns_netns.insert(ns)
        {
            return Err(invalid(
                "$.inbound",
                "multiple TUN inbounds publishing system DNS conflict in the same network namespace",
            ));
        }
    }
    Ok(())
}

pub(super) fn validate_override_android_vpn_global(
    default_override: Option<bool>,
    tuns: &[NativeTunPlan],
    outbounds: &[OutboundHandlerPlan],
    dns: &dns::NativeDnsPlan,
    tun_platform: TunHostPlatform,
    warnings: &mut Vec<ConfigWarning>,
) {
    if tun_platform != TunHostPlatform::Android {
        return;
    }
    let tun_auto_detect = tuns.iter().any(|t| t.route().auto_detect_interface());
    let outbound_auto_detect = outbounds.iter().any(|o| {
        o.dial_options().auto_detect_interface == Some(true)
            || matches!(
                o.protocol(),
                OutboundProtocolPlan::Wireguard(ep)
                    if ep.dial.options.auto_detect_interface == Some(true)
            )
    });
    let dns_auto_detect = dns.resolvers().any(|r| match r {
        dns::NativeDnsResolverKind::System(p) => p.dial.auto_detect_interface == Some(true),
        dns::NativeDnsResolverKind::Dhcp(p) => p.dial.auto_detect_interface == Some(true),
        dns::NativeDnsResolverKind::Mdns(p) => p.dial.auto_detect_interface == Some(true),
        dns::NativeDnsResolverKind::Resolved(p) => p.dial.auto_detect_interface == Some(true),
        _ => r
            .server()
            .is_some_and(|s| s.outbound_dial_options().auto_detect_interface == Some(true)),
    });
    let any_auto_detect = tun_auto_detect || outbound_auto_detect || dns_auto_detect;

    if default_override == Some(true) && !any_auto_detect {
        warnings.push(ConfigWarning {
            path: "$.general.defaults.outbound.overrideAndroidVpn".into(),
            message:
                "overrideAndroidVpn: true requires Android and active autoDetectInterface: true; ignored"
                    .into(),
        });
    }

    for (idx, ob) in outbounds.iter().enumerate() {
        let opts = match ob.protocol() {
            OutboundProtocolPlan::Wireguard(ep) => &ep.dial.options,
            _ => ob.dial_options(),
        };
        if opts.override_android_vpn == Some(true)
            && opts.auto_detect_interface.is_none()
            && !tun_auto_detect
        {
            warnings.push(ConfigWarning {
                path: format!("$.outbound[{idx}].dial.overrideAndroidVpn"),
                message: "overrideAndroidVpn: true has no active autoDetectInterface: true; ignored"
                    .into(),
            });
        }
    }

    for (idx, resolver) in dns.resolvers().enumerate() {
        let (ov, auto) = match resolver {
            dns::NativeDnsResolverKind::System(p) => {
                (p.dial.override_android_vpn, p.dial.auto_detect_interface)
            }
            dns::NativeDnsResolverKind::Dhcp(p) => {
                (p.dial.override_android_vpn, p.dial.auto_detect_interface)
            }
            dns::NativeDnsResolverKind::Mdns(p) => {
                (p.dial.override_android_vpn, p.dial.auto_detect_interface)
            }
            dns::NativeDnsResolverKind::Resolved(p) => {
                (p.dial.override_android_vpn, p.dial.auto_detect_interface)
            }
            _ => match resolver.server() {
                Some(server) => {
                    let opts = server.outbound_dial_options();
                    (opts.override_android_vpn, opts.auto_detect_interface)
                }
                None => (None, None),
            },
        };
        if ov == Some(true) && auto.is_none() && !tun_auto_detect {
            warnings.push(ConfigWarning {
                path: format!("$.dns.resolvers[{idx}].dial.overrideAndroidVpn"),
                message: "overrideAndroidVpn: true has no active autoDetectInterface: true; ignored"
                    .into(),
            });
        }
    }
}

#[allow(
    clippy::too_many_lines,
    reason = "validates TUN autoRedirect fwmark isolation across default/named netns for defaults, inbounds, outbounds, DNS, and API"
)]
pub(super) fn validate_tun_auto_redirect_marks(
    tuns: &[NativeTunPlan],
    default_outbound_dial: &OutboundDialOptions,
    inbounds: &[InboundHandlerPlan],
    dns_inbounds: &[dns_inbound::NativeDnsInboundPlan],
    outbounds: &[OutboundHandlerPlan],
    dns: &dns::NativeDnsPlan,
    api: &api::NativeApiPlan,
) -> Result<(), ConfigError> {
    let collides_any_ar_mark = |mark: u32, ar: &NativeTunAutoRedirectPlan| {
        mark != 0 && (mark == ar.input_mark || mark == ar.output_mark || mark == ar.reset_mark)
    };
    for tun in tuns {
        let ar = tun.auto_redirect();
        if !ar.enabled {
            continue;
        }
        let tun_ns = tun.netns();
        if default_outbound_dial.netns.as_deref() == tun_ns
            && default_outbound_dial.explicit_routing_mark
            && default_outbound_dial.routing_mark != ar.output_mark
        {
            return Err(invalid(
                "$.general.defaults.outbound.routingMark",
                "default outbound dial.routingMark conflicts with TUN autoRedirect.outputMark",
            ));
        }
        for (idx, ob) in outbounds.iter().enumerate() {
            let opts = match ob.protocol() {
                OutboundProtocolPlan::Wireguard(ep) => &ep.dial.options,
                _ => ob.dial_options(),
            };
            if opts.netns.as_deref() == tun_ns
                && opts.detour.is_none()
                && opts.explicit_routing_mark
                && opts.routing_mark != ar.output_mark
            {
                return Err(invalid(
                    format!("$.outbound[{idx}].dial.routingMark"),
                    "outbound dial.routingMark conflicts with TUN autoRedirect.outputMark",
                ));
            }
            if let Some(dl) = ob
                .stream()
                .and_then(crate::StreamPlan::xhttp_download)
                && !dl.endpoint.is_unix()
                && dl.dial_options.netns.as_deref() == tun_ns
                && dl.dial_options.detour.is_none()
                && dl.dial_options.explicit_routing_mark
                && dl.dial_options.routing_mark != ar.output_mark
            {
                return Err(invalid(
                    format!("$.outbound[{idx}].transport.settings.download.dial.routingMark"),
                    "xhttp download dial.routingMark conflicts with TUN autoRedirect.outputMark",
                ));
            }
        }
        for resolver in dns.resolvers() {
            let conflict = match resolver {
                dns::NativeDnsResolverKind::System(sys) => {
                    tun_ns.is_none()
                        && sys.dial.explicit_routing_mark
                        && sys.dial.routing_mark != ar.output_mark
                }
                dns::NativeDnsResolverKind::Dhcp(dhcp) => {
                    tun_ns.is_none()
                        && dhcp.dial.explicit_routing_mark
                        && dhcp.dial.routing_mark != ar.output_mark
                }
                dns::NativeDnsResolverKind::Mdns(mdns) => {
                    tun_ns.is_none()
                        && mdns.dial.explicit_routing_mark
                        && mdns.dial.routing_mark != ar.output_mark
                }
                dns::NativeDnsResolverKind::Resolved(resolved) => {
                    tun_ns.is_none()
                        && resolved.dial.explicit_routing_mark
                        && resolved.dial.routing_mark != ar.output_mark
                }
                _ => resolver.server().is_some_and(|server| {
                    let opts = server.outbound_dial_options();
                    server.unix_path().is_none()
                        && opts.netns.as_deref() == tun_ns
                        && opts.detour.is_none()
                        && opts.explicit_routing_mark
                        && opts.routing_mark != ar.output_mark
                }),
            };
            if conflict {
                return Err(invalid(
                    "$.dns.resolvers",
                    "DNS dial.routingMark conflicts with TUN autoRedirect.outputMark",
                ));
            }
        }
        if tun_ns.is_none() {
            for listener in &api.listeners {
                if let api::NativeApiListenEndpoint::Tcp { routing_mark, .. } = &listener.endpoint
                    && collides_any_ar_mark(*routing_mark, ar)
                {
                    return Err(invalid(
                        "$.general.api.listen",
                        "API listener routingMark collides with TUN autoRedirect fwmarks",
                    ));
                }
            }
        }
        for (idx, inbound) in inbounds.iter().enumerate() {
            let primary = inbound.socket_options();
            let extra_collides = inbound
                .additional_tcp_listeners()
                .iter()
                .chain(inbound.additional_udp_listeners().iter())
                .any(|sock| {
                    sock.options.netns.as_deref() == tun_ns
                        && collides_any_ar_mark(sock.options.routing_mark, ar)
                });
            if (primary.netns.as_deref() == tun_ns
                && collides_any_ar_mark(primary.routing_mark, ar))
                || extra_collides
            {
                return Err(invalid(
                    format!("$.inbound[{idx}].listen.routingMark"),
                    "inbound listen.routingMark collides with TUN autoRedirect fwmarks",
                ));
            }
        }
        for dns_in in dns_inbounds {
            if dns_in
                .tcp()
                .iter()
                .chain(dns_in.udp().iter())
                .any(|sock| {
                    sock.options.netns.as_deref() == tun_ns
                        && collides_any_ar_mark(sock.options.routing_mark, ar)
                })
            {
                return Err(invalid(
                    "$.inbound",
                    "DNS inbound listen.routingMark collides with TUN autoRedirect fwmarks",
                ));
            }
        }
    }
    Ok(())
}
