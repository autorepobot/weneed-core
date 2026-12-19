// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Per-resolver JSON parsers (`system`, `udp`, `tcp`, `tls`, `https`, `quic`, `http`, `h3`, `fakeIp`, `hosts`, `group`, `dhcp`, `mdns`, `resolved`).

use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::num::NonZeroUsize;
use std::path::Path;
use std::time::Duration;

use serde_json::Value;
use weneed_routing_core::IpPrefix;

use super::group;
use super::hosts::parse_hosts;
use super::https;
use super::parse::{parse_resolver_options, parse_timeout};
use super::peer::{
    compute_resolver_identity_digest, default_remote_dns_dial, is_public_cleartext_http_target,
    parse_neighbor_domain, parse_remote_dns_dial, parse_remote_dns_server, parse_trusted_peer,
    validate_tls_spoof_for_encrypted_dns,
};
use super::{
    NativeDhcpDnsPlan, NativeDnsResolverKind, NativeDnsServer, NativeFakeIpPlan,
    NativeLocalDnsDialPlan, NativeMdnsPlan, NativeResolvedDnsPlan, NativeSystemDnsPlan,
    NativeTrustedPeerPlan, QueryOptions, ResolverPlan,
};
use super::super::rules::{string, take_dial_sources};
use super::super::security::DnsTlsProtocol;
use super::super::tun::TunHostPlatform;
use super::super::{
    empty_object, integer, invalid, missing, optional_bool, optional_string, required_string,
    take_array, take_object,
};
use crate::json::JsonObject;
use crate::{ConfigError, ConfigWarning};

pub(super) struct ResolverParseCtx<'a, 'c> {
    pub(super) directory: Option<&'a Path>,
    pub(super) certificates: &'a mut super::super::certificates::Certificates<'c>,
    pub(super) indices: &'a HashMap<String, usize>,
    pub(super) seen_resolved: &'a mut bool,
    pub(super) default_escape: &'a crate::OutboundDialOptions,
    pub(super) tun_platform: TunHostPlatform,
    pub(super) warnings: &'a mut Vec<ConfigWarning>,
}

#[allow(
    clippy::too_many_lines,
    reason = "dispatches and validates every native DNS resolver type variant from JSON"
)]
pub(super) fn parse_resolver(
    tag: Box<str>,
    mut object: JsonObject,
    ctx: &mut ResolverParseCtx<'_, '_>,
) -> Result<ResolverPlan, ConfigError> {
    let ResolverParseCtx {
        directory,
        certificates,
        indices,
        seen_resolved,
        default_escape,
        tun_platform,
        warnings,
    } = ctx;
    let directory = *directory;
    let indices = *indices;
    let seen_resolved = &mut **seen_resolved;
    let default_escape = *default_escape;
    let tun_platform = *tun_platform;
    optional_string(&mut object, "name")?;
    let kind = required_string(&mut object, "type")?;
    let resolver = match kind.as_str() {
        "system" => {
            for forbidden in ["server", "tls", "padding", "clientSubnet", "retries"] {
                if object.take_exact(forbidden).is_some() {
                    return Err(invalid(
                        object.field_path(forbidden),
                        "system resolver does not support server, tls, padding, clientSubnet, or retries",
                    ));
                }
            }
            let (native_cache_secs, neighbor_domain) =
                if let Some(mut settings) = take_object(&mut object, "settings")? {
                    let cache_path = settings.field_path("nativeCacheSecs");
                    let native_cache_secs = match settings.take_exact("nativeCacheSecs") {
                        Some(val) => integer(&cache_path, &val)?,
                        None => 0,
                    };
                    let nd_path = settings.field_path("neighborDomain");
                    let neighbor_domain = optional_string(&mut settings, "neighborDomain")?
                        .map(|raw| parse_neighbor_domain(&raw, &nd_path))
                        .transpose()?;
                    settings.finish()?;
                    (native_cache_secs, neighbor_domain)
                } else {
                    (0, None)
                };
            let dial = if let Some(dial) = take_object(&mut object, "dial")? {
                parse_local_dns_dial(dial, false, default_escape, tun_platform, warnings)?
            } else {
                default_local_dns_dial(default_escape)
            };
            NativeDnsResolverKind::System(NativeSystemDnsPlan {
                native_cache_secs,
                neighbor_domain,
                dial,
            })
        }
        "hosts" => {
            for forbidden in [
                "server",
                "dial",
                "tls",
                "timeoutSecs",
                "ipStrategy",
                "clientSubnet",
                "disableCache",
                "disableOptimistic",
                "padding",
                "retries",
            ] {
                if object.take_exact(forbidden).is_some() {
                    return Err(invalid(
                        object.field_path(forbidden),
                        "hosts resolver does not support this field",
                    ));
                }
            }
            let settings = take_object(&mut object, "settings")?
                .unwrap_or_else(|| empty_object(object.field_path("settings")));
            let entries = parse_hosts(settings, directory, tun_platform)?;
            if entries.is_empty() {
                warnings.push(ConfigWarning {
                    path: object.path().to_owned(),
                    message: "hosts resolver has no entries".into(),
                });
            }
            NativeDnsResolverKind::Hosts(entries)
        }
        "fakeIp" => {
            for forbidden in [
                "server",
                "dial",
                "tls",
                "timeoutSecs",
                "ipStrategy",
                "clientSubnet",
                "disableCache",
                "disableOptimistic",
                "padding",
                "retries",
            ] {
                if object.take_exact(forbidden).is_some() {
                    return Err(invalid(
                        object.field_path(forbidden),
                        "fakeIp resolver does not support this field",
                    ));
                }
            }
            let settings = take_object(&mut object, "settings")?
                .unwrap_or_else(|| empty_object(object.field_path("settings")));
            NativeDnsResolverKind::FakeIp(parse_fake_ip(tag.clone(), settings, warnings)?)
        }
        "dhcp" => {
            for forbidden in ["server", "tls", "padding", "retries"] {
                if object.take_exact(forbidden).is_some() {
                    return Err(invalid(
                        object.field_path(forbidden),
                        "dhcp resolver does not support server, tls, padding, or retries",
                    ));
                }
            }
            let interface = if let Some(mut settings) = take_object(&mut object, "settings")? {
                let interface = optional_string(&mut settings, "interface")?;
                if let Some(name) = &interface
                    && name.trim().is_empty()
                {
                    return Err(invalid(
                        settings.field_path("interface"),
                        "dhcp settings.interface cannot be empty",
                    ));
                }
                settings.finish()?;
                interface.map(String::into_boxed_str)
            } else {
                None
            };
            let dial = if let Some(dial) = take_object(&mut object, "dial")? {
                parse_local_dns_dial(dial, false, default_escape, tun_platform, warnings)?
            } else {
                default_local_dns_dial(default_escape)
            };
            if interface.is_some() && dial.bind_interface.is_some() {
                return Err(invalid(
                    object.field_path("dial") + ".bindInterface",
                    "dhcp settings.interface cannot be combined with dial.bindInterface",
                ));
            }
            NativeDnsResolverKind::Dhcp(NativeDhcpDnsPlan { interface, dial })
        }
        "mdns" => {
            for forbidden in ["server", "tls", "padding", "clientSubnet", "retries"] {
                if object.take_exact(forbidden).is_some() {
                    return Err(invalid(
                        object.field_path(forbidden),
                        "mdns resolver does not support server, tls, padding, clientSubnet, or retries",
                    ));
                }
            }
            let interfaces = if let Some(mut settings) = take_object(&mut object, "settings")? {
                let interfaces = if settings.get_exact("interfaces").is_some() {
                    let path = settings.field_path("interfaces");
                    let raw = take_array(&mut settings, "interfaces")?;
                    if raw.is_empty() {
                        return Err(invalid(&path, "mdns settings.interfaces cannot be empty"));
                    }
                    let mut seen = HashSet::new();
                    let mut out = Vec::with_capacity(raw.len());
                    for (idx, val) in raw.into_iter().enumerate() {
                        let item_path = format!("{path}[{idx}]");
                        let name = string(val, &item_path)?;
                        if name.trim().is_empty() {
                            return Err(invalid(&item_path, "interface name cannot be empty"));
                        }
                        if !seen.insert(name.clone()) {
                            return Err(invalid(&item_path, "duplicate mdns interface name"));
                        }
                        out.push(name.into_boxed_str());
                    }
                    out.into_boxed_slice()
                } else {
                    Box::new([])
                };
                settings.finish()?;
                interfaces
            } else {
                Box::new([])
            };
            let dial = if let Some(dial) = take_object(&mut object, "dial")? {
                parse_local_dns_dial(
                    dial,
                    false,
                    &crate::OutboundDialOptions::default(),
                    tun_platform,
                    warnings,
                )?
            } else {
                NativeLocalDnsDialPlan::default()
            };
            if !interfaces.is_empty() && dial.bind_interface.is_some() {
                return Err(invalid(
                    object.field_path("dial") + ".bindInterface",
                    "mdns settings.interfaces cannot be combined with dial.bindInterface",
                ));
            }
            NativeDnsResolverKind::Mdns(NativeMdnsPlan { interfaces, dial })
        }
        "resolved" => {
            if *seen_resolved {
                return Err(invalid(
                    object.field_path("type"),
                    "at most one resolved DNS resolver may be configured",
                ));
            }
            *seen_resolved = true;
            for forbidden in ["server", "tls", "padding", "clientSubnet", "retries"] {
                if object.take_exact(forbidden).is_some() {
                    return Err(invalid(
                        object.field_path(forbidden),
                        "resolved resolver does not support server, tls, padding, clientSubnet, or retries",
                    ));
                }
            }
            let accept_default_resolvers =
                if let Some(mut settings) = take_object(&mut object, "settings")? {
                    let accept =
                        optional_bool(&mut settings, "acceptDefaultResolvers")?.unwrap_or(false);
                    settings.finish()?;
                    accept
                } else {
                    false
                };
            let dial = if let Some(dial) = take_object(&mut object, "dial")? {
                parse_local_dns_dial(dial, true, default_escape, tun_platform, warnings)?
            } else {
                default_local_dns_dial(default_escape)
            };
            if tun_platform != TunHostPlatform::Linux {
                return Err(invalid(
                    object.field_path("type"),
                    "dns resolver type \"resolved\" is only supported on Linux",
                ));
            }
            NativeDnsResolverKind::Resolved(NativeResolvedDnsPlan {
                tag: tag.clone(),
                accept_default_resolvers,
                dial,
            })
        }
        "udp" | "tcp" | "tls" | "http" | "https" | "quic" | "h3" => {
            let raw_server =
                take_object(&mut object, "server")?.ok_or_else(|| missing(&object, "server"))?;
            let parsed_server = parse_remote_dns_server(raw_server, &kind, tun_platform)?;
            let (dial, detour_tag, detour_path) =
                if let Some(dial) = take_object(&mut object, "dial")? {
                    parse_remote_dns_dial(
                        dial,
                        &kind,
                        parsed_server.unix_path.as_deref(),
                        indices,
                        default_escape,
                        tun_platform,
                        warnings,
                    )?
                } else {
                    (
                        default_remote_dns_dial(
                            parsed_server.unix_path.as_deref(),
                            default_escape,
                        ),
                        None,
                        None,
                    )
                };
            let bootstrap = if matches!(parsed_server.address, crate::AddressPlan::Domain(_)) {
                if detour_tag.is_some() {
                    dial.domain_resolver
                } else {
                    Some(dial.domain_resolver.ok_or_else(|| {
                        invalid(
                            object.field_path("dial") + ".domainResolver",
                            "a DNS server domain without dial.detour requires an explicit bootstrap resolver",
                        )
                    })?)
                }
            } else {
                None
            };
            let routing_table = dial.outbound.routing_table;
            let server = NativeDnsServer {
                address: parsed_server.address,
                port: parsed_server.port,
                bootstrap,
                routing_table,
                detour: detour_tag,
                detour_index: None,
                detour_path,
                unix_path: parsed_server.unix_path,
                dial,
            };
            let retry_path = object.field_path("retries");
            let retries = object
                .take_exact("retries")
                .map(|value| {
                    u16::try_from(integer(&retry_path, &value)?)
                        .map_err(|_| invalid(&retry_path, "DNS retries must fit in 16 bits"))
                })
                .transpose()?
                .unwrap_or(u16::from(kind == "udp"));
            match kind.as_str() {
                "udp" => {
                    for forbidden in ["tls", "padding"] {
                        if object.take_exact(forbidden).is_some() {
                            return Err(invalid(
                                object.field_path(forbidden),
                                "udp resolver does not support tls or padding",
                            ));
                        }
                    }
                    if let Some(settings) = take_object(&mut object, "settings")? {
                        settings.finish()?;
                    }
                    NativeDnsResolverKind::Udp { server, retries }
                }
                "tcp" => {
                    for forbidden in ["tls", "padding"] {
                        if object.take_exact(forbidden).is_some() {
                            return Err(invalid(
                                object.field_path(forbidden),
                                "tcp resolver does not support tls or padding",
                            ));
                        }
                    }
                    let (idle_timeout, trusted_peer) = parse_tcp_pool(
                        &mut object,
                        Some(("tcp", server.unix_path(), tun_platform)),
                        warnings,
                    )?;
                    NativeDnsResolverKind::Tcp {
                        server,
                        retries,
                        idle_timeout,
                        trusted_peer,
                    }
                }
                "http" => {
                    if object.take_exact("tls").is_some() {
                        return Err(invalid(
                            object.field_path("tls"),
                            "cleartext http resolver does not support tls",
                        ));
                    }
                    if object.take_exact("padding").is_some() {
                        return Err(invalid(
                            object.field_path("padding"),
                            "cleartext http resolver does not support padding",
                        ));
                    }
                    if server.detour.is_none()
                        && server.unix_path().is_none()
                        && is_public_cleartext_http_target(&server.address)
                    {
                        warnings.push(ConfigWarning {
                            path: object.field_path("server") + ".address",
                            message: "public cleartext DoH exposes DNS queries and permits response tampering".into(),
                        });
                    }
                    let settings = take_object(&mut object, "settings")?
                        .unwrap_or_else(|| empty_object(object.field_path("settings")));
                    https::parse_cleartext(settings, server, retries, false, tun_platform)?
                }
                _ => {
                    let tls = take_object(&mut object, "tls")?
                        .unwrap_or_else(|| empty_object(object.field_path("tls")));
                    let explicit_name = tls.get_exact("serverName").is_some();
                    if server.unix_path().is_some()
                        && !explicit_name
                        && tls.get_exact("verifyServerNames").is_none()
                        && tls.get_exact("insecure").and_then(Value::as_bool) != Some(true)
                        && !super::super::security::json_trust_has_nameless_anchor(
                            tls.get_exact("trust"),
                        )
                    {
                        return Err(invalid(
                            tls.path(),
                            "DNS resolver using server.unixPath with TLS requires explicit tls.serverName, tls.verifyServerNames, or pinnedCertSha256Only",
                        ));
                    }
                    let protocol = match kind.as_str() {
                        "https" => DnsTlsProtocol::Https,
                        "quic" => DnsTlsProtocol::Quic,
                        "h3" => DnsTlsProtocol::Http3,
                        _ => DnsTlsProtocol::Dot,
                    };
                    let tls = super::super::security::dns_tls(
                        tls,
                        &server.address,
                        server.unix_path().is_some(),
                        certificates,
                        protocol,
                        server.detour.is_some(),
                        warnings,
                    )?;
                    validate_tls_spoof_for_encrypted_dns(
                        &server,
                        &tls,
                        &(object.field_path("dial") + ".tlsSpoof"),
                    )?;
                    let padding = optional_bool(&mut object, "padding")?.unwrap_or(true);
                    match protocol {
                        DnsTlsProtocol::Https | DnsTlsProtocol::Http3 => {
                            let settings = take_object(&mut object, "settings")?
                                .unwrap_or_else(|| empty_object(object.field_path("settings")));
                            let plan = Box::new(https::parse(
                                settings,
                                server,
                                tls,
                                explicit_name,
                                retries,
                                padding,
                            )?);
                            if protocol == DnsTlsProtocol::Http3 {
                                NativeDnsResolverKind::Http3(plan)
                            } else {
                                NativeDnsResolverKind::Https(plan)
                            }
                        }
                        DnsTlsProtocol::Quic => {
                            if let Some(settings) = take_object(&mut object, "settings")? {
                                settings.finish()?;
                            }
                            NativeDnsResolverKind::Quic {
                                server,
                                retries,
                                tls: Box::new(tls),
                                padding,
                            }
                        }
                        DnsTlsProtocol::Dot => {
                            let (idle_timeout, _) = parse_tcp_pool(&mut object, None, warnings)?;
                            NativeDnsResolverKind::Tls {
                                server,
                                retries,
                                idle_timeout,
                                tls: Box::new(tls),
                                padding,
                            }
                        }
                    }
                }
            }
        }
        "group" => {
            for forbidden in ["server", "dial", "tls", "padding", "retries"] {
                if object.take_exact(forbidden).is_some() {
                    return Err(invalid(
                        object.field_path(forbidden),
                        "group resolver does not support server, dial, tls, padding, or retries",
                    ));
                }
            }
            let settings = take_object(&mut object, "settings")?
                .ok_or_else(|| missing(&object, "settings"))?;
            NativeDnsResolverKind::Group(group::parse(settings, indices, warnings)?)
        }
        _ => {
            return Err(invalid(
                object.field_path("type"),
                "supported resolver types are system, hosts, fakeIp, dhcp, mdns, resolved, udp, tcp, tls, http, https, quic, h3 and group",
            ));
        }
    };
    let options = if matches!(resolver, NativeDnsResolverKind::Hosts(_))
        || matches!(resolver, NativeDnsResolverKind::FakeIp(_))
    {
        QueryOptions::default()
    } else {
        parse_resolver_options(&mut object)?.unwrap_or_default()
    };
    if matches!(
        resolver,
        NativeDnsResolverKind::System(_)
            | NativeDnsResolverKind::Mdns(_)
            | NativeDnsResolverKind::Resolved(_)
    ) && options.client_subnet.is_some()
    {
        return Err(invalid(
            object.field_path("clientSubnet"),
            "system, mdns, and resolved resolvers do not support clientSubnet",
        ));
    }
    object.finish()?;
    let identity_digest = compute_resolver_identity_digest(&resolver);
    Ok(ResolverPlan {
        tag,
        kind: resolver,
        options,
        identity_digest,
    })
}

pub(super) fn prefix_overlaps(a: IpPrefix, b: IpPrefix) -> bool {
    a.contains_prefix(b) || b.contains_prefix(a)
}

fn parse_fake_ip_v4(
    val: Value,
    path: String,
    warnings: &mut Vec<ConfigWarning>,
) -> Result<IpPrefix, ConfigError> {
    let s = string(val, &path)?;
    if s.is_empty() {
        return Err(invalid(&path, "fakeIp ipv4Range must not be empty"));
    }
    let (addr_str, prefix_str) = s
        .split_once('/')
        .ok_or_else(|| invalid(&path, "fakeIp ipv4Range must be canonical CIDR"))?;
    let addr: Ipv4Addr = addr_str
        .parse()
        .map_err(|_| invalid(&path, "invalid IPv4 address in fakeIp ipv4Range"))?;
    let prefix_len: u8 = prefix_str
        .parse()
        .map_err(|_| invalid(&path, "invalid IPv4 prefix length in fakeIp ipv4Range"))?;
    if prefix_len > 29 {
        return Err(invalid(
            &path,
            "fakeIp ipv4Range prefix length must be <= 29 to preserve at least 5 assignable addresses",
        ));
    }
    let prefix = IpPrefix::new(IpAddr::V4(addr), prefix_len)
        .map_err(|_| invalid(&path, "invalid IPv4 CIDR in fakeIp ipv4Range"))?;
    if prefix.network() != IpAddr::V4(addr) {
        return Err(invalid(
            &path,
            "fakeIp ipv4Range must not contain nonzero host bits",
        ));
    }
    let unspec = IpPrefix::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 8)
        .map_err(|_| invalid(&path, "invalid unspecified IPv4 prefix"))?;
    let loopback = IpPrefix::new(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 0)), 8)
        .map_err(|_| invalid(&path, "invalid loopback IPv4 prefix"))?;
    let multicast = IpPrefix::new(IpAddr::V4(Ipv4Addr::new(224, 0, 0, 0)), 4)
        .map_err(|_| invalid(&path, "invalid multicast IPv4 prefix"))?;
    let broadcast = IpPrefix::new(IpAddr::V4(Ipv4Addr::BROADCAST), 32)
        .map_err(|_| invalid(&path, "invalid broadcast IPv4 prefix"))?;
    if prefix_overlaps(prefix, unspec)
        || prefix_overlaps(prefix, loopback)
        || prefix_overlaps(prefix, multicast)
        || prefix_overlaps(prefix, broadcast)
    {
        return Err(invalid(
            &path,
            "fakeIp ipv4Range must not overlap unspecified, loopback, multicast, or broadcast ranges",
        ));
    }
    let usable = (1_u128 << (32 - u32::from(prefix_len))).saturating_sub(3);
    if usable < 256 {
        warnings.push(ConfigWarning {
            path,
            message: "fakeIp ipv4Range has fewer than 256 assignable addresses".into(),
        });
    }
    Ok(prefix)
}

fn parse_fake_ip_v6(
    val: Value,
    path: String,
    warnings: &mut Vec<ConfigWarning>,
) -> Result<IpPrefix, ConfigError> {
    let s = string(val, &path)?;
    if s.is_empty() {
        return Err(invalid(&path, "fakeIp ipv6Range must not be empty"));
    }
    let (addr_str, prefix_str) = s
        .split_once('/')
        .ok_or_else(|| invalid(&path, "fakeIp ipv6Range must be canonical CIDR"))?;
    let addr: Ipv6Addr = addr_str
        .parse()
        .map_err(|_| invalid(&path, "invalid IPv6 address in fakeIp ipv6Range"))?;
    let prefix_len: u8 = prefix_str
        .parse()
        .map_err(|_| invalid(&path, "invalid IPv6 prefix length in fakeIp ipv6Range"))?;
    if prefix_len > 125 {
        return Err(invalid(
            &path,
            "fakeIp ipv6Range prefix length must be <= 125 to preserve at least 6 assignable addresses",
        ));
    }
    let prefix = IpPrefix::new(IpAddr::V6(addr), prefix_len)
        .map_err(|_| invalid(&path, "invalid IPv6 CIDR in fakeIp ipv6Range"))?;
    if prefix.network() != IpAddr::V6(addr) {
        return Err(invalid(
            &path,
            "fakeIp ipv6Range must not contain nonzero host bits",
        ));
    }
    let unspec = IpPrefix::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 128)
        .map_err(|_| invalid(&path, "invalid unspecified IPv6 prefix"))?;
    let loopback = IpPrefix::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 128)
        .map_err(|_| invalid(&path, "invalid loopback IPv6 prefix"))?;
    let multicast = IpPrefix::new(IpAddr::V6(Ipv6Addr::new(0xff00, 0, 0, 0, 0, 0, 0, 0)), 8)
        .map_err(|_| invalid(&path, "invalid multicast IPv6 prefix"))?;
    let v4_mapped = IpPrefix::new(IpAddr::V6(Ipv6Addr::new(0, 0, 0, 0, 0, 0xffff, 0, 0)), 96)
        .map_err(|_| invalid(&path, "invalid IPv4-mapped IPv6 prefix"))?;
    if prefix_overlaps(prefix, unspec)
        || prefix_overlaps(prefix, loopback)
        || prefix_overlaps(prefix, multicast)
        || prefix_overlaps(prefix, v4_mapped)
    {
        return Err(invalid(
            &path,
            "fakeIp ipv6Range must not overlap unspecified, loopback, multicast, or ::ffff:0:0/96 ranges",
        ));
    }
    let usable = (1_u128 << (128 - u32::from(prefix_len))).saturating_sub(2);
    if usable < 256 {
        warnings.push(ConfigWarning {
            path,
            message: "fakeIp ipv6Range has fewer than 256 assignable addresses".into(),
        });
    }
    Ok(prefix)
}

fn parse_fake_ip(
    tag: Box<str>,
    mut settings: JsonObject,
    warnings: &mut Vec<ConfigWarning>,
) -> Result<NativeFakeIpPlan, ConfigError> {
    let raw_v4 = settings.take_exact("ipv4Range");
    let raw_v6 = settings.take_exact("ipv6Range");

    let (ipv4_range, ipv6_range) = match (raw_v4, raw_v6) {
        (None, None) => (
            Some(
                IpPrefix::new(IpAddr::V4(Ipv4Addr::new(198, 18, 0, 0)), 15).map_err(|_| {
                    invalid(
                        settings.field_path("ipv4Range"),
                        "invalid default fakeIp ipv4Range",
                    )
                })?,
            ),
            None,
        ),
        (v4, v6) => (
            v4.map(|v| parse_fake_ip_v4(v, settings.field_path("ipv4Range"), warnings))
                .transpose()?,
            v6.map(|v| parse_fake_ip_v6(v, settings.field_path("ipv6Range"), warnings))
                .transpose()?,
        ),
    };

    let max_entries = if let Some(val) = settings.take_exact("maxEntries") {
        let path = settings.field_path("maxEntries");
        usize::try_from(integer(&path, &val)?)
            .ok()
            .and_then(NonZeroUsize::new)
            .ok_or_else(|| invalid(&path, "fakeIp maxEntries must be a positive integer"))?
    } else {
        NonZeroUsize::MIN.saturating_add(65536 - 1)
    };

    let ttl_secs = if let Some(val) = settings.take_exact("ttlSecs") {
        let path = settings.field_path("ttlSecs");
        let raw = integer(&path, &val)?;
        if raw == 0 || raw > i32::MAX as u64 {
            return Err(invalid(&path, "fakeIp ttlSecs must be in 1..=2147483647"));
        }
        u32::try_from(raw)
            .map_err(|_| invalid(&path, "fakeIp ttlSecs must be in 1..=2147483647"))?
    } else {
        1
    };

    settings.finish()?;
    Ok(NativeFakeIpPlan {
        tag,
        ipv4_range,
        ipv6_range,
        max_entries,
        ttl_secs,
    })
}

pub(super) fn validate_fake_ip_pools(resolvers: &[ResolverPlan]) -> Result<(), ConfigError> {
    let pools: Vec<(usize, &NativeFakeIpPlan)> = resolvers
        .iter()
        .enumerate()
        .filter_map(|(idx, r)| match &r.kind {
            NativeDnsResolverKind::FakeIp(plan) => Some((idx, plan)),
            _ => None,
        })
        .collect();
    for (pos, &(idx_a, a)) in pools.iter().enumerate() {
        for &(idx_b, b) in pools.get(pos + 1..).unwrap_or(&[]) {
            if let (Some(va), Some(vb)) = (a.ipv4_range, b.ipv4_range)
                && prefix_overlaps(va, vb)
            {
                return Err(invalid(
                    format!("$.dns.resolvers[{idx_b}].settings.ipv4Range"),
                    format!("fakeIp ipv4Range overlaps $.dns.resolvers[{idx_a}]").leak(),
                ));
            }
            if let (Some(va), Some(vb)) = (a.ipv6_range, b.ipv6_range)
                && prefix_overlaps(va, vb)
            {
                return Err(invalid(
                    format!("$.dns.resolvers[{idx_b}].settings.ipv6Range"),
                    format!("fakeIp ipv6Range overlaps $.dns.resolvers[{idx_a}]").leak(),
                ));
            }
        }
    }
    Ok(())
}

fn default_local_dns_dial(default_escape: &crate::OutboundDialOptions) -> NativeLocalDnsDialPlan {
    NativeLocalDnsDialPlan {
        bind_interface: None,
        routing_mark: default_escape.routing_mark,
        explicit_routing_mark: false,
        routing_table: default_escape.routing_table,
        explicit_routing_table: false,
        protect_path: default_escape.protect_path.clone(),
        auto_detect_interface: default_escape.auto_detect_interface,
        override_android_vpn: default_escape.override_android_vpn,
        bind_sources: crate::DirectDialSources::default(),
        connect_timeout_secs: None,
    }
}

#[allow(
    clippy::too_many_lines,
    reason = "parses and validates local DNS dial options, platform guards, and default escape inheritance"
)]
fn parse_local_dns_dial(
    mut dial: JsonObject,
    forbid_bind_interface: bool,
    default_escape: &crate::OutboundDialOptions,
    tun_platform: TunHostPlatform,
    warnings: &mut Vec<ConfigWarning>,
) -> Result<NativeLocalDnsDialPlan, ConfigError> {
    for forbidden in [
        "detour",
        "domainResolver",
        "bindSourceMode",
        "ipStrategy",
        "tcpFragment",
        "udpNoise",
        "tlsSpoof",
        "happyEyeballs",
    ] {
        if dial.take_exact(forbidden).is_some() {
            return Err(invalid(
                dial.field_path(forbidden),
                "local DNS dial does not support this option",
            ));
        }
    }
    let bind_interface = optional_string(&mut dial, "bindInterface")?;
    if let Some(iface) = &bind_interface {
        if forbid_bind_interface {
            return Err(invalid(
                dial.field_path("bindInterface"),
                "resolved resolver does not support dial.bindInterface",
            ));
        }
        if tun_platform == TunHostPlatform::FreeBsd {
            return Err(invalid(
                dial.field_path("bindInterface"),
                "bindInterface is not supported on FreeBSD",
            ));
        }
        if iface.trim().is_empty() {
            return Err(invalid(
                dial.field_path("bindInterface"),
                "dial.bindInterface cannot be empty",
            ));
        }
    }
    let mark_path = dial.field_path("routingMark");
    let explicit_routing_mark = dial.get_exact("routingMark").is_some();
    let local_mark = match dial.take_exact("routingMark") {
        Some(val) => u32::try_from(integer(&mark_path, &val)?)
            .map_err(|_| invalid(&mark_path, "routingMark must fit in u32"))?,
        None => 0,
    };
    if local_mark > 0 && !matches!(tun_platform, TunHostPlatform::Linux | TunHostPlatform::Android)
    {
        warnings.push(ConfigWarning {
            path: mark_path,
            message: "routingMark > 0 is ignored on non-Linux/Android hosts".into(),
        });
    }
    let routing_mark = if explicit_routing_mark {
        local_mark
    } else {
        default_escape.routing_mark
    };
    let explicit_protect = dial.get_exact("protectPath").is_some();
    let local_protect = super::super::parse_protect_path_opt(&mut dial, tun_platform, warnings)?;
    let protect_path = if explicit_protect {
        local_protect
    } else {
        default_escape.protect_path.clone()
    };
    let explicit_auto_detect = dial.get_exact("autoDetectInterface").is_some();
    let local_auto_detect = optional_bool(&mut dial, "autoDetectInterface")?;
    let explicit_override = dial.get_exact("overrideAndroidVpn").is_some();
    let local_override = optional_bool(&mut dial, "overrideAndroidVpn")?;
    let table_path = dial.field_path("routingTable");
    let explicit_table = dial.get_exact("routingTable").is_some();
    let local_table = match dial.take_exact("routingTable") {
        Some(val) => {
            let table = i32::try_from(integer(&table_path, &val)?)
                .map_err(|_| invalid(&table_path, "routingTable must fit in 0..=2147483647"))?;
            if (explicit_routing_mark && local_mark > 0)
                || bind_interface.is_some()
                || (explicit_protect && protect_path.is_some())
                || local_auto_detect == Some(true)
            {
                return Err(invalid(
                    &table_path,
                    "routingTable cannot be combined with routingMark, bindInterface, protectPath, or autoDetectInterface: true",
                ));
            }
            if tun_platform != TunHostPlatform::FreeBsd {
                return Err(invalid(
                    &table_path,
                    "routingTable (SO_SETFIB) is only supported on FreeBSD",
                ));
            }
            Some(table)
        }
        None => None,
    };
    if local_auto_detect == Some(true) && (bind_interface.is_some() || local_table.is_some()) {
        return Err(invalid(
            dial.field_path("autoDetectInterface"),
            "autoDetectInterface cannot be combined with bindInterface or routingTable",
        ));
    }
    let bind_sources = take_dial_sources(&mut dial)?;
    let auto_detect_interface = if explicit_auto_detect {
        local_auto_detect
    } else if bind_interface.is_some()
        || bind_sources.ipv4.is_some()
        || bind_sources.ipv6.is_some()
        || local_table.is_some()
    {
        None
    } else {
        default_escape.auto_detect_interface
    };
    let override_android_vpn = if explicit_override {
        local_override
    } else if auto_detect_interface == Some(false) {
        None
    } else {
        default_escape.override_android_vpn
    };
    let routing_table = if explicit_table {
        local_table
    } else if (explicit_routing_mark && local_mark > 0)
        || bind_interface.is_some()
        || auto_detect_interface == Some(true)
        || (explicit_protect && protect_path.is_some())
    {
        None
    } else {
        default_escape.routing_table
    };
    let connect_timeout_secs =
        super::super::connection_policy::take_positive_timeout(&mut dial, "connectTimeoutSecs")?;
    dial.finish()?;
    Ok(NativeLocalDnsDialPlan {
        bind_interface: bind_interface.map(String::into_boxed_str),
        routing_mark,
        explicit_routing_mark,
        routing_table,
        explicit_routing_table: explicit_table,
        protect_path,
        auto_detect_interface,
        override_android_vpn,
        bind_sources,
        connect_timeout_secs,
    })
}

fn parse_tcp_pool(
    resolver: &mut JsonObject,
    trusted_peer_ctx: Option<(&str, Option<&str>, TunHostPlatform)>,
    warnings: &mut Vec<ConfigWarning>,
) -> Result<(Option<Duration>, Option<NativeTrustedPeerPlan>), ConfigError> {
    let default = Duration::from_secs(30);
    let Some(mut settings) = take_object(resolver, "settings")? else {
        return Ok((Some(default), None));
    };
    let reuse = optional_bool(&mut settings, "connectionReuse")?.unwrap_or(true);
    let idle = parse_timeout(&mut settings, "idleTimeoutSecs")?;
    if !reuse && idle.is_some() {
        warnings.push(ConfigWarning {
            path: settings.field_path("idleTimeoutSecs"),
            message: "idleTimeoutSecs is ignored when connectionReuse is false".into(),
        });
    }
    let trusted_peer = if let Some(tp_obj) = take_object(&mut settings, "trustedPeer")? {
        let Some((kind, unix_path, tun_platform)) = trusted_peer_ctx else {
            return Err(invalid(
                tp_obj.path(),
                "settings.trustedPeer is only supported on tcp and http DNS resolvers",
            ));
        };
        Some(parse_trusted_peer(tp_obj, kind, unix_path, tun_platform)?)
    } else {
        None
    };
    settings.finish()?;
    Ok((reuse.then_some(idle.unwrap_or(default)), trusted_peer))
}

