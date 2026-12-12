// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::collections::{HashMap, HashSet};

use serde_json::Value;
use weneed_routing_core::DnsResolverId;

use crate::config::GeneralLimits;
use crate::handler::{DirectDialSources, OutboundDialOptions};
use crate::json::JsonObject;
use crate::{
    ConfigError, ConfigWarning, OutboundHandlerPlan, OutboundProtocolPlan, SocksUdpEncoding,
    StreamNetwork, StreamPlan, StreamSecurityPlan,
};

use super::dial::{OutboundDialExplicit, finalize_outbound_dial_for_node, parse_outbound_dial};
use super::tun::TunHostPlatform;
use super::{
    NativeQuicGeneralPlan, anytls, certificates, connection_policy, dns, egress, group, hysteria2,
    integer, invalid, missing, optional_name, optional_string, proxy_outbound, quic, rules,
    shadowsocks, take_object, trojan, tuic, unique_tag, vless, vless_reverse, vmess, wireguard,
    xhttp, xhttp_download,
};

pub(super) struct OutboundSecurityCtx<'a, 'c> {
    pub(super) certificates: &'a mut certificates::Certificates<'c>,
    pub(super) dns: &'a mut dns::DnsReferences,
    pub(super) limits: GeneralLimits,
    pub(super) general_quic: NativeQuicGeneralPlan,
    pub(super) domain_resolver: Option<DnsResolverId>,
    pub(super) dial_sources: DirectDialSources,
    pub(super) default_fingerprint: Option<crate::BrowserFingerprint>,
    pub(super) has_detour: bool,
    pub(super) tun_platform: TunHostPlatform,
    pub(super) warnings: &'a mut Vec<ConfigWarning>,
}

pub(super) struct OutboundTagRefs<'a> {
    pub(super) inbound_only_tags: &'a HashSet<String>,
    pub(super) reverse_bound_outbound_tags: &'a HashSet<String>,
}

pub(super) struct OutboundCompileDefaults<'a> {
    pub(super) limits: GeneralLimits,
    pub(super) general_quic: NativeQuicGeneralPlan,
    pub(super) default_dial: &'a (Option<DnsResolverId>, DirectDialSources, OutboundDialOptions),
    pub(super) default_fingerprint: Option<crate::BrowserFingerprint>,
    pub(super) tun_platform: TunHostPlatform,
}

pub(super) struct OutboundCompileCtx<'a, 'c> {
    pub(super) certificates: &'a mut certificates::Certificates<'c>,
    pub(super) rule_sets: &'a mut rules::RuleSets,
    pub(super) dns: &'a mut dns::DnsReferences,
    pub(super) policy_refs: &'a mut connection_policy::PolicyReferences,
    pub(super) warnings: &'a mut Vec<ConfigWarning>,
}

#[allow(
    clippy::too_many_lines,
    reason = "outbound compiler dispatches every outbound protocol and links certificates, rule sets, DNS, defaults, and policies"
)]
pub(super) fn parse_outbounds(
    values: Vec<Value>,
    tag_refs: &OutboundTagRefs<'_>,
    defaults: &OutboundCompileDefaults<'_>,
    ctx: &mut OutboundCompileCtx<'_, '_>,
) -> Result<Vec<OutboundHandlerPlan>, ConfigError> {
    let OutboundTagRefs {
        inbound_only_tags,
        reverse_bound_outbound_tags,
    } = *tag_refs;
    let OutboundCompileDefaults {
        limits,
        general_quic,
        default_dial,
        default_fingerprint,
        tun_platform,
    } = *defaults;
    let OutboundCompileCtx {
        certificates,
        rule_sets,
        dns,
        policy_refs,
        warnings,
    } = ctx;
    if values.is_empty() {
        return Err(invalid("$.outbound", "at least one outbound is required"));
    }
    let mut tags = HashSet::new();
    values
        .into_iter()
        .enumerate()
        .map(|(index, value)| {
            let mut outbound = JsonObject::from_value(value, format!("$.outbound[{index}]"))?;
            let tag = unique_tag(&mut outbound, &mut tags)?;
            if inbound_only_tags.contains(&tag) {
                return Err(invalid(
                    outbound.field_path("tag"),
                    "duplicate tag across inbound and outbound",
                ));
            }
            let name = optional_name(&mut outbound)?;
            let protocol = optional_string(&mut outbound, "protocol")?;
            let group_kind = optional_string(&mut outbound, "group")?;
            let kind = match (protocol, group_kind) {
                (Some(_), Some(_)) => {
                    return Err(invalid(
                        outbound.field_path("group"),
                        "outbound cannot specify both protocol and group",
                    ));
                }
                (None, None) => return Err(missing(&outbound, "protocol")),
                (None, Some(group_kind)) => {
                    let group_path = outbound.field_path("group");
                    let group = group::parse_group_outbound(
                        tag.clone(),
                        &group_kind,
                        &group_path,
                        outbound,
                    )?;
                    return Ok(OutboundHandlerPlan::native_group(tag, group).with_name(name));
                }
                (Some(kind), None) => kind,
            };
            if outbound.contains_key_ignore_case("ui") || outbound.get_exact("ui").is_some() {
                return Err(invalid(
                    outbound.field_path("ui"),
                    "ui is only supported on outbound groups",
                ));
            }
            let policy = policy_refs.link_optional(&mut outbound)?;
            if kind == "vlessReverse" {
                let rev = vless_reverse::parse_outbound(&mut outbound, warnings)?;
                outbound.finish()?;
                return Ok(OutboundHandlerPlan::native_vless_reverse(tag, rev)
                    .with_name(name)
                    .with_policy(policy));
            }
            let outbound_base_path = outbound.path().to_owned();
            let is_unix_server = outbound
                .get_exact("server")
                .and_then(|v| v.get("unixPath"))
                .is_some();
            let (
                dial_has_explicit_detour,
                explicit_resolver,
                dial_flags,
                (mut resolver, sources, connect_timeout_secs, mut dial_options),
            ) = if let Some(dial) = take_object(&mut outbound, "dial")? {
                let has_explicit_detour = dial.get_exact("detour").is_some();
                let (res, src, timeout, opts, flags, has_explicit_res) =
                    parse_outbound_dial(dial, dns, default_dial, tun_platform, warnings)?;
                (
                    has_explicit_detour,
                    has_explicit_res,
                    flags,
                    (res, src, timeout, opts),
                )
            } else {
                (
                    false,
                    false,
                    OutboundDialExplicit::default(),
                    (default_dial.0, default_dial.1, None, default_dial.2.clone()),
                )
            };
            if (dial_has_explicit_detour || is_unix_server) && !explicit_resolver {
                resolver = None;
            }
            let dl_parent_options = if is_unix_server {
                default_dial.2.clone()
            } else {
                dial_options.clone()
            };
            let dl_parent_pair = if is_unix_server {
                (default_dial.0, default_dial.1)
            } else {
                (resolver, sources)
            };
            let dl_parent_explicit_resolver = !is_unix_server && explicit_resolver;
            let mut handler = if kind == "vless" {
                let is_reverse_bound = reverse_bound_outbound_tags.contains(&tag);
                let (settings, stream) = vless::outbound(
                    &mut outbound,
                    certificates,
                    limits,
                    general_quic,
                    xhttp_download::Dial {
                        dns,
                        parent: dl_parent_pair,
                        parent_options: dl_parent_options.clone(),
                        parent_explicit_resolver: dl_parent_explicit_resolver,
                        default_fingerprint,
                        tun_platform,
                        parent_unix_path: None,
                        parent_discovery: None,
                    },
                    is_reverse_bound,
                    warnings,
                )?;
                outbound.finish()?;
                OutboundHandlerPlan::native_vless(
                    tag,
                    settings.with_physical_dial(resolver, sources),
                    stream,
                )
                .with_name(name)
                .with_dial_options(dial_options)
                .with_policy(policy)
                .with_connect_timeout_secs(connect_timeout_secs)
            } else if kind == "http" {
                let mut sec_ctx = OutboundSecurityCtx {
                    certificates,
                    dns,
                    limits,
                    general_quic,
                    domain_resolver: resolver,
                    dial_sources: sources,
                    default_fingerprint,
                    has_detour: dl_parent_options.detour.is_some(),
                    tun_platform,
                    warnings,
                };
                let (plan, stream, _hs_timeout) =
                    proxy_outbound::http_outbound(&mut outbound, &mut sec_ctx)?;
                outbound.finish()?;
                OutboundHandlerPlan::native_http(tag, plan, stream)
                    .with_name(name)
                    .with_dial_options(dial_options)
                    .with_policy(policy)
                    .with_connect_timeout_secs(connect_timeout_secs)
            } else if kind == "socks" {
                let mut sec_ctx = OutboundSecurityCtx {
                    certificates,
                    dns,
                    limits,
                    general_quic,
                    domain_resolver: resolver,
                    dial_sources: sources,
                    default_fingerprint,
                    has_detour: dl_parent_options.detour.is_some(),
                    tun_platform,
                    warnings,
                };
                let (plan, stream, _hs_timeout) =
                    proxy_outbound::socks_outbound(&mut outbound, &mut sec_ctx)?;
                outbound.finish()?;
                OutboundHandlerPlan::native_socks(tag, plan, stream)
                    .with_name(name)
                    .with_dial_options(dial_options)
                    .with_policy(policy)
                    .with_connect_timeout_secs(connect_timeout_secs)
            } else if kind == "anytls" {
                let mut sec_ctx = OutboundSecurityCtx {
                    certificates,
                    dns,
                    limits,
                    general_quic,
                    domain_resolver: resolver,
                    dial_sources: sources,
                    default_fingerprint,
                    has_detour: dl_parent_options.detour.is_some(),
                    tun_platform,
                    warnings,
                };
                let (plan, stream, _hs_timeout) =
                    anytls::parse_outbound(&mut outbound, &mut sec_ctx)?;
                outbound.finish()?;
                OutboundHandlerPlan::native_anytls(
                    tag,
                    crate::AnyTlsOutboundPlan::from_native(plan),
                    stream,
                )
                .with_name(name)
                .with_dial_options(dial_options)
                .with_policy(policy)
                .with_connect_timeout_secs(connect_timeout_secs)
            } else if kind == "hysteria2" {
                let mut sec_ctx = OutboundSecurityCtx {
                    certificates,
                    dns,
                    limits,
                    general_quic,
                    domain_resolver: resolver,
                    dial_sources: sources,
                    default_fingerprint,
                    has_detour: dial_options.detour.is_some(),
                    tun_platform,
                    warnings,
                };
                let plan = hysteria2::parse_outbound(&mut outbound, &mut sec_ctx)?;
                outbound.finish()?;
                OutboundHandlerPlan::native_hysteria2(tag, plan)
                    .with_name(name)
                    .with_dial_options(dial_options)
                    .with_policy(policy)
                    .with_connect_timeout_secs(connect_timeout_secs)
            } else if kind == "tuic" {
                let mut sec_ctx = OutboundSecurityCtx {
                    certificates,
                    dns,
                    limits,
                    general_quic,
                    domain_resolver: resolver,
                    dial_sources: sources,
                    default_fingerprint,
                    has_detour: dial_options.detour.is_some(),
                    tun_platform,
                    warnings,
                };
                let plan = tuic::parse_outbound(&mut outbound, &mut sec_ctx)?;
                outbound.finish()?;
                OutboundHandlerPlan::native_tuic(tag, plan)
                    .with_name(name)
                    .with_dial_options(dial_options)
                    .with_policy(policy)
                    .with_connect_timeout_secs(connect_timeout_secs)
            } else if kind == "trojan" {
                let (plan, stream) = trojan::parse_outbound(
                    &mut outbound,
                    certificates,
                    limits,
                    general_quic,
                    xhttp_download::Dial {
                        dns,
                        parent: dl_parent_pair,
                        parent_options: dl_parent_options.clone(),
                        parent_explicit_resolver: dl_parent_explicit_resolver,
                        default_fingerprint,
                        tun_platform,
                        parent_unix_path: None,
                        parent_discovery: None,
                    },
                    tun_platform,
                    warnings,
                )?;
                outbound.finish()?;
                OutboundHandlerPlan::native_trojan(
                    tag,
                    crate::TrojanOutboundPlan::from_native(
                        plan.with_physical_dial(resolver, sources),
                    ),
                    Some(stream),
                )
                .with_name(name)
                .with_dial_options(dial_options)
                .with_policy(policy)
                .with_connect_timeout_secs(connect_timeout_secs)
            } else if kind == "vmess" {
                let (settings, stream) = vmess::parse_outbound(
                    &mut outbound,
                    certificates,
                    limits,
                    general_quic,
                    xhttp_download::Dial {
                        dns,
                        parent: dl_parent_pair,
                        parent_options: dl_parent_options.clone(),
                        parent_explicit_resolver: dl_parent_explicit_resolver,
                        default_fingerprint,
                        tun_platform,
                        parent_unix_path: None,
                        parent_discovery: None,
                    },
                    tun_platform,
                    warnings,
                )?;
                outbound.finish()?;
                OutboundHandlerPlan::native_vmess(
                    tag,
                    crate::VmessOutboundPlan::from_native(
                        settings.with_physical_dial(resolver, sources),
                    ),
                    stream,
                )
                .with_name(name)
                .with_dial_options(dial_options)
                .with_policy(policy)
                .with_connect_timeout_secs(connect_timeout_secs)
            } else if kind == "shadowsocks" {
                let (plan, stream) = shadowsocks::parse_outbound(
                    &mut outbound,
                    certificates,
                    limits,
                    general_quic,
                    xhttp_download::Dial {
                        dns,
                        parent: dl_parent_pair,
                        parent_options: dl_parent_options,
                        parent_explicit_resolver: dl_parent_explicit_resolver,
                        default_fingerprint,
                        tun_platform,
                        parent_unix_path: None,
                        parent_discovery: None,
                    },
                    tun_platform,
                    warnings,
                )?;
                outbound.finish()?;
                OutboundHandlerPlan::native_shadowsocks(
                    tag,
                    plan.with_physical_dial(resolver, sources),
                    Some(stream),
                    None,
                )
                .with_name(name)
                .with_dial_options(dial_options)
                .with_policy(policy)
                .with_connect_timeout_secs(connect_timeout_secs)
            } else if kind == "direct" {
                if dial_has_explicit_detour {
                    return Err(invalid(
                        dial_options
                            .detour_path
                            .as_deref()
                            .unwrap_or("$.outbound[].dial.detour"),
                        "direct outbound cannot specify dial.detour",
                    ));
                }
                dial_options.detour = None;
                dial_options.detour_index = None;
                dial_options.detour_path = None;
                let (egress, proxy_protocol) =
                    if let Some(mut settings) = take_object(&mut outbound, "settings")? {
                        let pp_path = settings.field_path("proxyProtocol");
                        let proxy_protocol = match settings.take_exact("proxyProtocol") {
                            None => 0u8,
                            Some(val) => {
                                let n = integer(&pp_path, &val)?;
                                if n > 2 {
                                    return Err(invalid(&pp_path, "proxyProtocol must be 0, 1, or 2"));
                                }
                                u8::try_from(n)
                                    .map_err(|_| invalid(&pp_path, "proxyProtocol must be 0, 1, or 2"))?
                            }
                        };
                        let filter = take_object(&mut settings, "egressFilter")?
                            .map(|object| egress::parse(object, &tag, rule_sets, warnings))
                            .transpose()?;
                        settings.finish()?;
                        (filter, proxy_protocol)
                    } else {
                        (None, 0u8)
                    };
                outbound.finish()?;
                OutboundHandlerPlan::direct_with_proxy_protocol(
                    tag,
                    resolver,
                    sources,
                    egress,
                    proxy_protocol,
                )
                .with_name(name)
                .with_dial_options(dial_options)
                .with_policy(policy)
                .with_connect_timeout_secs(connect_timeout_secs)
            } else {
                return Err(invalid(
                    outbound.field_path("protocol"),
                    "supported outbound protocols are direct, vless, vmess, vlessReverse, http, socks, anytls, hysteria2, trojan, and shadowsocks",
                ));
            };
            finalize_outbound_dial_for_node(
                &mut handler,
                is_unix_server,
                explicit_resolver,
                dial_flags,
                &outbound_base_path,
                tun_platform,
                warnings,
            )?;
            validate_outbound_hopping_ip_strategy(&handler, &outbound_base_path)?;
            {
                let has_detour = handler.dial_options().detour.is_some();
                if let Some(stream) = handler.stream_mut() {
                    let has_dl = stream.xhttp_download().is_some();
                    if let Some(xhttp) = stream.xhttp_mut() {
                        xhttp::enforce_single_socket_feasibility(
                            xhttp,
                            has_dl,
                            has_detour,
                            limits,
                            warnings,
                        )?;
                    }
                }
            }
            if let Some(stream) = handler.stream() {
                if let StreamSecurityPlan::Tls(tls) = stream.security()
                    && tls.fingerprint() == Some(crate::BrowserFingerprint::Chrome133)
                    && let Some(nq) = stream.xhttp().and_then(crate::XhttpPlan::native_quic)
                    && let Some(message) =
                        quic::chrome_parrot_overridden_warning_message(nq.chrome_parrot_override_mask)
                {
                    warnings.push(ConfigWarning {
                        path: format!("{outbound_base_path}.transport.settings.quic"),
                        message: message.into(),
                    });
                }
                if let Some(dl) = stream.xhttp_download()
                    && let StreamSecurityPlan::Tls(tls) = &dl.security
                    && tls.fingerprint() == Some(crate::BrowserFingerprint::Chrome133)
                    && let Some(nq) = dl.transport.native_quic()
                    && let Some(message) =
                        quic::chrome_parrot_overridden_warning_message(nq.chrome_parrot_override_mask)
                {
                    warnings.push(ConfigWarning {
                        path: format!("{outbound_base_path}.transport.settings.download.quic"),
                        message: message.into(),
                    });
                }
            }
            Ok(handler)
        })
        .collect()
}

#[allow(
    clippy::too_many_lines,
    reason = "links dial.detour targets across outbounds, XHTTP download legs, WireGuard endpoints, and DNS resolvers"
)]
pub(super) fn link_all_dial_detours(
    outbounds: &mut [OutboundHandlerPlan],
    wg_plans: &mut [(wireguard::NativeWireguardEndpointPlan, Option<u64>)],
    dns: &mut dns::NativeDnsPlan,
    reverse_bound_outbound_tags: &HashSet<String>,
) -> Result<(), ConfigError> {
    let mut tag_to_index: HashMap<String, usize> =
        HashMap::with_capacity(outbounds.len() + wg_plans.len());
    for (idx, ob) in outbounds.iter().enumerate() {
        tag_to_index.insert(ob.tag().to_owned(), idx);
    }
    for (offset, (wg, _)) in wg_plans.iter().enumerate() {
        tag_to_index.insert(wg.tag.as_ref().to_owned(), outbounds.len() + offset);
    }

    let blackhole_indices: HashSet<usize> = outbounds
        .iter()
        .enumerate()
        .filter_map(|(idx, ob)| {
            matches!(ob.protocol(), OutboundProtocolPlan::Blackhole).then_some(idx)
        })
        .collect();

    let validate_target = |target_tag: &str,
                           path: &str,
                           self_idx: Option<usize>|
     -> Result<usize, ConfigError> {
        let Some(&target_idx) = tag_to_index.get(target_tag) else {
            return Err(invalid(path, "dial.detour outbound tag does not exist"));
        };
        if self_idx == Some(target_idx) {
            return Err(invalid(path, "dial.detour cannot reference itself"));
        }
        if blackhole_indices.contains(&target_idx) {
            return Err(invalid(path, "dial.detour cannot reference blackhole outbound"));
        }
        if reverse_bound_outbound_tags.contains(target_tag) {
            return Err(invalid(
                path,
                "dial.detour cannot target a reverse-bound vless outbound",
            ));
        }
        Ok(target_idx)
    };

    for (idx, outbound) in outbounds.iter_mut().enumerate() {
        let Some(detour_tag) = outbound.dial_options().detour.clone() else {
            continue;
        };
        let path = outbound
            .dial_options()
            .detour_path
            .clone()
            .unwrap_or_else(|| format!("$.outbound[{idx}].dial.detour"));
        let target_idx = validate_target(&detour_tag, &path, Some(idx))?;
        outbound.with_dial_options_mut().detour_index = Some(target_idx);
    }
    for (idx, outbound) in outbounds.iter_mut().enumerate() {
        let dl_detour = outbound
            .stream()
            .and_then(|s| s.xhttp_download())
            .and_then(|dl| {
                dl.dial_options.detour.clone().map(|tag| {
                    (
                        tag,
                        dl.dial_options
                            .detour_path
                            .clone()
                            .unwrap_or_else(|| {
                                format!("$.outbound[{idx}].transport.settings.download.dial.detour")
                            }),
                    )
                })
            });
        if let Some((detour_tag, path)) = dl_detour {
            let target_idx = validate_target(&detour_tag, &path, Some(idx))?;
            if let Some(dl) = outbound
                .stream_mut()
                .and_then(|s| s.xhttp_download_mut())
            {
                dl.dial_options.detour_index = Some(target_idx);
            }
        }
    }

    let explicit_len = outbounds.len();
    for (offset, (wg, _)) in wg_plans.iter_mut().enumerate() {
        let Some(detour_tag) = wg.dial.options.detour.clone() else {
            continue;
        };
        let path = wg
            .dial
            .options
            .detour_path
            .clone()
            .unwrap_or_else(|| format!("$.endpoints[{offset}].dial.detour"));
        let target_idx = validate_target(&detour_tag, &path, Some(explicit_len + offset))?;
        wg.dial.options.detour_index = Some(target_idx);
    }

    for server in dns.resolver_servers_mut() {
        let Some(detour_tag) = server.detour.clone() else {
            continue;
        };
        let path = server
            .detour_path
            .clone()
            .unwrap_or_else(|| "$.dns.resolvers[].dial.detour".to_owned());
        let target_idx = validate_target(&detour_tag, &path, None)?;
        server.detour_index = Some(target_idx);
    }
    Ok(())
}

#[allow(
    clippy::too_many_lines,
    reason = "validates TCP/UDP relay compatibility across all resolved DNS, XHTTP download, and outbound detours"
)]
pub(super) fn validate_dial_detours_post_groups(
    outbounds: &[OutboundHandlerPlan],
    dns: &dns::NativeDnsPlan,
    warnings: &mut Vec<ConfigWarning>,
) -> Result<(), ConfigError> {
    let xhttp_is_pure_h3 = |xp: &crate::XhttpPlan| {
        xp.native().is_some_and(|p| match p {
            xhttp::NativeXhttpPlan::Outbound { version, .. } => {
                version == xhttp::XhttpHttpVersion::H3
            }
            xhttp::NativeXhttpPlan::Negotiated { .. }
            | xhttp::NativeXhttpPlan::Inbound { .. } => false,
        })
    };
    for resolver in dns.resolvers() {
        let Some(server) = resolver.server() else {
            continue;
        };
        let Some(detour_idx) = server.detour_index else {
            continue;
        };
        let path = server
            .detour_path
            .as_deref()
            .unwrap_or("$.dns.resolvers[].dial.detour");
        let needs_udp = matches!(
            resolver,
            dns::NativeDnsResolverKind::Udp { .. }
                | dns::NativeDnsResolverKind::Quic { .. }
                | dns::NativeDnsResolverKind::Http3(_)
        );
        if needs_udp {
            if !group::outbound_supports_udp(detour_idx, outbounds) {
                return Err(invalid(
                    path,
                    "DNS resolver dial.detour target outbound must support UDP",
                ));
            }
        } else if !group::outbound_supports_tcp(detour_idx, outbounds) {
            return Err(invalid(
                path,
                "DNS resolver dial.detour target outbound must support TCP",
            ));
        }
    }
    for (idx, ob) in outbounds.iter().enumerate() {
        if let Some(dl) = ob.stream().and_then(StreamPlan::xhttp_download)
            && let Some(dl_detour_idx) = dl.dial_options.detour_index
        {
            let dl_path = dl
                .dial_options
                .detour_path
                .clone()
                .unwrap_or_else(|| {
                    format!("$.outbound[{idx}].transport.settings.download.dial.detour")
                });
            if xhttp_is_pure_h3(&dl.transport) {
                if !group::outbound_supports_udp(dl_detour_idx, outbounds) {
                    return Err(invalid(
                        &dl_path,
                        "HTTP/3 XHTTP download dial.detour target must support UDP",
                    ));
                }
            } else if !group::outbound_supports_tcp(dl_detour_idx, outbounds) {
                return Err(invalid(
                    &dl_path,
                    "TCP XHTTP download dial.detour target must support TCP",
                ));
            }
        }
        let Some(detour_idx) = ob.dial_options().detour_index else {
            continue;
        };
        if matches!(ob.protocol(), OutboundProtocolPlan::Wireguard(_)) {
            continue;
        }
        let path = ob
            .dial_options()
            .detour_path
            .clone()
            .unwrap_or_else(|| format!("$.outbound[{idx}].dial.detour"));
        let needs_udp = matches!(
            ob.protocol(),
            OutboundProtocolPlan::Hysteria2(_) | OutboundProtocolPlan::Tuic(_)
        ) || matches!(
            ob.protocol(),
            OutboundProtocolPlan::Shadowsocks(ss)
                if !ss.tcp_relay() && ss.udp_encoding() == shadowsocks::ShadowsocksUdpEncoding::Native
        ) || ob.stream().is_some_and(|s| {
            matches!(s.network(), StreamNetwork::Quic | StreamNetwork::Mkcp)
                || s.xhttp().is_some_and(xhttp_is_pure_h3)
        });
        if needs_udp {
            if !group::outbound_supports_udp(detour_idx, outbounds) {
                return Err(invalid(
                    &path,
                    "UDP/QUIC outbound dial.detour target must support UDP",
                ));
            }
        } else {
            if !group::outbound_supports_tcp(detour_idx, outbounds) {
                return Err(invalid(
                    &path,
                    "TCP outbound dial.detour target must support TCP",
                ));
            }
            let warns_native_udp_detour = match ob.protocol() {
                OutboundProtocolPlan::Socks(s) => {
                    s.tcp_relay()
                        && s.udp_relay()
                        && s.udp_encoding() == Some(SocksUdpEncoding::Native)
                }
                OutboundProtocolPlan::Shadowsocks(ss) => {
                    ss.tcp_relay()
                        && ss.udp_relay()
                        && ss.udp_encoding() == shadowsocks::ShadowsocksUdpEncoding::Native
                }
                _ => false,
            };
            if warns_native_udp_detour && !group::outbound_supports_udp(detour_idx, outbounds) {
                warnings.push(ConfigWarning {
                    path: path.clone(),
                    message: "outbound enables udpRelay with udpEncoding \"native\" but dial.detour target does not support UDP; TCP will work while native UDP will fail".into(),
                });
            }
        }
    }
    Ok(())
}

pub(super) fn validate_hopping_ips_vs_ip_strategy(
    hopping: &quic::NativeQuicHoppingPlan,
    ip_strategy: Option<dns::NativeDnsIpStrategy>,
    path: String,
) -> Result<(), ConfigError> {
    if hopping.ips.is_empty() {
        return Ok(());
    }
    match ip_strategy {
        Some(dns::NativeDnsIpStrategy::Ipv4Only)
            if hopping.ips.iter().any(|entry| !entry.is_ipv4()) =>
        {
            return Err(invalid(
                path,
                "hopping.ips contains IPv6 entries incompatible with dial.ipStrategy \"ipv4Only\"",
            ));
        }
        Some(dns::NativeDnsIpStrategy::Ipv6Only)
            if hopping.ips.iter().any(|entry| entry.is_ipv4()) =>
        {
            return Err(invalid(
                path,
                "hopping.ips contains IPv4 entries incompatible with dial.ipStrategy \"ipv6Only\"",
            ));
        }
        _ => {}
    }
    Ok(())
}

fn validate_outbound_hopping_ip_strategy(
    handler: &OutboundHandlerPlan,
    outbound_path: &str,
) -> Result<(), ConfigError> {
    let strategy = handler.dial_options().ip_strategy;
    match handler.protocol() {
        OutboundProtocolPlan::Hysteria2(hy2) => {
            if let Some(hopping) = hy2.hopping() {
                validate_hopping_ips_vs_ip_strategy(
                    hopping,
                    strategy,
                    format!("{outbound_path}.settings.hopping.ips"),
                )?;
            }
        }
        OutboundProtocolPlan::Tuic(tuic) => {
            if let Some(hopping) = tuic.hopping() {
                validate_hopping_ips_vs_ip_strategy(
                    hopping,
                    strategy,
                    format!("{outbound_path}.settings.hopping.ips"),
                )?;
            }
        }
        _ => {}
    }
    if let Some(stream) = handler.stream() {
        if let Some(hopping) = stream
            .xhttp()
            .and_then(crate::XhttpPlan::native_quic)
            .and_then(|q| q.hopping.as_ref())
        {
            validate_hopping_ips_vs_ip_strategy(
                hopping,
                strategy,
                format!("{outbound_path}.transport.settings.quic.hopping.ips"),
            )?;
        }
        if let Some(dl) = stream.xhttp_download()
            && let Some(hopping) = dl
                .transport
                .native_quic()
                .and_then(|q| q.hopping.as_ref())
        {
            validate_hopping_ips_vs_ip_strategy(
                hopping,
                dl.dial_options.ip_strategy,
                format!("{outbound_path}.transport.settings.download.quic.hopping.ips"),
            )?;
        }
    }
    Ok(())
}

fn outbound_first_hop_is_encrypted(
    idx: usize,
    outbounds: &[OutboundHandlerPlan],
    visited: &mut HashSet<usize>,
) -> bool {
    if !visited.insert(idx) {
        return true;
    }
    let Some(ob) = outbounds.get(idx) else {
        return false;
    };
    match ob.protocol() {
        OutboundProtocolPlan::Group(group) => {
            let all_members_enc = group
                .member_indices()
                .iter()
                .all(|&m| outbound_first_hop_is_encrypted(m, outbounds, visited));
            let fb_enc = group
                .fallback_outbound_index()
                .is_none_or(|fb| outbound_first_hop_is_encrypted(fb, outbounds, visited));
            all_members_enc && fb_enc
        }
        OutboundProtocolPlan::Freedom(_) | OutboundProtocolPlan::Blackhole => false,
        OutboundProtocolPlan::Hysteria2(_)
        | OutboundProtocolPlan::Tuic(_)
        | OutboundProtocolPlan::Wireguard(_)
        | OutboundProtocolPlan::VlessReverse(_) => true,
        OutboundProtocolPlan::Vless(vless) => {
            !matches!(
                vless.user().encryption(),
                crate::VlessOutboundEncryptionPlan::None
            ) || ob
                .stream()
                .is_some_and(|s| !matches!(s.security(), StreamSecurityPlan::None))
        }
        OutboundProtocolPlan::Vmess(vmess) => {
            !vmess.native().is_some_and(|n| n.cipher().is_plaintext())
                || ob
                    .stream()
                    .is_some_and(|s| !matches!(s.security(), StreamSecurityPlan::None))
        }
        OutboundProtocolPlan::Trojan(trojan) => {
            trojan.native().and_then(|n| n.shadowsocks()).is_some()
                || ob
                    .stream()
                    .is_some_and(|s| !matches!(s.security(), StreamSecurityPlan::None))
        }
        OutboundProtocolPlan::Shadowsocks(ss) => {
            ss.method() != shadowsocks::ShadowsocksMethod::None
                || ob
                    .stream()
                    .is_some_and(|s| !matches!(s.security(), StreamSecurityPlan::None))
        }
        OutboundProtocolPlan::AnyTls(_)
        | OutboundProtocolPlan::Http(_)
        | OutboundProtocolPlan::Socks(_) => ob
            .stream()
            .is_some_and(|s| !matches!(s.security(), StreamSecurityPlan::None)),
    }
}

pub(super) fn emit_detour_plaintext_l17_warnings(
    outbounds: &[OutboundHandlerPlan],
    warnings: &mut Vec<ConfigWarning>,
) {
    for (idx, ob) in outbounds.iter().enumerate() {
        let Some(detour_idx) = ob.dial_options().detour_index else {
            continue;
        };
        let is_none_sec = ob
            .stream()
            .is_none_or(|s| matches!(s.security(), StreamSecurityPlan::None));
        if !is_none_sec {
            continue;
        }
        let (proto_label, public_addr): (&str, Option<&crate::AddressPlan>) = match ob.protocol() {
            OutboundProtocolPlan::Vless(vless)
                if vless.unix_path().is_none()
                    && matches!(
                        vless.user().encryption(),
                        crate::VlessOutboundEncryptionPlan::None
                    ) =>
            {
                ("VLESS", Some(vless.address()))
            }
            OutboundProtocolPlan::AnyTls(anytls) if !anytls.is_unix() => {
                ("AnyTLS", Some(anytls.address()))
            }
            OutboundProtocolPlan::Trojan(trojan)
                if !trojan.is_unix()
                    && trojan.native().and_then(|n| n.shadowsocks()).is_none() =>
            {
                ("trojan", Some(trojan.address()))
            }
            OutboundProtocolPlan::Vmess(vmess)
                if vmess
                    .native()
                    .is_some_and(|n| n.unix_path().is_none() && n.cipher().is_plaintext()) =>
            {
                (
                    "VMess",
                    vmess.native().map(vmess::NativeVmessOutboundPlan::address),
                )
            }
            OutboundProtocolPlan::Shadowsocks(ss)
                if ss.method() == shadowsocks::ShadowsocksMethod::None =>
            {
                match ss.endpoint() {
                    shadowsocks::ShadowsocksServerEndpoint::Tcp { address, .. } => {
                        ("shadowsocks", Some(address))
                    }
                    shadowsocks::ShadowsocksServerEndpoint::Unix { .. } => ("shadowsocks", None),
                }
            }
            _ => continue,
        };
        let Some(addr) = public_addr else {
            continue;
        };
        if !vless::needs_plaintext_warning(addr) {
            continue;
        }
        let mut visited = HashSet::new();
        let first_hop_encrypted =
            outbound_first_hop_is_encrypted(detour_idx, outbounds, &mut visited);
        let message = if first_hop_encrypted {
            format!(
                "high severity (L17-01): {proto_label} outbound has no encryption on its connection to this potentially public server; dial.detour protects the first hop only, while the final hop from the detour exit to the target remains unencrypted/unverified"
            )
        } else {
            format!(
                "high severity (L17-01): {proto_label} outbound has no encryption on its connection to this potentially public server and its dial.detour (or a strategy group member) includes an unencrypted first hop; both first-hop and final-hop traffic are exposed in cleartext"
            )
        };
        warnings.push(ConfigWarning {
            path: format!("$.outbound[{idx}].server.address"),
            message: message.into(),
        });
    }
}
