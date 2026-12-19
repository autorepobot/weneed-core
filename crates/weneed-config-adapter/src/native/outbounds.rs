// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

mod compiler;

use std::collections::{HashMap, HashSet};

use serde_json::Value;
use weneed_routing_core::DnsResolverId;

use crate::config::GeneralLimits;
use crate::handler::{DirectDialSources, OutboundDialOptions};
use crate::json::JsonObject;
use crate::{
    ConfigError, ConfigWarning, OutboundHandlerPlan, OutboundProtocolPlan, SocksUdpEncoding,
    StreamPlan, StreamSecurityPlan,
};

use super::tun::TunHostPlatform;
use super::{
    NativeQuicGeneralPlan, certificates, connection_policy, dns, group, invalid, missing,
    nowhere_egress, optional_name, optional_string, quic, rules, shadowsocks, unique_tag, vless,
    vless_reverse, wireguard,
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
    pub(super) inbound_only: &'a HashSet<String>,
    pub(super) vless_reverse_bound: &'a HashSet<String>,
    pub(super) nowhere_egress_bound: &'a HashSet<String>,
}

pub(super) struct OutboundCompileDefaults<'a> {
    pub(super) limits: GeneralLimits,
    pub(super) general_quic: NativeQuicGeneralPlan,
    pub(super) connection_policy: &'a connection_policy::NativeConnectionPolicyPlan,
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

pub(super) fn parse_outbounds(
    values: Vec<Value>,
    tag_refs: &OutboundTagRefs<'_>,
    defaults: &OutboundCompileDefaults<'_>,
    ctx: &mut OutboundCompileCtx<'_, '_>,
) -> Result<Vec<OutboundHandlerPlan>, ConfigError> {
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
            if tag_refs.inbound_only.contains(&tag) {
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
                    return Ok(OutboundHandlerPlan::native(
                        tag,
                        OutboundProtocolPlan::Group(group),
                        None,
                    )
                    .with_name(name));
                }
                (Some(kind), None) => kind,
            };
            if outbound.contains_key_ignore_case("ui") || outbound.get_exact("ui").is_some() {
                return Err(invalid(
                    outbound.field_path("ui"),
                    "ui is only supported on outbound groups",
                ));
            }
            let policy = ctx.policy_refs.link_optional(&mut outbound)?;
            if kind == "vlessReverse" {
                let rev = vless_reverse::parse_outbound(&mut outbound, ctx.warnings)?;
                outbound.finish()?;
                return Ok(OutboundHandlerPlan::native(
                    tag,
                    OutboundProtocolPlan::VlessReverse(rev),
                    None,
                )
                .with_name(name)
                .with_policy(policy));
            }
            if kind == "nowhereEgress" {
                let eg = nowhere_egress::parse_outbound(&mut outbound)?;
                outbound.finish()?;
                return Ok(OutboundHandlerPlan::native(
                    tag,
                    OutboundProtocolPlan::NowhereEgress(eg),
                    None,
                )
                .with_name(name)
                .with_policy(policy));
            }
            let reverse_bound = if kind == "nowhere" {
                tag_refs.nowhere_egress_bound.contains(&tag)
            } else {
                tag_refs.vless_reverse_bound.contains(&tag)
            };
            let mut node = compiler::compile(outbound, tag, &kind, reverse_bound, defaults, ctx)?
                .with_name(name)
                .with_policy(policy);
            let explicit_policy_hs = defaults
                .connection_policy
                .explicit_outbound_handshake_timeout_secs(node.policy());
            if let Some(nw) = node.nowhere_mut() {
                nw.resolve_policy_handshake_timeout(explicit_policy_hs);
            }
            Ok(node)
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
    nowhere_egress_bound_tags: &HashSet<String>,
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
        if nowhere_egress_bound_tags.contains(target_tag) {
            return Err(invalid(
                path,
                "dial.detour cannot target a reverse-bound nowhere outbound",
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
            if dl.transport.uses_http3_dial() {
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
        let needs_udp = ob.carrier_network() == weneed_routing_core::Network::Udp
            || matches!(ob.protocol(), OutboundProtocolPlan::Shadowsocks(ss)
                if !ss.tcp_relay() && ss.udp_encoding() == shadowsocks::ShadowsocksUdpEncoding::Native);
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
        OutboundProtocolPlan::Nowhere(nw) => {
            if let Some(hopping) = nw.hopping() {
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
    let secure_transport = ob
        .stream()
        .is_some_and(|stream| !matches!(stream.security(), StreamSecurityPlan::None));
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
        | OutboundProtocolPlan::Nowhere(_)
        | OutboundProtocolPlan::Wireguard(_)
        | OutboundProtocolPlan::VlessReverse(_)
        | OutboundProtocolPlan::NowhereEgress(_) => true,
        OutboundProtocolPlan::Vless(vless) => {
            secure_transport || !matches!(
                vless.user().encryption(),
                crate::VlessOutboundEncryptionPlan::None
            )
        }
        OutboundProtocolPlan::Vmess(vmess) => secure_transport || !vmess.cipher().is_plaintext(),
        OutboundProtocolPlan::Trojan(trojan) => secure_transport || trojan.shadowsocks().is_some(),
        OutboundProtocolPlan::Shadowsocks(ss) => {
            secure_transport || ss.method() != shadowsocks::ShadowsocksMethod::None
        }
        _ => secure_transport,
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
        let (proto_label, endpoint) = match ob.protocol() {
            OutboundProtocolPlan::Vless(vless)
                if matches!(
                    vless.user().encryption(),
                    crate::VlessOutboundEncryptionPlan::None
                ) =>
            {
                ("VLESS", vless.endpoint())
            }
            OutboundProtocolPlan::AnyTls(anytls) => ("AnyTLS", anytls.endpoint()),
            OutboundProtocolPlan::Trojan(trojan) if trojan.shadowsocks().is_none() => {
                ("trojan", trojan.endpoint())
            }
            OutboundProtocolPlan::Vmess(vmess) if vmess.cipher().is_plaintext() => {
                ("VMess", vmess.endpoint())
            }
            OutboundProtocolPlan::Shadowsocks(ss)
                if ss.method() == shadowsocks::ShadowsocksMethod::None =>
            {
                ("shadowsocks", ss.endpoint())
            }
            _ => continue,
        };
        let Some((addr, _)) = endpoint.network() else {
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
                "high severity: {proto_label} outbound has no encryption on its connection to this potentially public server; dial.detour protects the first hop only, while the final hop from the detour exit to the target remains unencrypted/unverified"
            )
        } else {
            format!(
                "high severity: {proto_label} outbound has no encryption on its connection to this potentially public server and its dial.detour (or a strategy group member) includes an unencrypted first hop; both first-hop and final-hop traffic are exposed in cleartext"
            )
        };
        warnings.push(ConfigWarning {
            path: format!("$.outbound[{idx}].server.address"),
            message: message.into(),
        });
    }
}
