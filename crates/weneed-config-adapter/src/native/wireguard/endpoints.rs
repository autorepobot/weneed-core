// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! `WireGuard` endpoint compilation (`parse_endpoints_prelim`, `finalize_endpoints`, post-group checks, and live peer CRUD).

use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::sync::Arc;

use serde_json::Value;
use weneed_routing_core::{DnsResolverId, Host, IpPrefix};

use super::dial::{
    DialFieldPresence, NativeWireguardDialPlan, WireguardBindSourceMode, WireguardDialExtContext,
    WireguardDialExtFlags, WireguardNetworkSelectionPlan, WireguardUdpNoisePlan,
    check_and_register_endpoint_listeners, check_dial_detour_physical_conflicts,
    convert_bind_source_mode, convert_network_selection, convert_udp_noise,
    parse_wireguard_dial_extensions, reject_wireguard_tcp_dial_fields,
};
use super::x25519::{decode_strict_base64_32, is_all_zero, validate_x25519_public_key};
use super::{
    WireguardDialConstraints, WireguardInclusiveRange, WireguardParseCtx,
    WireguardPeerEndpointPlan, WireguardPeerPlan, WireguardSecret32, WireguardSettingsPlan,
    WireguardTcpCongestion, parse_keepalive_value, parse_reserved, parse_wireguard_settings,
    wireguard_account_id,
};
use super::super::api::{ApiNullableUpdate, ApiUserCreateRequest, ApiUserPatchRequest};
use super::super::connection_policy::{NativeAccountControl, NativeConnectionPolicyPlan};
#[cfg(test)]
use super::super::connection_policy::PolicyReferences;
use super::super::dns::{
    DnsReferences, NativeDnsIpStrategy, NativeDnsPlan, NativeDnsResolverKind, parse_ip_strategy,
};
use super::super::rules;
#[cfg(test)]
use super::super::rules::RuleSets;
use super::super::tun::{self, NativeTunStack};
#[cfg(test)]
use super::super::tun::TunHostPlatform;
use super::super::{
    PhysicalListenerEntry, integer, invalid, merge_outbound_dial_options, missing, optional_bool,
    optional_name, optional_string, parse_outbound_dial_raw, required, required_string,
    take_object,
};
use crate::handler::{DirectDialSources, OutboundDialOptions};
use crate::json::JsonObject;
use crate::{ConfigError, ConfigWarning, OutboundHandlerPlan, OutboundProtocolPlan};

/// Compiled native `endpoints[type = "wireguard"]` plan.
#[derive(Clone, Debug)]
pub struct NativeWireguardEndpointPlan {
    pub tag: Box<str>,
    pub name: Option<Box<str>>,
    pub policy: Option<Box<str>>,
    pub dial: NativeWireguardDialPlan,
    pub settings: WireguardSettingsPlan,
}

impl NativeWireguardEndpointPlan {
    /// L3-to-L4 packet stack selected by `endpoints[type = "wireguard"].settings.stack`.
    #[must_use]
    pub const fn stack(&self) -> NativeTunStack {
        self.settings.stack
    }

    /// TCP congestion control algorithm selected by
    /// `endpoints[type = "wireguard"].settings.tcpCongestion`.
    #[must_use]
    pub const fn tcp_congestion(&self) -> WireguardTcpCongestion {
        self.settings.tcp_congestion
    }
}

/// Top-level compiled endpoint plan entry (`endpoints[]`).
#[derive(Clone, Debug)]
pub enum NativeEndpointPlan {
    Wireguard(Arc<NativeWireguardEndpointPlan>),
}

impl NativeEndpointPlan {
    #[must_use]
    pub fn tag(&self) -> &str {
        match self {
            Self::Wireguard(ep) => &ep.tag,
        }
    }

    #[must_use]
    pub fn name(&self) -> Option<&str> {
        match self {
            Self::Wireguard(ep) => ep.name.as_deref(),
        }
    }

    #[must_use]
    pub fn accept_inbound(&self) -> bool {
        match self {
            Self::Wireguard(ep) => ep.settings.accept_inbound,
        }
    }

    #[must_use]
    pub const fn wireguard(&self) -> &Arc<NativeWireguardEndpointPlan> {
        match self {
            Self::Wireguard(ep) => ep,
        }
    }
}

/// Parsed `endpoints[]` item held before `dns` and `outbound` compilation completes.
pub(in crate::native) struct PendingWireguardEndpoint {
    pub tag: Box<str>,
    pub name: Option<Box<str>>,
    pub policy: Option<Box<str>>,
    pub tag_path: String,
    pub endpoint_path: String,
    pub dial_resolver: Option<(Box<str>, String)>,
    pub local_sources: DirectDialSources,
    pub dial_flags: DialFieldPresence,
    pub local_dial_options: OutboundDialOptions,
    pub connect_timeout_secs: Option<u64>,
    pub ip_strategy: Option<NativeDnsIpStrategy>,
    pub reuse_addr: Option<bool>,
    pub override_android_vpn: Option<bool>,
    pub rx_buffer_bytes: Option<u64>,
    pub tx_buffer_bytes: Option<u64>,
    bind_source_mode: WireguardBindSourceMode,
    network_selection: Option<WireguardNetworkSelectionPlan>,
    udp_fragment: Option<bool>,
    udp_noise: Option<WireguardUdpNoisePlan>,
    prior_listeners: Vec<PhysicalListenerEntry>,
    pub settings: WireguardSettingsPlan,
}


/// Initial compiler for top-level `endpoints[]`: validates schema, global tag uniqueness vs `inbound`,
/// and UDP listener collisions before `dns` and `outbound` are parsed.
#[allow(
    clippy::too_many_lines,
    reason = "parses and pre-validates top-level WireGuard endpoints before DNS and outbound resolution"
)]
pub(in crate::native) fn parse_endpoints_prelim(
    values: Vec<Value>,
    inbound_tags: &HashSet<String>,
    listeners: &[PhysicalListenerEntry],
    ctx: &mut WireguardParseCtx<'_>,
) -> Result<Vec<PendingWireguardEndpoint>, ConfigError> {
    let WireguardParseCtx {
        rule_sets,
        policy_refs,
        startup_now_ms,
        tun_platform,
        default_udp_nat,
        warnings,
    } = ctx;
    let startup_now_ms = *startup_now_ms;
    let tun_platform = *tun_platform;
    let default_udp_nat = *default_udp_nat;
    let mut endpoint_tags = HashSet::new();
    let mut pending = Vec::with_capacity(values.len());
    for (index, value) in values.into_iter().enumerate() {
        let endpoint_path = format!("$.endpoints[{index}]");
        let mut obj = JsonObject::from_value(value, endpoint_path.clone())?;
        let tag_path = obj.field_path("tag");
        let tag = required_string(&mut obj, "tag")?;
        if inbound_tags.contains(&tag) || !endpoint_tags.insert(tag.clone()) {
            return Err(invalid(&tag_path, "duplicate tag"));
        }
        let name = optional_name(&mut obj)?;
        let kind_path = obj.field_path("type");
        let kind = required_string(&mut obj, "type")?;
        if kind != crate::creation::WIREGUARD {
            return Err(invalid(
                &kind_path,
                "unsupported endpoint type (expected \"wireguard\")",
            ));
        }
        let policy = policy_refs.link_optional(&mut obj)?;

        let mut dial_constraints = WireguardDialConstraints::default();
        let mut dial_resolver = None;
        let mut local_sources = DirectDialSources::default();
        let mut dial_flags = DialFieldPresence::default();
        let mut local_dial_options = OutboundDialOptions::default();
        let mut connect_timeout_secs = None;
        let mut ip_strategy = None;
        let mut reuse_addr = None;
        let mut override_android_vpn = None;
        let mut rx_buffer_bytes = None;
        let mut tx_buffer_bytes = None;
        let mut bind_source_mode = WireguardBindSourceMode::None;
        let mut network_selection = None;
        let mut udp_fragment = None;
        let mut udp_noise = None;

        if let Some(mut dial) = take_object(&mut obj, "dial")? {
            reject_wireguard_tcp_dial_fields(&dial)?;
            let has_detour = dial.get_exact("detour").is_some();
            dial_constraints.set(WireguardDialConstraints::HAS_DETOUR, has_detour);
            if has_detour {
                check_dial_detour_physical_conflicts(&dial)?;
            }
            let has_bind_address = dial.get_exact("bindAddress4").is_some()
                || dial.get_exact("bindAddress6").is_some();
            dial_constraints.set(WireguardDialConstraints::HAS_BIND_ADDRESS, has_bind_address);
            dial_constraints.set(
                WireguardDialConstraints::HAS_BIND_SOURCE_MODE,
                dial.get_exact("bindSourceMode").is_some(),
            );
            dial_constraints.set(
                WireguardDialConstraints::HAS_NETWORK_SELECTION,
                dial.get_exact("networkSelection").is_some(),
            );

            let dr_path = dial.field_path("domainResolver");
            if let Some(dr) = optional_string(&mut dial, "domainResolver")? {
                if dr.is_empty() {
                    return Err(invalid(&dr_path, "domainResolver tag cannot be empty"));
                }
                dial_resolver = Some((dr.into_boxed_str(), dr_path));
            }
            dial_flags = DialFieldPresence::from_json(&dial, true);
            ip_strategy = parse_ip_strategy(&mut dial)?;
            let v4_path = dial.field_path("bindAddress4");
            let local_bind_v4 = optional_string(&mut dial, "bindAddress4")?
                .map(|s| super::super::dns::peer::parse_bind_prefix(&s, true, &v4_path))
                .transpose()?;
            let v6_path = dial.field_path("bindAddress6");
            let local_bind_v6 = optional_string(&mut dial, "bindAddress6")?
                .map(|s| super::super::dns::peer::parse_bind_prefix(&s, false, &v6_path))
                .transpose()?;
            local_sources = DirectDialSources {
                ipv4: local_bind_v4.and_then(|prefix| match prefix.network() {
                    IpAddr::V4(v4) if prefix.prefix_len() == 32 => Some(v4),
                    _ => None,
                }),
                ipv6: local_bind_v6.and_then(|prefix| match prefix.network() {
                    IpAddr::V6(v6) if prefix.prefix_len() == 128 => Some(v6),
                    _ => None,
                }),
            };
            local_dial_options = parse_outbound_dial_raw(&mut dial, tun_platform, warnings)?;
            local_dial_options.bind_v4 = local_bind_v4;
            local_dial_options.bind_v6 = local_bind_v6;
            connect_timeout_secs =
                super::super::connection_policy::take_positive_timeout(&mut dial, "connectTimeoutSecs")?;
            reuse_addr = optional_bool(&mut dial, "reuseAddr")?;
            override_android_vpn = local_dial_options.override_android_vpn;
            let ext_ctx = WireguardDialExtContext {
                flags: WireguardDialExtFlags::default()
                    .with(
                        WireguardDialExtFlags::HAS_DETOUR,
                        dial_constraints.has(WireguardDialConstraints::HAS_DETOUR),
                    )
                    .with(
                        WireguardDialExtFlags::HAS_BIND_INTERFACE,
                        local_dial_options.bind_interface.is_some(),
                    )
                    .with(
                        WireguardDialExtFlags::HAS_BIND_ADDRESS,
                        dial_constraints.has(WireguardDialConstraints::HAS_BIND_ADDRESS),
                    )
                    .with(
                        WireguardDialExtFlags::HAS_NETNS,
                        local_dial_options.netns.is_some(),
                    )
                    .with(
                        WireguardDialExtFlags::HAS_ROUTING_TABLE,
                        dial_flags.has(DialFieldPresence::TABLE),
                    ),
                auto_detect_interface: local_dial_options.auto_detect_interface,
            };
            (bind_source_mode, network_selection, udp_fragment, udp_noise) =
                parse_wireguard_dial_extensions(&mut dial, ext_ctx, warnings)?;
            for (field, slot) in [
                ("rxBufferBytes", &mut rx_buffer_bytes),
                ("txBufferBytes", &mut tx_buffer_bytes),
            ] {
                let fp = dial.field_path(field);
                if let Some(val) = dial.take_exact(field) {
                    *slot = Some(integer(&fp, &val)?);
                }
            }
            dial.finish()?;
        }

        let settings_obj =
            take_object(&mut obj, "settings")?.ok_or_else(|| missing(&obj, "settings"))?;
        let settings = parse_wireguard_settings(
            settings_obj,
            dial_constraints,
            &mut WireguardParseCtx {
                rule_sets,
                policy_refs,
                startup_now_ms,
                tun_platform,
                default_udp_nat,
                warnings,
            },
        )?;
        obj.finish()?;

        local_dial_options.reuse_addr = reuse_addr;
        local_dial_options.rx_buffer_bytes = rx_buffer_bytes;
        local_dial_options.tx_buffer_bytes = tx_buffer_bytes;
        local_dial_options.ip_strategy = ip_strategy;
        local_dial_options.udp_fragment = udp_fragment;

        let prior_listeners = if index == 0 {
            listeners.to_vec()
        } else {
            Vec::new()
        };

        pending.push(PendingWireguardEndpoint {
            tag: tag.into_boxed_str(),
            name,
            policy,
            tag_path,
            endpoint_path,
            dial_resolver,
            local_sources,
            dial_flags,
            local_dial_options,
            connect_timeout_secs,
            ip_strategy,
            reuse_addr,
            override_android_vpn,
            rx_buffer_bytes,
            tx_buffer_bytes,
            bind_source_mode,
            network_selection,
            udp_fragment,
            udp_noise,
            prior_listeners,
            settings,
        });
    }
    Ok(pending)
}

/// Endpoint linker: validates endpoint tags vs `outbound`, links DNS resolvers, and inherits defaults.
#[allow(
    clippy::too_many_lines,
    reason = "finalizes endpoint tag checks, DNS links, detour default stripping, and merged WireGuard dial plans"
)]
pub(in crate::native) fn finalize_endpoints(
    mut pending: Vec<PendingWireguardEndpoint>,
    outbound_tags: &HashSet<&str>,
    dns_references: &mut DnsReferences,
    default_dial: &(Option<DnsResolverId>, DirectDialSources, OutboundDialOptions),
) -> Result<Vec<(NativeWireguardEndpointPlan, Option<u64>)>, ConfigError> {
    let mut all_listeners = pending
        .first_mut()
        .map_or_default(|ep| std::mem::take(&mut ep.prior_listeners));
    let mut out = Vec::with_capacity(pending.len());
    for mut ep in pending {
        if outbound_tags.contains(ep.tag.as_ref()) {
            return Err(invalid(&ep.tag_path, "duplicate tag"));
        }
        // When dial.detour is set and dial.domainResolver is omitted, skip inheriting
        // general.defaults.outbound.domainResolver so outer peer names resolve via detour.
        let domain_resolver = match ep.dial_resolver {
            Some((tag, path)) => Some(dns_references.link(&tag, &path)?),
            None if ep.dial_flags.has(DialFieldPresence::DETOUR) => None,
            None => default_dial.0,
        };
        if let Some(ref inner_tag) = ep.settings.domain_resolver_tag {
            let path = format!("{}.settings.domainResolver", ep.endpoint_path);
            ep.settings.domain_resolver_id = Some(dns_references.link(inner_tag, &path)?);
        }
        let has_listen = !ep.settings.listen.is_empty();
        let effective_defaults = if has_listen || ep.dial_flags.has(DialFieldPresence::DETOUR) {
            let mut stripped = default_dial.2.clone();
            if has_listen {
                stripped.detour = None;
                stripped.detour_path = None;
                stripped.detour_index = None;
                stripped.bind_v4 = None;
                stripped.bind_v6 = None;
                stripped.bind_source_mode = None;
                stripped.network_selection = None;
            }
            if ep.dial_flags.has(DialFieldPresence::DETOUR) {
                stripped.bind_interface = None;
                stripped.routing_mark = 0;
                stripped.routing_table = None;
                stripped.explicit_routing_table = false;
                stripped.netns = None;
                stripped.protect_path = None;
                stripped.auto_detect_interface = None;
                stripped.override_android_vpn = None;
                stripped.bind_v4 = None;
                stripped.bind_v6 = None;
                stripped.bind_source_mode = None;
                stripped.bind_address_no_port = None;
                stripped.reuse_addr = None;
                stripped.udp_fragment = None;
                stripped.network_selection = None;
                stripped.udp_noise = None;
                stripped.rx_buffer_bytes = None;
                stripped.tx_buffer_bytes = None;
            }
            (DirectDialSources::default(), stripped)
        } else {
            (default_dial.1, default_dial.2.clone())
        };
        let options = merge_outbound_dial_options(
            ep.local_dial_options,
            &effective_defaults.1,
            ep.dial_flags,
        );
        check_and_register_endpoint_listeners(
            &ep.settings,
            options.netns.as_deref(),
            &mut all_listeners,
            &ep.endpoint_path,
        )?;
        let bind_sources = DirectDialSources {
            ipv4: ep.local_sources.ipv4.or(effective_defaults.0.ipv4),
            ipv6: ep.local_sources.ipv6.or(effective_defaults.0.ipv6),
        };
        let bind_source_mode = if ep.dial_flags.has(DialFieldPresence::BIND_SOURCE_MODE) {
            ep.bind_source_mode
        } else {
            options
                .bind_source_mode
                .map_or(WireguardBindSourceMode::None, convert_bind_source_mode)
        };
        let network_selection = if ep.dial_flags.has(DialFieldPresence::NETWORK_SELECTION) {
            ep.network_selection
        } else {
            options
                .network_selection
                .as_ref()
                .map(convert_network_selection)
        };
        let udp_noise = if ep.dial_flags.has(DialFieldPresence::UDP_NOISE) {
            ep.udp_noise
        } else {
            options.udp_noise.as_ref().map(convert_udp_noise)
        };
        let plan = NativeWireguardEndpointPlan {
            tag: ep.tag,
            name: ep.name,
            policy: ep.policy,
            dial: NativeWireguardDialPlan {
                domain_resolver,
                ip_strategy: ep.ip_strategy.or(options.ip_strategy),
                bind_sources,
                connect_timeout_secs: ep.connect_timeout_secs,
                reuse_addr: ep.reuse_addr.or(options.reuse_addr),
                override_android_vpn: ep.override_android_vpn.or(options.override_android_vpn),
                rx_buffer_bytes: ep.rx_buffer_bytes.or(options.rx_buffer_bytes),
                tx_buffer_bytes: ep.tx_buffer_bytes.or(options.tx_buffer_bytes),
                bind_source_mode,
                network_selection,
                udp_fragment: ep.udp_fragment.or(options.udp_fragment),
                udp_noise,
                options,
            },
            settings: ep.settings,
        };
        out.push((plan, ep.connect_timeout_secs));
    }
    Ok(out)
}

fn outbound_reaches(
    start: usize,
    target: usize,
    outbounds: &[OutboundHandlerPlan],
    visited: &mut HashSet<usize>,
) -> bool {
    if start == target {
        return true;
    }
    if !visited.insert(start) {
        return false;
    }
    let Some(outbound) = outbounds.get(start) else {
        return false;
    };
    if let Some(detour) = outbound.dial_options().detour_index
        && outbound_reaches(detour, target, outbounds, visited)
    {
        return true;
    }
    match outbound.protocol() {
        OutboundProtocolPlan::Group(g) => {
            for &m in g.member_indices() {
                if outbound_reaches(m, target, outbounds, visited) {
                    return true;
                }
            }
            if let Some(fb) = g.fallback_outbound_index()
                && outbound_reaches(fb, target, outbounds, visited)
            {
                return true;
            }
            false
        }
        OutboundProtocolPlan::Hysteria2(hy2) => hy2
            .realm()
            .and_then(super::super::hysteria2::NativeHysteria2RealmPlan::detour_index)
            .is_some_and(|detour| outbound_reaches(detour, target, outbounds, visited)),
        _ => false,
    }
}

fn collect_reachable_wg_detour_targets(
    start: usize,
    outbounds: &[OutboundHandlerPlan],
    visited: &mut HashSet<usize>,
    out: &mut Vec<usize>,
) {
    if !visited.insert(start) {
        return;
    }
    let Some(outbound) = outbounds.get(start) else {
        return;
    };
    if matches!(outbound.protocol(), OutboundProtocolPlan::Wireguard(_)) {
        out.push(start);
    }
    if let Some(detour) = outbound.dial_options().detour_index {
        collect_reachable_wg_detour_targets(detour, outbounds, visited, out);
    }
    match outbound.protocol() {
        OutboundProtocolPlan::Group(g) => {
            for &m in g.member_indices() {
                collect_reachable_wg_detour_targets(m, outbounds, visited, out);
            }
            if let Some(fb) = g.fallback_outbound_index() {
                collect_reachable_wg_detour_targets(fb, outbounds, visited, out);
            }
        }
        OutboundProtocolPlan::Hysteria2(hy2) => {
            if let Some(detour) = hy2
                .realm()
                .and_then(super::super::hysteria2::NativeHysteria2RealmPlan::detour_index)
            {
                collect_reachable_wg_detour_targets(detour, outbounds, visited, out);
            }
        }
        _ => {}
    }
}

fn resolver_reaches_outbound(
    resolver_idx: usize,
    target_outbound_idx: usize,
    dns: &NativeDnsPlan,
    outbounds: &[OutboundHandlerPlan],
    visited_resolvers: &mut HashSet<usize>,
) -> bool {
    if !visited_resolvers.insert(resolver_idx) {
        return false;
    }
    let kind = dns.resolver(resolver_idx);
    if let Some(srv) = kind.server() {
        if let Some(detour) = srv.detour_index {
            let mut visited_out = HashSet::new();
            if outbound_reaches(detour, target_outbound_idx, outbounds, &mut visited_out) {
                return true;
            }
        }
        if let Some(boot) = srv.bootstrap
            && resolver_reaches_outbound(
                boot.index(),
                target_outbound_idx,
                dns,
                outbounds,
                visited_resolvers,
            )
        {
            return true;
        }
    }
    if let Some(ech) = kind.ech_domain_resolver()
        && resolver_reaches_outbound(
            ech.index(),
            target_outbound_idx,
            dns,
            outbounds,
            visited_resolvers,
        )
    {
        return true;
    }
    if let NativeDnsResolverKind::Group(g) = kind {
        for &m in g.members() {
            if resolver_reaches_outbound(
                m.index(),
                target_outbound_idx,
                dns,
                outbounds,
                visited_resolvers,
            ) {
                return true;
            }
        }
    }
    false
}

fn inner_resolver_has_unbootstrapped_loop(
    resolver_idx: usize,
    wg_out_idx: usize,
    dns: &NativeDnsPlan,
    outbounds: &[OutboundHandlerPlan],
    visited: &mut HashSet<usize>,
) -> bool {
    if !visited.insert(resolver_idx) {
        return false;
    }
    let kind = dns.resolver(resolver_idx);
    if let Some(srv) = kind.server() {
        let reaches_self = srv.detour_index.is_some_and(|detour| {
            let mut vo = HashSet::new();
            outbound_reaches(detour, wg_out_idx, outbounds, &mut vo)
        });
        if reaches_self && matches!(srv.address, crate::AddressPlan::Domain(_)) {
            match srv.bootstrap {
                Some(boot) => {
                    let mut vr = HashSet::new();
                    if resolver_reaches_outbound(boot.index(), wg_out_idx, dns, outbounds, &mut vr)
                    {
                        return true;
                    }
                }
                None => return true,
            }
        }
        if let Some(ech) = kind.ech_domain_resolver()
            && inner_resolver_has_unbootstrapped_loop(ech.index(), wg_out_idx, dns, outbounds, visited)
        {
            return true;
        }
    }
    if let NativeDnsResolverKind::Group(g) = kind {
        for &m in g.members() {
            if inner_resolver_has_unbootstrapped_loop(
                m.index(),
                wg_out_idx,
                dns,
                outbounds,
                visited,
            ) {
                return true;
            }
        }
    }
    false
}

fn detour_reaches_non_direct(
    start: usize,
    outbounds: &[OutboundHandlerPlan],
    visited: &mut HashSet<usize>,
) -> bool {
    if !visited.insert(start) {
        return false;
    }
    let Some(outbound) = outbounds.get(start) else {
        return false;
    };
    match outbound.protocol() {
        OutboundProtocolPlan::Freedom(_) => outbound
            .dial_options()
            .detour_index
            .is_some_and(|detour| detour_reaches_non_direct(detour, outbounds, visited)),
        OutboundProtocolPlan::Group(g) => {
            g.member_indices()
                .iter()
                .any(|&m| detour_reaches_non_direct(m, outbounds, visited))
                || g.fallback_outbound_index()
                    .is_some_and(|fb| detour_reaches_non_direct(fb, outbounds, visited))
        }
        _ => true,
    }
}

/// Emits a gentle startup warning when a `WireGuard` endpoint omits `settings.mtu`
/// (defaulting to `1408`) while `dial.detour` reaches any non-`direct` outbound.
pub(in crate::native) fn warn_wireguard_detour_default_mtu(
    outbounds: &[OutboundHandlerPlan],
    warnings: &mut Vec<ConfigWarning>,
) {
    let mut ep_idx = 0usize;
    for outbound in outbounds {
        let OutboundProtocolPlan::Wireguard(wg) = outbound.protocol() else {
            continue;
        };
        let current_ep_idx = ep_idx;
        ep_idx += 1;
        if wg.settings.mtu_explicit {
            continue;
        }
        let Some(detour_idx) = wg.dial.options.detour_index else {
            continue;
        };
        let mut visited = HashSet::new();
        if detour_reaches_non_direct(detour_idx, outbounds, &mut visited) {
            warnings.push(ConfigWarning {
                path: format!("$.endpoints[{current_ep_idx}].settings.mtu"),
                message: "WireGuard settings.mtu is omitted with a non-direct dial.detour and defaults to 1408; consider setting explicit mtu: 1280 to avoid outer fragmentation or QUIC Datagram truncation".into(),
            });
        }
    }
}

/// Validates resolved `WireGuard` endpoint `dial.detour` UDP capabilities, WG-in-WG MTU constraints,
/// and outer bootstrap DNS vs inner tunnel DNS decoupling.
pub(in crate::native) fn validate_endpoints_post_groups(
    endpoints: &[NativeEndpointPlan],
    outbounds: &[OutboundHandlerPlan],
    dns: &NativeDnsPlan,
) -> Result<(), ConfigError> {
    let ep_tag_to_out_idx: HashMap<&str, usize> = outbounds
        .iter()
        .enumerate()
        .filter_map(|(idx, ob)| match ob.protocol() {
            OutboundProtocolPlan::Wireguard(_) => Some((ob.tag(), idx)),
            _ => None,
        })
        .collect();

    for (ep_idx, ep_entry) in endpoints.iter().enumerate() {
        let ep = ep_entry.wireguard();
        let Some(&out_idx) = ep_tag_to_out_idx.get(ep.tag.as_ref()) else {
            return Err(invalid(
                format!("$.endpoints[{ep_idx}]"),
                "WireGuard endpoint missing projected outbound entry",
            ));
        };

        // 1. dial.detour UDP support + WG-in-WG nested MTU invariant.
        if let Some(detour_idx) = ep.dial.options.detour_index {
            let dpath = ep
                .dial
                .options
                .detour_path
                .clone()
                .unwrap_or_else(|| format!("$.endpoints[{ep_idx}].dial.detour"));
            if !super::super::group::outbound_supports_udp(detour_idx, outbounds) {
                return Err(invalid(
                    &dpath,
                    "WireGuard dial.detour target outbound must support UDP",
                ));
            }
            let mut visited = HashSet::new();
            let mut nested_wg = Vec::new();
            collect_reachable_wg_detour_targets(detour_idx, outbounds, &mut visited, &mut nested_wg);
            let inner_s4 = usize::from(ep.settings.amnezia.paddings.transport_bytes);
            let required_outer_mtu = ((ep.settings.mtu + 15) & !15)
                .saturating_add(80)
                .saturating_add(inner_s4);
            for outer_idx in nested_wg {
                if let Some(OutboundProtocolPlan::Wireguard(outer_wg)) =
                    outbounds.get(outer_idx).map(OutboundHandlerPlan::protocol)
                    && required_outer_mtu > outer_wg.settings.mtu
                {
                    return Err(invalid(
                        format!("$.endpoints[{ep_idx}].settings.mtu"),
                        "WG-in-WG nested MTU exceeds outer WireGuard MTU capacity (requires round_up(innerMtu, 16) + 80 + S4 <= outerMtu)",
                    ));
                }
            }
        }

        // 2. Outer dial.domainResolver bootstrap cycle check (must never resolve via self).
        let has_domain_peer = ep.settings.peers.iter().any(|p| {
            p.endpoint
                .as_ref()
                .is_some_and(|peer_ep| matches!(peer_ep.address, Host::Domain(_)))
        });
        if let Some(res_id) = ep.dial.domain_resolver {
            let mut visited = HashSet::new();
            if resolver_reaches_outbound(res_id.index(), out_idx, dns, outbounds, &mut visited) {
                return Err(invalid(
                    format!("$.endpoints[{ep_idx}].dial.domainResolver"),
                    "WireGuard dial.domainResolver cannot depend on this WireGuard endpoint (bootstrap cycle)",
                ));
            }
        } else if has_domain_peer
            && dns.rules().is_empty()
            && let Some(final_idx) = dns.final_index()
        {
            let mut visited = HashSet::new();
            if resolver_reaches_outbound(final_idx, out_idx, dns, outbounds, &mut visited) {
                return Err(invalid(
                    format!("$.endpoints[{ep_idx}].dial"),
                    "WireGuard has domain peer endpoints and dns.final routes through this endpoint; configure an independent dial.domainResolver",
                ));
            }
        }

        // 3. Inner settings.domainResolver cycle check (literal IP over self is valid; unbootstrapped domain over self fails).
        if let Some(res_id) = ep.settings.domain_resolver_id {
            let mut visited = HashSet::new();
            if inner_resolver_has_unbootstrapped_loop(
                res_id.index(),
                out_idx,
                dns,
                outbounds,
                &mut visited,
            ) {
                return Err(invalid(
                    format!("$.endpoints[{ep_idx}].settings.domainResolver"),
                    "WireGuard settings.domainResolver routes domain upstream over this WireGuard endpoint without external bootstrap (DNS cycle)",
                ));
            }
        }
    }
    Ok(())
}

/// Validates live `POST` peer creation for a `WireGuard` endpoint (`general.api`).
///
/// # Errors
/// Returns a client-safe validation message on invalid/duplicate keys, CIDR collisions, or policy errors.
#[allow(
    clippy::too_many_lines,
    reason = "validates all live WireGuard peer creation fields, key invariants, CIDR collisions, and account control"
)]
pub fn validate_wireguard_live_peer_create(
    req: &ApiUserCreateRequest,
    ep: &NativeWireguardEndpointPlan,
    existing_peers: &[WireguardPeerPlan],
    connection_policy: &NativeConnectionPolicyPlan,
) -> Result<(WireguardPeerPlan, Vec<String>), String> {
    let mut warnings = Vec::new();
    let raw_pk = req
        .public_key
        .as_deref()
        .ok_or_else(|| "missing required field 'publicKey'".to_owned())?;
    if raw_pk.is_empty() {
        return Err("field 'publicKey' must be non-empty".to_owned());
    }
    let public_key = decode_strict_base64_32(raw_pk, "publicKey", "WireGuard peer publicKey")
        .map_err(|e| e.to_string())?;
    validate_x25519_public_key(&public_key).map_err(str::to_owned)?;
    if public_key == ep.settings.local_public_key {
        return Err("WireGuard peer publicKey cannot match local endpoint publicKey".to_owned());
    }
    if existing_peers.iter().any(|p| p.public_key == public_key) {
        return Err("duplicate WireGuard peer publicKey on endpoint".to_owned());
    }

    let (preshared_key, has_preshared_key) = match req.pre_shared_key.as_deref() {
        None => (WireguardSecret32::from_bytes([0; 32]), false),
        Some(raw) => {
            if raw.is_empty() {
                return Err("field 'preSharedKey' cannot be empty".to_owned());
            }
            let bytes = decode_strict_base64_32(
                raw,
                "preSharedKey",
                "WireGuard peer preSharedKey",
            )
            .map_err(|e| e.to_string())?;
            if is_all_zero(&bytes) {
                return Err("WireGuard peer preSharedKey cannot be all zeros".to_owned());
            }
            (WireguardSecret32::from_bytes(bytes), true)
        }
    };

    let endpoint = if let Some(val) = req.endpoint.as_ref() {
        Some(parse_live_peer_endpoint(val)?)
    } else {
        if !ep.settings.accept_inbound
            || ep.dial.options.detour_index.is_some()
            || ep.settings.listen.is_empty()
        {
            return Err(
                "WireGuard peer.endpoint is required unless acceptInbound is true and listen is configured without dial.detour"
                    .to_owned(),
            );
        }
        None
    };

    let raw_allowed = req
        .allowed_ips
        .as_deref()
        .ok_or_else(|| "missing required field 'allowedIps'".to_owned())?;
    let allowed_ips = parse_live_allowed_ips(raw_allowed, existing_peers, None)?;

    let persistent_keepalive_secs = match req.persistent_keepalive_secs.as_ref() {
        None => WireguardInclusiveRange::single(0),
        Some(v) => parse_keepalive_value(v.clone(), "persistentKeepaliveSecs")
            .map_err(|e| e.to_string())?,
    };
    if ep.dial.options.detour_index.is_some()
        && ep.settings.accept_inbound
        && persistent_keepalive_secs.is_fixed(0)
    {
        warnings.push(
            "Site-to-Site / acceptInbound WireGuard over dial.detour should set non-zero persistentKeepaliveSecs"
                .to_owned(),
        );
    }

    let reserved = match req.reserved.as_ref() {
        None => [0, 0, 0],
        Some(v) => parse_reserved(v.clone(), "reserved").map_err(|e| e.to_string())?,
    };
    if reserved != [0, 0, 0] && ep.settings.amnezia.mutates_wire_headers() {
        return Err(
            "non-zero WireGuard WARP reserved bytes cannot coexist with AmneziaWG server wire header options"
                .to_owned(),
        );
    }

    if let (Some(nb), Some(exp)) = (req.not_before_unix_ms, req.expires_at_unix_ms)
        && exp <= nb
    {
        return Err("account expiresAt must be strictly after notBefore".to_owned());
    }
    if let Some(ref pol) = req.policy
        && (pol.is_empty() || connection_policy.profile(pol).is_none())
    {
        return Err(format!("unknown connectionPolicy profile '{pol}'"));
    }

    let mut control = NativeAccountControl {
        enabled: req.enabled,
        not_before_unix_ms: req.not_before_unix_ms,
        expires_at_unix_ms: req.expires_at_unix_ms,
        policy: req.policy.as_deref().map(Into::into),
    };
    if !ep.settings.accept_inbound
        && (!req.enabled
            || req.not_before_unix_ms.is_some()
            || req.expires_at_unix_ms.is_some()
            || req.policy.is_some())
    {
        warnings.push(
            "WireGuard peer policy/enabled/notBefore/expiresAt are ignored when acceptInbound is false"
                .to_owned(),
        );
        control = NativeAccountControl::default();
    }

    let name = req.name.as_deref().unwrap_or_default().into();
    let account_id = wireguard_account_id(&public_key);

    Ok((
        WireguardPeerPlan {
            public_key,
            preshared_key,
            has_preshared_key,
            endpoint,
            allowed_ips,
            persistent_keepalive_secs,
            reserved,
            name,
            account_id,
            control,
        },
        warnings,
    ))
}

/// Validates live `PATCH`/`PUT` peer updates for a `WireGuard` endpoint (`general.api`).
///
/// # Errors
/// Returns a client-safe validation message on invalid fields, CIDR collisions, or policy errors.
#[allow(
    clippy::too_many_lines,
    reason = "validates all live WireGuard peer patch updates, CIDR collisions, and account control transitions"
)]
pub fn validate_wireguard_live_peer_patch(
    req: &ApiUserPatchRequest,
    ep: &NativeWireguardEndpointPlan,
    current_idx: usize,
    existing_peers: &[WireguardPeerPlan],
    connection_policy: &NativeConnectionPolicyPlan,
) -> Result<(WireguardPeerPlan, Vec<String>), String> {
    let mut warnings = Vec::new();
    let mut updated = existing_peers
        .get(current_idx)
        .ok_or_else(|| "WireGuard peer index out of bounds".to_owned())?
        .clone();

    if let Some(raw_pk) = req.public_key.as_deref() {
        let decoded = decode_strict_base64_32(raw_pk, "publicKey", "WireGuard peer publicKey")
            .map_err(|e| e.to_string())?;
        if decoded != updated.public_key {
            return Err(
                "WireGuard peer publicKey is immutable; delete and recreate peer instead"
                    .to_owned(),
            );
        }
    }

    match &req.pre_shared_key {
        ApiNullableUpdate::Omitted => {}
        ApiNullableUpdate::Clear => {
            updated.preshared_key = WireguardSecret32::from_bytes([0; 32]);
            updated.has_preshared_key = false;
        }
        ApiNullableUpdate::Set(raw) => {
            let bytes = decode_strict_base64_32(
                raw,
                "preSharedKey",
                "WireGuard peer preSharedKey",
            )
            .map_err(|e| e.to_string())?;
            if is_all_zero(&bytes) {
                return Err("WireGuard peer preSharedKey cannot be all zeros".to_owned());
            }
            updated.preshared_key = WireguardSecret32::from_bytes(bytes);
            updated.has_preshared_key = true;
        }
    }

    match &req.endpoint {
        ApiNullableUpdate::Omitted => {}
        ApiNullableUpdate::Clear => {
            if !ep.settings.accept_inbound
                || ep.dial.options.detour_index.is_some()
                || ep.settings.listen.is_empty()
            {
                return Err(
                    "WireGuard peer.endpoint cannot be cleared unless acceptInbound is true and listen is configured without dial.detour"
                        .to_owned(),
                );
            }
            updated.endpoint = None;
        }
        ApiNullableUpdate::Set(val) => {
            updated.endpoint = Some(parse_live_peer_endpoint(val)?);
        }
    }

    if let Some(raw_allowed) = req.allowed_ips.as_deref() {
        updated.allowed_ips = parse_live_allowed_ips(raw_allowed, existing_peers, Some(current_idx))?;
    }

    if let Some(ka) = req.persistent_keepalive_secs.as_ref() {
        updated.persistent_keepalive_secs =
            parse_keepalive_value(ka.clone(), "persistentKeepaliveSecs")
                .map_err(|e| e.to_string())?;
    }

    if let Some(res) = req.reserved.as_ref() {
        let parsed = parse_reserved(res.clone(), "reserved").map_err(|e| e.to_string())?;
        if parsed != [0, 0, 0] && ep.settings.amnezia.mutates_wire_headers() {
            return Err(
                "non-zero WireGuard WARP reserved bytes cannot coexist with AmneziaWG server wire header options"
                    .to_owned(),
            );
        }
        updated.reserved = parsed;
    }

    if let Some(ref name) = req.name {
        updated.name = name.as_str().into();
    }

    let mut next_control = updated.control.clone();
    if let Some(enabled) = req.enabled {
        next_control.enabled = enabled;
    }
    match req.not_before_unix_ms {
        ApiNullableUpdate::Omitted => {}
        ApiNullableUpdate::Clear => next_control.not_before_unix_ms = None,
        ApiNullableUpdate::Set(ts) => next_control.not_before_unix_ms = Some(ts),
    }
    match req.expires_at_unix_ms {
        ApiNullableUpdate::Omitted => {}
        ApiNullableUpdate::Clear => next_control.expires_at_unix_ms = None,
        ApiNullableUpdate::Set(ts) => next_control.expires_at_unix_ms = Some(ts),
    }
    match &req.policy {
        ApiNullableUpdate::Omitted => {}
        ApiNullableUpdate::Clear => next_control.policy = None,
        ApiNullableUpdate::Set(pol) => {
            if connection_policy.profile(pol).is_none() {
                return Err(format!("unknown connectionPolicy profile '{pol}'"));
            }
            next_control.policy = Some(pol.as_str().into());
        }
    }
    if let (Some(nb), Some(exp)) = (
        next_control.not_before_unix_ms,
        next_control.expires_at_unix_ms,
    ) && exp <= nb
    {
        return Err("account expiresAt must be strictly after notBefore".to_owned());
    }
    if !ep.settings.accept_inbound
        && (req.enabled.is_some()
            || !matches!(req.not_before_unix_ms, ApiNullableUpdate::Omitted)
            || !matches!(req.expires_at_unix_ms, ApiNullableUpdate::Omitted)
            || !matches!(req.policy, ApiNullableUpdate::Omitted))
    {
        warnings.push(
            "WireGuard peer policy/enabled/notBefore/expiresAt are ignored when acceptInbound is false"
                .to_owned(),
        );
    } else {
        updated.control = next_control;
    }

    Ok((updated, warnings))
}

fn parse_live_peer_endpoint(val: &Value) -> Result<WireguardPeerEndpointPlan, String> {
    let mut obj = JsonObject::from_value(val.clone(), "endpoint".to_owned())
        .map_err(|e| e.to_string())?;
    let addr_path = obj.field_path("address");
    let addr_raw = required_string(&mut obj, "address").map_err(|e| e.to_string())?;
    let address = rules::host(&addr_raw, &addr_path).map_err(|e| e.to_string())?;
    let port_path = obj.field_path("port");
    let port = rules::port(
        &required(&mut obj, "port").map_err(|e| e.to_string())?,
        &port_path,
    )
    .map_err(|e| e.to_string())?;
    obj.finish().map_err(|e| e.to_string())?;
    Ok(WireguardPeerEndpointPlan { address, port })
}

pub(super) fn parse_live_allowed_ips(
    raw_allowed: &[String],
    existing_peers: &[WireguardPeerPlan],
    skip_idx: Option<usize>,
) -> Result<Box<[IpPrefix]>, String> {
    if raw_allowed.is_empty() {
        return Err("WireGuard peer allowedIps must be a non-empty array".to_owned());
    }
    let mut existing_cidrs: HashSet<IpPrefix> = HashSet::new();
    for (idx, peer) in existing_peers.iter().enumerate() {
        if Some(idx) == skip_idx {
            continue;
        }
        existing_cidrs.extend(peer.allowed_ips.iter().copied());
    }
    let mut local = HashSet::new();
    let mut out = Vec::with_capacity(raw_allowed.len());
    for (i, raw) in raw_allowed.iter().enumerate() {
        let cidr = tun::parse_cidr_string(raw, &format!("allowedIps[{i}]"))
            .map_err(|e| e.to_string())?;
        if local.insert(cidr) {
            if existing_cidrs.contains(&cidr) {
                return Err(
                    "duplicate normalized WireGuard allowedIps CIDR across distinct peers on endpoint"
                        .to_owned(),
                );
            }
            out.push(cidr);
        }
    }
    Ok(out.into_boxed_slice())
}

#[cfg(test)]
#[derive(Clone, Debug)]
pub struct StandaloneWireguardEndpointPlan {
    pub settings: WireguardSettingsPlan,
}

/// Parses one raw JSON `endpoints[]` entry standalone (unit tests).
#[cfg(test)]
pub(in crate::native) fn parse_wireguard_endpoint_standalone(
    raw: Value,
    index: usize,
    rule_sets: &mut RuleSets,
    policy_refs: &mut PolicyReferences,
    warnings: &mut Vec<ConfigWarning>,
) -> Result<StandaloneWireguardEndpointPlan, ConfigError> {
    let path = format!("$.endpoints[{index}]");
    let mut obj = JsonObject::from_value(raw, path)?;
    let _tag = required_string(&mut obj, "tag")?;
    let _name = optional_string(&mut obj, "name")?;
    let kind_path = obj.field_path("type");
    let kind = required_string(&mut obj, "type")?;
    if kind != "wireguard" {
        return Err(invalid(&kind_path, "unsupported endpoint type (expected \"wireguard\")"));
    }
    let _policy = policy_refs.link_optional(&mut obj)?;

    let tun_platform = TunHostPlatform::current();
    let mut dial_constraints = WireguardDialConstraints::default();
    if let Some(mut dial) = take_object(&mut obj, "dial")? {
        reject_wireguard_tcp_dial_fields(&dial)?;
        let has_detour = dial.get_exact("detour").is_some();
        dial_constraints.set(WireguardDialConstraints::HAS_DETOUR, has_detour);
        if has_detour {
            check_dial_detour_physical_conflicts(&dial)?;
        }
        let has_bind_address =
            dial.get_exact("bindAddress4").is_some() || dial.get_exact("bindAddress6").is_some();
        dial_constraints.set(WireguardDialConstraints::HAS_BIND_ADDRESS, has_bind_address);
        dial_constraints.set(
            WireguardDialConstraints::HAS_BIND_SOURCE_MODE,
            dial.get_exact("bindSourceMode").is_some(),
        );
        dial_constraints.set(
            WireguardDialConstraints::HAS_NETWORK_SELECTION,
            dial.get_exact("networkSelection").is_some(),
        );
        let has_routing_table = dial.get_exact("routingTable").is_some();
        let has_bind_interface = dial.get_exact("bindInterface").is_some();
        let has_netns = dial.get_exact("netns").is_some();
        let local_dial_options = parse_outbound_dial_raw(&mut dial, tun_platform, warnings)?;
        let override_path = dial.field_path("overrideAndroidVpn");
        if optional_bool(&mut dial, "overrideAndroidVpn")? == Some(true)
            && (tun_platform != TunHostPlatform::Android
                || local_dial_options.auto_detect_interface != Some(true))
        {
            warnings.push(ConfigWarning {
                path: override_path,
                message: "dial.overrideAndroidVpn is ignored outside Android or without active autoDetectInterface".into(),
            });
        }
        let ext_ctx = WireguardDialExtContext {
            flags: WireguardDialExtFlags::default()
                .with(WireguardDialExtFlags::HAS_DETOUR, has_detour)
                .with(WireguardDialExtFlags::HAS_BIND_INTERFACE, has_bind_interface)
                .with(WireguardDialExtFlags::HAS_BIND_ADDRESS, has_bind_address)
                .with(WireguardDialExtFlags::HAS_NETNS, has_netns)
                .with(WireguardDialExtFlags::HAS_ROUTING_TABLE, has_routing_table),
            auto_detect_interface: local_dial_options.auto_detect_interface,
        };
        let _ = parse_wireguard_dial_extensions(&mut dial, ext_ctx, warnings)?;
        for known in [
            "domainResolver",
            "ipStrategy",
            "bindAddress4",
            "bindAddress6",
            "reuseAddr",
            "rxBufferBytes",
            "txBufferBytes",
            "connectTimeoutSecs",
        ] {
            let _ = dial.take_exact(known);
        }
        dial.finish()?;
    }

    let settings_obj = take_object(&mut obj, "settings")?
        .ok_or_else(|| missing(&obj, "settings"))?;
    let startup_now_ms = super::super::connection_policy::current_system_unix_ms();
    let settings = parse_wireguard_settings(
        settings_obj,
        dial_constraints,
        &mut WireguardParseCtx {
            rule_sets,
            policy_refs,
            startup_now_ms,
            tun_platform,
            default_udp_nat: None,
            warnings,
        },
    )?;
    obj.finish()?;

    Ok(StandaloneWireguardEndpointPlan {
        settings,
    })
}

