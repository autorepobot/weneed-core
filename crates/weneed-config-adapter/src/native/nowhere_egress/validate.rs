// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Cross-reference binding, TLS carrier gating, and forward-route isolation
//! for `protocol: "nowhereEgress"` Portal outbounds and Egress inbounds.

use std::collections::{HashMap, HashSet};

use weneed_routing_core::{InboundProtocol, NativeRouteAction, NativeRouteRule};

use crate::{
    ConfigError, ConfigWarning, InboundHandlerPlan, InboundProtocolPlan, OutboundHandlerPlan,
    OutboundProtocolPlan, RoutingPlan,
};

use super::super::api::NativeApiPlan;
use super::super::certificates::{NativeCertificateProviderKind, NativeCertificateProviderPlan};
use super::super::invalid;
use super::super::nowhere::NowhereCarrier;
use super::super::ntp::NativeNtpPlan;
use super::super::rules::remote::NativeRuleRuntimePlan;
use super::identity;

pub(in crate::native) struct NowhereEgressValidationContext<'a> {
    pub(in crate::native) peer_inputs: &'a identity::Inputs,
    pub(in crate::native) outbound_digests: &'a HashMap<String, Vec<u8>>,
    pub(in crate::native) routing: Option<&'a RoutingPlan>,
    pub(in crate::native) dns: &'a super::super::dns::NativeDnsPlan,
    pub(in crate::native) ntp: &'a NativeNtpPlan,
    pub(in crate::native) api: &'a NativeApiPlan,
    pub(in crate::native) certificates: &'a [NativeCertificateProviderPlan],
    pub(in crate::native) rule_sets: Option<&'a NativeRuleRuntimePlan>,
}

struct ResolvedEgressBindings {
    bound_outbounds: HashMap<usize, usize>,
    bound_outbound_tags: HashMap<String, usize>,
    egress_indices: Vec<usize>,
}

pub(in crate::native) fn finalize_and_validate(
    inbounds: &mut [InboundHandlerPlan],
    outbounds: &mut [OutboundHandlerPlan],
    ctx: &NowhereEgressValidationContext<'_>,
    warnings: &mut Vec<ConfigWarning>,
) -> Result<(), ConfigError> {
    let ResolvedEgressBindings {
        bound_outbounds,
        bound_outbound_tags,
        egress_indices,
    } = resolve_egress_inbounds(inbounds, outbounds, ctx.peer_inputs, ctx.outbound_digests)?;

    if !bound_outbounds.is_empty() {
        enforce_bound_outbound_isolation(
            inbounds,
            outbounds,
            &bound_outbounds,
            &bound_outbound_tags,
            ctx,
        )?;
    }

    warn_unfiltered_direct_reachability(inbounds, outbounds, &egress_indices, ctx.routing, warnings);
    resolve_portal_outbounds(inbounds, outbounds, ctx.peer_inputs)?;
    Ok(())
}

fn resolve_egress_inbounds(
    inbounds: &mut [InboundHandlerPlan],
    outbounds: &[OutboundHandlerPlan],
    peer_inputs: &identity::Inputs,
    outbound_digests: &HashMap<String, Vec<u8>>,
) -> Result<ResolvedEgressBindings, ConfigError> {
    let mut bound_outbounds: HashMap<usize, usize> = HashMap::new();
    let mut bound_outbound_tags: HashMap<String, usize> = HashMap::new();
    let mut egress_indices = Vec::new();

    for in_idx in 0..inbounds.len() {
        let Some(eg) = inbounds
            .get(in_idx)
            .and_then(InboundHandlerPlan::nowhere_egress)
        else {
            continue;
        };
        let out_tag = eg.outbound_tag.clone();
        let out_path = eg.outbound_path.clone();
        let detour_tag = eg.detour_tag.clone();
        let detour_path = eg.detour_path.clone();
        let explicit_pool_max_path = eg.explicit_tls_pool_max_path.clone();
        let explicit_standby_ttl_path = eg.explicit_tls_standby_ttl_path.clone();

        let Some(out_idx) = outbounds.iter().position(|o| o.tag() == out_tag.as_ref()) else {
            return Err(invalid(&out_path, "nowhereEgress outbound tag does not exist"));
        };
        let Some(OutboundProtocolPlan::Nowhere(nw_out)) =
            outbounds.get(out_idx).map(OutboundHandlerPlan::protocol)
        else {
            return Err(invalid(
                &out_path,
                "nowhereEgress outbound must reference a nowhere outbound",
            ));
        };
        if bound_outbounds.insert(out_idx, in_idx).is_some() {
            return Err(invalid(
                &out_path,
                "nowhere outbound is already bound by another nowhereEgress inbound",
            ));
        }
        if nw_out.carrier() == NowhereCarrier::Quic {
            if let Some(path) = explicit_pool_max_path {
                return Err(invalid(
                    path,
                    "tlsPoolMax is only allowed when bound nowhere outbound uses carrier \"tls\"",
                ));
            }
            if let Some(path) = explicit_standby_ttl_path {
                return Err(invalid(
                    path,
                    "tlsStandbyTtlSecs is only allowed when bound nowhere outbound uses carrier \"tls\"",
                ));
            }
        }
        let nw_udp_relay = nw_out.udp_relay();
        bound_outbound_tags.insert(out_tag.as_ref().to_owned(), out_idx);

        let detour_idx = resolve_egress_detour(inbounds, in_idx, detour_tag.as_deref(), detour_path.as_deref())?;

        if let Some(eg_mut) = inbounds
            .get_mut(in_idx)
            .and_then(InboundHandlerPlan::nowhere_egress_mut)
        {
            let physical = outbound_digests.get(&*out_tag).ok_or_else(|| {
                invalid(&out_path, "nowhereEgress peer identity unavailable")
            })?;
            eg_mut.peer = peer_inputs.egress(&out_tag, physical);
            eg_mut.outbound_index = out_idx;
            eg_mut.detour_inbound_index = detour_idx;
            if !nw_udp_relay {
                eg_mut.udp_nat = crate::NativeTunUdpNatPlan::default();
            }
        }
        egress_indices.push(in_idx);
    }

    Ok(ResolvedEgressBindings {
        bound_outbounds,
        bound_outbound_tags,
        egress_indices,
    })
}

fn resolve_egress_detour(
    inbounds: &[InboundHandlerPlan],
    in_idx: usize,
    detour_tag: Option<&str>,
    detour_path: Option<&str>,
) -> Result<Option<usize>, ConfigError> {
    let Some(dtag) = detour_tag else {
        return Ok(None);
    };
    let dpath = detour_path.unwrap_or("$.inbound");
    let Some(target_idx) = inbounds.iter().position(|h| h.tag() == dtag) else {
        return Err(invalid(dpath, "nowhereEgress detour inbound tag does not exist"));
    };
    if target_idx == in_idx {
        return Err(invalid(dpath, "nowhereEgress detour cannot reference itself"));
    }
    if inbounds.get(target_idx).is_none_or(|target| {
        super::super::inbound_link::inbound_detour_target_l4(target).is_err()
    }) {
        return Err(invalid(
            dpath,
            "nowhereEgress detour target must be a concrete proxy or direct inbound",
        ));
    }
    Ok(Some(target_idx))
}

fn check_route_isolation(
    rules: &[NativeRouteRule],
    bound_tags: &HashMap<&str, usize>,
) -> Result<(), ConfigError> {
    for rule in rules {
        match &rule.action {
            NativeRouteAction::Outbound { tag, .. } => {
                if bound_tags.contains_key(tag.as_str()) {
                    return Err(invalid(
                        "$.route.rules",
                        "route action cannot target a nowhere outbound bound by nowhereEgress",
                    ));
                }
            }
            NativeRouteAction::SubRule { rules, .. } => {
                check_route_isolation(rules, bound_tags)?;
            }
            NativeRouteAction::Reject
            | NativeRouteAction::HijackDns
            | NativeRouteAction::SetOptions(_)
            | NativeRouteAction::Resolve { .. } => {}
        }
    }
    Ok(())
}

fn enforce_bound_outbound_isolation(
    inbounds: &[InboundHandlerPlan],
    outbounds: &[OutboundHandlerPlan],
    bound_outbounds: &HashMap<usize, usize>,
    bound_outbound_tags: &HashMap<String, usize>,
    ctx: &NowhereEgressValidationContext<'_>,
) -> Result<(), ConfigError> {
    let bound_tag_refs: HashMap<&str, usize> = bound_outbound_tags
        .iter()
        .map(|(k, &v)| (k.as_str(), v))
        .collect();
    if let Some(route) = ctx.routing {
        if let Some(final_tag) = route.final_outbound()
            && bound_tag_refs.contains_key(final_tag)
        {
            return Err(invalid(
                "$.route.final",
                "route.final cannot reference a nowhere outbound bound by nowhereEgress",
            ));
        }
        if let Some(rules) = route.native_rules() {
            check_route_isolation(rules, &bound_tag_refs)?;
        }
    }
    for (out_idx, outbound) in outbounds.iter().enumerate() {
        if let OutboundProtocolPlan::Group(group) = outbound.protocol()
            && (group
                .member_indices()
                .iter()
                .any(|idx| bound_outbounds.contains_key(idx))
                || group
                    .fallback_outbound_index()
                    .is_some_and(|idx| bound_outbounds.contains_key(&idx)))
        {
            return Err(invalid(
                format!("$.outbound[{out_idx}].settings"),
                "outbound group cannot reference a nowhere outbound bound by nowhereEgress",
            ));
        }
        if let Some(d_idx) = outbound.dial_options().detour_index
            && bound_outbounds.contains_key(&d_idx)
        {
            let path = outbound
                .dial_options()
                .detour_path
                .clone()
                .unwrap_or_else(|| format!("$.outbound[{out_idx}].dial.detour"));
            return Err(invalid(
                path,
                "outbound dial.detour cannot reference a nowhere outbound bound by nowhereEgress",
            ));
        }
        if let Some(dl) = outbound
            .stream()
            .and_then(crate::StreamPlan::xhttp_download)
            && let Some(d_idx) = dl.dial_options.detour_index
            && bound_outbounds.contains_key(&d_idx)
        {
            let path = dl
                .dial_options
                .detour_path
                .clone()
                .unwrap_or_else(|| {
                    format!("$.outbound[{out_idx}].transport.settings.download.dial.detour")
                });
            return Err(invalid(
                path,
                "xhttp.download.dial.detour cannot reference a nowhere outbound bound by nowhereEgress",
            ));
        }
        if let OutboundProtocolPlan::Hysteria2(hy2) = outbound.protocol()
            && let Some(realm) = hy2.realm()
            && let Some(d_idx) = realm.detour_index()
            && bound_outbounds.contains_key(&d_idx)
        {
            return Err(invalid(
                format!("$.outbound[{out_idx}].settings.realm.detour"),
                "hysteria2 realm detour cannot reference a nowhere outbound bound by nowhereEgress",
            ));
        }
    }
    enforce_subsystem_detour_isolation(inbounds, bound_outbounds, ctx)
}

fn enforce_subsystem_detour_isolation(
    inbounds: &[InboundHandlerPlan],
    bound_outbounds: &HashMap<usize, usize>,
    ctx: &NowhereEgressValidationContext<'_>,
) -> Result<(), ConfigError> {
    for (idx, inbound) in inbounds.iter().enumerate() {
        if let InboundProtocolPlan::Hysteria2(hy2) = inbound.protocol()
            && let Some(realm) = hy2.realm()
            && let Some(d_idx) = realm.detour_index()
            && bound_outbounds.contains_key(&d_idx)
        {
            return Err(invalid(
                format!("$.inbound[{idx}].settings.realm.detour"),
                "hysteria2 realm detour cannot reference a nowhere outbound bound by nowhereEgress",
            ));
        }
        if let Some(reality) = inbound.stream().and_then(|s| match s.security() {
            crate::StreamSecurityPlan::Reality(crate::RealityPlan::Server(r)) => Some(r),
            _ => None,
        }) && let Some(d_idx) = reality.detour_index()
            && bound_outbounds.contains_key(&d_idx)
        {
            return Err(invalid(
                format!("$.inbound[{idx}].security.settings.detour"),
                "REALITY detour cannot reference a nowhere outbound bound by nowhereEgress",
            ));
        }
    }
    for (idx, resolver) in ctx.dns.resolvers().enumerate() {
        if let Some(server) = resolver.server()
            && let Some(d_idx) = server.detour_index
            && bound_outbounds.contains_key(&d_idx)
        {
            let path = server
                .detour_path
                .clone()
                .unwrap_or_else(|| format!("$.dns.resolvers[{idx}].dial.detour"));
            return Err(invalid(
                path,
                "DNS resolver detour cannot reference a nowhere outbound bound by nowhereEgress",
            ));
        }
    }
    if let Some(idx) = ctx.ntp.detour_index
        && bound_outbounds.contains_key(&idx)
    {
        return Err(invalid(
            "$.general.ntp.detour",
            "NTP detour cannot reference a nowhere outbound bound by nowhereEgress",
        ));
    }
    if let Some(ui) = &ctx.api.ui
        && let Some(idx) = ui.detour_index
        && bound_outbounds.contains_key(&idx)
    {
        return Err(invalid(
            "$.general.api.ui.detour",
            "API UI detour cannot reference a nowhere outbound bound by nowhereEgress",
        ));
    }
    for (idx, provider) in ctx.certificates.iter().enumerate() {
        let detour_idx = match &provider.kind {
            NativeCertificateProviderKind::Acme(a) => a.detour_index,
            NativeCertificateProviderKind::CloudflareOriginCa(c) => c.detour_index,
            NativeCertificateProviderKind::Static { .. }
            | NativeCertificateProviderKind::LocalCa(_) => None,
        };
        if let Some(d_idx) = detour_idx
            && bound_outbounds.contains_key(&d_idx)
        {
            return Err(invalid(
                format!("$.certificates[{idx}].settings.detour"),
                "certificate provider detour cannot reference a nowhere outbound bound by nowhereEgress",
            ));
        }
    }
    if let Some(rs) = ctx.rule_sets {
        for group in &rs.remote_groups {
            if let Some(d_idx) = group.detour_outbound_index
                && bound_outbounds.contains_key(&d_idx)
            {
                return Err(invalid(
                    "$.ruleSets",
                    "remote rule set detour cannot reference a nowhere outbound bound by nowhereEgress",
                ));
            }
        }
    }
    Ok(())
}

fn warn_unfiltered_direct_reachability(
    inbounds: &[InboundHandlerPlan],
    outbounds: &[OutboundHandlerPlan],
    egress_indices: &[usize],
    routing: Option<&RoutingPlan>,
    warnings: &mut Vec<ConfigWarning>,
) {
    let Some(route) = routing else {
        return;
    };
    for &in_idx in egress_indices {
        let Some(inbound) = inbounds.get(in_idx) else {
            continue;
        };
        let Some(eg) = inbound.nowhere_egress() else {
            continue;
        };
        if eg.detour_inbound_index.is_some() {
            continue;
        }
        let mut target_tags = Vec::new();
        let terminated = if let Some(rules) = route.native_rules() {
            super::super::vless_reverse::collect_reachable_route_tags(
                rules,
                inbound.tag(),
                InboundProtocol::NowhereEgress,
                &mut target_tags,
            )
        } else {
            false
        };
        if !terminated
            && let Some(final_tag) = route.final_outbound()
        {
            target_tags.push(final_tag);
        }
        let mut unfiltered_direct = false;
        'tag_check: for tag in target_tags {
            if let Some(root_idx) = outbounds.iter().position(|o| o.tag() == tag) {
                for leaf_idx in
                    super::super::group::collect_reachable_outbounds(root_idx, outbounds)
                {
                    if outbounds.get(leaf_idx).is_some_and(|leaf| {
                        matches!(leaf.protocol(), OutboundProtocolPlan::Freedom(_))
                            && leaf.egress_filter().is_none()
                    }) {
                        unfiltered_direct = true;
                        break 'tag_check;
                    }
                }
            }
        }
        if unfiltered_direct {
            warnings.push(ConfigWarning {
                path: format!("$.inbound[{in_idx}]"),
                message: "nowhereEgress inbound can reach a direct outbound without egressFilter; consider adding egressFilter to guard intranet targets".into(),
            });
        }
    }
}

fn resolve_portal_outbounds(
    inbounds: &mut [InboundHandlerPlan],
    outbounds: &mut [OutboundHandlerPlan],
    peer_inputs: &identity::Inputs,
) -> Result<(), ConfigError> {
    let mut bound_inbounds: HashSet<usize> = HashSet::new();

    for outbound in outbounds.iter_mut() {
        let Some(eg) = outbound.nowhere_egress() else {
            continue;
        };
        let in_tag = eg.inbound_tag.clone();
        let in_path = eg.inbound_path.clone();
        let explicit_pending_path = eg.explicit_max_pending_tls_path.clone();
        let explicit_standby_path = eg.explicit_tls_standby_ttl_path.clone();

        let Some(in_idx) = inbounds.iter().position(|h| h.tag() == in_tag.as_ref()) else {
            return Err(invalid(&in_path, "nowhereEgress inbound tag does not exist"));
        };
        let Some(InboundProtocolPlan::Nowhere(nw_in)) =
            inbounds.get(in_idx).map(InboundHandlerPlan::protocol)
        else {
            return Err(invalid(
                &in_path,
                "nowhereEgress inbound must reference a nowhere inbound",
            ));
        };
        if !bound_inbounds.insert(in_idx) {
            return Err(invalid(
                &in_path,
                "nowhere inbound is already bound by another nowhereEgress outbound",
            ));
        }
        if !nw_in.has_tls_carrier() {
            if let Some(path) = explicit_pending_path {
                return Err(invalid(
                    path,
                    "maxPendingTls is only allowed when bound nowhere inbound carriers includes \"tls\"",
                ));
            }
            if let Some(path) = explicit_standby_path {
                return Err(invalid(
                    path,
                    "tlsStandbyTtlSecs is only allowed when bound nowhere inbound carriers includes \"tls\"",
                ));
            }
        }
        let identity = peer_inputs.portal(&in_tag).ok_or_else(|| {
            invalid(&in_path, "nowhereEgress listener identity unavailable")
        })?;
        if let Some(eg_mut) = outbound.nowhere_egress_mut() {
            eg_mut.peer = identity;
            eg_mut.inbound_index = in_idx;
        }
    }

    for in_idx in bound_inbounds {
        if let Some(nw_in) = inbounds
            .get_mut(in_idx)
            .and_then(InboundHandlerPlan::nowhere_mut)
        {
            nw_in.set_allows_egress_registration(true);
        }
    }

    Ok(())
}
