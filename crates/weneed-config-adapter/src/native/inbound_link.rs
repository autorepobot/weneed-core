// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::collections::HashSet;
use std::sync::Arc;

use crate::handler::InboundDetourPlan;
use crate::{
    ConfigError, ConfigErrorKind, ConfigWarning, InboundAccessControl, InboundHandlerPlan,
    InboundListenPlan, InboundProtocolPlan, NativeTunPlan, NativeXhttpPlan, ShadowsocksMethod,
    SocksAuthPlan, StreamNetwork, StreamPlan, VmessInboundCipherPolicy,
};

use super::dns_inbound::NativeDnsInboundPlan;
use super::{dns_inbound, hysteria_realm, invalid, sni_router};

pub(super) fn inbound_detour_source_l4(inb: &InboundHandlerPlan) -> (bool, bool) {
    match inb.protocol() {
        InboundProtocolPlan::Redirect(_) => (true, false),
        InboundProtocolPlan::Tproxy(tp) => (tp.owns_tcp(), tp.owns_udp()),
        InboundProtocolPlan::Direct(d) => (d.owns_tcp() || !inb.has_listener(), d.owns_udp()),
        InboundProtocolPlan::Http(h) => (true, h.udp_relay()),
        InboundProtocolPlan::Socks(s) => (true, s.udp_relay()),
        InboundProtocolPlan::Mixed(m) => (true, m.udp_relay()),
        InboundProtocolPlan::AnyTls(a) => (true, a.udp_relay()),
        InboundProtocolPlan::Vless(v) => (true, v.udp_relay()),
        InboundProtocolPlan::Vmess(v) => (true, v.udp_relay()),
        InboundProtocolPlan::Trojan(t) => (true, t.udp_relay()),
        InboundProtocolPlan::Shadowsocks(ss) => (ss.owns_tcp() || !inb.has_listener(), ss.udp_relay()),
        InboundProtocolPlan::Hysteria2(h) => (true, h.udp_relay()),
        InboundProtocolPlan::Tuic(t) => (true, t.udp_relay()),
        InboundProtocolPlan::VlessReverse(_) => (true, true),
        InboundProtocolPlan::SniRouter(_) | InboundProtocolPlan::HysteriaRealm(_) => (false, false),
    }
}

fn inbound_detour_target_l4(
    inb: &InboundHandlerPlan,
) -> Result<(bool, bool), &'static str> {
    match inb.protocol() {
        InboundProtocolPlan::Redirect(_)
        | InboundProtocolPlan::Tproxy(_)
        | InboundProtocolPlan::VlessReverse(_)
        | InboundProtocolPlan::SniRouter(_)
        | InboundProtocolPlan::Hysteria2(_)
        | InboundProtocolPlan::HysteriaRealm(_)
        | InboundProtocolPlan::Tuic(_) => Err(
            "inbound detour cannot target redirect, tproxy, tun, vlessReverse, sniRouter, hysteria2, hysteriaRealm, tuic, or dns",
        ),
        InboundProtocolPlan::Direct(_) => Ok((true, true)),
        InboundProtocolPlan::Http(_)
        | InboundProtocolPlan::Socks(_)
        | InboundProtocolPlan::Mixed(_)
        | InboundProtocolPlan::AnyTls(_) => Ok((true, false)),
        InboundProtocolPlan::Vless(_) | InboundProtocolPlan::Vmess(_) | InboundProtocolPlan::Trojan(_) => {
            let is_udp_carrier = inb.stream().is_some_and(|s| {
                matches!(s.network(), StreamNetwork::Quic | StreamNetwork::Mkcp)
                    || matches!(
                        s.xhttp().and_then(crate::XhttpPlan::native),
                        Some(NativeXhttpPlan::Inbound { versions, .. })
                            if versions.tcp_versions().is_none()
                    )
            });
            Ok(if is_udp_carrier {
                (false, true)
            } else {
                (true, false)
            })
        }
        InboundProtocolPlan::Shadowsocks(ss) => {
            let is_udp_carrier = inb.stream().is_some_and(|s| {
                if ss.is_bare_network_carrier(s) {
                    return false;
                }
                matches!(s.network(), StreamNetwork::Quic | StreamNetwork::Mkcp)
                    || matches!(
                        s.xhttp().and_then(crate::XhttpPlan::native),
                        Some(NativeXhttpPlan::Inbound { versions, .. })
                            if versions.tcp_versions().is_none()
                    )
            });
            let is_bare = inb.stream().is_some_and(|s| ss.is_bare_network_carrier(s));
            if is_udp_carrier || (is_bare && !ss.owns_tcp() && ss.udp_relay()) {
                Ok((false, true))
            } else if is_bare {
                Ok((true, ss.udp_relay()))
            } else {
                Ok((true, false))
            }
        }
    }
}

pub(super) struct PendingInboundLinks<'a> {
    pub(super) listenerless_paths: &'a [(usize, String)],
    pub(super) listenerless_dns_paths: &'a [(usize, String)],
    pub(super) pending_l4_checks: &'a [(usize, String, bool, bool)],
    pub(super) pending_detours: Vec<(usize, String, String)>,
}

#[allow(
    clippy::too_many_lines,
    reason = "resolves sniRouter and inbound detour links, detects graph cycles, propagates Unix XFF constraints, and validates listenerless inbounds"
)]
pub(super) fn resolve_inbounds_sni_and_detours(
    socket_inbounds: &mut [InboundHandlerPlan],
    tuns: &mut [NativeTunPlan],
    dns_inbounds: &mut [NativeDnsInboundPlan],
    pending: PendingInboundLinks<'_>,
    warnings: &mut Vec<ConfigWarning>,
) -> Result<HashSet<String>, ConfigError> {
    enum ResolvedSni {
        Inbound(usize),
        Dns(usize),
    }

    #[derive(Clone, Copy, Eq, PartialEq)]
    enum Color {
        Unvisited,
        Visiting,
        Visited,
    }

    fn find_detour_target(
        socket_inbounds: &[InboundHandlerPlan],
        tuns: &[NativeTunPlan],
        dns_inbounds: &[NativeDnsInboundPlan],
        target_tag: &str,
        detour_path: &str,
        self_idx: Option<usize>,
    ) -> Result<(usize, bool, bool), ConfigError> {
        if let Some(idx) = self_idx
            && socket_inbounds.get(idx).is_some_and(|h| h.tag() == target_tag)
        {
            return Err(invalid(detour_path, "inbound detour cannot reference itself"));
        }
        if dns_inbounds.iter().any(|d| d.tag() == target_tag)
            || tuns.iter().any(|t| t.tag() == target_tag)
        {
            return Err(invalid(
                detour_path,
                "inbound detour cannot target redirect, tproxy, tun, vlessReverse, sniRouter, hysteria2, hysteriaRealm, tuic, or dns",
            ));
        }
        let Some(target_idx) = socket_inbounds.iter().position(|h| h.tag() == target_tag) else {
            return Err(invalid(detour_path, "inbound detour target tag does not exist"));
        };
        let Some(target) = socket_inbounds.get(target_idx) else {
            return Err(invalid(detour_path, "inbound detour target tag does not exist"));
        };
        let (acc_tcp, acc_udp) =
            inbound_detour_target_l4(target).map_err(|msg| invalid(detour_path, msg))?;
        Ok((target_idx, acc_tcp, acc_udp))
    }

    fn dfs_cycle(
        node: usize,
        adj: &[Vec<(usize, String)>],
        colors: &mut [Color],
    ) -> Result<(), ConfigError> {
        if let Some(color) = colors.get_mut(node) {
            *color = Color::Visiting;
        }
        if let Some(edges) = adj.get(node) {
            for (next, edge_path) in edges {
                match colors.get(*next).copied() {
                    Some(Color::Visiting) => {
                        return Err(invalid(
                            edge_path,
                            "inbound detour / sniRouter cycle detected",
                        ));
                    }
                    Some(Color::Unvisited) => dfs_cycle(*next, adj, colors)?,
                    Some(Color::Visited) | None => {}
                }
            }
        }
        if let Some(color) = colors.get_mut(node) {
            *color = Color::Visited;
        }
        Ok(())
    }

    let PendingInboundLinks {
        listenerless_paths,
        listenerless_dns_paths,
        pending_l4_checks,
        pending_detours,
    } = pending;
    let mut sni_referenced = HashSet::new();
    let meta: Vec<(String, usize, bool, bool, bool, bool)> = socket_inbounds
        .iter()
        .enumerate()
        .map(|(index, h)| {
            let is_sni_router = matches!(h.protocol(), InboundProtocolPlan::SniRouter(_));
            let is_direct_tcp = matches!(
                h.protocol(),
                InboundProtocolPlan::Direct(d) if !h.has_listener() || d.owns_tcp()
            );
            let is_direct_udp_only = matches!(
                h.protocol(),
                InboundProtocolPlan::Direct(d) if h.has_listener() && !d.owns_tcp()
            ) || matches!(
                h.protocol(),
                InboundProtocolPlan::Shadowsocks(ss) if h.has_listener() && !ss.owns_tcp()
            );
            let is_proxy_tls = h.stream().is_some_and(|s| {
                let tcp_xhttp_ok = match s.xhttp().and_then(crate::XhttpPlan::native) {
                    Some(NativeXhttpPlan::Inbound { versions, .. }) => {
                        versions.tcp_versions().is_some()
                    }
                    _ => true,
                };
                !matches!(s.network(), StreamNetwork::Mkcp | StreamNetwork::Quic)
                    && tcp_xhttp_ok
                    && matches!(
                        s.security(),
                        crate::StreamSecurityPlan::Tls(_) | crate::StreamSecurityPlan::Reality(_)
                    )
            });
            (
                h.tag().to_owned(),
                index,
                is_sni_router,
                is_direct_tcp,
                is_direct_udp_only,
                is_proxy_tls,
            )
        })
        .collect();

    for inbound in socket_inbounds.iter_mut() {
        let self_tag = inbound.tag().to_owned();
        if let Some(sr) = inbound.sni_router() {
            sr.for_each_inbound_tag(|t| {
                sni_referenced.insert(t.to_owned());
            });
        }
        let mut resolved = Vec::new();
        if let Some(sr) = inbound.sni_router() {
            let mut raw_targets = Vec::new();
            for rule in sr.rules() {
                if let sni_router::SniRouterTarget::Inbound { tag, path, .. } = rule.target() {
                    raw_targets.push((tag.clone(), path.clone()));
                }
            }
            if let Some(sni_router::SniRouterTarget::Inbound { tag, path, .. }) =
                sr.default_target()
            {
                raw_targets.push((tag.clone(), path.clone()));
            }
            for (tag, path) in raw_targets {
                if tag == self_tag {
                    return Err(invalid(path.as_str(), "sniRouter cannot target itself"));
                }
                if let Some(&(
                    _,
                    target_idx,
                    is_sni_router,
                    is_direct_tcp,
                    is_direct_udp_only,
                    is_proxy_tls,
                )) = meta.iter().find(|(cand_tag, ..)| cand_tag == &tag)
                {
                    if is_sni_router {
                        return Err(invalid(
                            path.as_str(),
                            "sniRouter cannot target another sniRouter inbound",
                        ));
                    }
                    if is_direct_udp_only {
                        return Err(invalid(
                            path.as_str(),
                            "sniRouter cannot target UDP-only direct inbound",
                        ));
                    }
                    if !is_direct_tcp && !is_proxy_tls {
                        return Err(invalid(
                            path.as_str(),
                            "sniRouter target inbound must use TCP TLS/REALITY security (or TCP direct)",
                        ));
                    }
                    resolved.push(ResolvedSni::Inbound(target_idx));
                } else if let Some(dns_idx) = dns_inbounds.iter().position(|d| d.tag() == tag) {
                    let ok_tls = dns_inbounds.get(dns_idx).is_some_and(|dns_inb| {
                        matches!(
                            dns_inb.transport(),
                            dns_inbound::NativeDnsInboundTransport::Dot(_)
                        ) || matches!(
                            dns_inb.transport(),
                            dns_inbound::NativeDnsInboundTransport::Doh(doh) if doh.tls().is_some()
                        )
                    });
                    if !ok_tls {
                        return Err(invalid(
                            path.as_str(),
                            "sniRouter can only target dot or doh+tls DNS inbounds",
                        ));
                    }
                    resolved.push(ResolvedSni::Dns(dns_idx));
                } else if tuns.iter().any(|t| t.tag() == tag) {
                    return Err(invalid(path.as_str(), "sniRouter cannot target tun inbound"));
                } else {
                    return Err(invalid(
                        path.as_str(),
                        "sniRouter inbound target does not exist",
                    ));
                }
            }
        }
        if !resolved.is_empty()
            && let Some(sr_mut) = inbound.sni_router_mut()
        {
            let mut iter = resolved.into_iter();
            let rewrite = |target: &mut sni_router::SniRouterTarget, choice: ResolvedSni| {
                let sni_router::SniRouterTarget::Inbound {
                    tag,
                    inbound_index,
                    path,
                } = target
                else {
                    return;
                };
                match choice {
                    ResolvedSni::Inbound(t_idx) => *inbound_index = t_idx,
                    ResolvedSni::Dns(d_idx) => {
                        *target = sni_router::SniRouterTarget::DnsInbound {
                            tag: tag.clone(),
                            dns_index: d_idx,
                            path: path.clone(),
                        };
                    }
                }
            };
            for rule in sr_mut.rules_mut() {
                if matches!(rule.target(), sni_router::SniRouterTarget::Inbound { .. })
                    && let Some(choice) = iter.next()
                {
                    rewrite(rule.target_mut(), choice);
                }
            }
            if let Some(def) = sr_mut.default_target_mut()
                && matches!(def, sni_router::SniRouterTarget::Inbound { .. })
                && let Some(choice) = iter.next()
            {
                rewrite(def, choice);
            }
        }
    }

    for inbound in socket_inbounds.iter() {
        if let Some(sr) = inbound.sni_router() {
            sr.validate_ech_routing(socket_inbounds, dns_inbounds, warnings)?;
        }
    }

    for (src_idx, target_tag, detour_path) in pending_detours {
        let (target_idx, acc_tcp, acc_udp) = find_detour_target(
            socket_inbounds,
            tuns,
            dns_inbounds,
            &target_tag,
            &detour_path,
            Some(src_idx),
        )?;
        let Some(src_inbound) = socket_inbounds.get_mut(src_idx) else {
            continue;
        };
        let (src_tcp, src_udp) = inbound_detour_source_l4(src_inbound);
        if (src_tcp && !acc_tcp) || (src_udp && !acc_udp) {
            return Err(invalid(
                &detour_path,
                "inbound detour target does not support all L4 networks emitted by source inbound",
            ));
        }
        src_inbound.set_detour(Some(InboundDetourPlan {
            tag: target_tag.into_boxed_str(),
            inbound_index: target_idx,
            path: detour_path.into_boxed_str(),
            supports_tcp: src_tcp,
            supports_udp: src_udp,
        }));
    }

    let mut resolved_tun_detours = Vec::new();
    for (tun_idx, tun) in tuns.iter().enumerate() {
        let Some(target_tag) = tun.detour_tag().map(str::to_owned) else {
            continue;
        };
        let detour_path = tun.detour_path().unwrap_or("$.inbound").to_owned();
        let (target_idx, acc_tcp, acc_udp) = find_detour_target(
            socket_inbounds,
            tuns,
            dns_inbounds,
            &target_tag,
            &detour_path,
            None,
        )?;
        let src_tcp = tun.tcp_enabled();
        let src_udp = tun.udp_enabled();
        if (src_tcp && !acc_tcp) || (src_udp && !acc_udp) {
            return Err(invalid(
                &detour_path,
                "tun detour target does not support all enabled TUN L4 networks",
            ));
        }
        resolved_tun_detours.push((
            tun_idx,
            InboundDetourPlan {
                tag: target_tag.into_boxed_str(),
                inbound_index: target_idx,
                path: detour_path.into_boxed_str(),
                supports_tcp: src_tcp,
                supports_udp: src_udp,
            },
        ));
    }
    for (tun_idx, plan) in resolved_tun_detours {
        if let Some(tun) = tuns.get_mut(tun_idx) {
            tun.set_detour(Some(plan));
        }
    }

    // Unified cycle check across inbound.detour, vlessReverse.detour, and sniRouter.
    let mut adj: Vec<Vec<(usize, String)>> = vec![Vec::new(); socket_inbounds.len()];
    for (idx, inb) in socket_inbounds.iter().enumerate() {
        let Some(edges) = adj.get_mut(idx) else {
            continue;
        };
        if let Some(d) = inb.detour() {
            edges.push((d.inbound_index, d.path.to_string()));
        }
        if let Some(rev) = inb.vless_reverse()
            && let Some(dtag) = rev.detour_tag()
            && let Some(t_idx) = socket_inbounds.iter().position(|h| h.tag() == dtag)
        {
            edges.push((t_idx, format!("$.inbound[{idx}].detour")));
        }
        if let Some(sr) = inb.sni_router() {
            for rule in sr.rules() {
                if let sni_router::SniRouterTarget::Inbound {
                    inbound_index,
                    path,
                    ..
                } = rule.target()
                {
                    edges.push((*inbound_index, path.clone()));
                }
            }
            if let Some(sni_router::SniRouterTarget::Inbound {
                inbound_index,
                path,
                ..
            }) = sr.default_target()
            {
                edges.push((*inbound_index, path.clone()));
            }
        }
    }
    let mut colors = vec![Color::Unvisited; socket_inbounds.len()];
    for node in 0..socket_inbounds.len() {
        if colors.get(node).copied() == Some(Color::Unvisited) {
            dfs_cycle(node, &adj, &mut colors)?;
        }
    }

    // Propagate abstract Unix (`@` / `@@`) listener constraints across `inbound.detour`
    // and `sniRouter` edges so listenerless/inner HTTP & DoH targets obey `trustedXForwardedFor` `R12-P1-03`.
    let mut rev_inbounds: Vec<Vec<usize>> = vec![Vec::new(); socket_inbounds.len()];
    let mut rev_dns_sni: Vec<Vec<usize>> = vec![Vec::new(); dns_inbounds.len()];
    for (src_idx, inb) in socket_inbounds.iter().enumerate() {
        if let Some(d) = inb.detour()
            && let Some(bucket) = rev_inbounds.get_mut(d.inbound_index)
        {
            bucket.push(src_idx);
        }
        if let Some(sr) = inb.sni_router() {
            for rule in sr.rules() {
                match rule.target() {
                    sni_router::SniRouterTarget::Inbound { inbound_index, .. } => {
                        if let Some(bucket) = rev_inbounds.get_mut(*inbound_index) {
                            bucket.push(src_idx);
                        }
                    }
                    sni_router::SniRouterTarget::DnsInbound { dns_index, .. } => {
                        if let Some(bucket) = rev_dns_sni.get_mut(*dns_index) {
                            bucket.push(src_idx);
                        }
                    }
                    sni_router::SniRouterTarget::Dest(_) => {}
                }
            }
            if let Some(def) = sr.default_target() {
                match def {
                    sni_router::SniRouterTarget::Inbound { inbound_index, .. } => {
                        if let Some(bucket) = rev_inbounds.get_mut(*inbound_index) {
                            bucket.push(src_idx);
                        }
                    }
                    sni_router::SniRouterTarget::DnsInbound { dns_index, .. } => {
                        if let Some(bucket) = rev_dns_sni.get_mut(*dns_index) {
                            bucket.push(src_idx);
                        }
                    }
                    sni_router::SniRouterTarget::Dest(_) => {}
                }
            }
        }
    }
    let inspect_reachable_ancestors = |seeds: &[usize]| -> (bool, bool) {
        let mut seen = vec![false; socket_inbounds.len()];
        let mut stack: Vec<usize> = seeds.to_vec();
        let mut any_abstract = false;
        let mut any_non_abstract = false;
        while let Some(node) = stack.pop() {
            if seen.get(node).copied().unwrap_or(true) {
                continue;
            }
            if let Some(flag) = seen.get_mut(node) {
                *flag = true;
            }
            let Some(inb) = socket_inbounds.get(node) else {
                continue;
            };
            if inb.unix_listeners().iter().any(|u| u.is_abstract) {
                any_abstract = true;
            }
            if inb.has_ip_tcp_listener() || inb.unix_listeners().iter().any(|u| !u.is_abstract) {
                any_non_abstract = true;
            }
            if let Some(ancestors) = rev_inbounds.get(node) {
                for &anc in ancestors {
                    if !seen.get(anc).copied().unwrap_or(true) {
                        stack.push(anc);
                    }
                }
            }
        }
        (any_abstract, any_non_abstract)
    };
    let reachable_flags: Vec<(bool, bool)> = (0..socket_inbounds.len())
        .map(|idx| inspect_reachable_ancestors(&[idx]))
        .collect();
    let dns_upstream_flags: Vec<(bool, bool)> = rev_dns_sni
        .iter()
        .map(|seeds| inspect_reachable_ancestors(seeds))
        .collect();
    for (inb, (any_abstract, any_non_abstract)) in
        socket_inbounds.iter_mut().zip(reachable_flags)
    {
        if any_abstract {
            if let Some(err_path) = inb
                .stream()
                .and_then(StreamPlan::explicit_trusted_xff_unix_path)
            {
                return Err(invalid(
                    err_path,
                    "trustedXForwardedFor cannot specify \"unix\" on abstract Unix sockets",
                ));
            }
            if let Some(err_path) = inb
                .hysteria_realm()
                .and_then(hysteria_realm::NativeHysteriaRealmInboundPlan::explicit_trusted_xff_unix_path)
            {
                return Err(invalid(
                    err_path,
                    "trustedXForwardedFor cannot specify \"unix\" on abstract Unix sockets",
                ));
            }
            if !any_non_abstract {
                if let Some(stream) = inb.stream_mut() {
                    stream.strip_unix_trusted_proxies();
                }
                if let Some(realm) = inb.hysteria_realm_mut() {
                    realm.strip_unix_trust();
                }
            }
        }
    }
    for (dns_inb, (up_abs, up_non_abs)) in dns_inbounds.iter_mut().zip(dns_upstream_flags) {
        let own_abs = dns_inb.unix_listeners().iter().any(|u| u.is_abstract);
        let own_non_abs = dns_inb.has_ip_tcp_listener()
            || dns_inb.unix_listeners().iter().any(|u| !u.is_abstract);
        let any_abstract = up_abs || own_abs;
        let any_non_abstract = up_non_abs || own_non_abs;
        if any_abstract
            && let dns_inbound::NativeDnsInboundTransport::Doh(ref mut doh) =
                *dns_inb.transport_mut()
        {
            if let Some(err_path) = doh.explicit_trusted_xff_unix_path() {
                return Err(invalid(
                    err_path,
                    "trustedXForwardedFor cannot specify \"unix\" on abstract Unix sockets",
                ));
            }
            if !any_non_abstract {
                doh.strip_unix_trust();
            }
        }
    }

    for &(idx, ref listen_path, needs_tcp, needs_udp) in pending_l4_checks {
        let Some(inb) = socket_inbounds.get(idx) else {
            continue;
        };
        let effective_tcp = inb.has_tcp_listener()
            || sni_referenced.contains(inb.tag())
            || socket_inbounds
                .iter()
                .any(|other| other.detour().is_some_and(|d| d.inbound_index == idx && d.supports_tcp))
            || tuns
                .iter()
                .any(|t| t.detour().is_some_and(|d| d.inbound_index == idx && d.supports_tcp));
        let effective_udp = inb.has_udp_listener();
        if needs_tcp != effective_tcp || needs_udp != effective_udp {
            return Err(invalid(
                listen_path,
                "listen networks must cover all enabled transports",
            ));
        }
    }

    for &(idx, ref listen_path) in listenerless_paths {
        let Some(inb) = socket_inbounds.get(idx) else {
            continue;
        };
        let tag = inb.tag();
        let detour_referenced = socket_inbounds.iter().any(|other| {
            other
                .detour()
                .is_some_and(|d| d.inbound_index == idx)
                || other
                    .vless_reverse()
                    .is_some_and(|rev| rev.detour_tag() == Some(tag))
        }) || tuns
            .iter()
            .any(|t| t.detour().is_some_and(|d| d.inbound_index == idx));
        if !sni_referenced.contains(tag) && !detour_referenced {
            return Err(ConfigError::new(
                listen_path.clone(),
                ConfigErrorKind::MissingField {
                    field: "listen".to_owned(),
                },
            ));
        }
    }
    for &(dns_idx, ref listen_path) in listenerless_dns_paths {
        if dns_inbounds
            .get(dns_idx)
            .is_some_and(|dns_inb| !sni_referenced.contains(dns_inb.tag()))
        {
            return Err(ConfigError::new(
                listen_path.clone(),
                ConfigErrorKind::MissingField {
                    field: "listen".to_owned(),
                },
            ));
        }
    }
    Ok(sni_referenced)
}

#[allow(
    clippy::too_many_lines,
    reason = "performs graph reachability across listeners, detours, and sniRouter to emit inbound exposure warnings"
)]
pub(super) fn evaluate_inbound_exposure_warnings(
    inbounds: &[InboundHandlerPlan],
    tuns: &[NativeTunPlan],
    warnings: &mut Vec<ConfigWarning>,
) {
    #[derive(Clone, Copy, Eq, Hash, PartialEq)]
    struct ReachKey {
        idx: usize,
        restricted_allow: bool,
        outer_encrypted: bool,
    }
    let mut visited: HashSet<ReachKey> = HashSet::new();
    let mut stack: Vec<ReachKey> = Vec::new();
    let is_restricted = |ac: Option<&Arc<InboundAccessControl>>| {
        ac.is_some_and(|c| c.has_restricted_allow_list())
    };
    for (idx, inb) in inbounds.iter().enumerate() {
        if !inb.has_listener() {
            continue;
        }
        let push_seed = |stack: &mut Vec<ReachKey>, visited: &mut HashSet<ReachKey>, restricted: bool| {
            let key = ReachKey {
                idx,
                restricted_allow: restricted,
                outer_encrypted: false,
            };
            if visited.insert(key) {
                stack.push(key);
            }
        };
        if !inb.ports().is_empty()
            && !match inb.listen() {
                InboundListenPlan::Ip(ip) => ip.is_loopback(),
                InboundListenPlan::Localhost => true,
                InboundListenPlan::Any => false,
            }
        {
            push_seed(&mut stack, &mut visited, is_restricted(inb.access_control()));
        }
        for sock in inb
            .additional_tcp_listeners()
            .iter()
            .chain(inb.additional_udp_listeners().iter())
        {
            if !sock.address.ip().is_loopback() {
                push_seed(&mut stack, &mut visited, is_restricted(sock.access_control.as_ref()));
            }
        }
        for hs in inb.host_selections() {
            if !hs.terms.iter().all(|t| t.interval.is_loopback_subset()) {
                push_seed(&mut stack, &mut visited, is_restricted(hs.access_control.as_ref()));
            }
        }
    }
    for tun in tuns {
        if let Some(d) = tun.detour() {
            let key = ReachKey {
                idx: d.inbound_index,
                restricted_allow: false,
                outer_encrypted: false,
            };
            if visited.insert(key) {
                stack.push(key);
            }
        }
    }

    let mut unauth_warned = vec![false; inbounds.len()];
    let mut vmess_warned = vec![false; inbounds.len()];
    let mut plain_warned = vec![false; inbounds.len()];

    while let Some(cur) = stack.pop() {
        let Some(inb) = inbounds.get(cur.idx) else {
            continue;
        };
        let hop_encrypted = cur.outer_encrypted
            || matches!(
                inb.protocol(),
                InboundProtocolPlan::Hysteria2(_) | InboundProtocolPlan::Tuic(_)
            )
            || inb.stream().is_some_and(|s| {
                !matches!(s.security(), crate::StreamSecurityPlan::None)
            });

        if !cur.restricted_allow {
            let unauth_proto = match inb.protocol() {
                InboundProtocolPlan::Socks(s) if s.auth() == SocksAuthPlan::NoAuth => Some("SOCKS"),
                InboundProtocolPlan::Http(s) if !s.auth_required() => Some("HTTP"),
                InboundProtocolPlan::Mixed(s) if s.socks().auth() == SocksAuthPlan::NoAuth => {
                    Some("Mixed")
                }
                _ => None,
            };
            if let Some(proto_name) = unauth_proto
                && let Some(warned) = unauth_warned.get_mut(cur.idx)
                && !*warned
            {
                *warned = true;
                warnings.push(ConfigWarning {
                    path: format!("$.inbound[{}].listen", cur.idx),
                    message: format!(
                        "high severity: an unauthenticated {proto_name} proxy is externally reachable outside loopback without restricted accessControl.allowIps"
                    )
                    .into(),
                });
            }
        }

        if !cur.outer_encrypted
            && !hop_encrypted
            && let InboundProtocolPlan::Vmess(vmess_in) = inb.protocol()
            && let Some(warned) = vmess_warned.get_mut(cur.idx)
            && !*warned
        {
            *warned = true;
            if vmess_in.cipher_policy() == VmessInboundCipherPolicy::Any {
                warnings.push(ConfigWarning {
                    path: format!("$.inbound[{}].listen", cur.idx),
                    message: "high severity: VMess inbound with cipherPolicy \"any\" allows plaintext none/zero payloads without outer TLS or REALITY outside loopback".into(),
                });
            } else if inb
                .stream()
                .is_some_and(|s| s.network() == StreamNetwork::Tcp)
            {
                warnings.push(ConfigWarning {
                    path: format!("$.inbound[{}].listen", cur.idx),
                    message: "VMess AEAD over raw TCP without TLS or REALITY lacks forward secrecy and exposes a high-entropy random stream outside loopback".into(),
                });
            }
        }

        if !cur.outer_encrypted
            && !cur.restricted_allow
            && let Some(warned) = plain_warned.get_mut(cur.idx)
            && !*warned
        {
            let is_plaintext_security = inb.stream().is_none_or(|s| {
                matches!(s.security(), crate::StreamSecurityPlan::None)
            });
            if is_plaintext_security {
                match inb.protocol() {
                    InboundProtocolPlan::Vless(vless_plan)
                        if matches!(
                            vless_plan.decryption(),
                            crate::VlessInboundDecryptionPlan::None
                        ) =>
                    {
                        *warned = true;
                        warnings.push(ConfigWarning {
                            path: format!("$.inbound[{}].listen", cur.idx),
                            message: "high severity (L17-01): VLESS inbound with security \"none\" and no decryption is externally reachable outside loopback without restricted accessControl.allow, exposing UUIDs and cleartext traffic".into(),
                        });
                    }
                    InboundProtocolPlan::AnyTls(_) => {
                        *warned = true;
                        warnings.push(ConfigWarning {
                            path: format!("$.inbound[{}].listen", cur.idx),
                            message: "high severity: AnyTLS inbound with security \"none\" is externally reachable outside loopback without restricted accessControl.allow, exposing SHA256(password) and traffic".into(),
                        });
                    }
                    InboundProtocolPlan::HysteriaRealm(_) => {
                        *warned = true;
                        warnings.push(ConfigWarning {
                            path: format!("$.inbound[{}].listen", cur.idx),
                            message: "high severity: hysteriaRealm inbound with security \"none\" is externally reachable outside loopback without restricted accessControl.allow, exposing Bearer tokens".into(),
                        });
                    }
                    InboundProtocolPlan::Trojan(trojan_plan) => {
                        *warned = true;
                        if trojan_plan.shadowsocks().is_none() {
                            warnings.push(ConfigWarning {
                                path: format!("$.inbound[{}].listen", cur.idx),
                                message: "high severity (L17-01): trojan inbound with security \"none\" and no shadowsocks is externally reachable outside loopback without restricted accessControl.allow, exposing SHA224(password) and traffic".into(),
                            });
                        } else {
                            warnings.push(ConfigWarning {
                                path: format!("$.inbound[{}].listen", cur.idx),
                                message: "medium severity: trojan inbound with security \"none\" and shadowsocks is externally reachable outside loopback without restricted accessControl.allow; AEAD protects payload but lacks TLS forward secrecy (PFS) and exposes handshake structure".into(),
                            });
                        }
                    }
                    InboundProtocolPlan::Shadowsocks(ss_plan) => {
                        *warned = true;
                        if ss_plan.method() == ShadowsocksMethod::None {
                            warnings.push(ConfigWarning {
                                path: format!("$.inbound[{}].listen", cur.idx),
                                message: "high severity (L17-01): shadowsocks inbound with method \"none\" and security \"none\" is externally reachable outside loopback without restricted accessControl.allow, exposing cleartext traffic".into(),
                            });
                        } else {
                            warnings.push(ConfigWarning {
                                path: format!("$.inbound[{}].listen", cur.idx),
                                message: "medium severity: shadowsocks inbound with security \"none\" is externally reachable outside loopback without restricted accessControl.allow; payload encryption lacks TLS/REALITY forward secrecy (PFS)".into(),
                            });
                        }
                    }
                    _ => {}
                }
            }
        }

        if let Some(d) = inb.detour() {
            let key = ReachKey {
                idx: d.inbound_index,
                restricted_allow: cur.restricted_allow,
                outer_encrypted: hop_encrypted,
            };
            if visited.insert(key) {
                stack.push(key);
            }
        }
        if let Some(sr) = inb.sni_router() {
            sr.for_each_inbound_index(|target_idx| {
                let key = ReachKey {
                    idx: target_idx,
                    restricted_allow: cur.restricted_allow,
                    outer_encrypted: cur.outer_encrypted,
                };
                if visited.insert(key) {
                    stack.push(key);
                }
            });
        }
    }
}
