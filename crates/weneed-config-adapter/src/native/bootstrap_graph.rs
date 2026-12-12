// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::net::IpAddr;

use weneed_routing_core::{DnsResolverId, Host};

use super::api::NativeApiPlan;
use super::certificates::{
    AcmeCaPlan, AcmeChallengePlan, AcmeDns01ProviderPlan, NativeCertificateProviderKind,
    NativeCertificateProviderPlan,
};
use super::dns::{DnsRuleAction, NativeDnsPlan, NativeDnsResolverKind};
use super::invalid;
use super::sni_router::{SniRouterDestTarget, SniRouterTarget};
use super::{NativeNtpPlan, NativeRuleRuntimePlan};
use crate::{
    AddressPlan, ClientEchPlan, ClientEchSource, ConfigError, InboundHandlerPlan,
    InboundListenPlan, InboundProtocolPlan, OutboundHandlerPlan, OutboundProtocolPlan,
    RealityPlan, RealityServerPlan, RealityTargetPlan, SocksOutboundVersion, StreamNetwork,
    StreamSecurityPlan, VlessUdpEncoding,
};

#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
enum L4Need {
    Tcp,
    Udp,
    Both,
}

#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
enum Node {
    Resolver(usize),
    OutboundCall {
        idx: usize,
        target_is_domain: bool,
        net: L4Need,
    },
    RemoteRuleSetGroup(usize),
    AcmeProvider(usize),
    CloudflareCaProvider(usize),
    Ntp,
    ApiUi,
    InboundDomainDest(usize),
}

struct GraphContext<'a> {
    dns: &'a NativeDnsPlan,
    inbounds: &'a [InboundHandlerPlan],
    outbounds: &'a [OutboundHandlerPlan],
    runtime_rule_sets: Option<&'a NativeRuleRuntimePlan>,
    certificates: &'a [NativeCertificateProviderPlan],
    ntp: &'a NativeNtpPlan,
    api: &'a NativeApiPlan,
    implicit_dns_resolvers: Vec<usize>,
    freedom_safety_groups: HashMap<usize, Vec<usize>>,
    edges: BTreeMap<Node, Vec<Node>>,
}

pub(super) struct BootstrapGraphInputs<'a> {
    pub(super) dns: &'a NativeDnsPlan,
    pub(super) inbounds: &'a [InboundHandlerPlan],
    pub(super) outbounds: &'a [OutboundHandlerPlan],
    pub(super) runtime_rule_sets: Option<&'a NativeRuleRuntimePlan>,
    pub(super) safety_refs: &'a [(String, Option<String>)],
    pub(super) certificates: &'a [NativeCertificateProviderPlan],
    pub(super) ntp: &'a NativeNtpPlan,
    pub(super) api: &'a NativeApiPlan,
}

/// Validates global static bootstrap dependency cycles (`Spec L1831–L1834`) across DNS resolvers,
/// outbounds (`detour`, strategy groups, `xhttp.download`, `hysteria2.realm`, `wireguard`, forced
/// local-DNS leaves), remote `ruleSets`, `certificates`, `ntp`, `api.ui`, and local ingress
/// `sniRouter` / `fallbacks` / REALITY domain `dest` branches.
pub(super) fn validate(inputs: &BootstrapGraphInputs<'_>) -> Result<(), ConfigError> {
    let BootstrapGraphInputs {
        dns,
        inbounds,
        outbounds,
        runtime_rule_sets,
        safety_refs,
        certificates,
        ntp,
        api,
    } = *inputs;
    let implicit_dns_resolvers = collect_implicit_non_fakeip_resolvers(dns);
    let mut remote_tag_to_group = HashMap::new();
    if let Some(rs) = runtime_rule_sets {
        for (group_idx, group) in rs.remote_groups.iter().enumerate() {
            for decl in &group.declarations {
                remote_tag_to_group.insert(decl.tag.as_ref(), group_idx);
            }
        }
    }

    let mut freedom_safety_groups: HashMap<usize, Vec<usize>> = HashMap::new();
    for (tag, outbound_tag) in safety_refs {
        let Some(ob_tag) = outbound_tag.as_deref() else {
            continue;
        };
        let Some(&group_idx) = remote_tag_to_group.get(tag.as_str()) else {
            continue;
        };
        if let Some(ob_idx) = outbounds.iter().position(|o| o.tag() == ob_tag) {
            let entry = freedom_safety_groups.entry(ob_idx).or_default();
            if !entry.contains(&group_idx) {
                entry.push(group_idx);
            }
        }
    }

    let mut ctx = GraphContext {
        dns,
        inbounds,
        outbounds,
        runtime_rule_sets,
        certificates,
        ntp,
        api,
        implicit_dns_resolvers,
        freedom_safety_groups,
        edges: BTreeMap::new(),
    };
    ctx.build();
    ctx.detect_cycles()
}

fn collect_implicit_non_fakeip_resolvers(dns: &NativeDnsPlan) -> Vec<usize> {
    let mut seeds = Vec::new();
    for rule in dns.rules() {
        match rule.action {
            DnsRuleAction::Route(dst, _) | DnsRuleAction::Evaluate { resolver: dst, .. } => {
                seeds.push(dst);
            }
            DnsRuleAction::Respond(_)
            | DnsRuleAction::Predefined(_)
            | DnsRuleAction::Reject(_)
            | DnsRuleAction::Drop
            | DnsRuleAction::SetOptions(_) => {}
        }
    }
    if let Some(fin) = dns.final_index() {
        seeds.push(fin);
    }

    let mut visited = HashSet::new();
    let mut out = BTreeSet::new();
    while let Some(idx) = seeds.pop() {
        if !visited.insert(idx) {
            continue;
        }
        match dns.resolver(idx) {
            NativeDnsResolverKind::Group(group) => {
                for member in group.members() {
                    seeds.push(member.index());
                }
            }
            NativeDnsResolverKind::FakeIp(_) => {}
            _ => {
                out.insert(idx);
            }
        }
    }
    out.into_iter().collect()
}

fn host_str_is_domain(raw: &str) -> bool {
    let trimmed = raw
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(raw);
    !trimmed.is_empty() && trimmed.parse::<IpAddr>().is_err()
}

fn outbound_outer_l4(ob: &OutboundHandlerPlan) -> L4Need {
    match ob.protocol() {
        OutboundProtocolPlan::Hysteria2(_)
        | OutboundProtocolPlan::Tuic(_)
        | OutboundProtocolPlan::Wireguard(_) => L4Need::Udp,
        OutboundProtocolPlan::Shadowsocks(ss) => {
            if let Some(stream) = ob.stream() {
                stream_network_l4(stream)
            } else {
                match (ss.tcp_relay(), ss.udp_relay()) {
                    (true, true) => L4Need::Both,
                    (false, true) => L4Need::Udp,
                    _ => L4Need::Tcp,
                }
            }
        }
        OutboundProtocolPlan::Socks(s) => match (s.tcp_relay(), s.udp_relay()) {
            (true, true) => L4Need::Both,
            (false, true) => L4Need::Udp,
            _ => L4Need::Tcp,
        },
        _ => ob.stream().map_or(L4Need::Tcp, stream_network_l4),
    }
}

fn stream_network_l4(stream: &crate::StreamPlan) -> L4Need {
    match stream.network() {
        StreamNetwork::Quic | StreamNetwork::Mkcp => L4Need::Udp,
        StreamNetwork::Xhttp => match stream.xhttp().and_then(crate::XhttpPlan::native) {
            Some(super::xhttp::NativeXhttpPlan::Outbound {
                version: super::xhttp::XhttpHttpVersion::H3,
                ..
            }) => L4Need::Udp,
            _ => L4Need::Tcp,
        },
        _ => L4Need::Tcp,
    }
}

fn stream_ech(security: &StreamSecurityPlan) -> Option<&ClientEchPlan> {
    match security {
        StreamSecurityPlan::Tls(tls) => tls.raw_client().and_then(|client| client.ech()),
        StreamSecurityPlan::None | StreamSecurityPlan::Reality(_) => None,
    }
}

impl GraphContext<'_> {
    fn push_edge(&mut self, from: Node, to: Node) {
        let list = self.edges.entry(from).or_default();
        if !list.contains(&to) {
            list.push(to);
        }
    }

    fn push_implicit_dns_edges(&mut self, from: Node) {
        let targets = self.implicit_dns_resolvers.clone();
        for r in targets {
            self.push_edge(from, Node::Resolver(r));
        }
    }

    fn push_ech_edges(&mut self, from: Node, ech: Option<&ClientEchPlan>) {
        if let Some(ech) = ech
            && let ClientEchSource::DynamicDns {
                domain_resolver, ..
            } = &ech.source
        {
            if let Some(r) = domain_resolver {
                self.push_edge(from, Node::Resolver(r.index()));
            } else {
                self.push_implicit_dns_edges(from);
            }
        }
    }

    fn push_domain_or_detour_edges(
        &mut self,
        from: Node,
        is_domain: bool,
        explicit_resolver: Option<DnsResolverId>,
        detour_idx: Option<usize>,
        net: L4Need,
        allow_implicit_when_no_detour_or_resolver: bool,
    ) {
        if is_domain {
            if let Some(r) = explicit_resolver {
                self.push_edge(from, Node::Resolver(r.index()));
            } else if allow_implicit_when_no_detour_or_resolver && detour_idx.is_none() {
                self.push_implicit_dns_edges(from);
            }
            if let Some(d) = detour_idx {
                self.push_edge(
                    from,
                    Node::OutboundCall {
                        idx: d,
                        target_is_domain: explicit_resolver.is_none(),
                        net,
                    },
                );
            }
        } else if let Some(d) = detour_idx {
            // Literal IP still flows through the detour outbound chain.
            self.push_edge(
                from,
                Node::OutboundCall {
                    idx: d,
                    target_is_domain: false,
                    net,
                },
            );
        }
    }

    fn build(&mut self) {
        for idx in 0..self.dns.resolvers().len() {
            self.build_resolver(idx);
        }
        for idx in 0..self.outbounds.len() {
            for target_is_domain in [false, true] {
                for net in [L4Need::Tcp, L4Need::Udp, L4Need::Both] {
                    self.build_outbound_call(idx, target_is_domain, net);
                }
            }
        }
        if let Some(rs) = self.runtime_rule_sets {
            for group_idx in 0..rs.remote_groups.len() {
                self.build_remote_rule_set_group(group_idx);
            }
        }
        for (cert_idx, cert) in self.certificates.iter().enumerate() {
            match &cert.kind {
                NativeCertificateProviderKind::Acme(_) => self.build_acme(cert_idx),
                NativeCertificateProviderKind::CloudflareOriginCa(_) => {
                    self.build_cloudflare_ca(cert_idx);
                }
                NativeCertificateProviderKind::Static { .. }
                | NativeCertificateProviderKind::LocalCa(_) => {}
            }
        }
        self.build_ntp();
        self.build_api_ui();
        for inb_idx in 0..self.inbounds.len() {
            self.build_inbound_domain_dest(inb_idx);
        }
    }

    fn build_resolver(&mut self, idx: usize) {
        let from = Node::Resolver(idx);
        let resolver = self.dns.resolver(idx);
        if let NativeDnsResolverKind::Group(group) = resolver {
            for member in group.members() {
                self.push_edge(from, Node::Resolver(member.index()));
            }
        }
        let resolver_l4 = match resolver {
            NativeDnsResolverKind::Udp { .. }
            | NativeDnsResolverKind::Quic { .. }
            | NativeDnsResolverKind::Http3(_) => L4Need::Udp,
            _ => L4Need::Tcp,
        };
        let is_stream_tcp = matches!(
            resolver,
            NativeDnsResolverKind::Tcp { .. }
                | NativeDnsResolverKind::Tls { .. }
                | NativeDnsResolverKind::Http(_)
                | NativeDnsResolverKind::Http2c(_)
                | NativeDnsResolverKind::Https(_)
        );
        let r_sni = resolver.client_tls().map(crate::RawTlsClientPlan::server_name);
        if let Some(server) = resolver.server() {
            let is_domain = server.unix_path().is_none()
                && matches!(server.address, AddressPlan::Domain(_));
            let explicit_r = server.bootstrap.or(server.domain_resolver());
            self.push_domain_or_detour_edges(
                from,
                is_domain,
                explicit_r,
                server.detour_index,
                resolver_l4,
                true,
            );
            // Local ingress / sniRouter / fallback / REALITY domain dest check (`L02-03`, `L1834`):
            // applies when an un-detoured stream-TCP resolver targets a local listener.
            if is_stream_tcp && server.detour_index.is_none() {
                let matched_inbounds = self.find_matching_local_domain_dest_inbounds(
                    server.netns(),
                    server.unix_path(),
                    &server.address,
                    server.port,
                    r_sni,
                );
                for inb_idx in matched_inbounds {
                    self.push_edge(from, Node::InboundDomainDest(inb_idx));
                }
            }
        }
        if let Some(tls) = resolver.client_tls() {
            self.push_ech_edges(from, tls.ech());
        }
    }

    #[allow(
        clippy::too_many_lines,
        reason = "outbound bootstrap graph builder inspects all protocol variants, download channels, ECH, and realm dependencies"
    )]
    fn build_outbound_call(&mut self, idx: usize, target_is_domain: bool, net: L4Need) {
        let from = Node::OutboundCall {
            idx,
            target_is_domain,
            net,
        };
        let Some(ob) = self.outbounds.get(idx) else {
            return;
        };
        match ob.protocol() {
            OutboundProtocolPlan::Blackhole | OutboundProtocolPlan::VlessReverse(_) => return,
            OutboundProtocolPlan::Group(group) => {
                for &m in group.member_indices() {
                    self.push_edge(
                        from,
                        Node::OutboundCall {
                            idx: m,
                            target_is_domain,
                            net,
                        },
                    );
                }
                if let Some(fb) = group.fallback_outbound_index() {
                    self.push_edge(
                        from,
                        Node::OutboundCall {
                            idx: fb,
                            target_is_domain,
                            net,
                        },
                    );
                }
                return;
            }
            OutboundProtocolPlan::Freedom(freedom) => {
                if target_is_domain {
                    if let Some(r) = freedom.domain_resolver() {
                        self.push_edge(from, Node::Resolver(r.index()));
                    } else {
                        self.push_implicit_dns_edges(from);
                    }
                }
                if let Some(groups) = self.freedom_safety_groups.get(&idx).cloned() {
                    for g in groups {
                        self.push_edge(from, Node::RemoteRuleSetGroup(g));
                    }
                }
                return;
            }
            OutboundProtocolPlan::Socks(socks) => {
                if target_is_domain
                    && matches!(net, L4Need::Tcp | L4Need::Both)
                    && socks.version() == SocksOutboundVersion::V4
                {
                    if let Some(r) = socks.domain_resolver() {
                        self.push_edge(from, Node::Resolver(r.index()));
                    } else {
                        self.push_implicit_dns_edges(from);
                    }
                }
            }
            OutboundProtocolPlan::Vless(vless) => {
                if target_is_domain
                    && matches!(net, L4Need::Udp | L4Need::Both)
                    && vless.udp_encoding() == VlessUdpEncoding::PacketAddr
                {
                    if let Some(r) = vless.physical_resolver() {
                        self.push_edge(from, Node::Resolver(r.index()));
                    } else {
                        self.push_implicit_dns_edges(from);
                    }
                }
            }
            OutboundProtocolPlan::Wireguard(wg) => {
                if target_is_domain {
                    if let Some(r) = wg.settings.domain_resolver_id {
                        self.push_edge(from, Node::Resolver(r.index()));
                    } else {
                        self.push_implicit_dns_edges(from);
                    }
                }
                let outer_resolver = wg.dial.domain_resolver;
                let detour_idx = wg.dial.options.detour_index;
                for peer in &wg.settings.peers {
                    let Some(ep) = &peer.endpoint else {
                        continue;
                    };
                    let is_domain = matches!(ep.address, Host::Domain(_));
                    self.push_domain_or_detour_edges(
                        from,
                        is_domain,
                        outer_resolver,
                        detour_idx,
                        L4Need::Udp,
                        true,
                    );
                }
                return;
            }
            OutboundProtocolPlan::Vmess(_)
            | OutboundProtocolPlan::Trojan(_)
            | OutboundProtocolPlan::AnyTls(_)
            | OutboundProtocolPlan::Shadowsocks(_)
            | OutboundProtocolPlan::Http(_)
            | OutboundProtocolPlan::Hysteria2(_)
            | OutboundProtocolPlan::Tuic(_) => {}
        }

        // Own proxy outbound bootstrap edges (applies regardless of forwarded `target_is_domain`).
        let (own_is_domain, own_resolver, own_discovery): (
            bool,
            Option<DnsResolverId>,
            Option<&crate::ServerDiscoveryPlan>,
        ) = match ob.protocol() {
            OutboundProtocolPlan::Vless(v) => (
                !v.is_unix() && matches!(v.address(), AddressPlan::Domain(_)),
                v.physical_resolver(),
                v.discovery(),
            ),
            OutboundProtocolPlan::Vmess(vm) => {
                let is_dom = vm
                    .native()
                    .map_or(matches!(vm.address(), AddressPlan::Domain(_)), |n| {
                        !n.is_unix() && matches!(n.address(), AddressPlan::Domain(_))
                    });
                let r = vm
                    .native()
                    .and_then(crate::native::NativeVmessOutboundPlan::physical_resolver);
                let disc = vm.native().and_then(|n| n.discovery());
                (is_dom, r, disc)
            }
            OutboundProtocolPlan::Trojan(tr) => {
                let is_dom = tr.native().map_or(
                    matches!(tr.address(), AddressPlan::Domain(_)),
                    |n| {
                        n.tcp_endpoint()
                            .is_some_and(|(a, _)| matches!(a, AddressPlan::Domain(_)))
                    },
                );
                let r = tr
                    .native()
                    .and_then(crate::native::NativeTrojanOutboundPlan::physical_resolver);
                let disc = tr.native().and_then(|n| n.discovery());
                (is_dom, r, disc)
            }
            OutboundProtocolPlan::AnyTls(at) => {
                let is_dom = at.native().map_or(
                    matches!(at.address(), AddressPlan::Domain(_)),
                    |n| {
                        n.tcp_endpoint()
                            .is_some_and(|(a, _)| matches!(a, AddressPlan::Domain(_)))
                    },
                );
                let r = at
                    .native()
                    .and_then(crate::native::NativeAnyTlsOutboundPlan::domain_resolver);
                let disc = at.native().and_then(|n| n.discovery());
                (is_dom, r, disc)
            }
            OutboundProtocolPlan::Shadowsocks(ss) => (
                ss.tcp_endpoint()
                    .is_some_and(|(a, _)| matches!(a, AddressPlan::Domain(_))),
                ss.physical_resolver(),
                ss.discovery(),
            ),
            OutboundProtocolPlan::Http(h) => (
                !h.is_unix() && matches!(h.address(), AddressPlan::Domain(_)),
                h.domain_resolver(),
                h.discovery(),
            ),
            OutboundProtocolPlan::Socks(s) => (
                !s.is_unix() && matches!(s.address(), AddressPlan::Domain(_)),
                s.domain_resolver(),
                s.discovery(),
            ),
            OutboundProtocolPlan::Hysteria2(hy2) => (
                hy2.endpoint()
                    .is_some_and(|ep| matches!(ep.address, AddressPlan::Domain(_))),
                hy2.domain_resolver(),
                hy2.discovery(),
            ),
            OutboundProtocolPlan::Tuic(tu) => (
                matches!(tu.endpoint().address, AddressPlan::Domain(_)),
                tu.domain_resolver(),
                tu.discovery(),
            ),
            OutboundProtocolPlan::Blackhole
            | OutboundProtocolPlan::Freedom(_)
            | OutboundProtocolPlan::Group(_)
            | OutboundProtocolPlan::VlessReverse(_)
            | OutboundProtocolPlan::Wireguard(_) => return,
        };

        let outer_l4 = outbound_outer_l4(ob);
        if let Some(_disc) = own_discovery {
            // `server.discovery` always executes locally via `dial.domainResolver` or built-in DNS,
            // even when `dial.detour` is configured (`Spec L1176, L1181`).
            if let Some(r) = own_resolver {
                self.push_edge(from, Node::Resolver(r.index()));
            } else {
                self.push_implicit_dns_edges(from);
            }
        }
        self.push_domain_or_detour_edges(
            from,
            own_is_domain,
            own_resolver,
            ob.dial_options().detour_index,
            outer_l4,
            true,
        );

        if let Some(stream) = ob.stream() {
            self.push_ech_edges(from, stream_ech(stream.security()));
            if let Some(dl) = stream.xhttp_download() {
                if !dl.shares_main_target && dl.unix_path.is_none() {
                    if let Some(_disc) = dl.discovery.as_ref() {
                        if let Some(r) = dl.resolver {
                            self.push_edge(from, Node::Resolver(r.index()));
                        } else {
                            self.push_implicit_dns_edges(from);
                        }
                    }
                    let dl_is_h3 = dl
                        .transport
                        .native()
                        .is_some_and(|p| match p {
                            super::xhttp::NativeXhttpPlan::Outbound { version, .. } => {
                                version == super::xhttp::XhttpHttpVersion::H3
                            }
                            super::xhttp::NativeXhttpPlan::Negotiated { .. }
                            | super::xhttp::NativeXhttpPlan::Inbound { .. } => false,
                        });
                    self.push_domain_or_detour_edges(
                        from,
                        matches!(dl.server, AddressPlan::Domain(_)),
                        dl.resolver,
                        dl.dial_options.detour_index,
                        if dl_is_h3 { L4Need::Udp } else { L4Need::Tcp },
                        true,
                    );
                }
                self.push_ech_edges(from, stream_ech(&dl.security));
            }
        }
        match ob.protocol() {
            OutboundProtocolPlan::Hysteria2(hy2) => {
                self.push_ech_edges(from, hy2.tls().ech.as_ref());
                if let Some(realm) = hy2.realm() {
                    let origin_is_dom = host_str_is_domain(&realm.server_origin().host);
                    self.push_domain_or_detour_edges(
                        from,
                        origin_is_dom,
                        realm.domain_resolver(),
                        realm.detour_index(),
                        L4Need::Tcp,
                        true,
                    );
                    for stun in realm.stun_servers() {
                        if matches!(stun.host, Host::Domain(_)) {
                            if let Some(r) = realm.domain_resolver() {
                                self.push_edge(from, Node::Resolver(r.index()));
                            } else {
                                self.push_implicit_dns_edges(from);
                            }
                        }
                    }
                    if let Some(tls) = realm.tls() {
                        self.push_ech_edges(from, tls.ech.as_ref());
                    }
                }
            }
            OutboundProtocolPlan::Tuic(tu) => {
                self.push_ech_edges(from, tu.tls().ech.as_ref());
            }
            _ => {}
        }
    }

    fn build_remote_rule_set_group(&mut self, group_idx: usize) {
        let Some(group) = self
            .runtime_rule_sets
            .and_then(|rs| rs.remote_groups.get(group_idx))
        else {
            return;
        };
        let from = Node::RemoteRuleSetGroup(group_idx);
        let is_domain = host_str_is_domain(&group.origin.host);
        self.push_domain_or_detour_edges(
            from,
            is_domain,
            group.domain_resolver,
            group.detour_outbound_index,
            L4Need::Tcp,
            true,
        );
        if let Some(tls) = &group.tls {
            self.push_ech_edges(from, tls.ech.as_ref());
        }
    }

    fn build_acme(&mut self, cert_idx: usize) {
        let Some(NativeCertificateProviderKind::Acme(acme)) =
            self.certificates.get(cert_idx).map(|cert| &cert.kind)
        else {
            return;
        };
        let from = Node::AcmeProvider(cert_idx);
        let ca_is_domain = match &acme.ca {
            AcmeCaPlan::CustomUrl { origin, .. } => host_str_is_domain(&origin.host),
            AcmeCaPlan::LetsEncrypt
            | AcmeCaPlan::LetsEncryptStaging
            | AcmeCaPlan::ZeroSsl
            | AcmeCaPlan::Google => true,
        };
        let dns01_is_domain = match &acme.challenge {
            AcmeChallengePlan::Dns01(dns01) => match &dns01.provider {
                AcmeDns01ProviderPlan::AcmeDns { server_origin, .. } => {
                    host_str_is_domain(&server_origin.host)
                }
                AcmeDns01ProviderPlan::Cloudflare { .. }
                | AcmeDns01ProviderPlan::AliDns { .. } => true,
            },
            AcmeChallengePlan::TlsAlpn01 { .. } | AcmeChallengePlan::Http01 { .. } => false,
        };
        let needs_domain = ca_is_domain || dns01_is_domain;
        self.push_domain_or_detour_edges(
            from,
            needs_domain,
            acme.domain_resolver,
            acme.detour_index,
            L4Need::Tcp,
            true,
        );
    }

    fn build_cloudflare_ca(&mut self, cert_idx: usize) {
        let Some(NativeCertificateProviderKind::CloudflareOriginCa(cf)) =
            self.certificates.get(cert_idx).map(|cert| &cert.kind)
        else {
            return;
        };
        let from = Node::CloudflareCaProvider(cert_idx);
        self.push_domain_or_detour_edges(
            from,
            true,
            cf.domain_resolver,
            cf.detour_index,
            L4Need::Tcp,
            true,
        );
    }

    fn build_ntp(&mut self) {
        if !self.ntp.enabled {
            return;
        }
        let from = Node::Ntp;
        let is_domain = host_str_is_domain(&self.ntp.server);
        self.push_domain_or_detour_edges(
            from,
            is_domain,
            self.ntp.domain_resolver,
            self.ntp.detour_index,
            L4Need::Udp,
            true,
        );
    }

    fn build_api_ui(&mut self) {
        let Some(ui) = &self.api.ui else {
            return;
        };
        let Some(origin) = &ui.download_origin else {
            return;
        };
        let from = Node::ApiUi;
        let is_domain = host_str_is_domain(&origin.host);
        self.push_domain_or_detour_edges(
            from,
            is_domain,
            ui.domain_resolver,
            ui.detour_index,
            L4Need::Tcp,
            true,
        );
    }

    fn build_inbound_domain_dest(&mut self, inb_idx: usize) {
        let mut visited = HashSet::new();
        let mut has_non_reality_domain = false;
        let mut reality_servers: Vec<&RealityServerPlan> = Vec::new();
        collect_inbound_dest_requirements(
            inb_idx,
            self.inbounds,
            &mut visited,
            &mut has_non_reality_domain,
            &mut reality_servers,
        );
        if has_non_reality_domain {
            self.push_implicit_dns_edges(Node::InboundDomainDest(inb_idx));
        }
        for server in reality_servers {
            let is_domain = match server.target() {
                RealityTargetPlan::Tcp { host, .. } => host_str_is_domain(host),
                RealityTargetPlan::Unix { .. } => false,
            };
            self.push_domain_or_detour_edges(
                Node::InboundDomainDest(inb_idx),
                is_domain,
                server.domain_resolver(),
                server.detour_index(),
                L4Need::Tcp,
                true,
            );
        }
    }

    fn find_matching_local_domain_dest_inbounds(
        &self,
        resolver_netns: Option<&str>,
        resolver_unix: Option<&str>,
        resolver_addr: &AddressPlan,
        resolver_port: u16,
        resolver_sni: Option<&str>,
    ) -> Vec<usize> {
        let mut out = Vec::new();
        for (inb_idx, inb) in self.inbounds.iter().enumerate() {
            if !inb.has_listener() {
                continue;
            }
            let matched_listener = if let Some(u_path) = resolver_unix {
                inbound_has_unix_path(inb, u_path)
            } else if let AddressPlan::Ip(r_ip) = resolver_addr {
                inb.socket_options().netns.as_deref() == resolver_netns
                    && inbound_tcp_matches_target(inb, r_ip.to_canonical(), resolver_port)
            } else {
                false
            };
            if !matched_listener {
                continue;
            }
            if self.inbound_branch_hits_domain_dest(inb_idx, resolver_sni) {
                out.push(inb_idx);
            }
        }
        out
    }

    fn inbound_branch_hits_domain_dest(&self, start_idx: usize, resolver_sni: Option<&str>) -> bool {
        let mut visited = HashSet::new();
        let mut current = start_idx;
        while visited.insert(current) {
            let Some(inb) = self.inbounds.get(current) else {
                return false;
            };
            if let InboundProtocolPlan::SniRouter(sr) = inb.protocol() {
                let target = resolver_sni
                    .filter(|s| !s.is_empty())
                    .and_then(|sni| sr.explicit_match_sni(sni))
                    .or_else(|| sr.default_target());
                match target {
                    Some(SniRouterTarget::Dest(dest)) => {
                        return matches!(
                            &dest.target,
                            SniRouterDestTarget::Tcp(t) if matches!(t.host, AddressPlan::Domain(_))
                        );
                    }
                    Some(SniRouterTarget::Inbound { inbound_index, .. }) => {
                        current = *inbound_index;
                    }
                    Some(SniRouterTarget::DnsInbound { .. }) | None => return false,
                }
            } else {
                if inbound_leaf_has_domain_dest(inb) {
                    return true;
                }
                if let Some(d) = inb.detour() {
                    current = d.inbound_index;
                } else {
                    return false;
                }
            }
        }
        false
    }

    fn detect_cycles(&self) -> Result<(), ConfigError> {
        #[derive(Clone, Copy, Eq, PartialEq)]
        enum Color {
            Unvisited,
            Visiting,
            Visited,
        }

        fn dfs(
            node: Node,
            edges: &BTreeMap<Node, Vec<Node>>,
            colors: &mut HashMap<Node, Color>,
            stack: &mut Vec<Node>,
        ) -> Option<Vec<Node>> {
            colors.insert(node, Color::Visiting);
            stack.push(node);
            if let Some(neighbors) = edges.get(&node) {
                for &next in neighbors {
                    match colors.get(&next).copied().unwrap_or(Color::Unvisited) {
                        Color::Visiting => {
                            let start = stack.iter().position(|n| *n == next).unwrap_or(0);
                            let mut cycle = stack.get(start..).unwrap_or_default().to_vec();
                            cycle.push(next);
                            return Some(cycle);
                        }
                        Color::Unvisited => {
                            if let Some(cycle) = dfs(next, edges, colors, stack) {
                                return Some(cycle);
                            }
                        }
                        Color::Visited => {}
                    }
                }
            }
            stack.pop();
            colors.insert(node, Color::Visited);
            None
        }

        let mut colors = HashMap::new();
        let mut stack = Vec::new();
        for &node in self.edges.keys() {
            if colors.get(&node).copied().unwrap_or(Color::Unvisited) == Color::Unvisited
                && let Some(cycle) = dfs(node, &self.edges, &mut colors, &mut stack)
            {
                let path = cycle
                    .first()
                    .copied()
                    .map_or_else(|| "$.outbound".to_owned(), |n| self.node_config_path(n));
                return Err(invalid(&path, "bootstrap dependency cycle detected"));
            }
        }
        Ok(())
    }

    fn node_config_path(&self, node: Node) -> String {
        match node {
            Node::Resolver(i) => format!("$.dns.resolvers[{i}]"),
            Node::OutboundCall { idx, .. } => format!("$.outbound[{idx}]"),
            Node::RemoteRuleSetGroup(g) => {
                if let Some(rs) = self.runtime_rule_sets
                    && let Some(group) = rs.remote_groups.get(g)
                    && let Some(first) = group.declarations.first()
                {
                    return format!("$.ruleSets.{}.url", first.tag);
                }
                "$.ruleSets".to_owned()
            }
            Node::AcmeProvider(i) | Node::CloudflareCaProvider(i) => {
                format!("$.certificates[{i}]")
            }
            Node::Ntp => "$.general.ntp".to_owned(),
            Node::ApiUi => "$.general.api.ui".to_owned(),
            Node::InboundDomainDest(i) => format!("$.inbound[{i}]"),
        }
    }
}

fn inbound_has_unix_path(inb: &InboundHandlerPlan, target_unix: &str) -> bool {
    if inb.unix_listeners().iter().any(|u| &*u.path == target_unix) {
        return true;
    }
    match inb.protocol() {
        InboundProtocolPlan::AnyTls(p) => p.unix_listen().is_some_and(|(u, _)| u == target_unix),
        InboundProtocolPlan::Trojan(p) => p.unix_listen().is_some_and(|(u, _)| u == target_unix),
        InboundProtocolPlan::Vmess(p) => p.unix_listen().is_some_and(|(u, _)| u == target_unix),
        InboundProtocolPlan::Shadowsocks(p) => p.unix_listen().is_some_and(|(u, _)| u == target_unix),
        InboundProtocolPlan::HysteriaRealm(p) => p.unix_listen().is_some_and(|(u, _)| u == target_unix),
        _ => false,
    }
}

fn listen_ip_matches_target(listen_ip: IpAddr, target_ip: IpAddr) -> bool {
    let listen_ip = listen_ip.to_canonical();
    let target_ip = target_ip.to_canonical();
    if listen_ip == target_ip {
        return true;
    }
    match (listen_ip, target_ip) {
        (IpAddr::V4(v4), IpAddr::V4(_)) => v4.is_unspecified(),
        (IpAddr::V6(v6), IpAddr::V6(_)) => v6.is_unspecified(),
        _ => false,
    }
}

fn inbound_tcp_matches_target(inb: &InboundHandlerPlan, target_ip: IpAddr, target_port: u16) -> bool {
    let matches_primary_ip = match inb.listen() {
        InboundListenPlan::Any => true,
        InboundListenPlan::Ip(ip) => listen_ip_matches_target(*ip, target_ip),
        InboundListenPlan::Localhost => target_ip.is_loopback(),
    };
    if matches_primary_ip
        && inb
            .ports()
            .iter()
            .any(|range| target_port >= range.from() && target_port <= range.to())
    {
        return true;
    }
    if inb.additional_tcp_listeners().iter().any(|sock| {
        sock.address.port() == target_port
            && listen_ip_matches_target(sock.address.ip(), target_ip)
    }) {
        return true;
    }
    inb.host_selections().iter().any(|hs| {
        hs.networks.contains(&weneed_routing_core::Network::Tcp)
            && hs
                .ports
                .iter()
                .any(|r| target_port >= r.from() && target_port <= r.to())
            && hs.terms.iter().any(|t| t.interval.contains(target_ip))
    })
}

fn collect_sni_target_dest_requirements<'a>(
    target: &'a SniRouterTarget,
    inbounds: &'a [InboundHandlerPlan],
    visited: &mut HashSet<usize>,
    has_non_reality_domain: &mut bool,
    reality_servers: &mut Vec<&'a RealityServerPlan>,
) {
    match target {
        SniRouterTarget::Dest(dest) => {
            if matches!(
                &dest.target,
                SniRouterDestTarget::Tcp(t) if matches!(t.host, AddressPlan::Domain(_))
            ) {
                *has_non_reality_domain = true;
            }
        }
        SniRouterTarget::DnsInbound { .. } => {}
        SniRouterTarget::Inbound { inbound_index, .. } => {
            collect_inbound_dest_requirements(
                *inbound_index,
                inbounds,
                visited,
                has_non_reality_domain,
                reality_servers,
            );
        }
    }
}

fn collect_inbound_dest_requirements<'a>(
    inb_idx: usize,
    inbounds: &'a [InboundHandlerPlan],
    visited: &mut HashSet<usize>,
    has_non_reality_domain: &mut bool,
    reality_servers: &mut Vec<&'a RealityServerPlan>,
) {
    if !visited.insert(inb_idx) {
        return;
    }
    let Some(inb) = inbounds.get(inb_idx) else {
        return;
    };
    if let InboundProtocolPlan::SniRouter(sr) = inb.protocol() {
        for rule in sr.rules() {
            collect_sni_target_dest_requirements(
                rule.target(),
                inbounds,
                visited,
                has_non_reality_domain,
                reality_servers,
            );
        }
        if let Some(default_target) = sr.default_target() {
            collect_sni_target_dest_requirements(
                default_target,
                inbounds,
                visited,
                has_non_reality_domain,
                reality_servers,
            );
        }
        return;
    }
    let has_fallback_domain = match inb.protocol() {
        InboundProtocolPlan::AnyTls(p) => p.fallbacks().iter().any(|fb| {
            matches!(&fb.dest, super::anytls::AnyTlsFallbackDest::Tcp(t) if matches!(t.host, AddressPlan::Domain(_)))
        }),
        InboundProtocolPlan::Trojan(p) => p.fallbacks().iter().any(|fb| {
            matches!(&fb.dest, super::anytls::AnyTlsFallbackDest::Tcp(t) if matches!(t.host, AddressPlan::Domain(_)))
        }),
        InboundProtocolPlan::Vless(p) => p.fallbacks().iter().any(|fb| {
            matches!(&fb.dest, super::anytls::AnyTlsFallbackDest::Tcp(t) if matches!(t.host, AddressPlan::Domain(_)))
        }),
        _ => false,
    };
    if has_fallback_domain {
        *has_non_reality_domain = true;
    }
    if let Some(stream) = inb.stream()
        && let StreamSecurityPlan::Reality(RealityPlan::Server(server)) = stream.security()
    {
        reality_servers.push(server);
    }
    if let Some(d) = inb.detour() {
        collect_inbound_dest_requirements(
            d.inbound_index,
            inbounds,
            visited,
            has_non_reality_domain,
            reality_servers,
        );
    }
}

fn inbound_leaf_has_domain_dest(inb: &InboundHandlerPlan) -> bool {
    let has_fallback_domain = match inb.protocol() {
        InboundProtocolPlan::AnyTls(p) => p
            .fallbacks()
            .iter()
            .any(|fb| matches!(&fb.dest, super::anytls::AnyTlsFallbackDest::Tcp(t) if matches!(t.host, AddressPlan::Domain(_)))),
        InboundProtocolPlan::Trojan(p) => p
            .fallbacks()
            .iter()
            .any(|fb| matches!(&fb.dest, super::anytls::AnyTlsFallbackDest::Tcp(t) if matches!(t.host, AddressPlan::Domain(_)))),
        InboundProtocolPlan::Vless(p) => p
            .fallbacks()
            .iter()
            .any(|fb| matches!(&fb.dest, super::anytls::AnyTlsFallbackDest::Tcp(t) if matches!(t.host, AddressPlan::Domain(_)))),
        _ => false,
    };
    if has_fallback_domain {
        return true;
    }
    inb.stream().is_some_and(|stream| match stream.security() {
        StreamSecurityPlan::Reality(RealityPlan::Server(server)) => {
            server.detour_index().is_some()
                || match server.target() {
                    RealityTargetPlan::Tcp { host, .. } => host_str_is_domain(host),
                    RealityTargetPlan::Unix { .. } => false,
                }
        }
        _ => false,
    })
}

#[cfg(test)]
#[path = "../unit_tests/native_bootstrap_graph_tests.rs"]
mod tests;
