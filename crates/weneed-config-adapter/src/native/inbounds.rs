// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::collections::HashSet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;

use serde_json::Value;
use weneed_routing_core::Network;

use crate::config::GeneralLimits;
use crate::handler::{
    InboundHostSelectionPlan, InboundListenerCaps, InboundSocketOptions, InboundSocketPlan,
    InboundUnixSocketPlan,
};
use crate::json::JsonObject;
use crate::{
    ConfigError, ConfigWarning, InboundHandlerPlan, InboundProtocolPlan, SocksAuthPlan, StreamPlan,
};

use super::access_control::InboundAccessControl;
use super::dns_inbound::{NativeDnsInboundPlan, NativeDnsInboundTransport};
use super::inbound_link::{
    PendingInboundLinks, evaluate_inbound_exposure_warnings, resolve_inbounds_sni_and_detours,
};
use super::listen::{
    ListenPolicy, ListenSink, collect_listen_entries, listen_unix_kind_flags, listener_networks,
    resolve_stream_trusted_xff,
};
use super::proxy_inbound::{parse_http, parse_mixed, parse_socks};
use super::tun::{NativeTunPlan, NativeTunUdpNatPlan, TunHostPlatform};
use super::{
    NativeQuicGeneralPlan, access_control, anytls, certificates, connection_policy, direct_inbound,
    dns_inbound, empty_object, hysteria2, hysteria_realm, invalid, missing, nowhere,
    nowhere_egress, optional_name, optional_string, required_string, rules, security, shadowsocks,
    sni_router, take_object, transparent_inbound, trojan, tuic, tun, unique_tag, vless,
    vless_reverse, vmess,
};

#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub(super) struct PhysicalListenerEntry {
    pub(super) network: Network,
    pub(super) netns: Option<Box<str>>,
    pub(super) address: SocketAddr,
    pub(super) dual_stack: bool,
}

impl PhysicalListenerEntry {
    pub(super) fn collides_with(&self, other: &Self) -> bool {
        if self.network != other.network
            || self.netns != other.netns
            || self.address.port() != other.address.port()
        {
            return false;
        }
        let a_ip = self.address.ip().to_canonical();
        let b_ip = other.address.ip().to_canonical();
        if a_ip == b_ip {
            return true;
        }
        let a_v4_wild = a_ip == IpAddr::V4(Ipv4Addr::UNSPECIFIED)
            || (a_ip == IpAddr::V6(Ipv6Addr::UNSPECIFIED) && self.dual_stack);
        let b_v4_wild = b_ip == IpAddr::V4(Ipv4Addr::UNSPECIFIED)
            || (b_ip == IpAddr::V6(Ipv6Addr::UNSPECIFIED) && other.dual_stack);
        let a_covers_v4 = matches!(a_ip, IpAddr::V4(_))
            || (a_ip == IpAddr::V6(Ipv6Addr::UNSPECIFIED) && self.dual_stack);
        let b_covers_v4 = matches!(b_ip, IpAddr::V4(_))
            || (b_ip == IpAddr::V6(Ipv6Addr::UNSPECIFIED) && other.dual_stack);
        let a_v6_wild = a_ip == IpAddr::V6(Ipv6Addr::UNSPECIFIED);
        let b_v6_wild = b_ip == IpAddr::V6(Ipv6Addr::UNSPECIFIED);

        (a_v4_wild && b_covers_v4)
            || (b_v4_wild && a_covers_v4)
            || (a_v6_wild && b_ip.is_ipv6())
            || (b_v6_wild && a_ip.is_ipv6())
    }
}

pub(super) struct ParsedInbounds {
    pub(super) sockets: Vec<InboundHandlerPlan>,
    pub(super) tuns: Vec<NativeTunPlan>,
    pub(super) dns: Vec<NativeDnsInboundPlan>,
    pub(super) tcp_sockets: HashSet<SocketAddr>,
    pub(super) listeners: Vec<PhysicalListenerEntry>,
}

enum ParsedInboundProtocol {
    Proxy(Box<(InboundProtocolPlan, Option<crate::StreamPlan>)>),
    Dns(NativeDnsInboundTransport),
}

impl ParsedInboundProtocol {
    fn proxy(protocol: InboundProtocolPlan, stream: Option<crate::StreamPlan>) -> Self {
        Self::Proxy(Box::new((protocol, stream)))
    }
}

#[derive(Default)]
pub(super) struct ListenCollection {
    pub(super) tcp: Vec<InboundSocketPlan>,
    pub(super) udp: Vec<InboundSocketPlan>,
    pub(super) host_selections: Vec<InboundHostSelectionPlan>,
    pub(super) unix_listeners: Vec<InboundUnixSocketPlan>,
}

impl ListenCollection {
    pub(super) fn has_any(&self) -> bool {
        !self.tcp.is_empty()
            || !self.udp.is_empty()
            || !self.host_selections.is_empty()
            || !self.unix_listeners.is_empty()
    }

    pub(super) fn has_ip_tcp(&self) -> bool {
        !self.tcp.is_empty()
            || self
                .host_selections
                .iter()
                .any(|h| h.networks.contains(&Network::Tcp))
    }

    pub(super) fn has_tcp(&self) -> bool {
        self.has_ip_tcp() || !self.unix_listeners.is_empty()
    }

    pub(super) fn has_udp(&self) -> bool {
        !self.udp.is_empty()
            || self
                .host_selections
                .iter()
                .any(|h| h.networks.contains(&Network::Udp))
    }
}

fn build_inbound_handler_from_collection(
    tag: String,
    name: Option<Box<str>>,
    inbound_policy: Option<Box<str>>,
    handshake_timeout_secs: Option<u64>,
    mut protocol: InboundProtocolPlan,
    stream: Option<StreamPlan>,
    mut coll: ListenCollection,
) -> InboundHandlerPlan {
    let has_ip_tcp = coll.has_ip_tcp();
    let has_tcp = coll.has_tcp();
    let has_udp = coll.has_udp();
    let has_listener = coll.has_any();
    if let InboundProtocolPlan::HysteriaRealm(realm) = &mut protocol {
        realm.apply_unix_policy(coll.unix_listeners.first());
    }
    let (primary, primary_is_udp_only) = if !coll.tcp.is_empty() {
        (Some(coll.tcp.remove(0)), false)
    } else if !coll.udp.is_empty() {
        (Some(coll.udp.remove(0)), true)
    } else {
        (None, false)
    };
    if let Some(InboundSocketPlan {
        address,
        access_control,
        options: socket_options,
    }) = primary
    {
        let caps = InboundListenerCaps::empty()
            .with_flag(InboundListenerCaps::HAS_LISTENER, true)
            .with_flag(InboundListenerCaps::HAS_TCP, has_tcp)
            .with_flag(InboundListenerCaps::HAS_IP_TCP, has_ip_tcp)
            .with_flag(InboundListenerCaps::HAS_UDP, has_udp)
            .with_flag(InboundListenerCaps::PRIMARY_IS_UDP_ONLY, primary_is_udp_only);
        InboundHandlerPlan::native(
            tag,
            address.ip(),
            address.port(),
            protocol,
            stream,
            access_control,
        )
        .with_name(name)
        .with_socket_options(socket_options)
        .with_additional_tcp_listeners(coll.tcp)
        .with_additional_udp_listeners(coll.udp)
        .with_host_selections(coll.host_selections)
        .with_unix_listeners(coll.unix_listeners)
        .with_listener_caps(caps)
        .with_policy(inbound_policy)
        .with_handshake_timeout_secs(handshake_timeout_secs)
    } else {
        let caps = InboundListenerCaps::empty()
            .with_flag(InboundListenerCaps::HAS_LISTENER, has_listener)
            .with_flag(InboundListenerCaps::HAS_TCP, has_tcp)
            .with_flag(InboundListenerCaps::HAS_IP_TCP, has_ip_tcp)
            .with_flag(InboundListenerCaps::HAS_UDP, has_udp);
        InboundHandlerPlan::native_listenerless(tag, protocol, stream)
            .with_name(name)
            .with_host_selections(coll.host_selections)
            .with_unix_listeners(coll.unix_listeners)
            .with_listener_caps(caps)
            .with_policy(inbound_policy)
            .with_handshake_timeout_secs(handshake_timeout_secs)
    }
}

fn parse_optional_inbound_detour(
    inbound: &mut JsonObject,
) -> Result<(Option<String>, String), ConfigError> {
    let path = inbound.field_path("detour");
    let tag = optional_string(inbound, "detour")?;
    if tag.as_deref().is_some_and(str::is_empty) {
        return Err(invalid(&path, "inbound detour cannot be empty"));
    }
    Ok((tag, path))
}

pub(super) struct InboundProtocolCtx<'a, 'c> {
    pub(super) certificates: &'a mut certificates::Certificates<'c>,
    pub(super) policy_refs: &'a mut connection_policy::PolicyReferences,
    pub(super) limits: GeneralLimits,
    pub(super) general_quic: NativeQuicGeneralPlan,
    pub(super) startup_now_ms: i64,
    pub(super) tun_platform: TunHostPlatform,
    pub(super) default_udp_nat: Option<NativeTunUdpNatPlan>,
    pub(super) warnings: &'a mut Vec<ConfigWarning>,
}

pub(super) struct ParseInboundsOptions<'a> {
    pub(super) limits: GeneralLimits,
    pub(super) general_quic: NativeQuicGeneralPlan,
    pub(super) connection_policy: &'a connection_policy::NativeConnectionPolicyPlan,
    pub(super) default_access_control: Option<&'a Arc<InboundAccessControl>>,
    pub(super) default_trusted_proxies: Option<&'a Arc<access_control::SourceList>>,
    pub(super) default_inbound_options: &'a InboundSocketOptions,
    pub(super) default_inbound_udp_nat: Option<(NativeTunUdpNatPlan, bool)>,
    pub(super) api_unix_keys: &'a [Vec<u8>],
    pub(super) startup_now_ms: i64,
    pub(super) allow_empty: bool,
    pub(super) tun_platform: TunHostPlatform,
}

pub(super) struct ParseInboundsCtx<'a, 'c> {
    pub(super) certificates: &'a mut certificates::Certificates<'c>,
    pub(super) rule_sets: &'a mut rules::RuleSets,
    pub(super) policy_refs: &'a mut connection_policy::PolicyReferences,
    pub(super) warnings: &'a mut Vec<ConfigWarning>,
}

#[allow(
    clippy::too_many_lines,
    reason = "inbound compiler dispatches every inbound protocol and threads shared policies, certificates, rule sets, and startup clock"
)]
pub(super) fn parse_inbounds(
    values: Vec<Value>,
    opts: &ParseInboundsOptions<'_>,
    ctx: &mut ParseInboundsCtx<'_, '_>,
) -> Result<ParsedInbounds, ConfigError> {
    let ParseInboundsOptions {
        limits,
        general_quic,
        connection_policy,
        default_access_control,
        default_trusted_proxies,
        default_inbound_options,
        default_inbound_udp_nat,
        api_unix_keys,
        startup_now_ms,
        allow_empty,
        tun_platform,
    } = *opts;
    let ParseInboundsCtx {
        certificates,
        rule_sets,
        policy_refs,
        warnings,
    } = ctx;
    if values.is_empty() {
        if allow_empty {
            return Ok(ParsedInbounds {
                sockets: Vec::new(),
                tuns: Vec::new(),
                dns: Vec::new(),
                tcp_sockets: HashSet::new(),
                listeners: Vec::new(),
            });
        }
        return Err(invalid(
            "$.inbound",
            "at least one business inbound is required by this build",
        ));
    }
    let mut tags = HashSet::new();
    let mut listeners: Vec<PhysicalListenerEntry> = Vec::new();
    let mut unix_stream_listeners: HashSet<Vec<u8>> = api_unix_keys.iter().cloned().collect();
    let mut socket_inbounds = Vec::new();
    let mut listenerless_paths: Vec<(usize, String)> = Vec::new();
    let mut listenerless_dns_paths: Vec<(usize, String)> = Vec::new();
    let mut pending_l4_checks: Vec<(usize, String, bool, bool)> = Vec::new();
    let mut pending_detours: Vec<(usize, String, String)> = Vec::new();
    let mut dns_inbounds = Vec::new();
    let mut tuns = Vec::new();
    for (index, value) in values.into_iter().enumerate() {
        let mut inbound = JsonObject::from_value(value, format!("$.inbound[{index}]"))?;
        let tag = unique_tag(&mut inbound, &mut tags)?;
        let name = optional_name(&mut inbound)?;
        let protocol_path = inbound.field_path("protocol");
        let kind = required_string(&mut inbound, "protocol")?;
        if kind == "tun" {
            if inbound.get_exact("listen").is_some() {
                return Err(invalid(
                    inbound.field_path("listen"),
                    "tun inbound does not accept listen",
                ));
            }
            if inbound.get_exact("multiplex").is_some() {
                return Err(invalid(
                    inbound.field_path("multiplex"),
                    "tun inbound does not accept multiplex",
                ));
            }
            let policy = policy_refs.link_optional(&mut inbound)?;
            tuns.push(tun::parse(
                &mut inbound,
                tun::TunIdentity { tag, name, policy },
                tun_platform,
                default_inbound_udp_nat,
                rule_sets,
                warnings,
            )?);
            inbound.finish()?;
            continue;
        }
        let listen_path = inbound.field_path("listen");
        let listen = inbound.take_exact("listen");
        if kind == "vlessReverse" {
            if listen.is_some() {
                return Err(invalid(
                    &listen_path,
                    "vlessReverse inbound does not accept listen",
                ));
            }
            let inbound_policy = policy_refs.link_optional(&mut inbound)?;
            let rev = vless_reverse::parse_inbound(&mut inbound)?;
            inbound.finish()?;
            socket_inbounds.push(
                InboundHandlerPlan::native_listenerless(
                    tag,
                    InboundProtocolPlan::VlessReverse(rev),
                    None,
                )
                .with_name(name)
                .with_policy(inbound_policy),
            );
            continue;
        }
        if kind == "nowhereEgress" {
            if listen.is_some() {
                return Err(invalid(
                    &listen_path,
                    "nowhereEgress inbound does not accept listen",
                ));
            }
            let inbound_policy = policy_refs.link_optional(&mut inbound)?;
            let eg = nowhere_egress::parse_inbound(
                &mut inbound,
                default_inbound_udp_nat.map(|(plan, _)| plan),
            )?;
            inbound.finish()?;
            socket_inbounds.push(
                InboundHandlerPlan::native_listenerless(
                    tag,
                    InboundProtocolPlan::NowhereEgress(eg),
                    None,
                )
                .with_name(name)
                .with_policy(inbound_policy),
            );
            continue;
        }
        if matches!(kind.as_str(), "http" | "socks" | "mixed") {
            if inbound.take_exact("transport").is_some() {
                return Err(invalid(
                    inbound.field_path("transport"),
                    "transport is not supported on http, socks, or mixed inbounds",
                ));
            }
            if inbound.take_exact("multiplex").is_some() {
                return Err(invalid(
                    inbound.field_path("multiplex"),
                    "multiplex is not supported on http, socks, or mixed inbounds",
                ));
            }
        }
        if matches!(kind.as_str(), "redirect" | "tproxy") {
            let (detour_tag, detour_path) = parse_optional_inbound_detour(&mut inbound)?;
            let Some(listen) = listen else {
                return Err(missing(&inbound, "listen"));
            };
            let plan = parse_transparent_inbound(
                inbound,
                TransparentInboundSpec {
                    tag,
                    name,
                    kind: &kind,
                    protocol_path: &protocol_path,
                    listen,
                    listen_path: &listen_path,
                },
                opts,
                &mut TransparentInboundSink {
                    rule_sets,
                    policy_refs,
                    listeners: &mut listeners,
                    warnings,
                },
            )?;
            let idx = socket_inbounds.len();
            socket_inbounds.push(plan);
            if let Some(dt) = detour_tag {
                pending_detours.push((idx, dt, detour_path));
            }
            continue;
        }
        if kind == "direct" {
            let (detour_tag, detour_path) = parse_optional_inbound_detour(&mut inbound)?;
            let has_listener = listen.is_some();
            let inbound_policy = policy_refs.link_optional(&mut inbound)?;
            let mut coll = ListenCollection::default();
            let direct_networks: &[Network] = if let Some(listen_val) = listen {
                let allowed = &[Network::Tcp, Network::Udp];
                collect_listen_entries(
                    listen_val,
                    &listen_path,
                    &ListenPolicy {
                        allowed,
                        supports_unix: true,
                        unix_forbidden_reason: "",
                        supports_pp_tcp: true,
                        pp_forbidden_reason: "",
                        handshake_timeout_secs: None,
                        defaults: default_inbound_options,
                        tun_platform,
                        default_access_control,
                    },
                    &mut ListenSink {
                        rule_sets,
                        listeners: &mut listeners,
                        unix_stream_listeners: &mut unix_stream_listeners,
                        out: &mut coll,
                        warnings,
                    },
                )?;
                if !coll.has_tcp() && !coll.has_udp() {
                    return Err(invalid(&listen_path, "direct inbound requires tcp or udp"));
                }
                match (coll.has_tcp(), coll.has_udp()) {
                    (true, true) => &[Network::Tcp, Network::Udp],
                    (true, false) => &[Network::Tcp],
                    (false, true) => &[Network::Udp],
                    (false, false) => unreachable!(),
                }
            } else {
                &[Network::Tcp]
            };
            let has_port_listener = !coll.tcp.is_empty()
                || !coll.udp.is_empty()
                || !coll.host_selections.is_empty();
            let direct_plan = direct_inbound::parse(
                &mut inbound,
                has_listener,
                has_port_listener,
                direct_networks,
                warnings,
            )?;
            inbound.finish()?;
            let idx = socket_inbounds.len();
            socket_inbounds.push(build_inbound_handler_from_collection(
                tag,
                name,
                inbound_policy,
                None,
                InboundProtocolPlan::Direct(direct_plan),
                None,
                coll,
            ));
            if !has_listener {
                listenerless_paths.push((idx, listen_path));
            }
            if let Some(dt) = detour_tag {
                pending_detours.push((idx, dt, detour_path));
            }
            continue;
        }
        let (detour_tag, detour_path) = if matches!(kind.as_str(), "sniRouter" | "hysteriaRealm" | "dns") {
            if kind == "dns" && inbound.get_exact("detour").is_some() {
                return Err(invalid(
                    inbound.field_path("detour"),
                    "dns inbound does not accept detour",
                ));
            }
            (None, String::new())
        } else {
            parse_optional_inbound_detour(&mut inbound)?
        };
        let ss_has_multiplex = kind == "shadowsocks" && inbound.get_exact("multiplex").is_some();
        let (mut protocol, inbound_policy, socks_hs_timeout, sni_router_mode) = match kind.as_str() {
            "http" => {
                let policy = policy_refs.link_optional(&mut inbound)?;
                let settings = take_object(&mut inbound, "settings")?
                    .unwrap_or_else(|| empty_object(inbound.field_path("settings")));
                let settings = parse_http(
                    &tag,
                    settings,
                    rule_sets,
                    policy_refs,
                    startup_now_ms,
                    default_inbound_udp_nat.map(|(plan, _)| plan),
                    warnings,
                )?;
                let (stream, handshake_timeout) = security::parse_proxy_inbound_security(
                    &mut inbound,
                    security::RawProxyInboundKind::Http,
                    certificates,
                    warnings,
                )?;
                (
                    ParsedInboundProtocol::proxy(InboundProtocolPlan::Http(settings), stream),
                    policy,
                    handshake_timeout,
                    false,
                )
            }
            "socks" => {
                let policy = policy_refs.link_optional(&mut inbound)?;
                let settings = take_object(&mut inbound, "settings")?
                    .unwrap_or_else(|| empty_object(inbound.field_path("settings")));
                let settings = parse_socks(
                    settings,
                    rule_sets,
                    policy_refs,
                    startup_now_ms,
                    default_inbound_udp_nat.map(|(plan, _)| plan),
                    warnings,
                )?
                .with_native_tag_and_protocol(&tag, weneed_routing_core::InboundProtocol::Socks);
                let (stream, handshake_timeout) = security::parse_proxy_inbound_security(
                    &mut inbound,
                    security::RawProxyInboundKind::Socks,
                    certificates,
                    warnings,
                )?;
                (
                    ParsedInboundProtocol::proxy(InboundProtocolPlan::Socks(settings), stream),
                    policy,
                    handshake_timeout,
                    false,
                )
            }
            "mixed" => {
                let policy = policy_refs.link_optional(&mut inbound)?;
                let settings = take_object(&mut inbound, "settings")?
                    .unwrap_or_else(|| empty_object(inbound.field_path("settings")));
                let settings = parse_mixed(
                    &tag,
                    settings,
                    rule_sets,
                    policy_refs,
                    startup_now_ms,
                    default_inbound_udp_nat.map(|(plan, _)| plan),
                    warnings,
                )?;
                let (stream, handshake_timeout) = security::parse_proxy_inbound_security(
                    &mut inbound,
                    security::RawProxyInboundKind::Mixed,
                    certificates,
                    warnings,
                )?;
                (
                    ParsedInboundProtocol::proxy(InboundProtocolPlan::Mixed(settings), stream),
                    policy,
                    handshake_timeout,
                    false,
                )
            }
            "vless" => {
                let policy = policy_refs.link_optional(&mut inbound)?;
                let mut proto_ctx = InboundProtocolCtx {
                    certificates,
                    policy_refs,
                    limits,
                    general_quic,
                    startup_now_ms,
                    tun_platform,
                    default_udp_nat: default_inbound_udp_nat.map(|(plan, _)| plan),
                    warnings,
                };
                let (settings, stream) = vless::inbound(&mut inbound, &mut proto_ctx)?;
                (
                    ParsedInboundProtocol::proxy(InboundProtocolPlan::Vless(settings), Some(stream)),
                    policy,
                    None,
                    false,
                )
            }
            "vmess" => {
                let policy = policy_refs.link_optional(&mut inbound)?;
                let mut proto_ctx = InboundProtocolCtx {
                    certificates,
                    policy_refs,
                    limits,
                    general_quic,
                    startup_now_ms,
                    tun_platform,
                    default_udp_nat: default_inbound_udp_nat.map(|(plan, _)| plan),
                    warnings,
                };
                let (settings, stream) = vmess::parse_inbound(&mut inbound, &mut proto_ctx)?;
                (
                    ParsedInboundProtocol::proxy(InboundProtocolPlan::Vmess(settings), Some(stream)),
                    policy,
                    None,
                    false,
                )
            }
            "anytls" => {
                let policy = policy_refs.link_optional(&mut inbound)?;
                let (settings, stream, hs_timeout) = anytls::parse_inbound(
                    &mut inbound,
                    certificates,
                    policy_refs,
                    startup_now_ms,
                    tun_platform,
                    default_inbound_udp_nat.map(|(plan, _)| plan),
                    warnings,
                )?;
                (
                    ParsedInboundProtocol::proxy(InboundProtocolPlan::AnyTls(settings), stream),
                    policy,
                    hs_timeout,
                    false,
                )
            }
            "hysteria2" => {
                let policy = policy_refs.link_optional(&mut inbound)?;
                let mut proto_ctx = InboundProtocolCtx {
                    certificates,
                    policy_refs,
                    limits,
                    general_quic,
                    startup_now_ms,
                    tun_platform,
                    default_udp_nat: default_inbound_udp_nat.map(|(plan, _)| plan),
                    warnings,
                };
                let settings = hysteria2::parse_inbound(&mut inbound, &mut proto_ctx)?;
                let hs_timeout = settings.handshake_timeout_secs();
                (
                    ParsedInboundProtocol::proxy(InboundProtocolPlan::Hysteria2(settings), None),
                    policy,
                    hs_timeout,
                    false,
                )
            }
            "tuic" => {
                let policy = policy_refs.link_optional(&mut inbound)?;
                let mut proto_ctx = InboundProtocolCtx {
                    certificates,
                    policy_refs,
                    limits,
                    general_quic,
                    startup_now_ms,
                    tun_platform,
                    default_udp_nat: default_inbound_udp_nat.map(|(plan, _)| plan),
                    warnings,
                };
                let settings = tuic::parse_inbound(&mut inbound, &mut proto_ctx)?;
                let hs_timeout = settings.handshake_timeout_secs();
                (
                    ParsedInboundProtocol::proxy(InboundProtocolPlan::Tuic(settings), None),
                    policy,
                    hs_timeout,
                    false,
                )
            }
            "nowhere" => {
                let policy = policy_refs.link_optional(&mut inbound)?;
                let explicit_policy_hs =
                    connection_policy.explicit_inbound_handshake_timeout_secs(policy.as_deref());
                let mut proto_ctx = InboundProtocolCtx {
                    certificates,
                    policy_refs,
                    limits,
                    general_quic,
                    startup_now_ms,
                    tun_platform,
                    default_udp_nat: default_inbound_udp_nat.map(|(plan, _)| plan),
                    warnings,
                };
                let (settings, stream, hs_timeout) =
                    nowhere::parse_inbound(&mut inbound, explicit_policy_hs, &mut proto_ctx)?;
                (
                    ParsedInboundProtocol::proxy(
                        InboundProtocolPlan::Nowhere(settings),
                        Some(stream),
                    ),
                    policy,
                    hs_timeout,
                    false,
                )
            }
            "hysteriaRealm" => {
                let policy = policy_refs.link_optional(&mut inbound)?;
                let (settings, stream, hs_timeout) = hysteria_realm::parse_inbound(
                    &mut inbound,
                    certificates,
                    rule_sets,
                    default_trusted_proxies,
                    policy_refs,
                    startup_now_ms,
                    warnings,
                )?;
                (
                    ParsedInboundProtocol::proxy(
                        InboundProtocolPlan::HysteriaRealm(settings),
                        stream,
                    ),
                    policy,
                    hs_timeout,
                    false,
                )
            }
            "trojan" => {
                let policy = policy_refs.link_optional(&mut inbound)?;
                let mut proto_ctx = InboundProtocolCtx {
                    certificates,
                    policy_refs,
                    limits,
                    general_quic,
                    startup_now_ms,
                    tun_platform,
                    default_udp_nat: default_inbound_udp_nat.map(|(plan, _)| plan),
                    warnings,
                };
                let (settings, stream) = trojan::parse_inbound(&mut inbound, &mut proto_ctx)?;
                (
                    ParsedInboundProtocol::proxy(InboundProtocolPlan::Trojan(settings), Some(stream)),
                    policy,
                    None,
                    false,
                )
            }
            "shadowsocks" => {
                let policy = policy_refs.link_optional(&mut inbound)?;
                let mut proto_ctx = InboundProtocolCtx {
                    certificates,
                    policy_refs,
                    limits,
                    general_quic,
                    startup_now_ms,
                    tun_platform,
                    default_udp_nat: default_inbound_udp_nat.map(|(plan, _)| plan),
                    warnings,
                };
                let (settings, stream) = shadowsocks::parse_inbound(&mut inbound, &mut proto_ctx)?;
                (
                    ParsedInboundProtocol::proxy(
                        InboundProtocolPlan::Shadowsocks(settings),
                        Some(stream),
                    ),
                    policy,
                    None,
                    false,
                )
            }
            "sniRouter" => {
                if inbound.get_exact("multiplex").is_some() {
                    return Err(invalid(
                        inbound.field_path("multiplex"),
                        "sniRouter inbound does not accept multiplex",
                    ));
                }
                let policy = policy_refs.link_optional(&mut inbound)?;
                let settings = sni_router::parse(&mut inbound, tun_platform)?;
                (
                    ParsedInboundProtocol::proxy(InboundProtocolPlan::SniRouter(settings), None),
                    policy,
                    None,
                    true,
                )
            }
            "dns" => {
                if inbound.get_exact("multiplex").is_some() {
                    return Err(invalid(
                        inbound.field_path("multiplex"),
                        "dns inbound does not accept multiplex",
                    ));
                }
                let policy = policy_refs.link_optional(&mut inbound)?;
                let (transport, hs) = dns_inbound::parse(
                    &mut inbound, certificates, rule_sets, default_trusted_proxies, warnings,
                )?;
                (
                    ParsedInboundProtocol::Dns(transport),
                    policy,
                    hs,
                    false,
                )
            }
            _ => {
                return Err(invalid(
                    inbound.field_path("protocol"),
                    "supported inbound protocols are http, socks, mixed, vless, vmess, anytls, hysteria2, tuic, nowhere, nowhereEgress, hysteriaRealm, trojan, shadowsocks, vlessReverse, direct, sniRouter, redirect, tproxy, dns and tun",
                ));
            }
        };
        if let ParsedInboundProtocol::Proxy(ref mut boxed) = protocol
            && let (_, Some(stream)) = boxed.as_mut()
        {
            resolve_stream_trusted_xff(
                stream,
                listen.as_ref(),
                rule_sets,
                default_trusted_proxies,
                warnings,
            )?;
        }
        if let ParsedInboundProtocol::Dns(dns_inbound::NativeDnsInboundTransport::Doh(
            ref mut doh,
        )) = protocol
        {
            let (any_abstract_unix, all_abstract_unix) = listen_unix_kind_flags(listen.as_ref());
            if any_abstract_unix
                && let Some(err_path) = doh.explicit_trusted_xff_unix_path()
            {
                return Err(invalid(
                    err_path,
                    "trustedXForwardedFor cannot specify \"unix\" on abstract Unix sockets",
                ));
            }
            if all_abstract_unix {
                doh.strip_unix_trust();
            }
        }
        let Some(listen) = listen else {
            let allows_listenerless_dns = matches!(
                &protocol,
                ParsedInboundProtocol::Dns(
                    dns_inbound::NativeDnsInboundTransport::Dot(_)
                        | dns_inbound::NativeDnsInboundTransport::Doh(_)
                )
            ) && !matches!(
                &protocol,
                ParsedInboundProtocol::Dns(dns_inbound::NativeDnsInboundTransport::Doh(doh))
                    if doh.tls().is_none()
            );
            let requires_physical_listener = matches!(
                &protocol,
                ParsedInboundProtocol::Proxy(boxed)
                    if matches!(
                        boxed.0,
                        InboundProtocolPlan::Hysteria2(_)
                            | InboundProtocolPlan::Tuic(_)
                            | InboundProtocolPlan::Nowhere(_)
                    )
            );
            if sni_router_mode
                || requires_physical_listener
                || (matches!(protocol, ParsedInboundProtocol::Dns(_)) && !allows_listenerless_dns)
            {
                return Err(missing(&inbound, "listen"));
            }
            inbound.finish()?;
            match protocol {
                ParsedInboundProtocol::Dns(transport) => {
                    let dns_idx = dns_inbounds.len();
                    dns_inbounds.push(NativeDnsInboundPlan::new(
                        tag,
                        name,
                        inbound_policy,
                        socks_hs_timeout,
                        transport,
                        Vec::new(),
                        Vec::new(),
                    ));
                    listenerless_dns_paths.push((dns_idx, listen_path));
                }
                ParsedInboundProtocol::Proxy(boxed) => {
                    let (protocol, stream) = *boxed;
                    let idx = socket_inbounds.len();
                    socket_inbounds.push(
                        InboundHandlerPlan::native_listenerless(tag, protocol, stream)
                            .with_name(name)
                            .with_policy(inbound_policy)
                            .with_handshake_timeout_secs(socks_hs_timeout),
                    );
                    listenerless_paths.push((idx, listen_path));
                    if let Some(dt) = detour_tag {
                        pending_detours.push((idx, dt, detour_path));
                    }
                }
            }
            continue;
        };
        let is_hy2_inbound = matches!(
            &protocol,
            ParsedInboundProtocol::Proxy(boxed) if matches!(boxed.0, InboundProtocolPlan::Hysteria2(_))
        );
        let is_bare_ss = matches!(
            &protocol,
            ParsedInboundProtocol::Proxy(boxed)
                if matches!(
                    boxed.as_ref(),
                    (InboundProtocolPlan::Shadowsocks(_), Some(stream))
                        if shadowsocks::bare_stream(stream)
                )
        );
        let is_tuic_inbound = matches!(
            &protocol,
            ParsedInboundProtocol::Proxy(boxed) if matches!(boxed.0, InboundProtocolPlan::Tuic(_))
        );
        let is_nowhere_inbound = matches!(
            &protocol,
            ParsedInboundProtocol::Proxy(boxed) if matches!(boxed.0, InboundProtocolPlan::Nowhere(_))
        );
        let is_nowhere_quic_only = matches!(
            &protocol,
            ParsedInboundProtocol::Proxy(boxed)
                if matches!(boxed.0, InboundProtocolPlan::Nowhere(ref nw) if !nw.has_tls_carrier())
        );
        let allowed: &[Network] = match &protocol {
            ParsedInboundProtocol::Dns(transport) => transport.networks(),
            ParsedInboundProtocol::Proxy(boxed) => listener_networks(&boxed.0, boxed.1.as_ref()),
        };
        let is_dns_plain = matches!(
            protocol,
            ParsedInboundProtocol::Dns(dns_inbound::NativeDnsInboundTransport::Plain)
        );
        let supports_unix = allowed.contains(&Network::Tcp) && !is_dns_plain && !is_nowhere_inbound;
        let unix_err = if is_hy2_inbound {
            "hysteria2 inbound is UDP-only and does not support unixPath"
        } else if is_tuic_inbound {
            "tuic inbound is UDP-only and does not support unixPath"
        } else if is_nowhere_inbound {
            "nowhere inbound does not support unixPath"
        } else if is_dns_plain {
            "plain DNS inbound does not support unixPath"
        } else if matches!(protocol, ParsedInboundProtocol::Dns(_)) {
            "UDP-only DNS inbound does not support unixPath"
        } else {
            "UDP-only transport does not support unixPath"
        };
        let supports_pp_tcp = allowed.contains(&Network::Tcp);
        let pp_err = if is_hy2_inbound {
            "hysteria2 inbound does not support acceptProxyProtocol"
        } else if is_tuic_inbound {
            "tuic inbound does not support acceptProxyProtocol"
        } else if is_nowhere_quic_only {
            "QUIC-only nowhere inbound does not support acceptProxyProtocol"
        } else if matches!(protocol, ParsedInboundProtocol::Dns(_)) {
            "UDP-only DNS inbound does not support acceptProxyProtocol"
        } else {
            "pure-UDP listen group does not support acceptProxyProtocol: true"
        };
        let mut coll = ListenCollection::default();
        collect_listen_entries(
            listen,
            &listen_path,
            &ListenPolicy {
                allowed,
                supports_unix,
                unix_forbidden_reason: unix_err,
                supports_pp_tcp,
                pp_forbidden_reason: pp_err,
                handshake_timeout_secs: socks_hs_timeout,
                defaults: default_inbound_options,
                tun_platform,
                default_access_control,
            },
            &mut ListenSink {
                rule_sets,
                listeners: &mut listeners,
                unix_stream_listeners: &mut unix_stream_listeners,
                out: &mut coll,
                warnings,
            },
        )?;
        let has_ip_tcp_listener = coll.has_ip_tcp();
        let (mut protocol, mut stream) = match protocol {
            ParsedInboundProtocol::Dns(mut transport) => {
                let provides_tcp = coll.has_tcp();
                let provides_udp = coll.has_udp();
                let l4_covered =
                    if matches!(transport, dns_inbound::NativeDnsInboundTransport::Plain) {
                        provides_tcp || provides_udp
                    } else {
                        allowed.contains(&Network::Tcp) == provides_tcp
                            && allowed.contains(&Network::Udp) == provides_udp
                    };
                if !l4_covered {
                    return Err(invalid(
                        &listen_path,
                        "listen networks must cover all enabled transports",
                    ));
                }
                if !has_ip_tcp_listener && transport.clear_server_ktls() {
                    warnings.push(ConfigWarning {
                        path: listen_path.clone(),
                        message: "ktls is only supported on native TCP/REALITY listeners; ignoring ktls on non-TCP/Unix inbound".into(),
                    });
                }
                inbound.finish()?;
                dns_inbounds.push(
                    NativeDnsInboundPlan::new(
                        tag,
                        name,
                        inbound_policy,
                        socks_hs_timeout,
                        transport,
                        coll.tcp,
                        coll.udp,
                    )
                    .with_host_selections(coll.host_selections)
                    .with_unix_listeners(coll.unix_listeners),
                );
                continue;
            }
            ParsedInboundProtocol::Proxy(boxed) => *boxed,
        };
        if !has_ip_tcp_listener {
            let mut cleared = stream
                .as_mut()
                .is_some_and(|s| s.security_mut().clear_server_ktls());
            if let InboundProtocolPlan::HysteriaRealm(ref mut realm) = protocol {
                cleared |= realm.clear_server_ktls();
            }
            if cleared {
                warnings.push(ConfigWarning {
                    path: listen_path.clone(),
                    message: "ktls is only supported on native TCP/REALITY listeners; ignoring ktls on non-TCP/Unix inbound".into(),
                });
            }
        }
        let provides_tcp = coll.has_tcp();
        let provides_udp = coll.has_udp();
        if is_bare_ss {
            if !provides_tcp && !provides_udp {
                return Err(invalid(
                    &listen_path,
                    "listen networks must cover all enabled transports",
                ));
            }
            if !provides_tcp
                && let InboundProtocolPlan::Shadowsocks(ss_plan) = protocol
            {
                if ss_has_multiplex || ss_plan.multiplex().is_some_and(|m| m.enabled) {
                    return Err(invalid(
                        inbound.field_path("multiplex"),
                        "UDP-only shadowsocks inbound does not support multiplex",
                    ));
                }
                protocol = InboundProtocolPlan::Shadowsocks(ss_plan.with_owns_tcp(false));
            }
        } else if !provides_tcp && !provides_udp {
            return Err(invalid(
                &listen_path,
                "listen networks must cover all enabled transports",
            ));
        }
        if let InboundProtocolPlan::Hysteria2(ref hy2) = protocol
            && let Some(realm) = hy2.realm()
        {
            if !coll.host_selections.is_empty() || coll.udp.len() != 1 {
                return Err(invalid(
                    &listen_path,
                    "hysteria2 inbound with settings.realm must bind a single UDP port",
                ));
            }
            let Some(first_udp) = coll.udp.first() else {
                return Err(invalid(
                    &listen_path,
                    "hysteria2 inbound with settings.realm must bind a single UDP port",
                ));
            };
            let bind_ip = first_udp.address.ip().to_canonical();
            match (realm.ip_mode(), bind_ip) {
                (hysteria2::Hysteria2RealmIpMode::V6, IpAddr::V4(_)) => {
                    return Err(invalid(
                        &listen_path,
                        "hysteria2 settings.realm.ipMode \"v6\" conflicts with IPv4 listen address",
                    ));
                }
                (hysteria2::Hysteria2RealmIpMode::V4, IpAddr::V6(v6)) if !v6.is_unspecified() => {
                    return Err(invalid(
                        &listen_path,
                        "hysteria2 settings.realm.ipMode \"v4\" conflicts with concrete IPv6 listen address",
                    ));
                }
                _ => {}
            }
        }
        if let Some((proto_key, socks_settings)) = match &protocol {
            InboundProtocolPlan::Socks(settings) => Some(("socks", settings)),
            InboundProtocolPlan::Mixed(settings) => Some(("mixed", settings.socks())),
            _ => None,
        } && socks_settings.bind().enabled
            && socks_settings.bind().allow_any_peer
        {
            let first_ip_entry = coll.tcp.first();
            let host_sel_exposed = coll
                .host_selections
                .iter()
                .filter(|h| h.networks.contains(&Network::Tcp))
                .any(|h| !h.terms.iter().all(|t| t.interval.is_loopback_subset()));
            let fallback_ip =
                first_ip_entry.map_or(IpAddr::V4(Ipv4Addr::LOCALHOST), |s| s.address.ip());
            let bind_listen = socks_settings.bind().listen_address.unwrap_or(fallback_ip);
            let exposed = host_sel_exposed
                || first_ip_entry.is_some_and(|s| !s.address.ip().is_loopback())
                || !bind_listen.is_loopback();
            let first_ac = first_ip_entry.and_then(|s| s.access_control.as_ref());
            let all_host_sel_restricted = coll
                .host_selections
                .iter()
                .filter(|h| h.networks.contains(&Network::Tcp))
                .all(|h| h.access_control.as_ref().is_some_and(|c| c.has_restricted_allow_list()));
            let ac_restricted = if let Some(ac) = first_ac {
                ac.has_restricted_allow_list()
            } else {
                !coll.host_selections.is_empty() && all_host_sel_restricted
            };
            let versions = socks_settings.user_store().versions();
            let hardened = socks_settings.auth() == SocksAuthPlan::Password
                && !versions.v4
                && !versions.v4a
                && ac_restricted;
            if exposed && !hardened {
                warnings.push(ConfigWarning {
                    path: listen_path.clone(),
                    message: format!(
                        "high severity: {proto_key} inbound enables settings.bind.allowAnyPeer outside loopback without both authentication and restricted accessControl.allow"
                    )
                    .into(),
                });
            }
        }
        if let Some((proto_key, socks_settings)) = match &protocol {
            InboundProtocolPlan::Socks(settings) => Some(("socks", settings)),
            InboundProtocolPlan::Mixed(settings) => Some(("mixed", settings.socks())),
            _ => None,
        } && socks_settings.udp_relay()
            && socks_settings.versions().v5
        {
            let has_non_none_sec = stream
                .as_ref()
                .is_some_and(|s| !matches!(s.security(), crate::StreamSecurityPlan::None));
            let has_unix = !coll.unix_listeners.is_empty();
            let has_pp = coll.tcp.iter().any(|s| s.options.accept_proxy_protocol)
                || coll.unix_listeners.iter().any(|u| u.options.accept_proxy_protocol)
                || coll.host_selections.iter().any(|h| h.options.accept_proxy_protocol);
            if has_non_none_sec || has_unix || has_pp {
                warnings.push(ConfigWarning {
                    path: listen_path.clone(),
                    message: format!(
                        "{proto_key} inbound enables native SOCKS5 udpRelay alongside TLS/REALITY, unixPath, or acceptProxyProtocol; native UDP ASSOCIATE opens unencrypted ephemeral UDP ports bypassing the control channel (use sing-uot for tunneled UDP)"
                    )
                    .into(),
                });
            }
        }
        inbound.finish()?;
        let idx = socket_inbounds.len();
        socket_inbounds.push(build_inbound_handler_from_collection(
            tag,
            name,
            inbound_policy,
            socks_hs_timeout,
            protocol,
            stream,
            coll,
        ));
        if !is_bare_ss {
            pending_l4_checks.push((
                idx,
                listen_path,
                allowed.contains(&Network::Tcp),
                allowed.contains(&Network::Udp),
            ));
        }
        if let Some(dt) = detour_tag {
            pending_detours.push((idx, dt, detour_path));
        }
    }
    let tcp_sockets = listeners
        .iter()
        .filter_map(|entry| (entry.network == Network::Tcp).then_some(entry.address))
        .collect();
    let sni_referenced = resolve_inbounds_sni_and_detours(
        &mut socket_inbounds,
        &mut tuns,
        &mut dns_inbounds,
        PendingInboundLinks {
            listenerless_paths: &listenerless_paths,
            listenerless_dns_paths: &listenerless_dns_paths,
            pending_l4_checks: &pending_l4_checks,
            pending_detours,
        },
        warnings,
    )?;
    let _ = sni_referenced;
    evaluate_inbound_exposure_warnings(&socket_inbounds, &tuns, warnings);
    direct_inbound::warn_unused_udp_timeouts(&socket_inbounds, warnings);
    Ok(ParsedInbounds {
        sockets: socket_inbounds,
        tuns,
        dns: dns_inbounds,
        tcp_sockets,
        listeners,
    })
}

struct TransparentInboundSpec<'a> {
    tag: String,
    name: Option<Box<str>>,
    kind: &'a str,
    protocol_path: &'a str,
    listen: Value,
    listen_path: &'a str,
}

struct TransparentInboundSink<'a> {
    rule_sets: &'a mut rules::RuleSets,
    policy_refs: &'a mut connection_policy::PolicyReferences,
    listeners: &'a mut Vec<PhysicalListenerEntry>,
    warnings: &'a mut Vec<ConfigWarning>,
}

fn parse_transparent_inbound(
    mut inbound: JsonObject,
    spec: TransparentInboundSpec<'_>,
    opts: &ParseInboundsOptions<'_>,
    sink: &mut TransparentInboundSink<'_>,
) -> Result<InboundHandlerPlan, ConfigError> {
    for forbidden in ["transport", "security", "multiplex"] {
        if inbound.take_exact(forbidden).is_some() {
            return Err(invalid(
                inbound.field_path(forbidden),
                "transparent proxy inbound does not accept transport, security, or multiplex",
            ));
        }
    }
    let inbound_policy = sink.policy_refs.link_optional(&mut inbound)?;
    let is_tproxy = spec.kind == "tproxy";
    let allowed: &[Network] = if is_tproxy {
        &[Network::Tcp, Network::Udp]
    } else {
        &[Network::Tcp]
    };
    let mut coll = ListenCollection::default();
    let mut unused_unix = HashSet::new();
    collect_listen_entries(
        spec.listen,
        spec.listen_path,
        &ListenPolicy {
            allowed,
            supports_unix: false,
            unix_forbidden_reason: "transparent proxy inbound does not support unixPath",
            supports_pp_tcp: false,
            pp_forbidden_reason: "transparent proxy inbound does not support acceptProxyProtocol",
            handshake_timeout_secs: None,
            defaults: opts.default_inbound_options,
            tun_platform: opts.tun_platform,
            default_access_control: opts.default_access_control,
        },
        &mut ListenSink {
            rule_sets: sink.rule_sets,
            listeners: sink.listeners,
            unix_stream_listeners: &mut unused_unix,
            out: &mut coll,
            warnings: sink.warnings,
        },
    )?;
    if !coll.has_tcp() && !coll.has_udp() {
        return Err(invalid(
            spec.listen_path,
            "transparent proxy inbound requires tcp or udp",
        ));
    }
    let settings = take_object(&mut inbound, "settings")?;
    let protocol = if is_tproxy {
        InboundProtocolPlan::Tproxy(transparent_inbound::parse_tproxy_settings(
            settings,
            coll.has_tcp(),
            coll.has_udp(),
            opts.default_inbound_udp_nat.map(|(plan, _)| plan),
            sink.warnings,
        )?)
    } else {
        InboundProtocolPlan::Redirect(transparent_inbound::parse_redirect_settings(settings)?)
    };
    inbound.finish()?;
    validate_transparent_inbound_platform(is_tproxy, spec.protocol_path, opts.tun_platform)?;
    Ok(build_inbound_handler_from_collection(
        spec.tag,
        spec.name,
        inbound_policy,
        None,
        protocol,
        None,
        coll,
    ))
}

fn validate_transparent_inbound_platform(
    is_tproxy: bool,
    protocol_path: &str,
    tun_platform: TunHostPlatform,
) -> Result<(), ConfigError> {
    if tun_platform == TunHostPlatform::Windows {
        return Err(invalid(
            protocol_path,
            if is_tproxy {
                "tproxy inbound is not supported on Windows"
            } else {
                "redirect inbound is not supported on Windows"
            },
        ));
    }
    if is_tproxy && !matches!(tun_platform, TunHostPlatform::Linux | TunHostPlatform::Android) {
        return Err(invalid(
            protocol_path,
            "tproxy inbound is supported only on Linux and Android",
        ));
    }
    if !is_tproxy
        && !matches!(
            tun_platform,
            TunHostPlatform::Linux
                | TunHostPlatform::Android
                | TunHostPlatform::FreeBsd
                | TunHostPlatform::MacOs
        )
    {
        return Err(invalid(
            protocol_path,
            "redirect inbound is supported only on Linux, Android, FreeBSD, and macOS",
        ));
    }
    Ok(())
}
