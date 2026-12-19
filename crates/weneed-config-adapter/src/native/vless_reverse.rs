// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::collections::{HashMap, HashSet};

use serde_json::Value;
use weneed_routing_core::{Condition, DnsResolverId, InboundProtocol, NativeRouteAction, NativeRouteRule};

use super::api::NativeApiPlan;
use super::certificates::{NativeCertificateProviderKind, NativeCertificateProviderPlan};
use super::ntp::NativeNtpPlan;
use super::rules::nonempty_array;
use super::rules::remote::NativeRuleRuntimePlan;
use super::xhttp::{NativeXhttpPlan, NativeXmuxCapacity, NativeXmuxRange, XhttpHttpVersion};
use super::{
    invalid, integer, missing, optional_bool, optional_string, required, required_string,
    take_object, wrong_type,
};
use crate::config::GeneralLimits;
use crate::{
    ConfigError, ConfigWarning, DirectDialSources, InboundHandlerPlan, InboundProtocolPlan,
    OutboundHandlerPlan, OutboundProtocolPlan, RoutingPlan, StreamNetwork, StreamSecurityPlan,
    XhttpMode,
};

pub(super) mod identity;

const DEFAULT_MAX_WORKERS: u32 = 32;
const DEFAULT_SCALE_UP_STREAMS: u32 = 16;
const DEFAULT_RECONNECT_INTERVAL_SECS: u64 = 3;

/// Validated `protocol: "vlessReverse"` Bridge inbound plan.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NativeVlessReverseInboundPlan {
    peer: identity::Identity,
    outbound_tag: Box<str>,
    outbound_index: usize,
    detour_tag: Option<Box<str>>,
    detour_inbound_index: Option<usize>,
    min_workers: u32,
    max_workers: u32,
    max_draining_workers: u32,
    drain_timeout_secs: u64,
    scale_up_streams: u32,
    reconnect_interval_secs: u64,
    outbound_path: String,
    detour_path: Option<String>,
}

impl NativeVlessReverseInboundPlan {
    /// Private pool identity, scoped to the bound peer and its security inputs.
    #[must_use]
    pub const fn handoff_identity(&self) -> &[u8;32] {
        &self.peer.0
    }

    #[must_use]
    pub fn outbound_tag(&self) -> &str {
        &self.outbound_tag
    }

    #[must_use]
    pub const fn outbound_index(&self) -> usize {
        self.outbound_index
    }

    #[must_use]
    pub fn detour_tag(&self) -> Option<&str> {
        self.detour_tag.as_deref()
    }

    #[must_use]
    pub const fn detour_inbound_index(&self) -> Option<usize> {
        self.detour_inbound_index
    }

    #[must_use]
    pub const fn min_workers(&self) -> u32 {
        self.min_workers
    }

    #[must_use]
    pub const fn max_workers(&self) -> u32 {
        self.max_workers
    }

    #[must_use]
    pub const fn max_draining_workers(&self) -> u32 {
        self.max_draining_workers
    }

    #[must_use]
    pub const fn drain_timeout_secs(&self) -> u64 {
        self.drain_timeout_secs
    }

    #[must_use]
    pub const fn scale_up_streams(&self) -> u32 {
        self.scale_up_streams
    }

    #[must_use]
    pub const fn reconnect_interval_secs(&self) -> u64 {
        self.reconnect_interval_secs
    }
}

/// Validated `protocol: "vlessReverse"` Portal outbound plan.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NativeVlessReverseOutboundPlan {
    peer: identity::Identity,
    inbound_tag: Box<str>,
    inbound_index: usize,
    user_keys: Vec<[u8; 16]>,
    tcp_relay: bool,
    udp_relay: bool,
    max_workers: u32,
    max_draining_workers: u32,
    drain_timeout_secs: u64,
    inbound_path: String,
    raw_users: Vec<([u8; 16], String)>,
}

impl NativeVlessReverseOutboundPlan {
    /// Private pool identity, scoped to the bound peer and its security inputs.
    #[must_use]
    pub const fn handoff_identity(&self) -> &[u8;32] {
        &self.peer.0
    }

    #[must_use]
    pub fn inbound_tag(&self) -> &str {
        &self.inbound_tag
    }

    #[must_use]
    pub const fn inbound_index(&self) -> usize {
        self.inbound_index
    }

    #[must_use]
    pub fn user_keys(&self) -> &[[u8; 16]] {
        &self.user_keys
    }

    #[must_use]
    pub const fn tcp_relay(&self) -> bool {
        self.tcp_relay
    }

    #[must_use]
    pub const fn udp_relay(&self) -> bool {
        self.udp_relay
    }

    #[must_use]
    pub const fn max_workers(&self) -> u32 {
        self.max_workers
    }

    #[must_use]
    pub const fn max_draining_workers(&self) -> u32 {
        self.max_draining_workers
    }

    #[must_use]
    pub const fn drain_timeout_secs(&self) -> u64 {
        self.drain_timeout_secs
    }
}

fn parse_u32_field(object: &mut crate::json::JsonObject, field: &str) -> Result<Option<u32>, ConfigError> {
    let Some(val) = object.take_exact(field) else {
        return Ok(None);
    };
    let path = object.field_path(field);
    let raw = integer(&path, &val)?;
    u32::try_from(raw)
        .map(Some)
        .map_err(|_| invalid(&path, "integer value exceeds 32-bit unsigned range"))
}

fn parse_u64_field(object: &mut crate::json::JsonObject, field: &str) -> Result<Option<u64>, ConfigError> {
    let Some(val) = object.take_exact(field) else {
        return Ok(None);
    };
    let path = object.field_path(field);
    integer(&path, &val).map(Some)
}

pub(super) fn parse_inbound(
    object: &mut crate::json::JsonObject,
) -> Result<NativeVlessReverseInboundPlan, ConfigError> {
    for forbidden in ["transport", "security", "multiplex"] {
        if object.get_exact(forbidden).is_some() {
            return Err(invalid(
                object.field_path(forbidden),
                "vlessReverse inbound does not support transport, security, or multiplex",
            ));
        }
    }
    let detour_path = object.field_path("detour");
    let detour_tag = match optional_string(object, "detour")? {
        Some(tag) if tag.is_empty() => {
            return Err(invalid(&detour_path, "vlessReverse detour must be non-empty"));
        }
        other => other,
    };

    let mut settings = take_object(object, "settings")?.ok_or_else(|| missing(object, "settings"))?;
    let outbound_path = settings.field_path("outbound");
    let outbound = required_string(&mut settings, "outbound")?;
    if outbound.is_empty() {
        return Err(invalid(&outbound_path, "vlessReverse outbound tag cannot be empty"));
    }

    let min_workers_path = settings.field_path("minWorkers");
    let min_workers = match parse_u32_field(&mut settings, "minWorkers")? {
        Some(0) => return Err(invalid(&min_workers_path, "minWorkers must be a positive integer")),
        Some(v) => v,
        None => 1,
    };

    let max_workers_path = settings.field_path("maxWorkers");
    let max_workers = match parse_u32_field(&mut settings, "maxWorkers")? {
        Some(0) => 0,
        Some(v) if v < min_workers => {
            return Err(invalid(
                &max_workers_path,
                "maxWorkers must be 0 or >= minWorkers",
            ));
        }
        Some(v) => v,
        None => min_workers.max(DEFAULT_MAX_WORKERS),
    };

    let max_draining_workers = match parse_u32_field(&mut settings, "maxDrainingWorkers")? {
        Some(v) => v,
        None if max_workers > 0 => max_workers,
        None => 0,
    };

    let drain_timeout_secs = parse_u64_field(&mut settings, "drainTimeoutSecs")?.unwrap_or(0);

    let scale_path = settings.field_path("scaleUpStreams");
    let scale_up_streams = match parse_u32_field(&mut settings, "scaleUpStreams")? {
        Some(0) => return Err(invalid(&scale_path, "scaleUpStreams must be positive")),
        Some(v) => v,
        None => DEFAULT_SCALE_UP_STREAMS,
    };

    let reconnect_path = settings.field_path("reconnectIntervalSecs");
    let reconnect_interval_secs = match parse_u64_field(&mut settings, "reconnectIntervalSecs")? {
        Some(0) => return Err(invalid(&reconnect_path, "reconnectIntervalSecs must be positive")),
        Some(v) => v,
        None => DEFAULT_RECONNECT_INTERVAL_SECS,
    };

    settings.finish()?;
    Ok(NativeVlessReverseInboundPlan {
        peer: identity::Identity::default(),
        outbound_tag: outbound.into_boxed_str(),
        outbound_index: 0,
        detour_path: detour_tag.is_some().then_some(detour_path),
        detour_tag: detour_tag.map(String::into_boxed_str),
        detour_inbound_index: None,
        min_workers,
        max_workers,
        max_draining_workers,
        drain_timeout_secs,
        scale_up_streams,
        reconnect_interval_secs,
        outbound_path,
    })
}

pub(super) fn parse_outbound(
    object: &mut crate::json::JsonObject,
    warnings: &mut Vec<ConfigWarning>,
) -> Result<NativeVlessReverseOutboundPlan, ConfigError> {
    for forbidden in ["server", "dial", "transport", "security", "multiplex"] {
        if object.get_exact(forbidden).is_some() {
            return Err(invalid(
                object.field_path(forbidden),
                "vlessReverse outbound does not support server, dial, transport, security, or multiplex",
            ));
        }
    }

    let mut settings = take_object(object, "settings")?.ok_or_else(|| missing(object, "settings"))?;
    let inbound_path = settings.field_path("inbound");
    let inbound = required_string(&mut settings, "inbound")?;
    if inbound.is_empty() {
        return Err(invalid(&inbound_path, "vlessReverse inbound tag cannot be empty"));
    }

    let users_path = settings.field_path("users");
    let user_values = nonempty_array(required(&mut settings, "users")?, &users_path)?;
    let mut raw_users = Vec::with_capacity(user_values.len());
    let mut seen_exact = HashSet::with_capacity(user_values.len());
    for (idx, item) in user_values.into_iter().enumerate() {
        let item_path = format!("{users_path}[{idx}]");
        let Value::String(text) = item else {
            return Err(wrong_type(&item_path, "UUID string"));
        };
        let key = super::vless::decode_reverse_user_uuid(&text, &item_path, warnings)?;
        if !seen_exact.insert(key) {
            return Err(invalid(&item_path, "duplicate UUID in vlessReverse settings.users"));
        }
        raw_users.push((key, item_path));
    }

    let tcp_relay = optional_bool(&mut settings, "tcpRelay")?.unwrap_or(true);
    let udp_relay = optional_bool(&mut settings, "udpRelay")?.unwrap_or(true);
    if !tcp_relay && !udp_relay {
        return Err(invalid(
            settings.field_path("udpRelay"),
            "vlessReverse outbound cannot disable both tcpRelay and udpRelay",
        ));
    }

    let max_workers = parse_u32_field(&mut settings, "maxWorkers")?.unwrap_or(DEFAULT_MAX_WORKERS);
    let max_draining_workers = match parse_u32_field(&mut settings, "maxDrainingWorkers")? {
        Some(v) => v,
        None if max_workers > 0 => max_workers,
        None => 0,
    };
    let drain_timeout_secs = parse_u64_field(&mut settings, "drainTimeoutSecs")?.unwrap_or(0);

    settings.finish()?;
    Ok(NativeVlessReverseOutboundPlan {
        peer: identity::Identity::default(),
        inbound_tag: inbound.into_boxed_str(),
        inbound_index: 0,
        user_keys: Vec::new(),
        tcp_relay,
        udp_relay,
        max_workers,
        max_draining_workers,
        drain_timeout_secs,
        inbound_path,
        raw_users,
    })
}

fn uuid_14_bytes(id: [u8; 16]) -> [u8; 14] {
    let mut out = [0u8; 14];
    out[..6].copy_from_slice(&id[..6]);
    out[6..].copy_from_slice(&id[8..]);
    out
}

fn canonical_14_key(id: [u8; 16]) -> [u8; 16] {
    let mut out = id;
    out[6] = 0;
    out[7] = 0;
    out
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
                        "route action cannot target a vless outbound bound by a vlessReverse bridge",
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

fn condition_may_match_inbound(cond: &Condition, tag: &str, proto: InboundProtocol) -> bool {
    match cond {
        Condition::Constant(b) => *b,
        Condition::Inbound(tags) => tags.iter().any(|t| t.as_ref() == tag),
        Condition::InboundProtocol(protos) => protos.contains(&proto),
        Condition::All(children) => {
            children.iter().all(|c| condition_may_match_inbound(c, tag, proto))
        }
        Condition::Any(children) => {
            children.iter().any(|c| condition_may_match_inbound(c, tag, proto))
        }
        Condition::Not(inner) => match inner.as_ref() {
            Condition::Inbound(tags) => !tags.iter().any(|t| t.as_ref() == tag),
            Condition::InboundProtocol(protos) => !protos.contains(&proto),
            _ => true,
        },
        _ => true,
    }
}

pub(super) fn collect_reachable_route_tags<'a>(
    rules: &'a [NativeRouteRule],
    tag: &str,
    proto: InboundProtocol,
    out_tags: &mut Vec<&'a str>,
) -> bool {
    for rule in rules {
        if let Some(when) = &rule.when
            && !condition_may_match_inbound(when, tag, proto)
        {
            continue;
        }
        match &rule.action {
            NativeRouteAction::Outbound { tag, .. } => {
                out_tags.push(tag.as_str());
                if rule.when.is_none() {
                    return true;
                }
            }
            NativeRouteAction::Reject | NativeRouteAction::HijackDns => {
                if rule.when.is_none() {
                    return true;
                }
            }
            NativeRouteAction::SubRule { rules, .. } => {
                let terminated = collect_reachable_route_tags(rules, tag, proto, out_tags);
                if rule.when.is_none() && terminated {
                    return true;
                }
            }
            NativeRouteAction::SetOptions(_) | NativeRouteAction::Resolve { .. } => {}
        }
    }
    false
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct DirectH3Profile {
    resolver: Option<DnsResolverId>,
    sources: DirectDialSources,
}

#[derive(Clone)]
pub(crate) struct BridgeCandidateFootprint {
    pub(crate) tcp_sockets: u32,
    h3_profiles: Vec<DirectH3Profile>,
}

/// Solves local gRPC `pool` + global `maxStreamsPerConnection` capacity for a
/// `vlessReverse` bridge (`N = minWorkers`), honoring `detour` 0-socket reuse.
pub(crate) fn solve_grpc_pool_capacity(
    outbound_index: usize,
    min_workers: u32,
    local_max_connections: Option<u32>,
    local_max_streams_per_connection: u32,
    limits: GeneralLimits,
    has_detour: bool,
) -> Result<BridgeCandidateFootprint, ConfigError> {
    let max_connections = local_max_connections.unwrap_or(1);
    let eff_max_spc = match (
        limits.max_streams_per_connection,
        local_max_streams_per_connection,
    ) {
        (0, local) => local,
        (global, 0) => global,
        (global, local) => global.min(local),
    };
    let req_conns = if eff_max_spc > 0 {
        min_workers.div_ceil(eff_max_spc).max(1)
    } else {
        1
    };
    if max_connections != 0 && req_conns > max_connections {
        let path = if local_max_connections.is_some() {
            format!("$.outbound[{outbound_index}].transport.settings.pool.maxConnections")
        } else {
            format!("$.outbound[{outbound_index}].transport")
        };
        return Err(invalid(
            path,
            "gRPC pool maxConnections cannot satisfy concurrent streams required by vlessReverse minWorkers",
        ));
    }
    Ok(BridgeCandidateFootprint {
        tcp_sockets: if has_detour { 0 } else { req_conns },
        h3_profiles: Vec::new(),
    })
}

#[derive(Clone, Copy)]
struct LegEvalInput {
    version: XhttpHttpVersion,
    xmux: super::xhttp::NativeXmuxPlan,
    slots_needed: u32,
    min_h1_tcp_conns: u32,
    min_h1_entries: u32,
    is_download: bool,
    h3_profile: DirectH3Profile,
}

enum LegCheckOutcome {
    Infeasible {
        path: String,
        message: &'static str,
    },
    Feasible {
        clamp_warning: Option<(String, &'static str, u32)>,
        tcp_sockets: u32,
        h3_profile: Option<DirectH3Profile>,
    },
}

fn evaluate_xhttp_leg(
    outbound_index: usize,
    input: LegEvalInput,
) -> LegCheckOutcome {
    let prefix = if input.is_download {
        format!("$.outbound[{outbound_index}].transport.settings.download.transport.settings.xmux")
    } else {
        format!("$.outbound[{outbound_index}].transport.settings.xmux")
    };
    match (input.version, input.xmux.capacity) {
        (
            XhttpHttpVersion::H1,
            NativeXmuxCapacity::H1 {
                max_entries,
                max_connections_per_entry,
            },
        ) => {
            if max_connections_per_entry != 0 && input.min_h1_entries == u32::MAX {
                return LegCheckOutcome::Infeasible {
                    path: format!("{prefix}.maxConnectionsPerEntry"),
                    message: "H1 maxConnectionsPerEntry cannot satisfy concurrent XHTTP vlessReverse minWorkers",
                };
            }
            let (e_min, e_max) = max_entries.bounds();
            let req_e = input.min_h1_entries.max(1);
            if e_max != 0 && req_e > e_max {
                return LegCheckOutcome::Infeasible {
                    path: format!("{prefix}.maxEntries"),
                    message: "XHTTP H1 maxEntries is below the minimum entries required by vlessReverse minWorkers",
                };
            }
            let warn = if e_max != 0 && e_min < req_e {
                Some((
                    format!("{prefix}.maxEntries"),
                    "XHTTP H1 maxEntries lower bound is below vlessReverse minWorkers requirement; sampling constrained to feasible upper sub-range",
                    req_e,
                ))
            } else {
                None
            };
            LegCheckOutcome::Feasible {
                clamp_warning: warn,
                tcp_sockets: input.min_h1_tcp_conns.max(1),
                h3_profile: None,
            }
        }
        (
            XhttpHttpVersion::H2 | XhttpHttpVersion::H3,
            NativeXmuxCapacity::Multiplexed {
                max_connections,
                max_streams_per_connection,
            },
        ) => {
            let is_h3 = input.version == XhttpHttpVersion::H3;
            let req_conns = if max_streams_per_connection > 0 {
                input.slots_needed.div_ceil(max_streams_per_connection).max(1)
            } else {
                1
            };
            let (c_min, c_max) = max_connections.bounds();
            if c_max != 0 && req_conns > c_max {
                return LegCheckOutcome::Infeasible {
                    path: format!("{prefix}.maxConnections"),
                    message: "XHTTP maxConnections cannot satisfy concurrent request slots required by vlessReverse minWorkers",
                };
            }
            let warn = if c_max != 0 && c_min < req_conns {
                Some((
                    format!("{prefix}.maxConnections"),
                    "XHTTP maxConnections lower bound is below vlessReverse minWorkers requirement; sampling constrained to feasible upper sub-range",
                    req_conns,
                ))
            } else {
                None
            };
            LegCheckOutcome::Feasible {
                clamp_warning: warn,
                tcp_sockets: if is_h3 { 0 } else { req_conns },
                h3_profile: is_h3.then_some(input.h3_profile),
            }
        }
        _ => LegCheckOutcome::Infeasible {
            path: prefix,
            message: "mismatched XHTTP XMUX capacity for version",
        },
    }
}

fn h1_same_endpoint_requirements(mode: XhttpMode, n: u32, max_conns_per_entry: u32) -> (u32, u32) {
    match mode {
        XhttpMode::StreamOne => {
            let entries = if max_conns_per_entry == 0 {
                1
            } else {
                n.div_ceil(max_conns_per_entry)
            };
            (entries, n)
        }
        XhttpMode::StreamUp => {
            if max_conns_per_entry == 0 {
                (1, 2 * n)
            } else if max_conns_per_entry < 2 {
                (u32::MAX, 2 * n)
            } else {
                let per_entry = max_conns_per_entry / 2;
                (n.div_ceil(per_entry), 2 * n)
            }
        }
        XhttpMode::PacketUp | XhttpMode::Auto => {
            if max_conns_per_entry == 0 {
                (1, n + 1)
            } else if max_conns_per_entry == 1 {
                (u32::MAX, n + 1)
            } else {
                let shared = n.div_ceil(max_conns_per_entry - 1);
                let dedicated = 1 + n.div_ceil(max_conns_per_entry);
                (shared.min(dedicated), n + 1)
            }
        }
    }
}

fn h1_slots_requirements(slots: u32, max_conns_per_entry: u32) -> (u32, u32) {
    if max_conns_per_entry == 0 {
        (1, slots)
    } else {
        (slots.div_ceil(max_conns_per_entry), slots)
    }
}

fn enumerate_xhttp_versions(plan: NativeXhttpPlan) -> Vec<(XhttpHttpVersion, super::xhttp::NativeXmuxPlan)> {
    match plan {
        NativeXhttpPlan::Outbound { version, xmux } => vec![(version, xmux)],
        NativeXhttpPlan::Negotiated { h1, h2 } => {
            let mut v = Vec::new();
            if let Some(xmux) = h1 {
                v.push((XhttpHttpVersion::H1, xmux));
            }
            if let Some(xmux) = h2 {
                v.push((XhttpHttpVersion::H2, xmux));
            }
            v
        }
        NativeXhttpPlan::Inbound { .. } => Vec::new(),
    }
}

fn apply_range_clamp(
    xmux: &mut super::xhttp::NativeXmuxPlan,
    version: XhttpHttpVersion,
    min_required: u32,
) {
    match (&mut xmux.capacity, version) {
        (
            NativeXmuxCapacity::H1 {
                max_entries,
                ..
            },
            XhttpHttpVersion::H1,
        ) => {
            let (cur_min, cur_max) = max_entries.bounds();
            if cur_max != 0 && cur_min < min_required {
                *max_entries = NativeXmuxRange::bounded(min_required, cur_max);
            }
        }
        (
            NativeXmuxCapacity::Multiplexed {
                max_connections,
                ..
            },
            XhttpHttpVersion::H2 | XhttpHttpVersion::H3,
        ) => {
            let (cur_min, cur_max) = max_connections.bounds();
            if cur_max != 0 && cur_min < min_required {
                *max_connections = NativeXmuxRange::bounded(min_required, cur_max);
            }
        }
        _ => {}
    }
}

fn clamp_xhttp_plan_min(
    outbound: &mut OutboundHandlerPlan,
    main_clamps: &[(XhttpHttpVersion, u32)],
    dl_clamps: &[(XhttpHttpVersion, u32)],
) {
    let Some(stream) = outbound.stream_mut() else {
        return;
    };
    if let Some(native_xhttp) = stream.xhttp_mut().and_then(crate::XhttpPlan::native_mut) {
        for &(ver, min_req) in main_clamps {
            match native_xhttp {
                NativeXhttpPlan::Outbound { version, xmux } if *version == ver => {
                    apply_range_clamp(xmux, ver, min_req);
                }
                NativeXhttpPlan::Negotiated {
                    h1: Some(xmux), ..
                } if ver == XhttpHttpVersion::H1 => {
                    apply_range_clamp(xmux, ver, min_req);
                }
                NativeXhttpPlan::Negotiated {
                    h2: Some(xmux), ..
                } if ver == XhttpHttpVersion::H2 => {
                    apply_range_clamp(xmux, ver, min_req);
                }
                _ => {}
            }
        }
    }
    if !dl_clamps.is_empty()
        && let Some(dl) = stream.xhttp_download_mut()
        && let Some(native_dl) = dl.transport.native_mut()
    {
        for &(ver, min_req) in dl_clamps {
            match native_dl {
                NativeXhttpPlan::Outbound { version, xmux } if *version == ver => {
                    apply_range_clamp(xmux, ver, min_req);
                }
                NativeXhttpPlan::Negotiated {
                    h1: Some(xmux), ..
                } if ver == XhttpHttpVersion::H1 => {
                    apply_range_clamp(xmux, ver, min_req);
                }
                NativeXhttpPlan::Negotiated {
                    h2: Some(xmux), ..
                } if ver == XhttpHttpVersion::H2 => {
                    apply_range_clamp(xmux, ver, min_req);
                }
                _ => {}
            }
        }
    }
}

#[allow(
    clippy::too_many_lines,
    reason = "solves per-bridge minWorkers feasibility and physical socket footprint across all stream transports"
)]
fn solve_bridge_local(
    outbound_index: usize,
    min_workers: u32,
    outbound: &mut OutboundHandlerPlan,
    limits: GeneralLimits,
    warnings: &mut Vec<ConfigWarning>,
) -> Result<Vec<BridgeCandidateFootprint>, ConfigError> {
    let has_main_detour = outbound.dial_options().detour.is_some();
    let OutboundProtocolPlan::Vless(vless_out) = outbound.protocol() else {
        unreachable!("validated vless outbound");
    };
    let main_profile = DirectH3Profile {
        resolver: vless_out.physical_resolver(),
        sources: vless_out.physical_sources(),
    };
    let Some(stream) = outbound.stream() else {
        return Ok(vec![BridgeCandidateFootprint {
            tcp_sockets: if has_main_detour { 0 } else { min_workers },
            h3_profiles: Vec::new(),
        }]);
    };
    match stream.network() {
        StreamNetwork::Grpc => {
            let pool = stream.grpc().and_then(crate::GrpcPlan::pool);
            return Ok(vec![solve_grpc_pool_capacity(
                outbound_index,
                min_workers,
                pool.map(|p| p.max_connections),
                pool.map_or(0, |p| p.max_streams_per_connection),
                limits,
                has_main_detour,
            )?]);
        }
        StreamNetwork::H2 => {
            if limits.max_streams_per_connection > 0
                && min_workers > limits.max_streams_per_connection
            {
                return Err(invalid(
                    format!("$.outbound[{outbound_index}].transport"),
                    "HTTP/2 maxStreamsPerConnection cannot satisfy vlessReverse minWorkers",
                ));
            }
            return Ok(vec![BridgeCandidateFootprint {
                tcp_sockets: u32::from(!has_main_detour),
                h3_profiles: Vec::new(),
            }]);
        }
        StreamNetwork::Quic => {
            return Ok(vec![BridgeCandidateFootprint {
                tcp_sockets: 0,
                h3_profiles: if has_main_detour {
                    Vec::new()
                } else {
                    vec![main_profile]
                },
            }]);
        }
        StreamNetwork::Tcp
        | StreamNetwork::Ws
        | StreamNetwork::HttpUpgrade
        | StreamNetwork::Http1
        | StreamNetwork::Mkcp => {
            return Ok(vec![BridgeCandidateFootprint {
                tcp_sockets: if has_main_detour { 0 } else { min_workers },
                h3_profiles: Vec::new(),
            }]);
        }
        StreamNetwork::Xhttp => {}
    }
    let Some(xhttp) = stream.xhttp() else {
        return Ok(vec![BridgeCandidateFootprint {
            tcp_sockets: if has_main_detour { 0 } else { min_workers },
            h3_profiles: Vec::new(),
        }]);
    };
    let Some(main_native) = xhttp.native() else {
        return Ok(vec![BridgeCandidateFootprint {
            tcp_sockets: if has_main_detour { 0 } else { min_workers },
            h3_profiles: Vec::new(),
        }]);
    };
    let has_dl = stream.xhttp_download().is_some();
    let effective_mode = match xhttp.mode() {
        XhttpMode::Auto => {
            if matches!(stream.security(), StreamSecurityPlan::Reality(_)) {
                if has_dl {
                    XhttpMode::StreamUp
                } else {
                    XhttpMode::StreamOne
                }
            } else {
                XhttpMode::PacketUp
            }
        }
        explicit => explicit,
    };

    let main_cands = enumerate_xhttp_versions(main_native);
    let mut footprints = Vec::new();
    let mut main_clamps = Vec::new();
    let mut dl_clamps = Vec::new();
    let mut clamp_warnings = Vec::new();
    let mut first_error: Option<(String, &'static str)> = None;

    if let Some(dl) = stream.xhttp_download() {
        let dl_native = dl.transport.native().ok_or_else(|| {
            invalid(
                format!("$.outbound[{outbound_index}].transport"),
                "native xhttp download plan is missing",
            )
        })?;
        let dl_cands = enumerate_xhttp_versions(dl_native);
        let dl_profile = DirectH3Profile {
            resolver: dl.resolver,
            sources: dl.sources,
        };
        let (main_slots, dl_slots) = match effective_mode {
            XhttpMode::PacketUp => (1, min_workers),
            XhttpMode::StreamUp | XhttpMode::StreamOne | XhttpMode::Auto => {
                (min_workers, min_workers)
            }
        };
        for &(m_ver, m_xmux) in &main_cands {
            let (m_entries, m_conns) = match m_xmux.capacity {
                NativeXmuxCapacity::H1 {
                    max_connections_per_entry,
                    ..
                } => h1_slots_requirements(main_slots, max_connections_per_entry),
                NativeXmuxCapacity::Multiplexed { .. } => (1, 1),
            };
            let m_out = evaluate_xhttp_leg(
                outbound_index,
                LegEvalInput {
                    version: m_ver,
                    xmux: m_xmux,
                    slots_needed: main_slots,
                    min_h1_tcp_conns: m_conns,
                    min_h1_entries: m_entries,
                    is_download: false,
                    h3_profile: main_profile,
                },
            );
            let (m_warn, m_tcp, m_h3) = match m_out {
                LegCheckOutcome::Infeasible { path, message } => {
                    first_error.get_or_insert((path, message));
                    continue;
                }
                LegCheckOutcome::Feasible {
                    clamp_warning,
                    tcp_sockets,
                    h3_profile,
                } => (clamp_warning, tcp_sockets, h3_profile),
            };
            for &(d_ver, d_xmux) in &dl_cands {
                let (d_entries, d_conns) = match d_xmux.capacity {
                    NativeXmuxCapacity::H1 {
                        max_connections_per_entry,
                        ..
                    } => h1_slots_requirements(dl_slots, max_connections_per_entry),
                    NativeXmuxCapacity::Multiplexed { .. } => (1, 1),
                };
                let d_out = evaluate_xhttp_leg(
                    outbound_index,
                    LegEvalInput {
                        version: d_ver,
                        xmux: d_xmux,
                        slots_needed: dl_slots,
                        min_h1_tcp_conns: d_conns,
                        min_h1_entries: d_entries,
                        is_download: true,
                        h3_profile: dl_profile,
                    },
                );
                match d_out {
                    LegCheckOutcome::Infeasible { path, message } => {
                        first_error.get_or_insert((path, message));
                    }
                    LegCheckOutcome::Feasible {
                        clamp_warning: d_warn,
                        tcp_sockets: d_tcp,
                        h3_profile: d_h3,
                    } => {
                        if let Some((path, msg, min_req)) = m_warn.clone() {
                            clamp_warnings.push((path, msg));
                            main_clamps.push((m_ver, min_req));
                        }
                        if let Some((path, msg, min_req)) = d_warn {
                            clamp_warnings.push((path, msg));
                            dl_clamps.push((d_ver, min_req));
                        }
                        let mut profiles = Vec::new();
                        if !has_main_detour
                            && let Some(p) = m_h3
                        {
                            profiles.push(p);
                        }
                        if let Some(p) = d_h3
                            && !profiles.contains(&p)
                        {
                            profiles.push(p);
                        }
                        footprints.push(BridgeCandidateFootprint {
                            tcp_sockets: if has_main_detour { 0 } else { m_tcp } + d_tcp,
                            h3_profiles: profiles,
                        });
                    }
                }
            }
        }
    } else {
        let slots = match effective_mode {
            XhttpMode::StreamOne => min_workers,
            XhttpMode::StreamUp => min_workers.saturating_mul(2),
            XhttpMode::PacketUp | XhttpMode::Auto => min_workers + 1,
        };
        for &(m_ver, m_xmux) in &main_cands {
            let (m_entries, m_conns) = match m_xmux.capacity {
                NativeXmuxCapacity::H1 {
                    max_connections_per_entry,
                    ..
                } => h1_same_endpoint_requirements(effective_mode, min_workers, max_connections_per_entry),
                NativeXmuxCapacity::Multiplexed { .. } => (1, 1),
            };
            match evaluate_xhttp_leg(
                outbound_index,
                LegEvalInput {
                    version: m_ver,
                    xmux: m_xmux,
                    slots_needed: slots,
                    min_h1_tcp_conns: m_conns,
                    min_h1_entries: m_entries,
                    is_download: false,
                    h3_profile: main_profile,
                },
            ) {
                LegCheckOutcome::Infeasible { path, message } => {
                    first_error.get_or_insert((path, message));
                }
                LegCheckOutcome::Feasible {
                    clamp_warning,
                    tcp_sockets,
                    h3_profile,
                } => {
                    if let Some((path, msg, min_req)) = clamp_warning {
                        clamp_warnings.push((path, msg));
                        main_clamps.push((m_ver, min_req));
                    }
                    let mut profiles = Vec::new();
                    if !has_main_detour
                        && let Some(p) = h3_profile
                    {
                        profiles.push(p);
                    }
                    footprints.push(BridgeCandidateFootprint {
                        tcp_sockets: if has_main_detour { 0 } else { tcp_sockets },
                        h3_profiles: profiles,
                    });
                }
            }
        }
    }

    if footprints.is_empty() {
        let (path, msg) = first_error.unwrap_or_else(|| {
            (
                format!("$.outbound[{outbound_index}].transport"),
                "XHTTP transport configuration cannot satisfy vlessReverse minWorkers",
            )
        });
        return Err(invalid(path, msg));
    }
    let mut warned_paths = HashSet::new();
    for (path, msg) in clamp_warnings {
        if warned_paths.insert(path.clone()) {
            warnings.push(ConfigWarning {
                path,
                message: msg.into(),
            });
        }
    }
    if !main_clamps.is_empty() || !dl_clamps.is_empty() {
        clamp_xhttp_plan_min(outbound, &main_clamps, &dl_clamps);
    }
    Ok(footprints)
}

fn minimum_physical_sockets_across_bridges(all: &[Vec<BridgeCandidateFootprint>]) -> u32 {
    fn dfs(
        idx: usize,
        all: &[Vec<BridgeCandidateFootprint>],
        tcp_acc: u32,
        profiles: &mut Vec<DirectH3Profile>,
        best: &mut u32,
    ) {
        let current_floor =
            tcp_acc.saturating_add(u32::try_from(profiles.len()).unwrap_or(u32::MAX));
        if current_floor >= *best {
            return;
        }
        let Some(cands) = all.get(idx) else {
            *best = current_floor;
            return;
        };
        for cand in cands {
            let prev_len = profiles.len();
            for p in &cand.h3_profiles {
                if !profiles.contains(p) {
                    profiles.push(*p);
                }
            }
            dfs(
                idx + 1,
                all,
                tcp_acc.saturating_add(cand.tcp_sockets),
                profiles,
                best,
            );
            profiles.truncate(prev_len);
        }
    }

    if all.is_empty() {
        return 0;
    }
    if all.len() > 16 {
        let mut tcp_sum = 0u32;
        let mut h3_union: Vec<DirectH3Profile> = Vec::new();
        for cands in all {
            let Some(best) = cands
                .iter()
                .min_by_key(|c| c.tcp_sockets + u32::try_from(c.h3_profiles.len()).unwrap_or(u32::MAX))
            else {
                continue;
            };
            tcp_sum = tcp_sum.saturating_add(best.tcp_sockets);
            for p in &best.h3_profiles {
                if !h3_union.contains(p) {
                    h3_union.push(*p);
                }
            }
        }
        return tcp_sum.saturating_add(u32::try_from(h3_union.len()).unwrap_or(u32::MAX));
    }

    let mut best = u32::MAX;
    let mut profiles = Vec::new();
    dfs(0, all, 0, &mut profiles, &mut best);
    best
}

pub(super) struct ReverseValidationContext<'a> {
    pub(super) peer_inputs: &'a identity::Inputs,
    pub(super) outbound_digests: &'a HashMap<String,Vec<u8>>,
    pub(super) routing: Option<&'a RoutingPlan>,
    pub(super) dns: &'a super::dns::NativeDnsPlan,
    pub(super) ntp: &'a NativeNtpPlan,
    pub(super) api: &'a NativeApiPlan,
    pub(super) certificates: &'a [NativeCertificateProviderPlan],
    pub(super) rule_sets: Option<&'a NativeRuleRuntimePlan>,
    pub(super) limits: GeneralLimits,
}

#[allow(
    clippy::too_many_lines,
    reason = "resolves bridge/portal bindings, enforces forward isolation across all subsystems, and runs minWorkers feasibility"
)]
pub(super) fn finalize_and_validate(
    inbounds: &mut [InboundHandlerPlan],
    outbounds: &mut [OutboundHandlerPlan],
    ctx: &ReverseValidationContext<'_>,
    warnings: &mut Vec<ConfigWarning>,
) -> Result<(), ConfigError> {
    let ReverseValidationContext {
        peer_inputs,
        outbound_digests,
        routing,
        dns,
        ntp,
        api,
        certificates,
        rule_sets,
        limits,
    } = *ctx;
    // 1. Validate Bridge inbounds -> resolve bound VLESS outbound 1:1 & detour target.
    let mut bound_outbounds: HashMap<usize, usize> = HashMap::new();
    let mut bound_outbound_tags: HashMap<String, usize> = HashMap::new();
    let mut bridge_indices = Vec::new();

    for in_idx in 0..inbounds.len() {
        let Some(rev) = inbounds.get(in_idx).and_then(InboundHandlerPlan::vless_reverse) else {
            continue;
        };
        let out_tag = rev.outbound_tag.clone();
        let out_path = rev.outbound_path.clone();
        let detour_tag = rev.detour_tag.clone();
        let detour_path = rev.detour_path.clone();

        let Some(out_idx) = outbounds.iter().position(|o| o.tag() == out_tag.as_ref()) else {
            return Err(invalid(&out_path, "vlessReverse outbound tag does not exist"));
        };
        if !outbounds
            .get(out_idx)
            .is_some_and(|o| matches!(o.protocol(), OutboundProtocolPlan::Vless(_)))
        {
            return Err(invalid(
                &out_path,
                "vlessReverse outbound must reference a vless outbound",
            ));
        }
        if bound_outbounds.insert(out_idx, in_idx).is_some() {
            return Err(invalid(
                &out_path,
                "vless outbound is already bound by another vlessReverse inbound",
            ));
        }
        bound_outbound_tags.insert(out_tag.as_ref().to_owned(), out_idx);

        let detour_idx = if let Some(dtag) = detour_tag {
            let dpath = detour_path.as_deref().unwrap_or("$.inbound");
            let Some(target_idx) = inbounds.iter().position(|h| h.tag() == dtag.as_ref()) else {
                return Err(invalid(dpath, "vlessReverse detour inbound tag does not exist"));
            };
            if target_idx == in_idx {
                return Err(invalid(dpath, "vlessReverse detour cannot reference itself"));
            }
            if inbounds.get(target_idx).is_none_or(|target| {
                super::inbound_link::inbound_detour_target_l4(target).is_err()
            }) {
                return Err(invalid(
                    dpath,
                    "vlessReverse detour target must be a concrete proxy or direct inbound",
                ));
            }
            Some(target_idx)
        } else {
            None
        };

        if let Some(rev_mut) = inbounds
            .get_mut(in_idx)
            .and_then(InboundHandlerPlan::vless_reverse_mut)
        {
            let physical = outbound_digests.get(&*out_tag).ok_or_else(|| invalid(
                &out_path, "reverse peer identity unavailable",
            ))?;
            rev_mut.peer = peer_inputs.bridge(physical);
            rev_mut.outbound_index = out_idx;
            rev_mut.detour_inbound_index = detour_idx;
        }
        bridge_indices.push(in_idx);
    }

    // Enforce forward isolation for bound VLESS outbounds.
    if !bound_outbounds.is_empty() {
        let bound_tag_refs: HashMap<&str, usize> = bound_outbound_tags
            .iter()
            .map(|(k, &v)| (k.as_str(), v))
            .collect();
        if let Some(route) = routing {
            if let Some(final_tag) = route.final_outbound()
                && bound_tag_refs.contains_key(final_tag)
            {
                return Err(invalid(
                    "$.route.final",
                    "route.final cannot reference a vless outbound bound by a vlessReverse bridge",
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
                    "outbound group cannot reference a vless outbound bound by a vlessReverse bridge",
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
                    "outbound dial.detour cannot reference a vless outbound bound by a vlessReverse bridge",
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
                    "xhttp.download.dial.detour cannot reference a vless outbound bound by a vlessReverse bridge",
                ));
            }
            if let OutboundProtocolPlan::Hysteria2(hy2) = outbound.protocol()
                && let Some(realm) = hy2.realm()
                && let Some(d_idx) = realm.detour_index()
                && bound_outbounds.contains_key(&d_idx)
            {
                return Err(invalid(
                    format!("$.outbound[{out_idx}].settings.realm.detour"),
                    "hysteria2 realm detour cannot reference a vless outbound bound by a vlessReverse bridge",
                ));
            }
        }
        for (idx, inbound) in inbounds.iter().enumerate() {
            if let InboundProtocolPlan::Hysteria2(hy2) = inbound.protocol()
                && let Some(realm) = hy2.realm()
                && let Some(d_idx) = realm.detour_index()
                && bound_outbounds.contains_key(&d_idx)
            {
                return Err(invalid(
                    format!("$.inbound[{idx}].settings.realm.detour"),
                    "hysteria2 realm detour cannot reference a vless outbound bound by a vlessReverse bridge",
                ));
            }
        }
        for (idx, resolver) in dns.resolvers().enumerate() {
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
                    "DNS resolver detour cannot reference a vless outbound bound by a vlessReverse bridge",
                ));
            }
        }
        if let Some(idx) = ntp.detour_index
            && bound_outbounds.contains_key(&idx)
        {
            return Err(invalid(
                "$.general.ntp.detour",
                "NTP detour cannot reference a vless outbound bound by a vlessReverse bridge",
            ));
        }
        if let Some(ui) = &api.ui
            && let Some(idx) = ui.detour_index
            && bound_outbounds.contains_key(&idx)
        {
            return Err(invalid(
                "$.general.api.ui.detour",
                "API UI detour cannot reference a vless outbound bound by a vlessReverse bridge",
            ));
        }
        for (idx, provider) in certificates.iter().enumerate() {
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
                    "certificate provider detour cannot reference a vless outbound bound by a vlessReverse bridge",
                ));
            }
        }
        for (idx, inbound) in inbounds.iter().enumerate() {
            if let Some(reality) = inbound.stream().and_then(|s| match s.security() {
                crate::StreamSecurityPlan::Reality(crate::RealityPlan::Server(r)) => Some(r),
                _ => None,
            }) && let Some(d_idx) = reality.detour_index()
                && bound_outbounds.contains_key(&d_idx)
            {
                return Err(invalid(
                    format!("$.inbound[{idx}].security.settings.detour"),
                    "REALITY detour cannot reference a vless outbound bound by a vlessReverse bridge",
                ));
            }
        }
        if let Some(rs) = rule_sets {
            for group in &rs.remote_groups {
                if let Some(d_idx) = group.detour_outbound_index
                    && bound_outbounds.contains_key(&d_idx)
                {
                    return Err(invalid(
                        "$.ruleSets",
                        "remote rule set detour cannot reference a vless outbound bound by a vlessReverse bridge",
                    ));
                }
            }
        }
    }

    // Warn when Bridge traffic (without detour) can statically reach an unfiltered direct outbound.
    for &in_idx in &bridge_indices {
        let Some(inbound) = inbounds.get(in_idx) else {
            continue;
        };
        let Some(rev) = inbound.vless_reverse() else {
            continue;
        };
        if rev.detour_inbound_index.is_some() {
            continue;
        }
        let bridge_tag = inbound.tag();
        if let Some(route) = routing {
            let mut target_tags = Vec::new();
            let terminated = if let Some(rules) = route.native_rules() {
                collect_reachable_route_tags(
                    rules,
                    bridge_tag,
                    InboundProtocol::VlessReverse,
                    &mut target_tags,
                )
            } else {
                false
            };
            if !terminated && let Some(final_tag) = route.final_outbound() {
                target_tags.push(final_tag);
            }
            let mut unfiltered_direct = false;
            'tag_check: for tag in target_tags {
                if let Some(root_idx) = outbounds.iter().position(|o| o.tag() == tag) {
                    for leaf_idx in super::group::collect_reachable_outbounds(root_idx, outbounds) {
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
                    message: "vlessReverse bridge inbound can reach a direct outbound without egressFilter; consider adding egressFilter to guard intranet targets".into(),
                });
            }
        }
    }

    // 2. Validate Portal outbounds -> resolve VLESS inbound & bind users 1:1.
    let mut portal_bound_per_inbound: HashMap<usize, HashSet<[u8; 16]>> = HashMap::new();
    let mut resolved_keys_per_inbound: HashMap<usize, Vec<[u8; 16]>> = HashMap::new();

    for outbound in outbounds.iter_mut() {
        let Some(rev) = outbound.vless_reverse() else {
            continue;
        };
        let in_tag = rev.inbound_tag.clone();
        let in_path = rev.inbound_path.clone();
        let raw_users = rev.raw_users.clone();

        let Some(in_idx) = inbounds.iter().position(|h| h.tag() == in_tag.as_ref()) else {
            return Err(invalid(&in_path, "vlessReverse inbound tag does not exist"));
        };
        let Some(InboundProtocolPlan::Vless(vless_in)) =
            inbounds.get(in_idx).map(InboundHandlerPlan::protocol)
        else {
            return Err(invalid(
                &in_path,
                "vlessReverse inbound must reference a vless inbound",
            ));
        };
        let mut identity = peer_inputs.portal(&in_tag).ok_or_else(||invalid(
            &in_path, "reverse listener identity unavailable",
        ))?;
        let uses_exact = vless_in.uses_exact_uuid();
        let mut portal_keys = Vec::with_capacity(raw_users.len());
        let seen_inbound = portal_bound_per_inbound.entry(in_idx).or_default();
        let all_keys = resolved_keys_per_inbound.entry(in_idx).or_default();

        for (raw_id, item_path) in raw_users {
            let matched = vless_in.users().iter().enumerate().find(|(_, user)| {
                if uses_exact {
                    user.id() == raw_id
                } else {
                    uuid_14_bytes(user.id()) == uuid_14_bytes(raw_id)
                }
            });
            let Some((position, user)) = matched else {
                return Err(invalid(
                    &item_path,
                    "vlessReverse user UUID is not declared in bound vless inbound",
                ));
            };
            let dedup_key = if uses_exact {
                user.id()
            } else {
                canonical_14_key(user.id())
            };
            if !seen_inbound.insert(dedup_key) {
                return Err(invalid(
                    &item_path,
                    "vless inbound user UUID is already bound by a vlessReverse outbound",
                ));
            }
            identity.account(position).ok_or_else(|| invalid(
                &item_path, "reverse account identity unavailable",
            ))?;
            portal_keys.push(user.id());
            all_keys.push(user.id());
        }

        if let Some(rev_mut) = outbound.vless_reverse_mut() {
            rev_mut.peer = identity.finish();
            rev_mut.inbound_index = in_idx;
            rev_mut.user_keys = portal_keys;
        }
    }

    for (in_idx, keys) in resolved_keys_per_inbound {
        if let Some(vless) = inbounds
            .get_mut(in_idx)
            .and_then(InboundHandlerPlan::vless_mut)
        {
            vless.set_reverse_user_keys(keys);
        }
    }

    // 3. 3-stage minWorkers joint static feasibility solver.
    if !bridge_indices.is_empty() {
        let sum_min: u64 = bridge_indices
            .iter()
            .filter_map(|&idx| {
                inbounds
                    .get(idx)
                    .and_then(InboundHandlerPlan::vless_reverse)
                    .map(|rev| u64::from(rev.min_workers))
            })
            .sum();
        if limits.max_streams > 0 {
            let max_streams = u64::from(limits.max_streams);
            if sum_min > max_streams {
                return Err(invalid(
                    "$.general.limits.maxStreams",
                    "sum of vlessReverse bridge minWorkers exceeds general.limits.maxStreams",
                ));
            }
            if sum_min == max_streams {
                warnings.push(ConfigWarning {
                    path: "$.general.limits.maxStreams".into(),
                    message: "sum of vlessReverse bridge minWorkers equals general.limits.maxStreams; no logical stream slots remain for relayed traffic".into(),
                });
            }
        }

        let mut all_footprints = Vec::with_capacity(bridge_indices.len());
        for &in_idx in &bridge_indices {
            let Some((min_workers, out_idx)) = inbounds
                .get(in_idx)
                .and_then(InboundHandlerPlan::vless_reverse)
                .map(|rev| (rev.min_workers, rev.outbound_index))
            else {
                continue;
            };
            let Some(outbound) = outbounds.get_mut(out_idx) else {
                continue;
            };
            let fps = solve_bridge_local(out_idx, min_workers, outbound, limits, warnings)?;
            all_footprints.push(fps);
        }

        if limits.max_outbound_connections > 0 {
            let min_phys = minimum_physical_sockets_across_bridges(&all_footprints);
            if min_phys > limits.max_outbound_connections {
                return Err(invalid(
                    "$.general.limits.maxOutboundConnections",
                    "minimum physical sockets required by vlessReverse bridges exceeds general.limits.maxOutboundConnections",
                ));
            }
            if min_phys == limits.max_outbound_connections {
                warnings.push(ConfigWarning {
                    path: "$.general.limits.maxOutboundConnections".into(),
                    message: "minimum physical sockets required by vlessReverse bridges equals general.limits.maxOutboundConnections".into(),
                });
            }
        }
    }

    Ok(())
}
