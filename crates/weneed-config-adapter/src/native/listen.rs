// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::collections::HashSet;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

use serde_json::Value;
use weneed_routing_core::Network;

use crate::handler::{
    InboundHostSelectionPlan, InboundHostSelectionTerm, InboundSocketOptions, InboundSocketPlan,
    InboundUnixSocketPlan, PortRangePlan,
};
use crate::json::JsonObject;
use crate::{
    ConfigError, ConfigWarning, MetadataPlacement, NativeXhttpPlan, PaddingPlacement,
    StreamNetwork, StreamPlan, UplinkDataPlacement, XhttpHttpVersion, XhttpMode,
};

use super::access_control::InboundAccessControl;
use super::dial::{
    parse_bind_interface_opt, parse_netns_opt, parse_routing_mark_opt, parse_routing_table_opt,
};
use super::inbounds::{ListenCollection, PhysicalListenerEntry};
use super::tun::TunHostPlatform;
use super::{
    access_control, api, dns, integer, invalid, optional_bool, optional_string, required,
    required_string, rules, take_object, wrong_type,
};

/// Ordinary proxy listeners only. Transparent and reverse inbounds have
/// dedicated binding rules and cannot supply TCP certificate listeners.
pub(super) fn listener_networks(
    protocol: &crate::InboundProtocolPlan,
    stream: Option<&StreamPlan>,
) -> &'static [Network] {
    use crate::InboundProtocolPlan as Plan;

    match protocol {
        Plan::Hysteria2(_) | Plan::Tuic(_) => &[Network::Udp],
        Plan::Nowhere(nw) => nw.listener_networks(),
        Plan::Redirect(_)
        | Plan::Tproxy(_)
        | Plan::VlessReverse(_)
        | Plan::NowhereEgress(_) => &[],
        Plan::Direct(d) => match (d.owns_tcp(), d.owns_udp()) {
            (true, true) => &[Network::Tcp, Network::Udp],
            (true, false) => &[Network::Tcp],
            (false, true) => &[Network::Udp],
            (false, false) => &[],
        },
        Plan::Shadowsocks(ss)
            if stream.is_some_and(super::shadowsocks::bare_stream) && ss.udp_relay() =>
        {
            if ss.owns_tcp() {
                &[Network::Tcp, Network::Udp]
            } else {
                &[Network::Udp]
            }
        }
        Plan::HysteriaRealm(_)
        | Plan::SniRouter(_)
        | Plan::AnyTls(_)
        | Plan::Http(_)
        | Plan::Mixed(_)
        | Plan::Socks(_) => &[Network::Tcp],
        Plan::Vless(_) | Plan::Vmess(_) | Plan::Trojan(_) | Plan::Shadowsocks(_) => {
            stream_networks(stream)
        }
    }
}

fn stream_networks(stream: Option<&StreamPlan>) -> &'static [Network] {
    let Some(stream) = stream else {
        return &[Network::Tcp];
    };
    if matches!(stream.network(), StreamNetwork::Mkcp | StreamNetwork::Quic) {
        return &[Network::Udp];
    }
    match stream.xhttp().and_then(crate::XhttpPlan::native) {
        Some(NativeXhttpPlan::Inbound { versions, .. })
            if versions.includes(XhttpHttpVersion::H3) =>
        {
            if versions.tcp_versions().is_some() {
                &[Network::Tcp, Network::Udp]
            } else {
                &[Network::Udp]
            }
        }
        _ => &[Network::Tcp],
    }
}

fn listener_groups(value: Value, path: &str) -> Result<Vec<JsonObject>, ConfigError> {
    match value {
        Value::Array(groups) => {
            if groups.is_empty() {
                return Err(invalid(path, "listen requires a nonempty array"));
            }
            groups
                .into_iter()
                .enumerate()
                .map(|(index, value)| JsonObject::from_value(value, format!("{path}[{index}]")))
                .collect()
        }
        value => Ok(vec![JsonObject::from_value(value, path.to_owned())?]),
    }
}

struct ListenerSocketSpec<'a> {
    network: Network,
    address: SocketAddr,
    dual_stack: bool,
    access_control: Option<Arc<InboundAccessControl>>,
    options: InboundSocketOptions,
    group_path: &'a str,
}

fn push_listener_socket(
    sockets: &mut Vec<InboundSocketPlan>,
    listeners: &mut Vec<PhysicalListenerEntry>,
    spec: ListenerSocketSpec<'_>,
) -> Result<(), ConfigError> {
    let ListenerSocketSpec {
        network,
        address,
        dual_stack,
        access_control,
        options,
        group_path,
    } = spec;
    let candidate = PhysicalListenerEntry {
        network,
        netns: options.netns.clone(),
        address,
        dual_stack,
    };
    for existing in &*listeners {
        if existing.collides_with(&candidate) {
            let msg = if existing.address == candidate.address
                && existing.network == candidate.network
                && existing.netns == candidate.netns
                && existing.dual_stack == candidate.dual_stack
            {
                "duplicate physical listener address"
            } else {
                "overlapping physical listener address"
            };
            return Err(invalid(group_path, msg));
        }
    }
    listeners.push(candidate);
    sockets.push(InboundSocketPlan {
        address,
        access_control,
        options,
    });
    Ok(())
}

fn parse_listener_ports(port: &Value, port_path: &str) -> Result<Vec<u16>, ConfigError> {
    const MAX_EXPANDED_PORTS: usize = 1024;
    match port {
        Value::Number(_) => {
            let p = u16::try_from(integer(port_path, port)?)
                .ok()
                .filter(|p| *p != 0)
                .ok_or_else(|| invalid(port_path, "expected a single port in 1..=65535"))?;
            Ok(vec![p])
        }
        Value::String(spec) => {
            if spec.bytes().all(|b| b.is_ascii_digit()) && !spec.is_empty() {
                let p = spec
                    .parse::<u16>()
                    .ok()
                    .filter(|p| *p != 0)
                    .ok_or_else(|| invalid(port_path, "expected a single port in 1..=65535"))?;
                return Ok(vec![p]);
            }
            let mut expanded = Vec::new();
            let mut seen = HashSet::new();
            for part in spec.split(',') {
                if part.is_empty() {
                    return Err(invalid(port_path, "invalid listen.port list syntax"));
                }
                if let Some((start_s, end_s)) = part.split_once('-') {
                    let start = parse_nonzero_u16_digits(start_s, port_path)?;
                    let end = parse_nonzero_u16_digits(end_s, port_path)?;
                    if start > end {
                        return Err(invalid(port_path, "listen.port range must satisfy start <= end"));
                    }
                    if expanded.len() + usize::from(end - start) + 1 > MAX_EXPANDED_PORTS {
                        return Err(invalid(
                            port_path,
                            "direct multi-port listener range exceeds 1024 ports; use single port with host DNAT",
                        ));
                    }
                    for p in start..=end {
                        if !seen.insert(p) {
                            return Err(invalid(port_path, "duplicate port in listen.port"));
                        }
                        expanded.push(p);
                    }
                } else {
                    let p = parse_nonzero_u16_digits(part, port_path)?;
                    if expanded.len() + 1 > MAX_EXPANDED_PORTS {
                        return Err(invalid(
                            port_path,
                            "direct multi-port listener range exceeds 1024 ports; use single port with host DNAT",
                        ));
                    }
                    if !seen.insert(p) {
                        return Err(invalid(port_path, "duplicate port in listen.port"));
                    }
                    expanded.push(p);
                }
            }
            Ok(expanded)
        }
        _ => Err(invalid(port_path, "expected a single port in 1..=65535")),
    }
}

pub(super) fn parse_nonzero_u16_digits(text: &str, path: &str) -> Result<u16, ConfigError> {
    if text.is_empty() || !text.bytes().all(|b| b.is_ascii_digit()) {
        return Err(invalid(path, "expected port in 1..=65535"));
    }
    text.parse::<u16>()
        .ok()
        .filter(|p| *p != 0)
        .ok_or_else(|| invalid(path, "expected port in 1..=65535"))
}

pub(super) fn listen_unix_kind_flags(listen: Option<&Value>) -> (bool, bool) {
    let Some(listen) = listen else {
        return (false, false);
    };
    let check = |obj: &serde_json::Map<String, Value>| {
        obj.get("unixPath")
            .and_then(Value::as_str)
            .map(|p| p.starts_with('@'))
    };
    match listen {
        Value::Object(obj) => match check(obj) {
            Some(true) => (true, true),
            Some(false) | None => (false, false),
        },
        Value::Array(items) if !items.is_empty() => {
            let mut any_abstract = false;
            let mut all_abstract = true;
            for item in items {
                match item.as_object().and_then(check) {
                    Some(true) => any_abstract = true,
                    _ => all_abstract = false,
                }
            }
            (any_abstract, all_abstract)
        }
        _ => (false, false),
    }
}

fn validate_xhttp_trusted_xff_header_conflict(
    plan: &crate::XhttpPlan,
    path: &str,
) -> Result<(), ConfigError> {
    let header_name = "x-forwarded-for";
    if (plan.metadata().session().placement() == MetadataPlacement::Header
        && plan.metadata().session().key().eq_ignore_ascii_case(header_name))
        || (plan.metadata().sequence().placement() == MetadataPlacement::Header
            && plan.metadata().sequence().key().eq_ignore_ascii_case(header_name))
        || (plan.padding().obfs_mode()
            && matches!(
                plan.padding().placement(),
                PaddingPlacement::Header | PaddingPlacement::QueryInHeader
            )
            && plan.padding().header().eq_ignore_ascii_case(header_name))
        || (matches!(plan.mode(), XhttpMode::Auto | XhttpMode::PacketUp)
            && matches!(
                plan.uplink().data_placement(),
                UplinkDataPlacement::Auto | UplinkDataPlacement::Header
            )
            && plan.uplink().data_key().eq_ignore_ascii_case(header_name))
    {
        return Err(invalid(
            path,
            "XHTTP placement/padding header cannot use X-Forwarded-For while trustedXForwardedFor is enabled",
        ));
    }
    Ok(())
}

pub(super) fn resolve_stream_trusted_xff(
    stream: &mut StreamPlan,
    listen: Option<&Value>,
    rule_sets: &mut rules::RuleSets,
    default_trusted_proxies: Option<&Arc<access_control::SourceList>>,
    warnings: &mut Vec<ConfigWarning>,
) -> Result<(), ConfigError> {
    if !matches!(
        stream.network(),
        StreamNetwork::Ws
            | StreamNetwork::HttpUpgrade
            | StreamNetwork::Grpc
            | StreamNetwork::Http1
            | StreamNetwork::H2
            | StreamNetwork::Xhttp
    ) {
        return Ok(());
    }
    let (any_abstract_unix, all_abstract_unix) = listen_unix_kind_flags(listen);
    let mut explicit_unix_path = None;
    let (resolved, err_path) = if let Some((value, path)) = stream.take_pending_trusted_xff() {
        let parsed = access_control::trusted_proxies(value, &path, rule_sets, warnings)?;
        if parsed.as_ref().is_some_and(|list| list.trusts_unix()) {
            if any_abstract_unix {
                return Err(invalid(
                    path,
                    "trustedXForwardedFor cannot specify \"unix\" on abstract Unix sockets",
                ));
            }
            explicit_unix_path = Some(path.clone().into_boxed_str());
        }
        (parsed, path)
    } else {
        let inherited = default_trusted_proxies.and_then(|list| {
            if all_abstract_unix && list.trusts_unix() {
                list.strip_unix().map(Arc::new)
            } else {
                Some(Arc::clone(list))
            }
        });
        (inherited, "$.general.defaults.inbound.trustedXForwardedFor".to_owned())
    };
    if resolved.is_some()
        && let Some(xhttp) = stream.xhttp()
    {
        validate_xhttp_trusted_xff_header_conflict(xhttp, &err_path)?;
    }
    stream.set_explicit_trusted_xff_unix_path(explicit_unix_path);
    stream.set_trusted_proxies(resolved);
    Ok(())
}

#[derive(Clone, Default)]
struct ParsedSocketFields {
    routing_mark: u32,
    explicit_mark: bool,
    routing_table: Option<i32>,
    explicit_table: bool,
    netns: Option<Box<str>>,
    reuse_addr: Option<bool>,
    udp_fragment: Option<bool>,
    tcp_no_delay: Option<bool>,
    tcp_keep_alive: Option<(bool, u64, u64)>,
    tcp_fast_open: Option<bool>,
    tcp_fast_open_queue_length: Option<u32>,
    tcp_multi_path: Option<bool>,
    tcp_congestion: Option<Box<str>>,
    tcp_user_timeout_ms: Option<u64>,
    tcp_window_clamp: Option<u64>,
    tcp_max_seg: Option<u64>,
    rx_buffer_bytes: Option<u64>,
    tx_buffer_bytes: Option<u64>,
}

pub(super) fn parse_u64_opt(obj: &mut JsonObject, field: &str) -> Result<Option<u64>, ConfigError> {
    let path = obj.field_path(field);
    obj.take_exact(field)
        .map(|val| integer(&path, &val))
        .transpose()
}

fn parse_inbound_socket_fields(
    obj: &mut JsonObject,
    tun_platform: TunHostPlatform,
    warnings: &mut Vec<ConfigWarning>,
) -> Result<ParsedSocketFields, ConfigError> {
    let mark_path = obj.field_path("routingMark");
    let explicit_mark = obj.get_exact("routingMark").is_some();
    let routing_mark = parse_routing_mark_opt(obj, tun_platform, warnings)?;
    let _ = mark_path;
    let netns = parse_netns_opt(obj, tun_platform == TunHostPlatform::Linux)?;
    let table_path = obj.field_path("routingTable");
    let explicit_table = obj.get_exact("routingTable").is_some();
    let routing_table = parse_routing_table_opt(obj, tun_platform)?;
    if routing_table.is_some() && ((explicit_mark && routing_mark > 0) || netns.is_some()) {
        return Err(invalid(
            &table_path,
            "routingTable cannot be combined with bindInterface, routingMark, or netns",
        ));
    }
    let reuse_addr = optional_bool(obj, "reuseAddr")?;
    let udp_frag_path = obj.field_path("udpFragment");
    let udp_fragment = optional_bool(obj, "udpFragment")?;
    if udp_fragment == Some(false)
        && !matches!(tun_platform, TunHostPlatform::Linux | TunHostPlatform::Android)
    {
        warnings.push(ConfigWarning {
            path: udp_frag_path,
            message: "udpFragment: false may not be supported on this platform".into(),
        });
    }
    let tcp_no_delay = optional_bool(obj, "tcpNoDelay")?;
    let tcp_keep_alive = dns::peer::parse_tcp_keep_alive_opt(obj, warnings)?;
    let tcp_fast_open = optional_bool(obj, "tcpFastOpen")?;
    let tfo_qlen_path = obj.field_path("tcpFastOpenQueueLength");
    let tcp_fast_open_queue_length = match obj.take_exact("tcpFastOpenQueueLength") {
        Some(val) => {
            let n = u32::try_from(integer(&tfo_qlen_path, &val)?)
                .ok()
                .filter(|v| *v > 0)
                .ok_or_else(|| {
                    invalid(
                        &tfo_qlen_path,
                        "tcpFastOpenQueueLength must be a positive 32-bit integer",
                    )
                })?;
            Some(n)
        }
        None => None,
    };
    if tcp_fast_open == Some(false) && tcp_fast_open_queue_length.is_some() {
        warnings.push(ConfigWarning {
            path: tfo_qlen_path,
            message: "tcpFastOpenQueueLength is ignored when tcpFastOpen is false".into(),
        });
    }
    let tcp_multi_path = optional_bool(obj, "tcpMultiPath")?;
    let cong_path = obj.field_path("tcpCongestion");
    let tcp_congestion = optional_string(obj, "tcpCongestion")?
        .map(|s| {
            if s.trim().is_empty() || s.contains('\0') {
                return Err(invalid(&cong_path, "tcpCongestion cannot be empty"));
            }
            Ok(s.into_boxed_str())
        })
        .transpose()?;
    let ut_path = obj.field_path("tcpUserTimeoutMs");
    let tcp_user_timeout_ms = parse_u64_opt(obj, "tcpUserTimeoutMs")?;
    if tcp_user_timeout_ms.is_some_and(|v| v > 0) && tun_platform != TunHostPlatform::Linux {
        warnings.push(ConfigWarning {
            path: ut_path,
            message: "tcpUserTimeoutMs > 0 is ignored on non-Linux hosts".into(),
        });
    }
    let tcp_window_clamp = parse_u64_opt(obj, "tcpWindowClamp")?;
    let tcp_max_seg = parse_u64_opt(obj, "tcpMaxSeg")?;
    let rx_buffer_bytes = parse_u64_opt(obj, "rxBufferBytes")?;
    let tx_buffer_bytes = parse_u64_opt(obj, "txBufferBytes")?;
    Ok(ParsedSocketFields {
        routing_mark,
        explicit_mark,
        routing_table,
        explicit_table,
        netns,
        reuse_addr,
        udp_fragment,
        tcp_no_delay,
        tcp_keep_alive,
        tcp_fast_open,
        tcp_fast_open_queue_length,
        tcp_multi_path,
        tcp_congestion,
        tcp_user_timeout_ms,
        tcp_window_clamp,
        tcp_max_seg,
        rx_buffer_bytes,
        tx_buffer_bytes,
    })
}

pub(super) fn take_default_inbound_options(
    inbound: &mut JsonObject,
    tun_platform: TunHostPlatform,
    warnings: &mut Vec<ConfigWarning>,
) -> Result<InboundSocketOptions, ConfigError> {
    let parsed = parse_inbound_socket_fields(inbound, tun_platform, warnings)?;
    Ok(InboundSocketOptions {
        bind_interface: None,
        routing_mark: parsed.routing_mark,
        routing_table: parsed.routing_table,
        netns: parsed.netns,
        reuse_addr: parsed.reuse_addr,
        udp_fragment: parsed.udp_fragment,
        tcp_no_delay: parsed.tcp_no_delay,
        tcp_keep_alive: parsed.tcp_keep_alive,
        tcp_fast_open: parsed.tcp_fast_open,
        tcp_fast_open_queue_length: parsed.tcp_fast_open_queue_length,
        tcp_multi_path: parsed.tcp_multi_path,
        tcp_congestion: parsed.tcp_congestion,
        tcp_user_timeout_ms: parsed.tcp_user_timeout_ms,
        tcp_window_clamp: parsed.tcp_window_clamp,
        tcp_max_seg: parsed.tcp_max_seg,
        rx_buffer_bytes: parsed.rx_buffer_bytes,
        tx_buffer_bytes: parsed.tx_buffer_bytes,
        dual_stack: None,
        accept_proxy_protocol: false,
        allow_untrusted_proxy_protocol: false,
    })
}

enum ParsedListenAddress {
    Exact(IpAddr),
    HostSelection(Vec<InboundHostSelectionTerm>),
}

fn parse_address_expr(val: Value, path: &str) -> Result<ParsedListenAddress, ConfigError> {
    let reject_localhost = |raw: &str, p: &str| -> Result<(), ConfigError> {
        if raw.trim().eq_ignore_ascii_case("localhost") {
            return Err(invalid(
                p,
                "localhost hostname is disallowed; use explicit 127.0.0.1 or ::1",
            ));
        }
        Ok(())
    };
    match val {
        Value::String(raw) => {
            reject_localhost(&raw, path)?;
            if let Ok(ip) = raw.parse::<IpAddr>() {
                return Ok(ParsedListenAddress::Exact(ip.to_canonical()));
            }
            let interval = rules::ip_interval(&raw).ok_or_else(|| {
                invalid(
                    path,
                    "expected literal IP address, CIDR, IP range, or wildcard expression",
                )
            })?;
            Ok(ParsedListenAddress::HostSelection(vec![
                InboundHostSelectionTerm {
                    interval,
                    path: path.to_owned().into_boxed_str(),
                },
            ]))
        }
        Value::Array(items) => {
            if items.is_empty() {
                return Err(invalid(path, "listen.address array cannot be empty"));
            }
            let mut terms = Vec::with_capacity(items.len());
            for (idx, item) in items.into_iter().enumerate() {
                let item_path = format!("{path}[{idx}]");
                let Value::String(raw) = item else {
                    return Err(wrong_type(&item_path, "IP expression string"));
                };
                reject_localhost(&raw, &item_path)?;
                let interval = rules::ip_interval(&raw).ok_or_else(|| {
                    invalid(
                        &item_path,
                        "expected literal IP address, CIDR, IP range, or wildcard expression",
                    )
                })?;
                terms.push(InboundHostSelectionTerm {
                    interval,
                    path: item_path.into_boxed_str(),
                });
            }
            Ok(ParsedListenAddress::HostSelection(terms))
        }
        _ => Err(wrong_type(path, "IP string or non-empty IP array")),
    }
}

fn compress_ports_to_ranges(ports: &[u16]) -> Box<[PortRangePlan]> {
    let mut sorted = ports.to_vec();
    sorted.sort_unstable();
    sorted.dedup();
    let Some((&first, rest)) = sorted.split_first() else {
        return Box::default();
    };
    let mut ranges = Vec::new();
    let mut start = first;
    let mut end = first;
    for &p in rest {
        if p == end.saturating_add(1) {
            end = p;
        } else {
            ranges.push(PortRangePlan::new(start, end));
            start = p;
            end = p;
        }
    }
    ranges.push(PortRangePlan::new(start, end));
    ranges.into_boxed_slice()
}

fn warn_explicit_tcp_only_opts_ignored(
    local: &ParsedSocketFields,
    listen_path: &str,
    msg: &'static str,
    warnings: &mut Vec<ConfigWarning>,
) {
    if local.tcp_no_delay.is_some()
        || local.tcp_keep_alive.is_some()
        || local.tcp_fast_open == Some(true)
        || local.tcp_fast_open_queue_length.is_some()
        || local.tcp_multi_path == Some(true)
        || local.tcp_congestion.is_some()
        || local.tcp_user_timeout_ms.is_some_and(|v| v > 0)
        || local.tcp_window_clamp.is_some_and(|v| v > 0)
        || local.tcp_max_seg.is_some_and(|v| v > 0)
    {
        warnings.push(ConfigWarning {
            path: listen_path.to_owned(),
            message: msg.into(),
        });
    }
}

pub(super) struct ListenPolicy<'a> {
    pub(super) allowed: &'a [Network],
    pub(super) supports_unix: bool,
    pub(super) unix_forbidden_reason: &'static str,
    pub(super) supports_pp_tcp: bool,
    pub(super) pp_forbidden_reason: &'static str,
    pub(super) handshake_timeout_secs: Option<u64>,
    pub(super) defaults: &'a InboundSocketOptions,
    pub(super) tun_platform: TunHostPlatform,
    pub(super) default_access_control: Option<&'a Arc<InboundAccessControl>>,
}

pub(super) struct ListenSink<'a> {
    pub(super) rule_sets: &'a mut rules::RuleSets,
    pub(super) listeners: &'a mut Vec<PhysicalListenerEntry>,
    pub(super) unix_stream_listeners: &'a mut HashSet<Vec<u8>>,
    pub(super) out: &'a mut ListenCollection,
    pub(super) warnings: &'a mut Vec<ConfigWarning>,
}

pub(super) fn collect_listen_entries(
    listen: Value,
    listen_path: &str,
    policy: &ListenPolicy<'_>,
    sink: &mut ListenSink<'_>,
) -> Result<(), ConfigError> {
    for group in listener_groups(listen, listen_path)? {
        parse_listen_entry(group, policy, sink)?;
    }
    Ok(())
}

#[allow(
    clippy::too_many_lines,
    reason = "parses Unix and IP listener entries, socket options, PROXY protocol guards, and default inheritance"
)]
fn parse_listen_entry(
    mut listen: JsonObject,
    policy: &ListenPolicy<'_>,
    sink: &mut ListenSink<'_>,
) -> Result<(), ConfigError> {
    let ListenPolicy {
        allowed,
        supports_unix,
        unix_forbidden_reason,
        supports_pp_tcp,
        pp_forbidden_reason,
        handshake_timeout_secs,
        defaults,
        tun_platform,
        default_access_control,
    } = *policy;
    let ListenSink {
        rule_sets,
        listeners,
        unix_stream_listeners,
        out,
        warnings,
    } = sink;
    let listen_path = listen.path().to_owned();
    let has_unix = listen.get_exact("unixPath").is_some() || listen.get_exact("unixMode").is_some();
    if has_unix {
        if !supports_unix {
            return Err(invalid(
                listen.field_path("unixPath"),
                unix_forbidden_reason,
            ));
        }
        let unix_field = listen.field_path("unixPath");
        if listen.get_exact("networks").is_some() {
            return Err(invalid(
                listen.field_path("networks"),
                "unixPath and networks are mutually exclusive",
            ));
        }
        if listen.get_exact("address").is_some() || listen.get_exact("port").is_some() {
            return Err(invalid(
                &unix_field,
                "unixPath cannot be combined with address or port",
            ));
        }
        for forbidden in [
            "dualStack",
            "bindInterface",
            "reuseAddr",
            "routingMark",
            "routingTable",
            "netns",
        ] {
            if listen.get_exact(forbidden).is_some() {
                return Err(invalid(
                    listen.field_path(forbidden),
                    "unixPath is mutually exclusive with IP socket options (dualStack, bindInterface, reuseAddr, routingMark, routingTable, netns)",
                ));
            }
        }
        if let Some(acl_val) = listen.take_exact("accessControl") {
            let acl_path = listen.field_path("accessControl");
            if !acl_val.as_object().is_some_and(serde_json::Map::is_empty) {
                return Err(invalid(
                    acl_path,
                    "non-empty accessControl is forbidden on unixPath listeners",
                ));
            }
        }
        let unix_path = required_string(&mut listen, "unixPath")?;
        let mode_path = listen.field_path("unixMode");
        let mode_val = listen.take_exact("unixMode");
        let (is_abstract, mode) = api::validate_unix_socket_path(
            &unix_path,
            &unix_field,
            mode_val.as_ref(),
            Some(&mode_path),
            tun_platform,
            "unixPath inbound listener is only supported on Unix platforms",
        )?;
        let accept_pp_path = listen.field_path("acceptProxyProtocol");
        let accept_pp = optional_bool(&mut listen, "acceptProxyProtocol")?.unwrap_or(false);
        let allow_untrusted_path = listen.field_path("allowUntrustedProxyProtocol");
        let allow_untrusted = optional_bool(&mut listen, "allowUntrustedProxyProtocol")?;
        if accept_pp {
            if !supports_pp_tcp {
                return Err(invalid(&accept_pp_path, pp_forbidden_reason));
            }
            if is_abstract {
                return Err(invalid(
                    &accept_pp_path,
                    "acceptProxyProtocol is forbidden on abstract Unix sockets (@/@@)",
                ));
            }
            if allow_untrusted == Some(true) {
                warnings.push(ConfigWarning {
                    path: allow_untrusted_path,
                    message: "allowUntrustedProxyProtocol is ignored on filesystem unixPath listeners".into(),
                });
            }
        } else if allow_untrusted == Some(true) {
            warnings.push(ConfigWarning {
                path: allow_untrusted_path,
                message: "allowUntrustedProxyProtocol is ignored when acceptProxyProtocol is false".into(),
            });
        }
        let local = parse_inbound_socket_fields(&mut listen, tun_platform, warnings)?;
        warn_explicit_tcp_only_opts_ignored(
            &local,
            &listen_path,
            "TCP-only socket options on a unixPath listener are ignored",
            warnings,
        );
        if local.udp_fragment == Some(false) {
            warnings.push(ConfigWarning {
                path: listen_path,
                message: "udpFragment: false on a unixPath listener is ignored".into(),
            });
        }
        listen.finish()?;
        let canonical = api::canonical_unix_socket_key(&unix_path, is_abstract);
        if !unix_stream_listeners.insert(canonical) {
            return Err(invalid(&unix_field, "duplicate unixPath listener"));
        }
        out.unix_listeners.push(InboundUnixSocketPlan {
            path: unix_path.into_boxed_str(),
            is_abstract,
            mode,
            handshake_timeout_secs,
            options: InboundSocketOptions {
                rx_buffer_bytes: local.rx_buffer_bytes.or(defaults.rx_buffer_bytes),
                tx_buffer_bytes: local.tx_buffer_bytes.or(defaults.tx_buffer_bytes),
                accept_proxy_protocol: accept_pp,
                allow_untrusted_proxy_protocol: false,
                ..InboundSocketOptions::default()
            },
        });
        return Ok(());
    }

    let address_path = listen.field_path("address");
    let raw_addr = required(&mut listen, "address")?;
    let parsed_addr = parse_address_expr(raw_addr, &address_path)?;
    let dual_stack_path = listen.field_path("dualStack");
    let dual_stack_opt = optional_bool(&mut listen, "dualStack")?;
    let is_ipv6_wildcard = matches!(
        parsed_addr,
        ParsedListenAddress::Exact(IpAddr::V6(v6)) if v6.is_unspecified()
    );
    if dual_stack_opt.is_some() && !is_ipv6_wildcard {
        return Err(invalid(
            &dual_stack_path,
            "dualStack is only allowed when listen.address is \"::\"",
        ));
    }
    let effective_dual_stack = dual_stack_opt.unwrap_or(false);

    let port_path = listen.field_path("port");
    let port = required(&mut listen, "port")?;
    let ports = parse_listener_ports(&port, &port_path)?;
    let network_path = listen.field_path("networks");
    let enabled = if let Some(networks) = listen.take_exact("networks") {
        let invalid_network = || {
            invalid(
                &network_path,
                match allowed {
                    [Network::Tcp] => "listen networks for this transport must be [\"tcp\"]",
                    [Network::Udp] => "listen networks for this transport must be [\"udp\"]",
                    _ => "listen networks must be a nonempty subset of [\"tcp\", \"udp\"]",
                },
            )
        };
        let networks = networks
            .as_array()
            .filter(|values| !values.is_empty())
            .ok_or_else(invalid_network)?;
        let mut enabled = Vec::new();
        for value in networks {
            let network = match value.as_str() {
                Some("tcp") => Network::Tcp,
                Some("udp") => Network::Udp,
                _ => return Err(invalid_network()),
            };
            if !allowed.contains(&network) || enabled.contains(&network) {
                return Err(invalid_network());
            }
            enabled.push(network);
        }
        enabled
    } else {
        allowed.to_vec()
    };

    let accept_pp_path = listen.field_path("acceptProxyProtocol");
    let accept_pp = optional_bool(&mut listen, "acceptProxyProtocol")?.unwrap_or(false);
    let allow_untrusted_path = listen.field_path("allowUntrustedProxyProtocol");
    let allow_untrusted = optional_bool(&mut listen, "allowUntrustedProxyProtocol")?;

    let table_path = listen.field_path("routingTable");
    let bind_interface = parse_bind_interface_opt(&mut listen, tun_platform)?;
    let local = parse_inbound_socket_fields(&mut listen, tun_platform, warnings)?;
    if local.routing_table.is_some() && bind_interface.is_some() {
        return Err(invalid(
            &table_path,
            "routingTable cannot be combined with bindInterface, routingMark, or netns",
        ));
    }
    let has_tcp = enabled.contains(&Network::Tcp);
    let has_udp = enabled.contains(&Network::Udp);
    if !has_tcp {
        warn_explicit_tcp_only_opts_ignored(
            &local,
            &listen_path,
            "TCP-only socket options on a pure UDP listener are ignored",
            warnings,
        );
    }
    if !has_udp && local.udp_fragment == Some(false) {
        warnings.push(ConfigWarning {
            path: listen_path.clone(),
            message: "udpFragment: false on a pure TCP listener is ignored".into(),
        });
    }
    let source_acl = take_object(&mut listen, "accessControl")?;
    listen.finish()?;
    let access_control = match source_acl {
        Some(object) => access_control::parse(object, rule_sets, warnings)?,
        None => default_access_control.cloned(),
    };

    if accept_pp {
        if !supports_pp_tcp || !has_tcp {
            return Err(invalid(&accept_pp_path, pp_forbidden_reason));
        }
        let is_loopback = match &parsed_addr {
            ParsedListenAddress::Exact(ip) => ip.is_loopback(),
            ParsedListenAddress::HostSelection(terms) => {
                terms.iter().all(|t| t.interval.is_loopback_subset())
            }
        };
        if is_loopback {
            if allow_untrusted == Some(true) {
                warnings.push(ConfigWarning {
                    path: accept_pp_path,
                    message: "high severity: acceptProxyProtocol: true on loopback TCP listener relies on allowUntrustedProxyProtocol: true; ensure same-netns processes are trusted (prefer filesystem unixPath)".into(),
                });
            } else {
                return Err(invalid(
                    &accept_pp_path,
                    "loopback TCP acceptProxyProtocol: true requires allowUntrustedProxyProtocol: true (or use filesystem unixPath)",
                ));
            }
        } else {
            let restricted = access_control
                .as_ref()
                .is_some_and(|ac| ac.has_restricted_allow_list());
            if restricted {
                if allow_untrusted == Some(true) {
                    warnings.push(ConfigWarning {
                        path: allow_untrusted_path,
                        message: "allowUntrustedProxyProtocol: true is ignored when restricted accessControl.allowIps is configured".into(),
                    });
                }
            } else if allow_untrusted == Some(true) {
                warnings.push(ConfigWarning {
                    path: accept_pp_path,
                    message: "high severity: acceptProxyProtocol: true outside loopback without restricted accessControl.allowIps relies on allowUntrustedProxyProtocol: true".into(),
                });
            } else {
                return Err(invalid(
                    &accept_pp_path,
                    "non-loopback TCP acceptProxyProtocol: true requires restricted accessControl.allowIps or allowUntrustedProxyProtocol: true",
                ));
            }
        }
    } else if allow_untrusted == Some(true) {
        warnings.push(ConfigWarning {
            path: allow_untrusted_path,
            message: "allowUntrustedProxyProtocol: true is ignored when acceptProxyProtocol is false".into(),
        });
    }

    let routing_mark = if local.explicit_mark {
        local.routing_mark
    } else {
        defaults.routing_mark
    };
    let netns = local.netns.or_else(|| defaults.netns.clone());
    let routing_table = if local.explicit_table {
        local.routing_table
    } else if bind_interface.is_some()
        || (local.explicit_mark && local.routing_mark > 0)
        || netns.is_some()
    {
        None
    } else {
        defaults.routing_table
    };
    let reuse_addr = local.reuse_addr.or(defaults.reuse_addr);
    let udp_fragment = if has_udp {
        local.udp_fragment.or(defaults.udp_fragment)
    } else {
        None
    };
    let (
        tcp_no_delay,
        tcp_keep_alive,
        tcp_fast_open,
        tcp_fast_open_queue_length,
        tcp_multi_path,
        tcp_congestion,
        tcp_user_timeout_ms,
        tcp_window_clamp,
        tcp_max_seg,
    ) = if has_tcp {
        let tfo = local.tcp_fast_open.or(defaults.tcp_fast_open);
        let tfo_qlen = if tfo == Some(true) {
            local
                .tcp_fast_open_queue_length
                .or(defaults.tcp_fast_open_queue_length)
                .or(Some(4096))
        } else {
            if (local.tcp_fast_open_queue_length.is_some() && local.tcp_fast_open.is_none())
                || (local.tcp_fast_open_queue_length.is_none()
                    && defaults.tcp_fast_open_queue_length.is_some()
                    && defaults.tcp_fast_open.is_none())
            {
                warnings.push(ConfigWarning {
                    path: format!("{listen_path}.tcpFastOpenQueueLength"),
                    message: "tcpFastOpenQueueLength is ignored when tcpFastOpen is not enabled"
                        .into(),
                });
            }
            None
        };
        (
            local.tcp_no_delay.or(defaults.tcp_no_delay),
            local.tcp_keep_alive.or(defaults.tcp_keep_alive),
            tfo,
            tfo_qlen,
            local.tcp_multi_path.or(defaults.tcp_multi_path),
            local
                .tcp_congestion
                .or_else(|| defaults.tcp_congestion.clone()),
            local.tcp_user_timeout_ms.or(defaults.tcp_user_timeout_ms),
            local.tcp_window_clamp.or(defaults.tcp_window_clamp),
            local.tcp_max_seg.or(defaults.tcp_max_seg),
        )
    } else {
        (None, None, None, None, None, None, None, None, None)
    };
    let tcp_opts = InboundSocketOptions {
        bind_interface: bind_interface.clone(),
        routing_mark,
        routing_table,
        netns: netns.clone(),
        reuse_addr,
        udp_fragment,
        tcp_no_delay,
        tcp_keep_alive,
        tcp_fast_open,
        tcp_fast_open_queue_length,
        tcp_multi_path,
        tcp_congestion,
        tcp_user_timeout_ms,
        tcp_window_clamp,
        tcp_max_seg,
        rx_buffer_bytes: local.rx_buffer_bytes.or(defaults.rx_buffer_bytes),
        tx_buffer_bytes: local.tx_buffer_bytes.or(defaults.tx_buffer_bytes),
        dual_stack: is_ipv6_wildcard.then_some(effective_dual_stack),
        accept_proxy_protocol: accept_pp,
        allow_untrusted_proxy_protocol: allow_untrusted == Some(true),
    };
    match parsed_addr {
        ParsedListenAddress::Exact(ip) => {
            for port_num in ports {
                let sockaddr = SocketAddr::new(ip, port_num);
                for &network in &enabled {
                    let (sockets, per_net_opts) = match network {
                        Network::Tcp => (&mut out.tcp, tcp_opts.clone()),
                        Network::Udp => (
                            &mut out.udp,
                            InboundSocketOptions {
                                accept_proxy_protocol: false,
                                allow_untrusted_proxy_protocol: false,
                                ..tcp_opts.clone()
                            },
                        ),
                    };
                    push_listener_socket(
                        sockets,
                        listeners,
                        ListenerSocketSpec {
                            network,
                            address: sockaddr,
                            dual_stack: effective_dual_stack,
                            access_control: access_control.clone(),
                            options: per_net_opts,
                            group_path: &listen_path,
                        },
                    )?;
                }
            }
        }
        ParsedListenAddress::HostSelection(terms) => {
            out.host_selections.push(InboundHostSelectionPlan {
                terms: terms.into_boxed_slice(),
                networks: enabled.into_boxed_slice(),
                ports: compress_ports_to_ranges(&ports),
                access_control,
                options: tcp_opts,
            });
        }
    }
    Ok(())
}
