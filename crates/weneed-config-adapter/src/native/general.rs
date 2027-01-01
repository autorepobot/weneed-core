// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::collections::{HashMap, HashSet};
use std::path::Path;

use serde_json::Value;

use crate::config::{GeneralLimits, ManagementOperationLimits};
use crate::handler::{DirectDialSources, InboundSocketOptions, OutboundDialOptions};
use crate::json::JsonObject;
use crate::json::canonical::canonical_json_bytes;
use crate::{ConfigError, ConfigWarning};

use super::dial::{
    append_outbound_dial_defaults_digest, take_default_outbound_dial_options,
};
use super::listen::take_default_inbound_options;
use super::{
    NativeConnectionPolicyPlan, NativeLifecyclePlan, NativeLogPlan, NativeStatePlan,
    NativeTrustPlan, NativeTunUdpNatPlan, SCHEMA_VERSION, TunHostPlatform, api, connection_policy,
    integer, invalid, lifecycle, log, ntp, optional_string, quic, required, security, state,
    stats, system_proxy, take_object, trust, tun, version,
};

pub(super) fn compute_resolver_digests(dns: Option<&JsonObject>) -> HashMap<String, Vec<u8>> {
    fn append_resolver(
        tag: &str,
        raw: &HashMap<String, &Value>,
        visited: &mut HashSet<String>,
        out: &mut Vec<u8>,
    ) {
        if !visited.insert(tag.to_owned()) {
            return;
        }
        let Some(value) = raw.get(tag) else {
            return;
        };
        out.extend_from_slice(tag.as_bytes());
        out.push(0);
        canonical_json_bytes(value, out);
        if let Some(settings) = value.get("settings").and_then(Value::as_object)
            && let Some(members) = settings.get("members").and_then(Value::as_array)
        {
            for member in members {
                if let Some(member_tag) = member.as_str() {
                    out.push(2);
                    append_resolver(member_tag, raw, visited, out);
                }
            }
        }
        if let Some(dial) = value.get("dial").and_then(Value::as_object)
            && let Some(bootstrap) = dial.get("domainResolver").and_then(Value::as_str)
        {
            out.push(3);
            append_resolver(bootstrap, raw, visited, out);
        }
        if let Some(tls) = value.get("tls").and_then(Value::as_object)
            && let Some(ech) = tls.get("ech").and_then(Value::as_object)
            && let Some(ech_resolver) = ech.get("domainResolver").and_then(Value::as_str)
        {
            out.push(4);
            append_resolver(ech_resolver, raw, visited, out);
        }
    }

    let Some(entries) = dns
        .and_then(|obj| obj.get_exact("resolvers"))
        .and_then(Value::as_array)
    else {
        return HashMap::new();
    };
    let mut raw = HashMap::new();
    for entry in entries {
        if let Some(tag) = entry.get("tag").and_then(Value::as_str) {
            raw.insert(tag.to_owned(), entry);
        }
    }
    raw.keys()
        .map(|tag| {
            let mut visited = HashSet::new();
            let mut buf = Vec::new();
            append_resolver(tag, &raw, &mut visited, &mut buf);
            (tag.clone(), buf)
        })
        .collect()
}

pub(super) fn compute_outbound_digests(
    outbounds: &[Value],
    resolver_digests: &HashMap<String, Vec<u8>>,
    default_resolver: Option<&str>,
    default_dial: DirectDialSources,
    default_dial_options: &OutboundDialOptions,
    default_fingerprint: Option<crate::BrowserFingerprint>,
) -> HashMap<String, Vec<u8>> {
    fn resolve_digest(
        tag: &str,
        raw_entries: &HashMap<&str, &Value>,
        base_digests: &HashMap<&str, Vec<u8>>,
        visiting: &mut HashSet<String>,
        resolved: &mut HashMap<String, Vec<u8>>,
    ) -> Vec<u8> {
        if let Some(existing) = resolved.get(tag) {
            return existing.clone();
        }
        let mut buf = base_digests
            .get(tag)
            .cloned()
            .unwrap_or_else(|| tag.as_bytes().to_vec());
        if visiting.insert(tag.to_owned()) {
            if let Some(entry) = raw_entries.get(tag)
                && entry.get("group").is_some()
                && let Some(settings) = entry.get("settings").and_then(Value::as_object)
            {
                if let Some(members) = settings.get("members").and_then(Value::as_array) {
                    for member in members.iter().filter_map(Value::as_str) {
                        buf.push(3);
                        let sub = resolve_digest(member, raw_entries, base_digests, visiting, resolved);
                        buf.extend_from_slice(&u32::try_from(sub.len()).unwrap_or(u32::MAX).to_be_bytes());
                        buf.extend_from_slice(&sub);
                    }
                }
                if let Some(fb) = settings.get("fallbackOutbound").and_then(Value::as_str) {
                    buf.push(4);
                    let sub = resolve_digest(fb, raw_entries, base_digests, visiting, resolved);
                    buf.extend_from_slice(&u32::try_from(sub.len()).unwrap_or(u32::MAX).to_be_bytes());
                    buf.extend_from_slice(&sub);
                }
            }
            visiting.remove(tag);
        }
        resolved.insert(tag.to_owned(), buf.clone());
        buf
    }

    let mut raw_entries = HashMap::new();
    let mut base_digests = HashMap::new();
    for entry in outbounds {
        let Some(tag) = entry.get("tag").and_then(Value::as_str) else {
            continue;
        };
        let mut buf = Vec::new();
        canonical_json_bytes(entry, &mut buf);
        let dial = entry.get("dial").and_then(Value::as_object);
        let resolver_tag = dial
            .and_then(|d| d.get("domainResolver"))
            .and_then(Value::as_str)
            .or(default_resolver);
        if let Some(resolver_tag) = resolver_tag {
            buf.push(0);
            if let Some(digest) = resolver_digests.get(resolver_tag) {
                buf.extend_from_slice(digest);
            } else {
                buf.extend_from_slice(resolver_tag.as_bytes());
            }
        }
        buf.push(1);
        if let Some(v4) = default_dial.ipv4 {
            buf.extend_from_slice(&v4.octets());
        }
        buf.push(2);
        if let Some(v6) = default_dial.ipv6 {
            buf.extend_from_slice(&v6.octets());
        }
        let is_nowhere_quic = entry.get("protocol").and_then(Value::as_str) == Some("nowhere")
            && entry
                .get("settings")
                .and_then(|s| s.get("carrier"))
                .and_then(Value::as_str)
                == Some("quic");
        buf.push(5);
        if !is_nowhere_quic && let Some(fp) = default_fingerprint {
            buf.extend_from_slice(security::native_fingerprint_name(fp).as_bytes());
        }
        buf.push(6);
        append_outbound_dial_defaults_digest(&mut buf, default_dial_options);
        raw_entries.insert(tag, entry);
        base_digests.insert(tag, buf);
    }

    let mut visiting = HashSet::new();
    let mut resolved = HashMap::new();
    for &tag in raw_entries.keys() {
        resolve_digest(tag, &raw_entries, &base_digests, &mut visiting, &mut resolved);
    }
    resolved
}

pub(super) struct GeneralOptions {
    pub(super) limits: GeneralLimits,
    pub(super) default_domain_resolver: Option<String>,
    pub(super) default_dial_sources: DirectDialSources,
    pub(super) default_outbound_dial_options: OutboundDialOptions,
    pub(super) default_outbound_fingerprint: Option<crate::BrowserFingerprint>,
    pub(super) default_inbound_access_control: Option<JsonObject>,
    pub(super) default_trusted_proxies: Option<(Value, String)>,
    pub(super) default_inbound_options: InboundSocketOptions,
    pub(super) default_inbound_udp_nat: Option<(NativeTunUdpNatPlan, bool)>,
    pub(super) state: Option<NativeStatePlan>,
    pub(super) stats: stats::PendingStats,
    pub(super) trust: NativeTrustPlan,
    pub(super) lifecycle: NativeLifecyclePlan,
    pub(super) user_agent: String,
    pub(super) ntp: ntp::PendingNtp,
    pub(super) connection_policy: NativeConnectionPolicyPlan,
    pub(super) log: NativeLogPlan,
    pub(super) api: api::PendingApi,
    pub(super) quic: system_proxy::NativeQuicGeneralPlan,
    pub(super) network_namespaces: Vec<system_proxy::NativeNetworkNamespacePlan>,
    pub(super) network_namespace_paths: Vec<String>,
    pub(super) system_proxy: system_proxy::PendingSystemProxy,
}

impl Default for GeneralOptions {
    fn default() -> Self {
        Self {
            limits: GeneralLimits::default(),
            default_domain_resolver: None,
            default_dial_sources: DirectDialSources::default(),
            default_outbound_dial_options: OutboundDialOptions::default(),
            default_outbound_fingerprint: None,
            default_inbound_access_control: None,
            default_trusted_proxies: None,
            default_inbound_options: InboundSocketOptions::default(),
            default_inbound_udp_nat: None,
            state: None,
            stats: stats::PendingStats::default(),
            trust: NativeTrustPlan::default(),
            lifecycle: NativeLifecyclePlan::default(),
            user_agent: lifecycle::default_user_agent(),
            ntp: ntp::PendingNtp::default(),
            connection_policy: NativeConnectionPolicyPlan::default(),
            log: NativeLogPlan::default(),
            api: api::PendingApi::default(),
            quic: system_proxy::NativeQuicGeneralPlan::default(),
            network_namespaces: Vec::new(),
            network_namespace_paths: Vec::new(),
            system_proxy: system_proxy::PendingSystemProxy::default(),
        }
    }
}

#[allow(
    clippy::too_many_lines,
    reason = "parses all top-level $.general subsections including schema, limits, defaults, state, trust, api, and log"
)]
pub(super) fn parse_general(
    general: Option<JsonObject>,
    directory: Option<&Path>,
    tun_platform: TunHostPlatform,
    warnings: &mut Vec<ConfigWarning>,
) -> Result<GeneralOptions, ConfigError> {
    let mut options = GeneralOptions::default();
    let schema = if let Some(mut general) = general {
        let schema = take_object(&mut general, "schema")?;
        if let Some(lock) = take_object(&mut general, "coreVersion")? {
            version::validate(lock)?;
        }
        if let Some(lifecycle_obj) = take_object(&mut general, "lifecycle")? {
            options.lifecycle = lifecycle::parse_lifecycle(lifecycle_obj)?;
        }
        let ua_path = general.field_path("userAgent");
        if let Some(ua) = optional_string(&mut general, "userAgent")? {
            options.user_agent = lifecycle::parse_user_agent(ua, &ua_path)?;
        }
        if let Some(state) = take_object(&mut general, "state")? {
            options.state = state::parse(state, directory, warnings)?;
        }
        if let Some(stats_obj) = take_object(&mut general, "stats")? {
            options.stats = stats::parse(stats_obj, warnings)?;
        }
        if let Some(trust_obj) = take_object(&mut general, "trust")? {
            options.trust = trust::parse_trust_with_warnings(trust_obj, directory, warnings)?;
        }
        options.ntp = ntp::parse(&mut general, warnings)?;
        options.connection_policy = connection_policy::parse(&mut general, warnings)?;
        options.log = log::parse(&mut general, directory, warnings)?;
        options.api = api::parse(&mut general, directory, tun_platform, warnings)?;
        if let Some(quic_obj) = take_object(&mut general, "quic")? {
            options.quic = system_proxy::parse_quic(quic_obj)?;
        }
        if let Some(ns_val) = general.take_exact("networkNamespaces") {
            let ns_path = general.field_path("networkNamespaces");
            let (plans, paths) = system_proxy::parse_network_namespaces(
                ns_val,
                &ns_path,
                tun_platform == TunHostPlatform::Linux,
            )?;
            options.network_namespaces = plans;
            options.network_namespace_paths = paths;
        }
        if let Some(sp_obj) = take_object(&mut general, "systemProxy")? {
            options.system_proxy = system_proxy::PendingSystemProxy::parse(sp_obj, warnings)?;
        }
        if let Some(mut limits) = take_object(&mut general, "limits")? {
            options.limits = GeneralLimits {
                management_operations: take_operation_limits(&mut limits)?,
                max_streams: take_limit(&mut limits, "maxStreams")?,
                max_streams_per_connection: take_limit(&mut limits, "maxStreamsPerConnection")?,
                max_outbound_connections: take_limit(&mut limits, "maxOutboundConnections")?,
                max_connections: take_limit(&mut limits, "maxConnections")?,
                max_inbound_connections: take_limit(&mut limits, "maxInboundConnections")?,
                max_connections_per_ip: take_limit(&mut limits, "maxConnectionsPerIp")?,
                max_udp_sessions: take_limit(&mut limits, "maxUdpSessions")?,
                max_icmp_echo_tasks: super::IcmpEchoLimit::required(
                    &mut limits,
                    super::IcmpEchoLimit::INSTANCE,
                )?,
                max_udp_destinations_per_session: take_limit(
                    &mut limits,
                    "maxUdpDestinationsPerSession",
                )?,
                max_draining_generations: u8::try_from(take_limit(&mut limits, "maxDrainingGenerations")?)
                    .ok()
                    .filter(|&limit| limit <= 8)
                    .ok_or_else(|| invalid(
                        limits.field_path("maxDrainingGenerations"),
                        "expected a limit between 0 and 8",
                    ))?,
                max_management_events: take_management_event_limit(&mut limits)?,
                max_memory_bytes: take_u64_limit(&mut limits, "maxMemoryBytes")?,
                quic: take_object(&mut limits, "quic")?
                    .map(quic::parse_general_quic_limits)
                    .transpose()?
                    .unwrap_or_default(),
            };
            limits.finish()?;
        }
        if let Some(mut defaults) = take_object(&mut general, "defaults")? {
            if let Some(mut inbound) = take_object(&mut defaults, "inbound")? {
                options.default_inbound_access_control =
                    take_object(&mut inbound, "accessControl")?;
                options.default_trusted_proxies = inbound
                    .take_exact("trustedXForwardedFor")
                    .map(|value| (value, inbound.field_path("trustedXForwardedFor")));
                let (default_udp_nat, default_udp_nat_unlimited) =
                    tun::parse_udp_nat_detailed(take_object(&mut inbound, "udpNat")?)?;
                options.default_inbound_udp_nat =
                    default_udp_nat.map(|plan| (plan, default_udp_nat_unlimited));
                options.default_inbound_options =
                    take_default_inbound_options(&mut inbound, tun_platform, warnings)?;
                inbound.finish()?;
            }
            if let Some(mut outbound) = take_object(&mut defaults, "outbound")? {
                options.default_domain_resolver = optional_string(&mut outbound, "domainResolver")?;
                let fp_path = outbound.field_path("fingerprint");
                if let Some(fp) = optional_string(&mut outbound, "fingerprint")? {
                    options.default_outbound_fingerprint =
                        crate::fingerprint::parse_native_browser_fingerprint(&fp, fp_path)?;
                }
                let (default_sources, default_dial_options) =
                    take_default_outbound_dial_options(&mut outbound, tun_platform, warnings)?;
                options.default_dial_sources = default_sources;
                options.default_outbound_dial_options = default_dial_options;
                outbound.finish()?;
            }
            defaults.finish()?;
        }
        general.finish()?;
        schema
    } else {
        None
    };
    let Some(mut schema) = schema else {
        warnings.push(ConfigWarning {
            path: "$.general.schema".to_owned(),
            message: "schema is omitted. Validating as native JSON 1.0".into(),
        });
        return Ok(options);
    };
    let major = integer(
        &schema.field_path("major"),
        &required(&mut schema, "major")?,
    )?;
    let minor = integer(
        &schema.field_path("minor"),
        &required(&mut schema, "minor")?,
    )?;
    schema.finish()?;
    version::validate_schema_version_against(major, minor, SCHEMA_VERSION, warnings)?;
    Ok(options)
}

fn take_operation_limits(limits: &mut JsonObject) -> Result<ManagementOperationLimits, ConfigError> {
    let mut bounded = |key: &str, maximum: u32| -> Result<u32, ConfigError> {
        let value = take_limit(limits, key)?;
        if value > maximum {
            return Err(invalid(
                limits.field_path(key),
                "management operation limit exceeds its supported maximum",
            ));
        }
        Ok(value)
    };
    Ok(ManagementOperationLimits {
        registrations: bounded(
            "maxManagementOperations",
            ManagementOperationLimits::MAX_REGISTRATIONS,
        )?,
        details: bounded(
            "maxManagementOperationDetails",
            ManagementOperationLimits::MAX_DETAILS,
        )?,
        replay_bytes: bounded(
            "maxManagementOperationReplayBytes",
            ManagementOperationLimits::MAX_REPLAY_BYTES,
        )?,
    })
}

fn take_management_event_limit(limits: &mut JsonObject) -> Result<u16, ConfigError> {
    let field = "maxManagementEvents";
    u16::try_from(take_limit(limits, field)?)
        .ok()
        .filter(|&n| n <= GeneralLimits::MAX_MANAGEMENT_EVENTS)
        .ok_or_else(|| invalid(limits.field_path(field), "expected a limit between 0 and 32768"))
}

fn take_limit(limits: &mut JsonObject, field: &str) -> Result<u32, ConfigError> {
    let path = limits.field_path(field);
    let value = limits
        .take_exact(field)
        .map(|value| integer(&path, &value))
        .transpose()?
        .unwrap_or(0);
    u32::try_from(value).map_err(|_| invalid(&path, "resource limit exceeds u32"))
}

fn take_u64_limit(limits: &mut JsonObject, field: &str) -> Result<u64, ConfigError> {
    let path = limits.field_path(field);
    limits
        .take_exact(field)
        .map(|value| integer(&path, &value))
        .transpose()?
        .map_or(Ok(0), Ok)
}
