// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Hysteria 2 Realm coordinator plans, JSON parser, detour linking, and post-compile checks.

use std::fmt;
use std::net::IpAddr;
use std::path::Path;

use weneed_routing_core::{DnsResolverId, Host};
use zeroize::Zeroizing;

use super::validate_visible_header_secret;
use super::super::certificates::Certificates;
use super::super::dns::{DnsReferences, NativeDnsResolverKind};
use super::super::hysteria_realm::validate_realm_id;
use super::super::rules::remote::{
    ClientTlsParseOptions, ClientTlsPolicyFlags, NativeRemoteTlsPlan, RemoteOrigin,
    parse_client_tls_with_options, parse_http_url_basic,
};
use super::super::rules::{array_entries, host, string};
use super::super::{
    empty_object, integer, invalid, optional_bool, optional_string, required, required_string,
    take_object,
};
use crate::handler::DirectDialSources;
use crate::json::JsonObject;
use crate::{ConfigError, ConfigWarning};

const DEFAULT_STUN_PORT: u16 = 3478;
const DEFAULT_PORT_MAP_TIMEOUT_SECS: u64 = 10;
const DEFAULT_PORT_MAP_LIFETIME_SECS: u64 = 600;
const DEFAULT_STUN_TIMEOUT_SECS: u64 = 4;
const DEFAULT_PUNCH_TIMEOUT_SECS: u64 = 10;


/// IP family constraint for `hysteria2.settings.realm.ipMode`.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum Hysteria2RealmIpMode {
    #[default]
    Dual,
    V4,
    V6,
}

/// Gateway port-mapping configuration for `hysteria2.settings.realm.portMapping`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Hysteria2RealmPortMappingPlan {
    pub enabled: bool,
    pub timeout_secs: u64,
    pub lifetime_secs: u64,
}

impl Default for Hysteria2RealmPortMappingPlan {
    fn default() -> Self {
        Self {
            enabled: false,
            timeout_secs: DEFAULT_PORT_MAP_TIMEOUT_SECS,
            lifetime_secs: DEFAULT_PORT_MAP_LIFETIME_SECS,
        }
    }
}

/// Validated STUN server endpoint (`host` or `host:port`, default `3478`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Hysteria2RealmStunServer {
    pub raw: Box<str>,
    pub host: Host,
    pub port: u16,
}

/// Validated `hysteria2.settings.realm` NAT hole-punching configuration.
#[derive(Clone, Eq, PartialEq)]
pub struct NativeHysteria2RealmPlan {
    server_url: Box<str>,
    server_origin: RemoteOrigin,
    base_path: Box<str>,
    token: Zeroizing<Box<str>>,
    realm_id: Box<str>,
    stun_servers: Box<[Hysteria2RealmStunServer]>,
    ip_mode: Hysteria2RealmIpMode,
    port_mapping: Hysteria2RealmPortMappingPlan,
    stun_timeout_secs: u64,
    punch_timeout_secs: u64,
    heartbeat_interval_secs: Option<u64>,
    detour: Option<Box<str>>,
    detour_path: Option<String>,
    detour_index: Option<usize>,
    domain_resolver: Option<DnsResolverId>,
    domain_resolver_tag: Option<(String, String)>,
    tls: Option<NativeRemoteTlsPlan>,
}

impl fmt::Debug for NativeHysteria2RealmPlan {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("NativeHysteria2RealmPlan")
            .field("server_url", &self.server_url)
            .field("server_origin", &self.server_origin)
            .field("base_path", &self.base_path)
            .field("token", &"[REDACTED]")
            .field("realm_id", &self.realm_id)
            .field("stun_servers", &self.stun_servers)
            .field("ip_mode", &self.ip_mode)
            .field("port_mapping", &self.port_mapping)
            .field("stun_timeout_secs", &self.stun_timeout_secs)
            .field("punch_timeout_secs", &self.punch_timeout_secs)
            .field("heartbeat_interval_secs", &self.heartbeat_interval_secs)
            .field("detour", &self.detour)
            .field("detour_index", &self.detour_index)
            .field("domain_resolver", &self.domain_resolver)
            .field("tls", &self.tls)
            .finish_non_exhaustive()
    }
}

impl NativeHysteria2RealmPlan {
    #[must_use]
    pub fn server_url(&self) -> &str {
        &self.server_url
    }

    #[must_use]
    pub const fn server_origin(&self) -> &RemoteOrigin {
        &self.server_origin
    }

    #[must_use]
    pub fn base_path(&self) -> &str {
        &self.base_path
    }

    #[must_use]
    pub fn token(&self) -> &str {
        &self.token
    }

    #[must_use]
    pub fn realm_id(&self) -> &str {
        &self.realm_id
    }

    #[must_use]
    pub fn stun_servers(&self) -> &[Hysteria2RealmStunServer] {
        &self.stun_servers
    }

    #[must_use]
    pub const fn ip_mode(&self) -> Hysteria2RealmIpMode {
        self.ip_mode
    }

    #[must_use]
    pub const fn port_mapping(&self) -> Hysteria2RealmPortMappingPlan {
        self.port_mapping
    }

    #[must_use]
    pub const fn stun_timeout_secs(&self) -> u64 {
        self.stun_timeout_secs
    }

    #[must_use]
    pub const fn punch_timeout_secs(&self) -> u64 {
        self.punch_timeout_secs
    }

    #[must_use]
    pub const fn heartbeat_interval_secs(&self) -> Option<u64> {
        self.heartbeat_interval_secs
    }

    #[must_use]
    pub fn detour(&self) -> Option<&str> {
        self.detour.as_deref()
    }

    #[must_use]
    pub const fn detour_index(&self) -> Option<usize> {
        self.detour_index
    }

    #[must_use]
    pub(crate) fn detour_path(&self) -> Option<&str> {
        self.detour_path.as_deref()
    }

    #[must_use]
    pub const fn domain_resolver(&self) -> Option<DnsResolverId> {
        self.domain_resolver
    }

    #[must_use]
    pub const fn tls(&self) -> Option<&NativeRemoteTlsPlan> {
        self.tls.as_ref()
    }
}


fn is_non_global_realm_http_host(host_text: &str) -> bool {
    let Ok(ip) = host_text.parse::<IpAddr>() else {
        return host_text.eq_ignore_ascii_case("localhost");
    };
    match ip.to_canonical() {
        IpAddr::V4(v4) => {
            v4.is_loopback()
                || v4.is_private()
                || v4.is_link_local()
                || (v4.octets()[0] == 100 && (v4.octets()[1] & 0xC0) == 64)
        }
        IpAddr::V6(v6) => {
            v6.is_loopback() || v6.is_unique_local() || v6.is_unicast_link_local()
        }
    }
}

fn extract_realm_url_base_path(raw: &str) -> Box<str> {
    let after_scheme = raw
        .split_once("://")
        .map_or("", |(_, rest)| rest);
    let Some((_, tail)) = after_scheme.split_once('/') else {
        return "".into();
    };
    let trimmed = tail.trim_end_matches('/');
    if trimmed.is_empty() {
        "".into()
    } else {
        format!("/{trimmed}").into_boxed_str()
    }
}

fn parse_stun_server(raw: &str, path: &str) -> Result<Hysteria2RealmStunServer, ConfigError> {
    if raw.is_empty() || raw.bytes().any(|b| b <= b' ' || b == 0x7f) || raw.contains(['/', '?', '#', '@']) {
        return Err(invalid(path, "stunServers entry must be host or host:port"));
    }
    let (host_str, port_num) = if let Some(after_open) = raw.strip_prefix('[') {
        let Some((ip_str, rest)) = after_open.split_once(']') else {
            return Err(invalid(path, "malformed IPv6 host in stunServers"));
        };
        let p = if rest.is_empty() {
            DEFAULT_STUN_PORT
        } else if let Some(port_text) = rest.strip_prefix(':') {
            port_text
                .parse::<u16>()
                .ok()
                .filter(|&v| v > 0)
                .ok_or_else(|| invalid(path, "STUN server port must be in 1..=65535"))?
        } else {
            return Err(invalid(path, "malformed stunServers host:port"));
        };
        (ip_str, p)
    } else if let Some((h, p_str)) = raw.split_once(':')
        && !p_str.contains(':')
    {
        let parsed = p_str
            .parse::<u16>()
            .ok()
            .filter(|&v| v > 0)
            .ok_or_else(|| invalid(path, "STUN server port must be in 1..=65535"))?;
        (h, parsed)
    } else {
        (raw, DEFAULT_STUN_PORT)
    };
    let parsed_host = match host(host_str, path)? {
        Host::Ip(ip) => Host::Ip(ip.to_canonical()),
        Host::Domain(dom) => Host::Domain(dom),
    };
    Ok(Hysteria2RealmStunServer {
        raw: raw.into(),
        host: parsed_host,
        port: port_num,
    })
}

fn parse_realm_port_mapping(
    mut obj: JsonObject,
    warnings: &mut Vec<ConfigWarning>,
) -> Result<Hysteria2RealmPortMappingPlan, ConfigError> {
    let enabled = optional_bool(&mut obj, "enabled")?.unwrap_or(false);
    let has_timeout = obj.get_exact("timeoutSecs").is_some();
    let timeout_path = obj.field_path("timeoutSecs");
    let timeout_secs = match obj.take_exact("timeoutSecs") {
        None => DEFAULT_PORT_MAP_TIMEOUT_SECS,
        Some(val) => {
            let secs = integer(&timeout_path, &val)?;
            if secs == 0 {
                return Err(invalid(&timeout_path, "portMapping.timeoutSecs must be positive"));
            }
            secs
        }
    };
    let has_lifetime = obj.get_exact("lifetimeSecs").is_some();
    let lifetime_path = obj.field_path("lifetimeSecs");
    let lifetime_secs = match obj.take_exact("lifetimeSecs") {
        None => DEFAULT_PORT_MAP_LIFETIME_SECS,
        Some(val) => {
            let secs = integer(&lifetime_path, &val)?;
            if secs == 0 {
                return Err(invalid(&lifetime_path, "portMapping.lifetimeSecs must be positive"));
            }
            secs
        }
    };
    obj.finish()?;
    if !enabled && (has_timeout || has_lifetime) {
        warnings.push(ConfigWarning {
            path: if has_timeout { timeout_path } else { lifetime_path },
            message: "portMapping options are ignored while portMapping.enabled is false".into(),
        });
    }
    Ok(Hysteria2RealmPortMappingPlan {
        enabled,
        timeout_secs,
        lifetime_secs,
    })
}

#[allow(
    clippy::too_many_lines,
    reason = "Hysteria 2 realm coordinator parser validates server URL, STUN list, port mapping, detour, DNS, and TLS in one pass"
)]
pub(super) fn parse_hysteria2_realm(
    mut obj: JsonObject,
    certificates: &mut Certificates<'_>,
    mut dns: Option<&mut DnsReferences>,
    _dial_sources: DirectDialSources,
    allow_heartbeat: bool,
    warnings: &mut Vec<ConfigWarning>,
) -> Result<NativeHysteria2RealmPlan, ConfigError> {
    let url_path = obj.field_path("serverUrl");
    let raw_url = required_string(&mut obj, "serverUrl")?;
    if raw_url.contains('?') {
        return Err(invalid(
            &url_path,
            "realm.serverUrl must not contain a query string",
        ));
    }
    let parsed_url = parse_http_url_basic(&raw_url, &url_path)?;
    if !parsed_url.origin.https && !is_non_global_realm_http_host(&parsed_url.origin.host) {
        warnings.push(ConfigWarning {
            path: url_path,
            message: "high severity: hysteria2 realm.serverUrl uses plaintext http:// outside loopback/private network".into(),
        });
    }
    let base_path = extract_realm_url_base_path(&raw_url);

    let token_path = obj.field_path("token");
    let raw_token = required_string(&mut obj, "token")?;
    validate_visible_header_secret(&raw_token, &token_path, "token")?;

    let realm_id_path = obj.field_path("realmId");
    let realm_id = required_string(&mut obj, "realmId")?;
    validate_realm_id(&realm_id, &realm_id_path)?;

    let stun_path = obj.field_path("stunServers");
    let stun_raw = required(&mut obj, "stunServers")?;
    let stun_list = array_entries(stun_raw, &stun_path, |entry, ep| {
        let s = string(entry, ep)?;
        parse_stun_server(&s, ep)
    })?;
    if stun_list.is_empty() {
        return Err(invalid(
            &stun_path,
            "realm.stunServers must contain at least one STUN server",
        ));
    }

    let ip_mode_path = obj.field_path("ipMode");
    let ip_mode = match optional_string(&mut obj, "ipMode")?.as_deref() {
        None | Some("dual") => Hysteria2RealmIpMode::Dual,
        Some("v4") => Hysteria2RealmIpMode::V4,
        Some("v6") => Hysteria2RealmIpMode::V6,
        Some(_) => {
            return Err(invalid(
                ip_mode_path,
                "realm.ipMode must be \"dual\", \"v4\", or \"v6\"",
            ));
        }
    };

    let port_mapping = take_object(&mut obj, "portMapping")?
        .map(|pm| parse_realm_port_mapping(pm, warnings))
        .transpose()?
        .unwrap_or_default();

    let stun_timeout_path = obj.field_path("stunTimeoutSecs");
    let stun_timeout_secs = match obj.take_exact("stunTimeoutSecs") {
        None => DEFAULT_STUN_TIMEOUT_SECS,
        Some(v) => {
            let secs = integer(&stun_timeout_path, &v)?;
            if secs == 0 {
                return Err(invalid(&stun_timeout_path, "stunTimeoutSecs must be positive"));
            }
            secs
        }
    };

    let punch_timeout_path = obj.field_path("punchTimeoutSecs");
    let punch_timeout_secs = match obj.take_exact("punchTimeoutSecs") {
        None => DEFAULT_PUNCH_TIMEOUT_SECS,
        Some(v) => {
            let secs = integer(&punch_timeout_path, &v)?;
            if secs == 0 {
                return Err(invalid(&punch_timeout_path, "punchTimeoutSecs must be positive"));
            }
            secs
        }
    };

    let hb_path = obj.field_path("heartbeatIntervalSecs");
    let heartbeat_interval_secs = match obj.take_exact("heartbeatIntervalSecs") {
        None => None,
        Some(v) => {
            if !allow_heartbeat {
                return Err(invalid(
                    &hb_path,
                    "heartbeatIntervalSecs is only allowed on inbound settings.realm",
                ));
            }
            let secs = integer(&hb_path, &v)?;
            if secs == 0 {
                return Err(invalid(&hb_path, "heartbeatIntervalSecs must be positive"));
            }
            Some(secs)
        }
    };

    let detour_path = obj.field_path("detour");
    let detour = match optional_string(&mut obj, "detour")? {
        None => None,
        Some(tag) => {
            if tag.is_empty() {
                return Err(invalid(&detour_path, "realm.detour cannot be empty"));
            }
            Some(tag.into_boxed_str())
        }
    };

    let dr_path = obj.field_path("domainResolver");
    let (domain_resolver, domain_resolver_tag) = match optional_string(&mut obj, "domainResolver")? {
        None => (None, None),
        Some(tag) => {
            if let Some(dns_ref) = dns.as_deref_mut() {
                let id = dns_ref.link(&tag, &dr_path)?;
                (Some(id), Some((tag, dr_path)))
            } else {
                (None, Some((tag, dr_path)))
            }
        }
    };

    let tls_path = obj.field_path("tls");
    let tls_obj = take_object(&mut obj, "tls")?;
    let tls = if parsed_url.origin.https {
        let obj_to_parse = tls_obj.unwrap_or_else(|| empty_object(tls_path.clone()));
        let cert_dir = certificates.directory().map(Path::to_path_buf);
        let parsed_tls = parse_client_tls_with_options(
            obj_to_parse,
            certificates,
            cert_dir.as_deref(),
            dns,
            ClientTlsParseOptions {
                locked_alpn: None,
                default_alpn: Some(&["h2", "http/1.1"]),
                default_server_name: Some(parsed_url.origin.host.as_ref()),
                default_fingerprint: None,
                flags: ClientTlsPolicyFlags::empty()
                    .with(ClientTlsPolicyFlags::ALLOW_ECH, true)
                    .with(ClientTlsPolicyFlags::HAS_DETOUR, detour.is_some()),
            },
            warnings,
        )?;
        if parsed_tls.tls.insecure {
            warnings.push(ConfigWarning {
                path: format!("{tls_path}.insecure"),
                message: "high severity: hysteria2 realm.tls disables coordinator certificate verification".into(),
            });
        }
        Some(parsed_tls.tls)
    } else {
        if tls_obj.is_some() {
            return Err(invalid(
                &tls_path,
                "realm.tls is only allowed when realm.serverUrl uses https://",
            ));
        }
        None
    };

    obj.finish()?;
    Ok(NativeHysteria2RealmPlan {
        server_url: parsed_url.canonical.into_boxed_str(),
        server_origin: parsed_url.origin,
        base_path,
        token: Zeroizing::new(raw_token.into_boxed_str()),
        realm_id: realm_id.into_boxed_str(),
        stun_servers: stun_list,
        ip_mode,
        port_mapping,
        stun_timeout_secs,
        punch_timeout_secs,
        heartbeat_interval_secs,
        detour_path: detour.is_some().then_some(detour_path),
        detour,
        detour_index: None,
        domain_resolver,
        domain_resolver_tag,
        tls,
    })
}

/// Resolves `settings.realm.detour` outbound tag references prior to global cycle checks.
pub(in crate::native) fn resolve_realm_detours(
    inbounds: &mut [crate::InboundHandlerPlan],
    outbounds: &mut [crate::OutboundHandlerPlan],
) -> Result<(), ConfigError> {
    let tag_to_idx: std::collections::HashMap<String, usize> = outbounds
        .iter()
        .enumerate()
        .map(|(i, o)| (o.tag().to_owned(), i))
        .collect();

    for inbound in inbounds {
        if let Some(hy2) = inbound.hysteria2_mut()
            && let Some(realm) = hy2.realm_mut()
            && let Some(tag) = realm.detour.clone()
        {
            let dpath = realm
                .detour_path
                .as_deref()
                .unwrap_or("$.inbound[].settings.realm.detour");
            let Some(&idx) = tag_to_idx.get(tag.as_ref()) else {
                return Err(invalid(dpath, "realm.detour outbound tag does not exist"));
            };
            if outbounds
                .get(idx)
                .is_some_and(|ob| matches!(ob.protocol(), crate::OutboundProtocolPlan::Blackhole))
            {
                return Err(invalid(dpath, "realm.detour cannot reference blackhole outbound"));
            }
            realm.detour_index = Some(idx);
        }
    }

    for out_idx in 0..outbounds.len() {
        let Some((tag, dpath)) = outbounds
            .get_mut(out_idx)
            .and_then(|ob| ob.hysteria2_mut())
            .and_then(|hy2| hy2.realm_mut())
            .and_then(|r| {
                let tag = r.detour.clone()?;
                let dpath = r
                    .detour_path
                    .clone()
                    .unwrap_or_else(|| "$.outbound[].settings.realm.detour".to_owned());
                Some((tag, dpath))
            })
        else {
            continue;
        };
        let Some(&idx) = tag_to_idx.get(tag.as_ref()) else {
            return Err(invalid(&dpath, "realm.detour outbound tag does not exist"));
        };
        if idx == out_idx {
            return Err(invalid(&dpath, "hysteria2 realm.detour cannot reference itself"));
        }
        if outbounds
            .get(idx)
            .is_some_and(|ob| matches!(ob.protocol(), crate::OutboundProtocolPlan::Blackhole))
        {
            return Err(invalid(&dpath, "realm.detour cannot reference blackhole outbound"));
        }
        if let Some(hy2) = outbounds.get_mut(out_idx).and_then(|ob| ob.hysteria2_mut())
            && let Some(realm) = hy2.realm_mut()
        {
            realm.detour_index = Some(idx);
        }
    }
    Ok(())
}

/// Validates resolved `settings.realm.detour` TCP capability, links deferred inbound `domainResolver`s,
/// and forbids `fakeIp` `domainResolver`s.
pub(in crate::native) fn validate_realm_post_compile(
    inbounds: &mut [crate::InboundHandlerPlan],
    outbounds: &[crate::OutboundHandlerPlan],
    dns: &super::super::dns::NativeDnsPlan,
    dns_references: &mut DnsReferences,
) -> Result<(), ConfigError> {
    let mut check_realm = |realm: &mut NativeHysteria2RealmPlan| -> Result<(), ConfigError> {
        if let Some(idx) = realm.detour_index
            && !super::super::group::outbound_supports_tcp(idx, outbounds)
        {
            let dpath = realm
                .detour_path
                .as_deref()
                .unwrap_or("$.outbound[].settings.realm.detour");
            return Err(invalid(
                dpath,
                "realm.detour outbound must support TCP for coordinator HTTP requests",
            ));
        }
        if realm.domain_resolver.is_none()
            && let Some((ref tag, ref rpath)) = realm.domain_resolver_tag
        {
            realm.domain_resolver = Some(dns_references.link(tag, rpath)?);
        }
        if let Some(resolver_id) = realm.domain_resolver
            && matches!(
                dns.resolver(resolver_id.index()),
                NativeDnsResolverKind::FakeIp(_)
            )
        {
            let rpath = realm
                .domain_resolver_tag
                .as_ref()
                .map_or("realm.domainResolver", |(_, p)| p.as_str());
            return Err(invalid(
                rpath,
                "realm.domainResolver cannot point to a fakeIp resolver",
            ));
        }
        Ok(())
    };

    for inbound in inbounds {
        if let Some(hy2) = inbound.hysteria2_mut()
            && let Some(realm) = hy2.realm_mut()
        {
            check_realm(realm)?;
        }
    }
    for outbound in outbounds {
        if let crate::OutboundProtocolPlan::Hysteria2(hy2) = outbound.protocol()
            && let Some(realm) = hy2.realm()
        {
            if let Some(idx) = realm.detour_index
                && !super::super::group::outbound_supports_tcp(idx, outbounds)
            {
                let dpath = realm
                    .detour_path
                    .as_deref()
                    .unwrap_or("$.outbound[].settings.realm.detour");
                return Err(invalid(
                    dpath,
                    "realm.detour outbound must support TCP for coordinator HTTP requests",
                ));
            }
            if let Some(resolver_id) = realm.domain_resolver
                && matches!(
                    dns.resolver(resolver_id.index()),
                    NativeDnsResolverKind::FakeIp(_)
                )
            {
                let rpath = realm
                    .domain_resolver_tag
                    .as_ref()
                    .map_or("realm.domainResolver", |(_, p)| p.as_str());
                return Err(invalid(
                    rpath,
                    "realm.domainResolver cannot point to a fakeIp resolver",
                ));
            }
        }
    }
    Ok(())
}

