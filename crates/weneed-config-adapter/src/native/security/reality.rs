// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Native REALITY server/client parser, version & fallback limit validation, and detour linkage.

use std::collections::HashSet;
use std::path::Path;

use serde_json::Value;
use zeroize::Zeroizing;

use super::ech::{hostname, parse_key_log_file, parse_ktls};
use super::{Role, take_native_fingerprint};
use super::super::dns::DnsReferences;
use super::super::rules::{array_entries, string};
use super::super::{
    integer, invalid, optional_bool, optional_string, required, required_string, take_object,
};
use crate::json::JsonObject;
use crate::reality::{
    NativeRealityClient, NativeRealityServer, decode_short_id, parse_reality_target,
    validate_native_client, validate_native_server,
};
use crate::{BrowserFingerprint, ConfigError, ConfigWarning};

const DEFAULT_NATIVE_REALITY_CLIENT_VERSION: [u8; 3] = [1, 8, 1];

fn parse_strict_reality_version(text: &str, path: &str) -> Result<[u8; 3], ConfigError> {
    let mut parts = text.split('.');
    let segments = [
        parts
            .next()
            .ok_or_else(|| invalid(path, "REALITY version must use \"x.y.z\" format"))?,
        parts
            .next()
            .ok_or_else(|| invalid(path, "REALITY version must use \"x.y.z\" format"))?,
        parts
            .next()
            .ok_or_else(|| invalid(path, "REALITY version must use \"x.y.z\" format"))?,
    ];
    if parts.next().is_some() {
        return Err(invalid(path, "REALITY version must use \"x.y.z\" format"));
    }
    let mut out = [0_u8; 3];
    for (slot, segment) in out.iter_mut().zip(segments) {
        if segment.is_empty()
            || !segment.bytes().all(|b| b.is_ascii_digit())
            || (segment.len() > 1 && segment.starts_with('0'))
        {
            return Err(invalid(
                path,
                "REALITY version segments must be canonical unsigned integers 0..=255",
            ));
        }
        *slot = segment
            .parse::<u8>()
            .map_err(|_| invalid(path, "REALITY version segments must be in 0..=255"))?;
    }
    Ok(out)
}

#[allow(
    clippy::too_many_lines,
    reason = "parses server and client REALITY settings, targets, limits, keys, and fingerprints"
)]
pub(super) fn reality_with_default(
    mut settings: JsonObject,
    role: Role<'_>,
    default_fingerprint: Option<BrowserFingerprint>,
    directory: Option<&Path>,
    tun_platform: super::super::TunHostPlatform,
    has_detour: bool,
    warnings: &mut Vec<ConfigWarning>,
) -> Result<crate::RealityPlan, ConfigError> {
    let path = settings.path().to_owned();
    let mut client_version = None;
    let mut disable_pq_key_exchange = false;
    let mut require_pq_key_exchange = false;
    let mut fallback_limits = crate::RealityFallbackLimits::default();
    let mut server_detour: Option<(Box<str>, String)> = None;
    let mut server_domain_resolver: Option<(Box<str>, String)> = None;
    let is_unix_client = matches!(role, Role::Client(endpoint) if endpoint.is_unix());
    let ktls = parse_ktls(&mut settings, has_detour, is_unix_client, warnings)?;
    let key_log_file = parse_key_log_file(&mut settings, directory, warnings)?;
    let native = match role {
        Role::Server => {
            if settings.take_exact("clientVer").is_some() {
                return Err(invalid(
                    settings.field_path("clientVer"),
                    "clientVer is only supported for outbound REALITY",
                ));
            }
            if settings.take_exact("disablePqKeyExchange").is_some() {
                return Err(invalid(
                    settings.field_path("disablePqKeyExchange"),
                    "disablePqKeyExchange is only supported for outbound REALITY",
                ));
            }
            if settings.take_exact("keyExchangePreference").is_some() {
                return Err(invalid(
                    settings.field_path("keyExchangePreference"),
                    "keyExchangePreference is not supported for REALITY",
                ));
            }
            require_pq_key_exchange =
                optional_bool(&mut settings, "requirePqKeyExchange")?.unwrap_or(false);
            let address_path = settings.field_path("dest");
            let dest = required_string(&mut settings, "dest")?;
            let is_unix_dest = looks_like_unix_or_fs_target(&dest);
            let target = if is_unix_dest {
                let is_abstract = super::super::server_plan::validate_outbound_unix_path(
                    &dest,
                    &address_path,
                    tun_platform,
                )?;
                crate::RealityTargetPlan::Unix {
                    path: dest.into_boxed_str(),
                    is_abstract,
                }
            } else {
                if !dest.contains(':') {
                    return Err(invalid(
                        &address_path,
                        "expected an explicit host:port, [IPv6]:port, or Unix socket path",
                    ));
                }
                let normalized = super::super::transport::normalize_authority(&dest, &address_path)?;
                let has_explicit_port = if normalized.starts_with('[') {
                    normalized.contains("]:")
                } else {
                    normalized.contains(':')
                };
                if !has_explicit_port {
                    return Err(invalid(
                        &address_path,
                        "expected an explicit host:port, [IPv6]:port, or Unix socket path",
                    ));
                }
                parse_reality_target(&normalized, &address_path)?
            };
            let server_names_path = settings.field_path("serverNames");
            let mut seen = HashSet::new();
            let server_names = array_entries(
                required(&mut settings, "serverNames")?,
                &server_names_path,
                |value, path| {
                    let name = hostname(&string(value, path)?, path)?;
                    if !seen.insert(name.clone()) {
                        return Err(invalid(path, "duplicate REALITY server name"));
                    }
                    Ok(name)
                },
            )?
            .into_vec();
            let private_key = Zeroizing::new(required_string(&mut settings, "privateKey")?);
            let short_ids_path = settings.field_path("shortIds");
            let mut ids = HashSet::new();
            let short_ids = array_entries(
                required(&mut settings, "shortIds")?,
                &short_ids_path,
                |value, path| {
                    let Value::String(text) = value else {
                        return Err(invalid(path, "short ID must be a string"));
                    };
                    let id = decode_short_id(&text, path)?;
                    if !ids.insert(id) {
                        return Err(invalid(path, "duplicate zero-padded short ID"));
                    }
                    if id == [0; 8] {
                        warnings.push(ConfigWarning {
                            path: path.to_owned(),
                            message: "REALITY accepts an all-zero short ID".into(),
                        });
                    }
                    Ok(text)
                },
            )?
            .into_vec();
            let mut maximum_time_difference_ms = 0;
            if let Some(value) = settings.take_exact("maxTimeDiffSecs") {
                let path = settings.field_path("maxTimeDiffSecs");
                maximum_time_difference_ms = integer(&path, &value)?
                    .checked_mul(1_000)
                    .ok_or_else(|| invalid(&path, "REALITY time tolerance is too large"))?;
            }
            let mut proxy_protocol = 0;
            if let Some(value) = settings.take_exact("proxyProtocol") {
                let pp_path = settings.field_path("proxyProtocol");
                proxy_protocol = integer(&pp_path, &value)?;
                if proxy_protocol > 2 {
                    return Err(invalid(pp_path, "REALITY proxyProtocol must be 0, 1, or 2"));
                }
            }
            fallback_limits = parse_reality_fallback_limits(&mut settings)?;
            if let Some(detour) = optional_string(&mut settings, "detour")? {
                let detour_path = settings.field_path("detour");
                if detour.is_empty() {
                    return Err(invalid(&detour_path, "REALITY detour tag must be non-empty"));
                }
                if is_unix_dest {
                    return Err(invalid(
                        &detour_path,
                        "REALITY detour cannot be combined with a Unix socket dest",
                    ));
                }
                server_detour = Some((detour.into_boxed_str(), detour_path));
            }
            if let Some(resolver) = optional_string(&mut settings, "domainResolver")? {
                let resolver_path = settings.field_path("domainResolver");
                if resolver.is_empty() {
                    return Err(invalid(
                        &resolver_path,
                        "REALITY domainResolver tag must be non-empty",
                    ));
                }
                if is_unix_dest {
                    return Err(invalid(
                        &resolver_path,
                        "REALITY domainResolver cannot be combined with a Unix socket dest",
                    ));
                }
                server_domain_resolver = Some((resolver.into_boxed_str(), resolver_path));
            }
            let mut minimum_client_version = String::new();
            if let Some(raw) = optional_string(&mut settings, "minClientVer")? {
                let _ = parse_strict_reality_version(&raw, &settings.field_path("minClientVer"))?;
                minimum_client_version = raw;
            }
            let mut maximum_client_version = String::new();
            if let Some(raw) = optional_string(&mut settings, "maxClientVer")? {
                let _ = parse_strict_reality_version(&raw, &settings.field_path("maxClientVer"))?;
                maximum_client_version = raw;
            }
            let mldsa65_seed = Zeroizing::new(
                optional_nonempty(&mut settings, "mldsa65Seed")?.unwrap_or_default(),
            );
            NativeRealityRole::Server(NativeRealityServer {
                source_path: path,
                target,
                proxy_protocol,
                server_names,
                private_key,
                minimum_client_version,
                maximum_client_version,
                maximum_time_difference_ms,
                short_ids,
                mldsa65_seed,
            })
        }
        Role::Client(_) => {
            for key in ["minClientVer", "maxClientVer"] {
                if settings.take_exact(key).is_some() {
                    return Err(invalid(
                        settings.field_path(key),
                        "minClientVer/maxClientVer are inbound-only and invalid on outbound REALITY",
                    ));
                }
            }
            if settings.take_exact("requirePqKeyExchange").is_some() {
                return Err(invalid(
                    settings.field_path("requirePqKeyExchange"),
                    "requirePqKeyExchange is only supported for inbound REALITY",
                ));
            }
            if settings.take_exact("keyExchangePreference").is_some() {
                return Err(invalid(
                    settings.field_path("keyExchangePreference"),
                    "keyExchangePreference is not supported for REALITY",
                ));
            }
            let server_name = required_string(&mut settings, "serverName")?;
            let server_name = hostname(&server_name, &settings.field_path("serverName"))?;
            let public_key = required_string(&mut settings, "publicKey")?;
            let short_id = optional_string(&mut settings, "shortId")?;
            let parsed_ver = match optional_string(&mut settings, "clientVer")? {
                Some(raw_ver) => {
                    parse_strict_reality_version(&raw_ver, &settings.field_path("clientVer"))?
                }
                None => DEFAULT_NATIVE_REALITY_CLIENT_VERSION,
            };
            client_version = Some(parsed_ver);
            let spider_x = optional_nonempty(&mut settings, "spiderX")?;
            let mldsa65_verify = optional_nonempty(&mut settings, "mldsa65Verify")?;
            disable_pq_key_exchange = optional_bool(&mut settings, "disablePqKeyExchange")?.unwrap_or(false);
            let fingerprint = take_native_fingerprint(&mut settings, default_fingerprint)?;
            if disable_pq_key_exchange
                && fingerprint == Some(BrowserFingerprint::RandomizedStrongShare)
            {
                return Err(invalid(
                    settings.field_path("disablePqKeyExchange"),
                    "randomizedStrongShare cannot be combined with disablePqKeyExchange: true on REALITY",
                ));
            }
            NativeRealityRole::Client(NativeRealityClient {
                source_path: path,
                fingerprint,
                server_name,
                public_key,
                short_id,
                mldsa65_verify,
                spider_x,
            })
        }
    };
    settings.finish()?;
    match native {
        NativeRealityRole::Server(input) => Ok(crate::RealityPlan::Server(
            validate_native_server(input)?
                .with_fallback_limits(fallback_limits)
                .with_native_routing(server_detour, server_domain_resolver)
                .with_ktls(ktls)
                .with_require_pq_key_exchange(require_pq_key_exchange)
                .with_key_log_file(key_log_file),
        )),
        NativeRealityRole::Client(input) => Ok(crate::RealityPlan::Client(
            validate_native_client(input)?
                .with_crawl_webpki_fallback(true)
                .with_client_version(client_version)
                .with_disable_pq_key_exchange(disable_pq_key_exchange)
                .with_ktls(ktls)
                .with_key_log_file(key_log_file),
        )),
    }
}

enum NativeRealityRole {
    Server(NativeRealityServer),
    Client(NativeRealityClient),
}

fn looks_like_unix_or_fs_target(dest: &str) -> bool {
    dest.starts_with(['/', '@', '\\'])
        || dest.starts_with("./")
        || dest.starts_with("../")
        || matches!(
            dest.as_bytes(),
            [drive, b':', b'/' | b'\\', ..] if drive.is_ascii_alphabetic()
        )
}

fn parse_reality_fallback_limits(
    settings: &mut JsonObject,
) -> Result<crate::RealityFallbackLimits, ConfigError> {
    let Some(mut obj) = take_object(settings, "fallbackLimits")? else {
        return Ok(crate::RealityFallbackLimits::default());
    };
    let upload = take_object(&mut obj, "upload")?
        .map(parse_reality_direction_limit)
        .transpose()?;
    let download = take_object(&mut obj, "download")?
        .map(parse_reality_direction_limit)
        .transpose()?;
    let max_connections = match obj.take_exact("maxConnections") {
        Some(value) => {
            let path = obj.field_path("maxConnections");
            let raw = integer(&path, &value)?;
            let parsed = u32::try_from(raw).map_err(|_| {
                invalid(
                    &path,
                    "fallbackLimits maxConnections exceeds u32::MAX",
                )
            })?;
            Some(parsed)
        }
        None => None,
    };
    obj.finish()?;
    Ok(crate::RealityFallbackLimits {
        upload,
        download,
        max_connections,
    })
}

fn parse_reality_direction_limit(
    mut obj: JsonObject,
) -> Result<crate::RealityDirectionLimit, ConfigError> {
    let after_bytes = match obj.take_exact("afterBytes") {
        Some(value) => integer(&obj.field_path("afterBytes"), &value)?,
        None => 0,
    };
    let rate_path = obj.field_path("bytesPerSec");
    let rate_val = required(&mut obj, "bytesPerSec")?;
    let bytes_per_sec = integer(&rate_path, &rate_val)?;
    if bytes_per_sec == 0 {
        return Err(invalid(
            &rate_path,
            "fallbackLimits bytesPerSec must be a positive integer",
        ));
    }
    let burst_path = obj.field_path("burstBytes");
    let burst_bytes = match obj.take_exact("burstBytes") {
        Some(value) => {
            let burst = integer(&burst_path, &value)?;
            if burst < bytes_per_sec {
                return Err(invalid(
                    &burst_path,
                    "fallbackLimits burstBytes must not be less than bytesPerSec",
                ));
            }
            burst
        }
        None => bytes_per_sec,
    };
    obj.finish()?;
    Ok(crate::RealityDirectionLimit {
        after_bytes,
        bytes_per_sec,
        burst_bytes,
    })
}

pub(in crate::native) fn resolve_reality_server_detours(
    inbounds: &mut [crate::InboundHandlerPlan],
    outbounds: &[crate::OutboundHandlerPlan],
) -> Result<(), ConfigError> {
    let tag_to_idx: std::collections::HashMap<&str, usize> = outbounds
        .iter()
        .enumerate()
        .map(|(i, o)| (o.tag(), i))
        .collect();
    for inbound in inbounds {
        let Some(server) = inbound.reality_server_mut() else {
            continue;
        };
        let Some(tag) = server.detour().map(str::to_owned) else {
            continue;
        };
        let dpath = server
            .detour_path()
            .unwrap_or("$.inbound[].security.settings.detour");
        let Some(&idx) = tag_to_idx.get(tag.as_str()) else {
            return Err(invalid(dpath, "REALITY detour outbound tag does not exist"));
        };
        if outbounds
            .get(idx)
            .is_some_and(|o| matches!(o.protocol(), crate::OutboundProtocolPlan::Blackhole))
        {
            return Err(invalid(
                dpath,
                "REALITY detour cannot reference blackhole outbound",
            ));
        }
        server.set_detour_index(idx);
    }
    Ok(())
}

pub(in crate::native) fn validate_reality_server_post_compile(
    inbounds: &mut [crate::InboundHandlerPlan],
    outbounds: &[crate::OutboundHandlerPlan],
    dns: &super::super::dns::NativeDnsPlan,
    dns_references: &mut DnsReferences,
) -> Result<(), ConfigError> {
    for inbound in inbounds {
        let Some(server) = inbound.reality_server_mut() else {
            continue;
        };
        if let Some(idx) = server.detour_index()
            && !super::super::group::outbound_supports_tcp(idx, outbounds)
        {
            let dpath = server
                .detour_path()
                .unwrap_or("$.inbound[].security.settings.detour");
            return Err(invalid(dpath, "REALITY detour outbound must support TCP"));
        }
        if server.domain_resolver().is_none()
            && let Some((tag, rpath)) = server.domain_resolver_tag()
        {
            let tag = tag.to_owned();
            let rpath = rpath.to_owned();
            let id = dns_references.link(&tag, &rpath)?;
            if matches!(
                dns.resolver(id.index()),
                super::super::dns::NativeDnsResolverKind::FakeIp(_)
            ) {
                return Err(invalid(
                    &rpath,
                    "REALITY domainResolver cannot point to a fakeIp resolver",
                ));
            }
            server.set_domain_resolver(id);
        }
    }
    Ok(())
}

fn optional_nonempty(
    object: &mut JsonObject,
    key: &str,
) -> Result<Option<String>, ConfigError> {
    if let Some(text) = optional_string(object, key)? {
        if text.is_empty() {
            return Err(invalid(
                object.field_path(key),
                "expected a non-empty string",
            ));
        }
        return Ok(Some(text));
    }
    Ok(None)
}

