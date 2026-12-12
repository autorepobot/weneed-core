// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Certificate provider JSON parsers (`localCa`, `cloudflareOriginCa`, `acme`) and PEM/material helpers.

use std::collections::HashSet;
use std::net::{IpAddr, SocketAddr};
use std::path::{Component, Path, PathBuf};

use base64ct::{Base64, Base64Unpadded, Base64Url, Base64UrlUnpadded, Encoding};
use serde_json::Value;
use zeroize::Zeroizing;

use super::{
    AcmeCaPlan, AcmeChallengePlan, AcmeDns01Plan, AcmeDns01ProviderPlan, AcmeEabPlan,
    AcmeIdentifierPlan, CertKeyType, CloudflareAuthPlan, DomainPatternPlan, NativeAcmePlan,
    NativeCloudflareOriginCaPlan, NativeLocalCaPlan, RedactedSecret, hex_digit, tcp_addrs_collide,
};
use super::super::rules::remote::parse_remote_url;
use super::super::rules::{array_entries, nonempty_array, string};
use super::super::{
    NativeStatePlan, empty_object, integer, invalid, optional_bool, optional_string, required,
    required_string, sha256_bytes, take_object, wrong_type,
};
use crate::json::JsonObject;
use crate::{ConfigError, ConfigWarning, StaticTlsMaterial, TlsMaterial};

pub(super) fn parse_local_ca(
    mut settings: JsonObject,
    directory: Option<&Path>,
    warnings: &mut Vec<ConfigWarning>,
) -> Result<NativeLocalCaPlan, ConfigError> {
    let ca_cert = source(&mut settings, "caCertFile", "caCert", directory)?;
    let ca_key = source(&mut settings, "caKeyFile", "caKey", directory)?;
    check_pem_envelope_if_inline(&ca_cert, "CERTIFICATE", &settings.field_path("caCert"))?;
    check_pem_envelope_if_inline(&ca_key, "PRIVATE KEY", &settings.field_path("caKey"))?;

    let uses_files =
        matches!(ca_cert, TlsMaterial::File(_)) || matches!(ca_key, TlsMaterial::File(_));
    let reload_path = settings.field_path("autoReload");
    let auto_reload = optional_bool(&mut settings, "autoReload")?.unwrap_or(uses_files);
    if auto_reload && !uses_files {
        return Err(invalid(
            reload_path,
            "inline localCa material cannot enable autoReload",
        ));
    }

    let include_ca_in_chain = optional_bool(&mut settings, "includeCaInChain")?.unwrap_or(false);

    let validity_path = settings.field_path("validitySecs");
    let validity_secs = match settings.take_exact("validitySecs") {
        Some(v) => {
            let secs = integer(&validity_path, &v)?;
            if secs == 0 {
                return Err(invalid(&validity_path, "validitySecs must be positive"));
            }
            secs
        }
        None => 86_400,
    };

    let allowed_path = settings.field_path("allowedDomains");
    let allowed_domains = if let Some(v) = settings.take_exact("allowedDomains") {
        let items = nonempty_array(v, &allowed_path)?;
        let mut seen = HashSet::new();
        let mut parsed = Vec::with_capacity(items.len());
        for (i, item) in items.into_iter().enumerate() {
            let p = format!("{allowed_path}[{i}]");
            let raw = string(item, &p)?;
            let pat = parse_domain_pattern(&raw, &p)?;
            if !seen.insert(pat.clone()) {
                return Err(invalid(&p, "duplicate normalized allowedDomains entry"));
            }
            parsed.push(pat);
        }
        Some(parsed.into_boxed_slice())
    } else {
        warnings.push(ConfigWarning {
            path: settings.path().to_owned(),
            message: "high severity: localCa without allowedDomains permits dynamic leaf issuance for any valid DNS SNI"
                .into(),
        });
        None
    };

    let max_cached_path = settings.field_path("maxCachedCerts");
    let max_cached_certs = match settings.take_exact("maxCachedCerts") {
        Some(v) => {
            let n = integer(&max_cached_path, &v)?;
            usize::try_from(n)
                .ok()
                .filter(|&c| c > 0)
                .ok_or_else(|| {
                    invalid(&max_cached_path, "maxCachedCerts must be a positive integer")
                })?
        }
        None => 1024,
    };

    settings.finish()?;
    Ok(NativeLocalCaPlan {
        ca_cert,
        ca_key,
        auto_reload,
        include_ca_in_chain,
        validity_secs,
        allowed_domains,
        max_cached_certs,
    })
}

pub(super) struct ParsedOriginCa {
    pub(super) plan: NativeCloudflareOriginCaPlan,
    pub(super) data_dir_path: String,
    pub(super) detour: Option<(String, String)>,
    pub(super) domain_resolver: Option<(String, String)>,
}

pub(super) fn parse_cloudflare_origin_ca(
    tag: &str,
    mut settings: JsonObject,
    directory: Option<&Path>,
    state: Option<&NativeStatePlan>,
    used_data_dirs: &mut HashSet<PathBuf>,
) -> Result<ParsedOriginCa, ConfigError> {
    let domains_path = settings.field_path("domains");
    let raw_domains = nonempty_array(required(&mut settings, "domains")?, &domains_path)?;
    let mut seen = HashSet::new();
    let mut domains = Vec::with_capacity(raw_domains.len());
    for (i, item) in raw_domains.into_iter().enumerate() {
        let p = format!("{domains_path}[{i}]");
        let raw = string(item, &p)?;
        let pat = parse_domain_pattern(&raw, &p)?;
        if !seen.insert(pat.clone()) {
            return Err(invalid(&p, "duplicate normalized domain in cloudflareOriginCa"));
        }
        domains.push(pat);
    }

    let api_token_path = settings.field_path("apiToken");
    let api_token = optional_string(&mut settings, "apiToken")?;
    let origin_key_path = settings.field_path("originCaKey");
    let origin_key = optional_string(&mut settings, "originCaKey")?;
    let auth = match (api_token, origin_key) {
        (Some(t), None) if !t.is_empty() => CloudflareAuthPlan::ApiToken(RedactedSecret::new(t)),
        (None, Some(k)) if !k.is_empty() => {
            CloudflareAuthPlan::OriginCaKey(RedactedSecret::new(k))
        }
        (Some(_), Some(_)) => {
            return Err(invalid(
                &origin_key_path,
                "specify either apiToken or originCaKey, not both",
            ));
        }
        _ => {
            return Err(invalid(
                &api_token_path,
                "specify non-empty apiToken or originCaKey",
            ));
        }
    };

    let key_type_path = settings.field_path("keyType");
    let key_type = match optional_string(&mut settings, "keyType")? {
        Some(raw) => {
            let kt = CertKeyType::parse(&raw, &key_type_path)?;
            if kt.cf_origin_request_type().is_none() {
                return Err(invalid(
                    &key_type_path,
                    "cloudflareOriginCa keyType must be p256 or rsa2048",
                ));
            }
            kt
        }
        None => CertKeyType::P256,
    };

    let validity_path = settings.field_path("validityDays");
    let validity_days = match settings.take_exact("validityDays") {
        Some(v) => {
            let days = u32::try_from(integer(&validity_path, &v)?)
                .map_err(|_| invalid(&validity_path, "invalid validityDays"))?;
            if !matches!(days, 7 | 30 | 90 | 365 | 730 | 1095 | 5475) {
                return Err(invalid(
                    &validity_path,
                    "cloudflareOriginCa validityDays must be one of 7, 30, 90, 365, 730, 1095, or 5475",
                ));
            }
            days
        }
        None => 365,
    };

    let data_dir_path = settings.field_path("dataDir");
    let raw_data_dir = optional_string(&mut settings, "dataDir")?;
    let data_dir = resolve_provider_data_dir(
        tag,
        "cf",
        raw_data_dir,
        &data_dir_path,
        directory,
        state,
        used_data_dirs,
    )?;

    let detour = optional_nonempty_ref(&mut settings, "detour")?;
    let domain_resolver = optional_nonempty_ref(&mut settings, "domainResolver")?;
    settings.finish()?;

    Ok(ParsedOriginCa {
        plan: NativeCloudflareOriginCaPlan {
            domains: domains.into_boxed_slice(),
            auth,
            key_type,
            validity_days,
            data_dir,
            detour: None,
            detour_index: None,
            domain_resolver: None,
            detour_solely_self_dependent: false,
        },
        data_dir_path,
        detour,
        domain_resolver,
    })
}

pub(super) struct ParsedAcme {
    pub(super) plan: NativeAcmePlan,
    pub(super) data_dir_path: String,
    pub(super) detour: Option<(String, String)>,
    pub(super) domain_resolver: Option<(String, String)>,
}

#[allow(
    clippy::too_many_lines,
    reason = "ACME provider parser validates domains, CA directory, EAB, account key, dataDir, and challenge config in one pass"
)]
pub(super) fn parse_acme(
    tag: &str,
    mut settings: JsonObject,
    directory: Option<&Path>,
    state: Option<&NativeStatePlan>,
    used_data_dirs: &mut HashSet<PathBuf>,
    warnings: &mut Vec<ConfigWarning>,
) -> Result<ParsedAcme, ConfigError> {
    let domains_path = settings.field_path("domains");
    let raw_domains = nonempty_array(required(&mut settings, "domains")?, &domains_path)?;
    let mut seen_ids = HashSet::new();
    let mut domains = Vec::with_capacity(raw_domains.len());
    for (i, item) in raw_domains.into_iter().enumerate() {
        let p = format!("{domains_path}[{i}]");
        let raw = string(item, &p)?;
        let id = parse_acme_identifier(&raw, &p)?;
        if !seen_ids.insert(id.clone()) {
            return Err(invalid(&p, "duplicate normalized ACME identifier"));
        }
        domains.push(id);
    }

    let default_sn_path = settings.field_path("defaultServerName");
    let default_server_name = match optional_string(&mut settings, "defaultServerName")? {
        Some(raw) => {
            let norm = parse_acme_identifier(&raw, &default_sn_path)?;
            if !domains.contains(&norm) {
                return Err(invalid(
                    &default_sn_path,
                    "defaultServerName must match one of the configured domains",
                ));
            }
            norm.as_display_string()
        }
        None => domains
            .first()
            .ok_or_else(|| invalid(&domains_path, "ACME provider requires at least one domain"))?
            .as_display_string(),
    };

    let ca_path = settings.field_path("ca");
    let ca = match optional_string(&mut settings, "ca")? {
        None => AcmeCaPlan::LetsEncrypt,
        Some(raw) => match raw.as_str() {
            "letsEncrypt" => AcmeCaPlan::LetsEncrypt,
            "letsEncryptStaging" => AcmeCaPlan::LetsEncryptStaging,
            "zeroSsl" => AcmeCaPlan::ZeroSsl,
            "google" => AcmeCaPlan::Google,
            url => parse_acme_directory_url(url, &ca_path)?,
        },
    };

    let email_path = settings.field_path("email");
    let email = match optional_string(&mut settings, "email")? {
        Some(raw) => {
            let trimmed = raw.strip_prefix("mailto:").unwrap_or(&raw);
            if trimmed.is_empty()
                || trimmed.chars().any(|c| c.is_whitespace() || c.is_control())
                || !trimmed.contains('@')
            {
                return Err(invalid(
                    &email_path,
                    "ACME email must be a valid non-empty email address without whitespace",
                ));
            }
            Some(trimmed.to_owned().into_boxed_str())
        }
        None => None,
    };

    let account_key = optional_source(
        &mut settings,
        "accountKeyFile",
        "accountKey",
        directory,
        "PRIVATE KEY",
    )?;

    let eab = if let Some(mut eab_obj) = take_object(&mut settings, "externalAccount")? {
        let key_id = required_string(&mut eab_obj, "keyId")?;
        let mac_path = eab_obj.field_path("macKey");
        let mac_raw = required_string(&mut eab_obj, "macKey")?;
        if decode_base64_any(&mac_raw).is_none() {
            return Err(invalid(
                &mac_path,
                "externalAccount.macKey must be valid base64 or base64url",
            ));
        }
        eab_obj.finish()?;
        Some(AcmeEabPlan {
            key_id: key_id.into_boxed_str(),
            mac_key: RedactedSecret::new(mac_raw),
        })
    } else {
        None
    };

    if matches!(ca, AcmeCaPlan::ZeroSsl) && eab.is_none() && account_key.is_none() && email.is_none()
    {
        return Err(invalid(
            &email_path,
            "zeroSsl CA requires email when externalAccount and accountKey are omitted",
        ));
    }
    if matches!(ca, AcmeCaPlan::Google) && eab.is_none() && account_key.is_none() {
        return Err(invalid(
            settings.field_path("externalAccount"),
            "google CA requires externalAccount when accountKey is omitted",
        ));
    }

    let data_dir_path = settings.field_path("dataDir");
    let raw_data_dir = optional_string(&mut settings, "dataDir")?;
    let data_dir = resolve_provider_data_dir(
        tag,
        "acme",
        raw_data_dir,
        &data_dir_path,
        directory,
        state,
        used_data_dirs,
    )?;

    let key_type = match optional_string(&mut settings, "keyType")? {
        Some(raw) => CertKeyType::parse(&raw, &settings.field_path("keyType"))?,
        None => CertKeyType::P256,
    };

    let has_ip = domains.iter().any(|d| matches!(d, AcmeIdentifierPlan::Ip(_)));
    let has_wildcard = domains
        .iter()
        .any(|d| matches!(d, AcmeIdentifierPlan::DnsWildcard(_)));

    let profile_path = settings.field_path("profile");
    let profile = match optional_string(&mut settings, "profile")? {
        Some(p) => {
            if p.bytes().any(|b| b.is_ascii_control()) {
                return Err(invalid(&profile_path, "invalid ACME profile"));
            }
            p.into_boxed_str()
        }
        None if ca.is_lets_encrypt() && has_ip => "shortlived".into(),
        None => "".into(),
    };

    let ocsp_stapling = optional_bool(&mut settings, "ocspStapling")?.unwrap_or(false);
    let ca_cert =
        optional_source(&mut settings, "caCertFile", "caCert", directory, "CERTIFICATE")?;

    let detour = optional_nonempty_ref(&mut settings, "detour")?;
    let domain_resolver = optional_nonempty_ref(&mut settings, "domainResolver")?;

    let challenge = if let Some(c_obj) = take_object(&mut settings, "challenge")? {
        parse_acme_challenge(c_obj, has_wildcard, has_ip, warnings)?
    } else {
        if has_wildcard {
            return Err(invalid(
                &domains_path,
                "wildcard ACME domains require challenge.type: \"dns01\"",
            ));
        }
        AcmeChallengePlan::TlsAlpn01 {
            listen: Box::new([]),
        }
    };

    settings.finish()?;
    Ok(ParsedAcme {
        plan: NativeAcmePlan {
            domains: domains.into_boxed_slice(),
            default_server_name: default_server_name.into_boxed_str(),
            ca,
            email,
            account_key,
            data_dir,
            key_type,
            profile,
            external_account: eab,
            ocsp_stapling,
            ca_cert,
            detour: None,
            detour_index: None,
            domain_resolver: None,
            challenge,
            detour_solely_self_dependent: false,
        },
        data_dir_path,
        detour,
        domain_resolver,
    })
}

#[allow(
    clippy::too_many_lines,
    reason = "ACME challenge parser dispatches tlsAlpn01, http01, and dns01 provider settings in one pass"
)]
fn parse_acme_challenge(
    mut challenge: JsonObject,
    has_wildcard: bool,
    has_ip: bool,
    _warnings: &mut Vec<ConfigWarning>,
) -> Result<AcmeChallengePlan, ConfigError> {
    let type_path = challenge.field_path("type");
    let c_type = required_string(&mut challenge, "type")?;
    let mut settings = take_object(&mut challenge, "settings")?
        .unwrap_or_else(|| empty_object(challenge.field_path("settings")));
    challenge.finish()?;

    match c_type.as_str() {
        "tlsAlpn01" => {
            if has_wildcard {
                return Err(invalid(
                    &type_path,
                    "tlsAlpn01 does not support wildcard domains",
                ));
            }
            let listen = parse_challenge_listen(&mut settings)?;
            settings.finish()?;
            Ok(AcmeChallengePlan::TlsAlpn01 { listen })
        }
        "http01" => {
            if has_wildcard {
                return Err(invalid(
                    &type_path,
                    "http01 does not support wildcard domains",
                ));
            }
            let default_port_80 = settings.get_exact("listen").is_none();
            let listen = parse_challenge_listen(&mut settings)?;
            settings.finish()?;
            Ok(AcmeChallengePlan::Http01 {
                listen,
                default_port_80,
            })
        }
        "dns01" => {
            if has_ip {
                return Err(invalid(
                    &type_path,
                    "RFC 8738 forbids dns01 challenge for IP address identifiers",
                ));
            }
            let prov_path = settings.field_path("provider");
            let provider_name = required_string(&mut settings, "provider")?;
            let provider = match provider_name.as_str() {
                "cloudflare" => {
                    let api_token = required_string(&mut settings, "apiToken")?;
                    let zone_token = optional_nonempty_secret(&mut settings, "zoneToken")?;
                    AcmeDns01ProviderPlan::Cloudflare {
                        api_token: RedactedSecret::new(api_token),
                        zone_token,
                    }
                }
                "alidns" => {
                    let access_key_id = required_string(&mut settings, "accessKeyId")?.into_boxed_str();
                    let access_key_secret =
                        RedactedSecret::new(required_string(&mut settings, "accessKeySecret")?);
                    let region_id = optional_string(&mut settings, "regionId")?
                        .filter(|s| !s.is_empty())
                        .map(String::into_boxed_str);
                    let security_token = optional_nonempty_secret(&mut settings, "securityToken")?;
                    AcmeDns01ProviderPlan::AliDns {
                        access_key_id,
                        access_key_secret,
                        region_id,
                        security_token,
                    }
                }
                "acmedns" => {
                    let username = required_string(&mut settings, "username")?.into_boxed_str();
                    let password = RedactedSecret::new(required_string(&mut settings, "password")?);
                    let subdomain = required_string(&mut settings, "subdomain")?.into_boxed_str();
                    let url_path = settings.field_path("serverUrl");
                    let raw_url = required_string(&mut settings, "serverUrl")?;
                    let mut tmp_warnings = Vec::new();
                    let parsed = parse_remote_url(&raw_url, &url_path, None, None, &mut tmp_warnings)?;
                    if !parsed.origin.https && !parsed.is_loopback_literal {
                        return Err(invalid(
                            &url_path,
                            "acmedns serverUrl must use https:// (or numeric loopback http://)",
                        ));
                    }
                    AcmeDns01ProviderPlan::AcmeDns {
                        username,
                        password,
                        subdomain,
                        server_url: parsed.canonical.into_boxed_str(),
                        server_origin: parsed.origin,
                        is_loopback_http: parsed.is_loopback_literal && !raw_url.to_ascii_lowercase().starts_with("https://"),
                    }
                }
                _ => {
                    return Err(invalid(
                        &prov_path,
                        "supported dns01 providers are cloudflare, alidns, and acmedns",
                    ));
                }
            };

            let ttl_path = settings.field_path("ttlSecs");
            let ttl_secs = match settings.take_exact("ttlSecs") {
                Some(v) => {
                    let secs = integer(&ttl_path, &v)?;
                    if secs == 0 {
                        return Err(invalid(&ttl_path, "dns01 ttlSecs must be positive"));
                    }
                    secs
                }
                None => 120,
            };

            let delay_path = settings.field_path("propagationDelaySecs");
            let propagation_delay_secs = match settings.take_exact("propagationDelaySecs") {
                Some(v) => integer(&delay_path, &v)?,
                None => 0,
            };

            let timeout_path = settings.field_path("propagationTimeoutSecs");
            let propagation_timeout_secs = match settings.take_exact("propagationTimeoutSecs") {
                Some(v) => integer(&timeout_path, &v)?,
                None => 120,
            };

            let resolvers_path = settings.field_path("resolvers");
            let resolvers = match settings.take_exact("resolvers") {
                Some(v) => {
                    let mut seen = HashSet::new();
                    array_entries(v, &resolvers_path, |entry, p| {
                        let raw = string(entry, p)?;
                        let addr = parse_dns_socket_addr(&raw, p)?;
                        if !seen.insert(addr) {
                            return Err(invalid(p, "duplicate dns01 resolver address"));
                        }
                        Ok(addr)
                    })?
                }
                None => Box::new([]),
            };

            let override_path = settings.field_path("overrideDomain");
            let override_domain = match optional_string(&mut settings, "overrideDomain")? {
                Some(raw) => {
                    if raw.is_empty() || raw.contains('*') || raw.parse::<IpAddr>().is_ok() {
                        return Err(invalid(
                            &override_path,
                            "overrideDomain must be a valid DNS domain without wildcards or IPs",
                        ));
                    }
                    let stripped = raw.strip_suffix('.').unwrap_or(&raw);
                    let norm = super::super::security::hostname(stripped, &override_path)?;
                    Some(norm.into_boxed_str())
                }
                None => None,
            };

            settings.finish()?;
            Ok(AcmeChallengePlan::Dns01(AcmeDns01Plan {
                provider,
                ttl_secs,
                propagation_delay_secs,
                propagation_timeout_secs,
                resolvers,
                override_domain,
            }))
        }
        _ => Err(invalid(
            &type_path,
            "supported ACME challenge types are tlsAlpn01, http01, and dns01",
        )),
    }
}

fn parse_challenge_listen(settings: &mut JsonObject) -> Result<Box<[SocketAddr]>, ConfigError> {
    let listen_path = settings.field_path("listen");
    let Some(val) = settings.take_exact("listen") else {
        return Ok(Box::new([]));
    };
    let objects: Vec<JsonObject> = match val {
        Value::Array(arr) => {
            if arr.is_empty() {
                return Err(invalid(&listen_path, "challenge listen array must be non-empty"));
            }
            arr.into_iter()
                .enumerate()
                .map(|(i, item)| JsonObject::from_value(item, format!("{listen_path}[{i}]")))
                .collect::<Result<Vec<_>, _>>()?
        }
        other => vec![JsonObject::from_value(other, listen_path)?],
    };
    let mut addrs: Vec<SocketAddr> = Vec::with_capacity(objects.len());
    for mut obj in objects {
        let obj_path = obj.path().to_owned();
        let addr_path = obj.field_path("address");
        let ip = required_string(&mut obj, "address")?
            .parse::<IpAddr>()
            .map_err(|_| invalid(&addr_path, "challenge listen address must be a valid IP"))?
            .to_canonical();
        let port_path = obj.field_path("port");
        let port_val = required(&mut obj, "port")?;
        let port = u16::try_from(integer(&port_path, &port_val)?)
            .ok()
            .filter(|&p| p >= 1)
            .ok_or_else(|| invalid(&port_path, "challenge listen port must be in 1..=65535"))?;
        obj.finish()?;
        let sock = SocketAddr::new(ip, port);
        if addrs.iter().any(|existing| tcp_addrs_collide(*existing, sock)) {
            return Err(invalid(&obj_path, "overlapping challenge listen addresses"));
        }
        addrs.push(sock);
    }
    Ok(addrs.into_boxed_slice())
}

fn parse_dns_socket_addr(raw: &str, path: &str) -> Result<SocketAddr, ConfigError> {
    let addr = if let Ok(sa) = raw.parse::<SocketAddr>() {
        sa
    } else if let Ok(ip) = raw.parse::<IpAddr>() {
        SocketAddr::new(ip, 53)
    } else {
        return Err(invalid(path, "expected IP or ip:port resolver address"));
    };
    let ip = addr.ip().to_canonical();
    if addr.port() == 0 || ip.is_unspecified() || ip.is_multicast() {
        return Err(invalid(path, "invalid DNS resolver IP or port"));
    }
    Ok(SocketAddr::new(ip, addr.port()))
}

fn parse_acme_directory_url(raw: &str, path: &str) -> Result<AcmeCaPlan, ConfigError> {
    let mut tmp_warnings = Vec::new();
    let parsed = parse_remote_url(raw, path, None, None, &mut tmp_warnings)?;
    if !parsed.origin.https && !parsed.is_loopback_literal {
        return Err(invalid(
            path,
            "custom ACME directory URL must start with https:// (or numeric loopback http://)",
        ));
    }
    Ok(AcmeCaPlan::CustomUrl {
        directory_url: parsed.canonical.into_boxed_str(),
        is_loopback_http: !parsed.origin.https && parsed.is_loopback_literal,
        origin: parsed.origin,
    })
}

fn parse_domain_pattern(raw: &str, path: &str) -> Result<DomainPatternPlan, ConfigError> {
    if raw.is_empty() || raw.starts_with('[') || raw.ends_with(']') || raw.parse::<IpAddr>().is_ok() {
        return Err(invalid(path, "expected a DNS domain (not empty or IP literal)"));
    }
    let stripped = raw.strip_suffix('.').unwrap_or(raw);
    if stripped.is_empty() {
        return Err(invalid(path, "domain must be non-empty"));
    }
    if let Some(rest) = stripped.strip_prefix("*.") {
        if rest.is_empty() || rest.contains('*') || !rest.contains('.') {
            return Err(invalid(
                path,
                "wildcard domain must be single-label *.example.com with at least two labels",
            ));
        }
        let normalized = super::super::security::hostname(rest, path)?;
        Ok(DomainPatternPlan::WildcardSuffix(normalized))
    } else if stripped.contains('*') {
        Err(invalid(
            path,
            "wildcard is only supported as leading single-label *.",
        ))
    } else {
        let normalized = super::super::security::hostname(stripped, path)?;
        Ok(DomainPatternPlan::Exact(normalized))
    }
}

fn parse_acme_identifier(raw: &str, path: &str) -> Result<AcmeIdentifierPlan, ConfigError> {
    if raw.is_empty() {
        return Err(invalid(path, "ACME domain/IP must be non-empty"));
    }
    if raw.starts_with('[') || raw.ends_with(']') {
        return Err(invalid(path, "IP literals must not include square brackets"));
    }
    if let Ok(ip) = raw.parse::<IpAddr>() {
        let canonical = ip.to_canonical();
        if canonical.is_unspecified()
            || canonical.is_multicast()
            || matches!(canonical, IpAddr::V4(v4) if v4.is_broadcast())
        {
            return Err(invalid(path, "ACME IP address cannot be unspecified, multicast, or broadcast"));
        }
        return Ok(AcmeIdentifierPlan::Ip(canonical));
    }
    match parse_domain_pattern(raw, path)? {
        DomainPatternPlan::Exact(d) => Ok(AcmeIdentifierPlan::DnsExact(d)),
        DomainPatternPlan::WildcardSuffix(s) => Ok(AcmeIdentifierPlan::DnsWildcard(s)),
    }
}

pub(super) fn resolve_provider_data_dir(
    tag: &str,
    prefix: &str,
    explicit: Option<String>,
    err_path: &str,
    directory: Option<&Path>,
    state: Option<&NativeStatePlan>,
    used_data_dirs: &mut HashSet<PathBuf>,
) -> Result<PathBuf, ConfigError> {
    let resolved = if let Some(raw) = explicit {
        if raw.is_empty() || raw.contains('\0') {
            return Err(invalid(err_path, "dataDir must be a non-empty local path"));
        }
        let path = Path::new(&raw);
        let joined = if path.is_absolute() {
            path.to_owned()
        } else {
            directory
                .ok_or_else(|| {
                    invalid(
                        err_path,
                        "relative dataDir requires a configuration directory",
                    )
                })?
                .join(path)
        };
        if !joined
            .to_str()
            .is_some_and(crate::tls::supported_material_path)
        {
            return Err(invalid(err_path, "expected a valid local dataDir path"));
        }
        normalize_dir_path(&joined)
    } else {
        let st = state.ok_or_else(|| {
            invalid(
                err_path,
                "dataDir is required when general.state.enabled is false",
            )
        })?;
        let state_root = normalize_dir_path(st.directory());
        let prof_hex = format_hex(&sha256_bytes(st.profile_id().as_bytes()));
        let tag_hex = format_hex(&sha256_bytes(tag.as_bytes()));
        let tag_prefix = tag_hex.get(..16).unwrap_or(&tag_hex);
        let derived = normalize_dir_path(
            &state_root
                .join(format!("profile-{prof_hex}"))
                .join("certificates")
                .join(format!("{prefix}-{tag_prefix}")),
        );
        if !derived.starts_with(&state_root) {
            return Err(invalid(
                err_path,
                "derived certificate dataDir escaped general.state.dir",
            ));
        }
        derived
    };
    if std::fs::metadata(&resolved).is_ok_and(|m| !m.is_dir()) {
        return Err(invalid(err_path, "dataDir exists and is not a directory"));
    }
    if !used_data_dirs.insert(resolved.clone()) {
        return Err(invalid(
            err_path,
            "duplicate or colliding certificate provider dataDir",
        ));
    }
    Ok(resolved)
}

fn normalize_dir_path(path: &Path) -> PathBuf {
    let mut stack = Vec::new();
    for component in path.components() {
        match component {
            Component::CurDir => {}
            Component::ParentDir => {
                if matches!(stack.last(), Some(Component::Normal(_))) {
                    stack.pop();
                } else if !matches!(stack.last(), Some(Component::RootDir)) {
                    stack.push(component);
                }
            }
            other => stack.push(other),
        }
    }
    let normalized: PathBuf = stack.into_iter().collect();
    if let Ok(canon) = std::fs::canonicalize(&normalized) {
        return canon;
    }
    if let (Some(parent), Some(name)) = (normalized.parent(), normalized.file_name())
        && let Ok(canon_parent) = std::fs::canonicalize(parent)
    {
        return canon_parent.join(name);
    }
    normalized
}

pub(super) fn optional_nonempty_ref(
    object: &mut JsonObject,
    field: &str,
) -> Result<Option<(String, String)>, ConfigError> {
    let path = object.field_path(field);
    let Some(val) = optional_string(object, field)? else {
        return Ok(None);
    };
    if val.is_empty() {
        return Err(invalid(&path, "expected a non-empty tag"));
    }
    Ok(Some((val, path)))
}

pub(super) fn optional_nonempty_secret(
    object: &mut JsonObject,
    field: &str,
) -> Result<Option<RedactedSecret>, ConfigError> {
    let path = object.field_path(field);
    let Some(val) = optional_string(object, field)? else {
        return Ok(None);
    };
    if val.is_empty() {
        return Err(invalid(&path, "expected a non-empty secret"));
    }
    Ok(Some(RedactedSecret::new(val)))
}

pub(crate) fn decode_base64_any(text: &str) -> Option<Vec<u8>> {
    Base64UrlUnpadded::decode_vec(text)
        .ok()
        .or_else(|| Base64Url::decode_vec(text).ok())
        .or_else(|| Base64::decode_vec(text).ok())
        .or_else(|| Base64Unpadded::decode_vec(text).ok())
}

fn check_pem_envelope_if_inline(
    mat: &TlsMaterial,
    expected_word: &str,
    path: &str,
) -> Result<(), ConfigError> {
    if let TlsMaterial::Inline(pem) = mat
        && (!pem.contains("-----BEGIN ") || !pem.contains(expected_word))
    {
        return Err(invalid(path, "expected valid PEM encoded block"));
    }
    Ok(())
}

pub(super) fn optional_source(
    entry: &mut JsonObject,
    file_key: &str,
    inline_key: &str,
    directory: Option<&Path>,
    expected_word: &str,
) -> Result<Option<TlsMaterial>, ConfigError> {
    let file_path = entry.field_path(file_key);
    let inline_path = entry.field_path(inline_key);
    let has_file = entry.get_exact(file_key).is_some();
    let has_inline = entry.get_exact(inline_key).is_some();
    if !has_file && !has_inline {
        return Ok(None);
    }
    let mat = source(entry, file_key, inline_key, directory)?;
    let err_p = if has_file { &file_path } else { &inline_path };
    check_pem_envelope_if_inline(&mat, expected_word, err_p)?;
    Ok(Some(mat))
}

pub(super) fn static_material(
    mut entry: JsonObject,
    directory: Option<&Path>,
) -> Result<(StaticTlsMaterial, Option<String>), ConfigError> {
    let certificate = source(&mut entry, "certFile", "cert", directory)?;
    let key = source(&mut entry, "keyFile", "key", directory)?;
    let uses_files =
        matches!(certificate, TlsMaterial::File(_)) || matches!(key, TlsMaterial::File(_));
    let reload_path = entry.field_path("autoReload");
    let auto_reload = optional_bool(&mut entry, "autoReload")?.unwrap_or(uses_files);
    if auto_reload && !uses_files {
        return Err(invalid(
            reload_path,
            "inline certificate material cannot enable autoReload",
        ));
    }
    let ocsp_stapling = (optional_bool(&mut entry, "ocspStapling")? == Some(true))
        .then(|| entry.field_path("ocspStapling"));
    entry.finish()?;
    Ok((
        StaticTlsMaterial::new(certificate, key).with_auto_reload(auto_reload),
        ocsp_stapling,
    ))
}

pub(super) fn source(
    entry: &mut JsonObject,
    file_key: &str,
    inline_key: &str,
    directory: Option<&Path>,
) -> Result<TlsMaterial, ConfigError> {
    let file = optional_string(entry, file_key)?;
    let inline = entry.take_exact(inline_key);
    match (file, inline) {
        (Some(path), None) => {
            let path = material_path(&path, &entry.field_path(file_key), directory)?;
            Ok(TlsMaterial::File(path))
        }
        (None, Some(Value::String(pem))) if !pem.is_empty() => {
            Ok(TlsMaterial::Inline(Zeroizing::new(pem)))
        }
        (None, Some(Value::Array(values))) if !values.is_empty() => {
            let path = entry.field_path(inline_key);
            let mut pem = Zeroizing::new(String::new());
            for value in values {
                let Value::String(value) = value else {
                    return Err(invalid(&path, "inline PEM must contain only text lines"));
                };
                let value = Zeroizing::new(value);
                pem.push_str(&value);
                pem.push('\n');
            }
            Ok(TlsMaterial::Inline(pem))
        }
        (Some(_), Some(_)) => Err(invalid(
            entry.field_path(inline_key),
            "specify either file or inline PEM source, not both",
        )),
        (None, Some(other)) if !other.is_string() && !other.is_array() => {
            Err(wrong_type(entry.field_path(inline_key), "string or string array"))
        }
        _ => Err(invalid(
            entry.field_path(file_key),
            "specify exactly one file or inline PEM source",
        )),
    }
}

pub(in crate::native) fn material_path(
    text: &str,
    error_path: &str,
    directory: Option<&Path>,
) -> Result<Box<str>, ConfigError> {
    if text.is_empty() {
        return Err(invalid(
            error_path,
            "TLS material file path must be non-empty",
        ));
    }
    let path = Path::new(text);
    let path = if path.is_absolute() {
        path.to_owned()
    } else {
        directory
            .ok_or_else(|| {
                invalid(
                    error_path,
                    "relative TLS material path requires a configuration directory",
                )
            })?
            .join(path)
    };
    path.to_str()
        .filter(|path| crate::tls::supported_material_path(path))
        .map(Into::into)
        .ok_or_else(|| invalid(error_path, "expected a local TLS material file path"))
}

pub(in crate::native) fn format_hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(char::from(hex_digit(b >> 4)));
        out.push(char::from(hex_digit(b & 0x0f)));
    }
    out
}
